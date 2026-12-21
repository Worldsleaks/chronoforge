"""Build and verify offline case bundles. Original inputs are never modified."""
from collections import Counter
import csv
import hashlib
from importlib.resources import files
import json
import re
from pathlib import Path
import tempfile
import shutil
import xml.etree.ElementTree as ET
from zoneinfo import ZoneInfo
from . import __version__
from .adapters import FORMATS, strict_json
from .artifact_adapters import ADAPTERS, records
from .normalize import ALIASES, canonical_json, normalize
from .correlate import correlate, process_links

OUTPUTS = {"timeline.jsonl", "timeline.csv", "correlations.jsonl", "process_links.jsonl",
           "rejected.jsonl", "summary.json", "report.html"}

COMPACT_OUTPUTS = (OUTPUTS - {"timeline.jsonl", "timeline.csv"}) | {"case.sqlite3"}

def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def dump(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=True, indent=2, allow_nan=False) + "\n", encoding="utf-8")

def jsonl(path, rows):
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            f.write(canonical_json(row) + "\n")

def find_inputs(paths, output, source_config=None):
    source_config = source_config or {}
    selected, skipped, seen = [], [], set()
    for i, supplied in enumerate(paths, 1):
        p = Path(supplied)
        if p.is_symlink() or not p.exists():
            raise ValueError(f"input missing or symlink: {p}")
        if p.is_dir():
            if output.resolve().is_relative_to(p.resolve()):
                raise ValueError("output must be outside input directories")
            candidates = sorted(p.rglob("*"), key=lambda x: x.as_posix())
            labels = ((x, f"input{i}/{p.name}/{x.relative_to(p).as_posix()}") for x in candidates)
        elif p.is_file():
            labels = [(p, f"input{i}/{p.name}")]
        else:
            raise ValueError("input must be regular file or directory")
        for path, label in labels:
            if path.is_symlink():
                skipped.append({"path": label, "reason": "symlink"})
                continue
            if path.is_dir():
                continue
            if not path.is_file():
                skipped.append({"path": label, "reason": "not regular file"})
                continue
            adapter = source_config.get(label, {}).get("adapter") or FORMATS.get(path.suffix.lower()) or ({".evtx":"evtx",".pf":"prefetch-native",".mft":"mft-native"}.get(path.suffix.lower())) or ("mft-native" if path.name=="$MFT" else None)
            if not adapter:
                skipped.append({"path": label, "reason": "unsupported format"})
                continue
            actual = path.resolve()
            if actual in seen:
                skipped.append({"path": label, "reason": "same path already supplied"})
                continue
            seen.add(actual)
            selected.append((actual, label, adapter))
    if not selected:
        raise ValueError("no supported input files")
    return selected, skipped

def spreadsheet_safe(value):
    # Prevent formula execution when a CSV is opened in common spreadsheet applications.
    if value is None:
        return ""
    s = str(value)
    if s.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")) or s.startswith(("\t", "\r", "\n")):
        return "'" + s
    return s

def build(paths, output, case_id="case", tz_name=None, year=None, mapping=None,
          clock_corrections=None, window=300, max_records=1000000, source_config=None, resume=False, upstream_metadata=None, compact=False):
    output = Path(output).absolute()
    if output.exists() or output.is_symlink():
        raise ValueError("output directory already exists; choose a fresh path")
    if window < 1 or max_records < 1:
        raise ValueError("window and max-records must be positive")
    if tz_name:
        ZoneInfo(tz_name)
    mapping = mapping or {}
    if not isinstance(mapping, dict) or any(k not in ALIASES or not isinstance(v, str) or not v for k,v in mapping.items()):
        raise ValueError("mapping must map recognized normalized fields to non-empty input field names")
    corrections = clock_corrections or {}
    if not isinstance(corrections, dict) or any(not isinstance(v, int) or isinstance(v, bool) or abs(v) > 86400 for v in corrections.values()):
        raise ValueError("clock corrections must be integer seconds within +/-86400")
    source_config = source_config or {}
    if not isinstance(source_config,dict):
        raise ValueError("source configuration must be an object")
    for label, config in source_config.items():
        if not isinstance(config,dict) or set(config)-{"adapter","timezone","mapping","syslog_year","clock_offset","adapter_options"}:
            raise ValueError("invalid source config: "+label)
        if config.get("adapter") and config["adapter"] not in ADAPTERS | set(FORMATS.values()):
            raise ValueError("unknown source adapter: "+str(config["adapter"]))
        if config.get("timezone"): ZoneInfo(config["timezone"])
        if "adapter_options" in config:
            if config.get("adapter")!="mft-native" or not isinstance(config["adapter_options"],dict) or set(config["adapter_options"])-{"record_size","sector_size"} or any(type(v) is not int for v in config["adapter_options"].values()):
                raise ValueError("invalid native adapter options")
        if "clock_offset" in config and (type(config["clock_offset"]) is not int or abs(config["clock_offset"])>86400):
            raise ValueError("invalid per-source clock offset")
        if "mapping" in config and (not isinstance(config["mapping"],dict) or any(k not in ALIASES or not isinstance(v,str) or not v for k,v in config["mapping"].items())):
            raise ValueError("invalid per-source mapping")
    selected, skipped = find_inputs(paths, output, source_config)
    if set(source_config)-{label for _,label,_ in selected}:
        raise ValueError("source config contains unknown logical paths")
    unknown = set(corrections) - {label for _, label, _ in selected}
    if unknown:
        raise ValueError("unknown clock correction paths: " + ", ".join(sorted(unknown)))
    from .indexed_build import build_indexed
    return build_indexed(selected,skipped,output,case_id,tz_name,year,mapping,corrections,window,max_records,source_config,resume,upstream_metadata,compact)

def verify(directory):
    directory = Path(directory)
    manifest_path = directory / "manifest.json"
    if directory.is_symlink() or manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError("case and manifest must not be symlinks; manifest must be a regular file")
    if manifest_path.stat().st_size>64*1024*1024:raise ValueError("oversized manifest")
    doc = strict_json(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(doc,dict) or not isinstance(doc.get("outputs"),dict):raise ValueError("invalid or unsupported manifest")
    expected_names=set(doc["outputs"])
    layout=doc.get("layout","full")
    allowed=(COMPACT_OUTPUTS,) if layout=="compact-indexed" else (OUTPUTS, OUTPUTS | {"case.sqlite3"}) if layout=="full" else ()
    if doc.get("algorithm") != "SHA-256" or expected_names not in allowed:
        raise ValueError("invalid or unsupported manifest")
    problems = []
    for name in sorted(expected_names):
        path = directory / name
        expected = doc["outputs"][name]
        if (not isinstance(expected,dict) or type(expected.get("size_bytes")) is not int or expected["size_bytes"]<0
            or not isinstance(expected.get("sha256"),str) or not re.fullmatch(r"[a-f0-9]{64}",expected["sha256"])):
            raise ValueError("invalid manifest output metadata")
        if path.is_symlink() or not path.is_file():
            problems.append(f"{name}: missing or not a regular file")
        elif path.stat().st_size != expected["size_bytes"] or sha256(path) != expected["sha256"]:
            problems.append(f"{name}: size or SHA-256 mismatch")
    unexpected = sorted(p.name for p in directory.iterdir() if p.name not in expected_names | {"manifest.json"})
    problems.extend(f"{name}: unexpected entry" for name in unexpected)
    return problems
