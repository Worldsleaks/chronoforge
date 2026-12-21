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

def find_inputs(paths, output, source_config=None, staging=None, auto_detect=False, inspection=False):
    from .ingest import ARC_SUFFIXES, expand, candidates, inspect
    source_config = source_config or {}
    selected, skipped, seen, archive_sources, inspected = [], [], set(), {}, []
    logical_labels=set()
    budget={"bytes":0,"members":0}
    def add(path,label,archive=None):
        if label in logical_labels:raise ValueError("duplicate logical input path")
        logical_labels.add(label)
        config=source_config.get(label,{})
        detected=candidates(path) if auto_detect or inspection else []
        if auto_detect and not config.get("adapter") and len(detected)>1:
            skipped.append({"path":label,"reason":"ambiguous adapter signature; explicit configuration required"})
            return
        adapter=config.get("adapter") or (detected[0] if auto_detect and len(detected)==1 else None) or FORMATS.get(path.suffix.lower()) or ({".evtx":"evtx",".pf":"prefetch-native",".mft":"mft-native"}.get(path.suffix.lower())) or ("mft-native" if path.name=="$MFT" else None)
        if inspection:
            inspected.append({"path":label,"selected_adapter":adapter,"size_bytes":path.stat().st_size,
                              **inspect(path),**({"archive":archive[1]} if archive else {})})
        if archive and path.suffix.lower() not in {".csv",".json",".jsonl",".ndjson",".log",".txt",".cef",".xml"}:
            skipped.append({"path":label,"reason":"unsupported archive member format; select original file explicitly"})
            return
        if not adapter:
            skipped.append({"path":label,"reason":"unsupported format"})
            return
        selected.append((path.resolve(),label,adapter))
        if archive:
            archive_sources[label]=archive
    for i, supplied in enumerate(paths,1):
        p=Path(supplied)
        if p.is_symlink() or not p.exists():
            raise ValueError(f"input missing or symlink: {p}")
        if p.is_dir():
            if output.resolve().is_relative_to(p.resolve()):
                raise ValueError("output must be outside input directories")
            labels=((x,f"input{i}/{p.name}/{x.relative_to(p).as_posix()}") for x in sorted(p.rglob("*"),key=lambda x:x.as_posix()))
        elif p.is_file():
            labels=[(p,f"input{i}/{p.name}")]
        else:
            raise ValueError("input must be regular file or directory")
        for path,label in labels:
            if path.is_symlink():
                skipped.append({"path":label,"reason":"symlink"});continue
            if path.is_dir():continue
            if not path.is_file():
                skipped.append({"path":label,"reason":"not regular file"});continue
            actual=path.resolve()
            if actual in seen:
                skipped.append({"path":label,"reason":"same path already supplied"});continue
            seen.add(actual)
            if path.suffix.lower() in ARC_SUFFIXES:
                if staging is None:raise ValueError("archive staging is required")
                if label in source_config:raise ValueError("configure archive members using logical path archive!member")
                members,container=expand(actual,Path(staging)/str(len(seen)),budget)
                for member,name in members:
                    add(member,label+"!"+name,(actual,{"path":label,"member":name,**container}))
            else:add(actual,label)
    if not selected and not inspection:
        raise ValueError("no supported input files")
    return selected,skipped,archive_sources,inspected

def inspect_inputs(paths):
    with tempfile.TemporaryDirectory(prefix="chronoforge-inspect-") as tmp:
        # Inspection has no case output; sentinel is outside source dirs except
        # when the source is the temporary directory itself (not user input).
        _,skipped,_,inspected=find_inputs(paths,Path(tmp)/"unused",staging=tmp,inspection=True,auto_detect=False)
        return {"sources":inspected,"skipped":skipped,"auto_detect_policy":"unique header signature only; review recommendation"}

def spreadsheet_safe(value):
    # Prevent formula execution when a CSV is opened in common spreadsheet applications.
    if value is None:
        return ""
    s = str(value)
    if s.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")) or s.startswith(("\t", "\r", "\n")):
        return "'" + s
    return s

def build(paths, output, case_id="case", tz_name=None, year=None, mapping=None,
          clock_corrections=None, window=300, max_records=1000000, source_config=None, resume=False, upstream_metadata=None, compact=False, auto_detect=False, ioc_index=False):
    output = Path(output).absolute()
    if output.exists() or output.is_symlink():
        raise ValueError("output directory already exists; choose a fresh path")
    if type(ioc_index) is not bool:raise ValueError("ioc_index must be boolean")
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
        if not isinstance(config,dict) or set(config)-{"adapter","timezone","mapping","syslog_year","clock_offset","adapter_options","correlation"}:
            raise ValueError("invalid source config: "+label)
        if config.get("adapter") and config["adapter"] not in ADAPTERS | set(FORMATS.values()):
            raise ValueError("unknown source adapter: "+str(config["adapter"]))
        if config.get("timezone"): ZoneInfo(config["timezone"])
        if "correlation" in config:
            from .multisource import validate_policy
            validate_policy({label:config["correlation"]},[label])
        if "adapter_options" in config:
            options=config["adapter_options"]
            if not isinstance(options,dict):raise ValueError("invalid adapter options")
            if config.get("adapter")=="mft-native":
                if set(options)-{"record_size","sector_size"} or any(type(v) is not int for v in options.values()):
                    raise ValueError("invalid native adapter options")
            elif config.get("adapter")=="arcsight-csv":
                from .arcsight_csv import DATE_FORMATS
                if set(options)-{"timestamp_format"} or ("timestamp_format" in options and options["timestamp_format"] not in DATE_FORMATS):
                    raise ValueError("invalid ArcSight timestamp format")
            else:raise ValueError("adapter options require an explicit supported adapter")
        if "clock_offset" in config and (type(config["clock_offset"]) is not int or abs(config["clock_offset"])>86400):
            raise ValueError("invalid per-source clock offset")
        if "mapping" in config and (not isinstance(config["mapping"],dict) or any(k not in ALIASES or not isinstance(v,str) or not v for k,v in config["mapping"].items())):
            raise ValueError("invalid per-source mapping")
    if type(auto_detect) is not bool:raise ValueError("invalid auto-detect policy")
    with tempfile.TemporaryDirectory(prefix="chronoforge-ingest-") as staging:
        selected, skipped, archive_sources, _ = find_inputs(paths, output, source_config, staging, auto_detect)
        if set(source_config)-{label for _,label,_ in selected}:
            raise ValueError("source config contains unknown logical paths")
        unknown = set(corrections) - {label for _, label, _ in selected}
        if unknown:
            raise ValueError("unknown clock correction paths: " + ", ".join(sorted(unknown)))
        from .indexed_build import build_indexed
        return build_indexed(selected,skipped,output,case_id,tz_name,year,mapping,corrections,window,max_records,source_config,resume,upstream_metadata,compact,archive_sources=archive_sources,auto_detect=auto_detect,ioc_index=ioc_index)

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
