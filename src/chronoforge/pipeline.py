"""Build and verify offline case bundles. Original inputs are never modified."""
from collections import Counter
import csv
import hashlib
from importlib.resources import files
import json
from pathlib import Path
import tempfile
import shutil
import xml.etree.ElementTree as ET
from zoneinfo import ZoneInfo
from . import __version__
from .adapters import FORMATS
from .artifact_adapters import ADAPTERS, records
from .normalize import ALIASES, canonical_json, normalize
from .correlate import correlate, process_links

OUTPUTS = {"timeline.jsonl", "timeline.csv", "correlations.jsonl", "process_links.jsonl",
           "rejected.jsonl", "summary.json", "report.html"}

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
            adapter = source_config.get(label, {}).get("adapter") or FORMATS.get(path.suffix.lower())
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
          clock_corrections=None, window=300, max_records=50000, source_config=None):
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
        if not isinstance(config,dict) or set(config)-{"adapter","timezone","mapping","syslog_year","clock_offset"}:
            raise ValueError("invalid source config: "+label)
        if config.get("adapter") and config["adapter"] not in ADAPTERS | set(FORMATS.values()):
            raise ValueError("unknown source adapter: "+str(config["adapter"]))
        if config.get("timezone"): ZoneInfo(config["timezone"])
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
    sources, events, rejected = [], [], []
    count = 0
    for path, label, adapter in selected:
        config=source_config.get(label,{})
        source = {"path": label, "sha256": sha256(path), "size_bytes": path.stat().st_size,
                  "adapter": adapter, "accepted": 0, "rejected": 0, "status": "complete"}
        try:
            for locator, record, error in records(path, adapter, config.get("syslog_year",year)):
                count += 1
                if count > max_records:
                    raise RuntimeError(f"record limit {max_records} exceeded; split your inputs or increase --max-records")
                try:
                    if error:
                        raise ValueError(error)
                    event = normalize(record, source, locator, config.get("timezone",tz_name), {**mapping,**config.get("mapping",{})}, config.get("clock_offset",corrections.get(label,0)))
                    events.append(event)
                    source["accepted"] += 1
                except (ValueError, TypeError, OverflowError) as exc:
                    rejected.append({"path": label, "sha256": source["sha256"], "locator": locator,
                                     "scope": "record", "reason": str(exc)[:500]})
                    source["rejected"] += 1
        except (ValueError, UnicodeError, OSError, csv.Error, ET.ParseError) as exc:
            source["status"] = "incomplete"
            rejected.append({"path": label, "sha256": source["sha256"], "locator": None,
                             "scope": "file", "reason": str(exc)[:500]})
            source["rejected"] += 1
        if sha256(path) != source["sha256"] or path.stat().st_size != source["size_bytes"]:
            raise RuntimeError(f"input changed during acquisition: {label}; discard this run")
        sources.append(source)
    events.sort(key=lambda e: (e["timestamp_precise_utc"], e["event_uid"]))
    correlations = correlate(events, window)
    links = process_links(events)
    summary = {
        "schema_version": "1.0", "case_id": case_id, "tool_version": __version__,
        "status": "review_required" if rejected or skipped else "complete",
        "event_count": len(events), "rejection_count": len(rejected),
        "skipped_count": len(skipped), "source_count": len(sources),
        "correlation_count": len(correlations), "process_link_count": len(links),
        "first_utc": events[0]["timestamp_utc"] if events else None,
        "last_utc": events[-1]["timestamp_utc"] if events else None,
        "hosts": dict(Counter(e["host"] for e in events if e["host"]).most_common()),
        "event_types": dict(Counter(e["event_type"] or e["event_code"] or "unclassified" for e in events).most_common()),
        "time_basis": dict(Counter(e["time_basis"] for e in events)),
        "sources": sources, "skipped": skipped,
        "settings": {"timezone": tz_name, "syslog_year": year, "field_mapping": mapping,
                     "clock_corrections_seconds": corrections, "source_config":source_config, "window_seconds": window},
        "interpretation": "Correlations are investigative leads, not evidence of compromise or causal relationships.",
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".chronoforge-", dir=output.parent))
    try:
        jsonl(stage / "timeline.jsonl", events)
        jsonl(stage / "correlations.jsonl", correlations)
        jsonl(stage / "process_links.jsonl", links)
        jsonl(stage / "rejected.jsonl", rejected)
        dump(stage / "summary.json", summary)
        columns = ["event_uid", "timestamp_utc", "observed_utc", "timestamp_original", "time_basis",
                   "clock_correction_seconds", "host", "user", "event_type", "event_code", "provider",
                   "source_ip", "destination_ip", "process", "pid", "parent_pid", "process_guid",
                   "parent_process_guid", "command_line", "file_path", "sha256", "message",
                   "source_path", "source_sha256", "source_locator"]
        with (stage / "timeline.csv").open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=columns)
            writer.writeheader()
            for e in events:
                flat = {key: e.get(key) for key in columns}
                flat.update(source_path=e["provenance"]["path"], source_sha256=e["provenance"]["sha256"],
                            source_locator=e["provenance"]["locator"])
                writer.writerow({k: spreadsheet_safe(v) for k,v in flat.items()})
        # Only embed structured evidence; escape markup-sensitive bytes before inclusion.
        payload = canonical_json({"summary": summary, "events": events, "correlations": correlations,
                                  "process_links": links, "rejected": rejected})
        payload = payload.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
        template = files("chronoforge").joinpath("viewer.html").read_text(encoding="utf-8")
        (stage / "report.html").write_text(template.replace("/*__CASE_JSON__*/", payload), encoding="utf-8")
        manifest = {"schema_version": "1.0", "case_id": case_id, "tool_version": __version__,
                    "algorithm": "SHA-256", "inputs": sources,
                    "outputs": {name: {"sha256": sha256(stage / name), "size_bytes": (stage / name).stat().st_size}
                                for name in sorted(OUTPUTS)}}
        dump(stage / "manifest.json", manifest)
        if output.exists() or output.is_symlink():
            raise ValueError("output directory appeared during build")
        stage.rename(output)
    finally:
        if stage.exists():
            shutil.rmtree(stage)
    return summary

def verify(directory):
    directory = Path(directory)
    manifest_path = directory / "manifest.json"
    if manifest_path.is_symlink():
        raise ValueError("manifest must not be a symlink")
    doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    if doc.get("algorithm") != "SHA-256" or set(doc.get("outputs", {})) != OUTPUTS:
        raise ValueError("invalid or unsupported manifest")
    problems = []
    for name in sorted(OUTPUTS):
        path = directory / name
        expected = doc["outputs"][name]
        if path.is_symlink() or not path.is_file():
            problems.append(f"{name}: missing or not a regular file")
        elif path.stat().st_size != expected["size_bytes"] or sha256(path) != expected["sha256"]:
            problems.append(f"{name}: size or SHA-256 mismatch")
    unexpected = sorted(p.name for p in directory.iterdir() if p.name not in OUTPUTS | {"manifest.json"})
    problems.extend(f"{name}: unexpected entry" for name in unexpected)
    return problems
