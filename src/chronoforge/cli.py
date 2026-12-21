import argparse
import json
from pathlib import Path
import sys
from . import __version__
from .pipeline import build, verify
from .adapters import strict_json

def main(argv=None):
    parser = argparse.ArgumentParser(prog="chronoforge", description="Offline forensic timeline reconstruction")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build", help="normalize logs and generate a self-contained case bundle")
    b.add_argument("inputs", nargs="+", help="files or directories")
    b.add_argument("-o", "--output", required=True, help="new output directory")
    b.add_argument("--case-id", default="case")
    b.add_argument("--timezone", help="IANA timezone for timestamps without offsets (no default)")
    b.add_argument("--syslog-year", type=int, help="year for classic syslog timestamps")
    b.add_argument("--source-config",type=Path,help="JSON per-logical-path adapter/timezone/mapping configuration")
    b.add_argument("--mapping", type=Path, help="JSON normalized-field to source-field mapping")
    b.add_argument("--clock-corrections", type=Path, help="JSON logical-source-path to signed seconds mapping")
    b.add_argument("--window-seconds", type=int, default=300)
    b.add_argument("--max-records", type=int, default=50000)
    v = sub.add_parser("verify", help="verify case output sizes and hashes against manifest")
    v.add_argument("directory")
    opts = parser.parse_args(argv)
    try:
        if opts.command == "build":
            summary = build(opts.inputs, opts.output, opts.case_id, opts.timezone, opts.syslog_year,
                            strict_json(opts.mapping.read_text(encoding="utf-8")) if opts.mapping else None,
                            strict_json(opts.clock_corrections.read_text(encoding="utf-8")) if opts.clock_corrections else None,
                            opts.window_seconds, opts.max_records, strict_json(opts.source_config.read_text(encoding="utf-8")) if opts.source_config else None)
            print(json.dumps({k: summary[k] for k in ("case_id", "status", "event_count", "rejection_count",
                                                     "skipped_count", "source_count", "correlation_count")}, indent=2))
            print(f"Case bundle: {opts.output}")
            return 2 if summary["status"] != "complete" else 0
        problems = verify(opts.directory)
        if problems:
            print("\n".join(problems), file=sys.stderr)
            return 1
        print("All expected case output sizes and SHA-256 hashes match the manifest.")
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        print(f"ChronoForge: {exc}", file=sys.stderr)
        return 1
