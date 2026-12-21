# ChronoForge

**Evidence-first forensic timeline reconstruction.**

ChronoForge is an offline DFIR toolkit that turns heterogeneous evidence exports into a UTC timeline, transparent investigative leads, and a portable HTML investigation workspace. The CLI works independently of the viewer. No cloud API, telemetry, browser server, or external runtime dependencies are required for the core.

> Version 0.1.0 — initial functional release. Built for reproducible triage, not a certified forensic suite. Correlation is not causation.

## Quick start

Python 3.10+ and a modern browser for the optional viewer. Linux, Windows and macOS are intended targets; see validation notes.

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install .
chronoforge build examples/synthetic --case-id DEMO-001 -o demo-case
chronoforge verify demo-case
```

Open `demo-case/report.html` in your browser. The viewer is entirely self-contained and can also be opened without Python on another offline machine.

Run without installation from a source checkout (Unix shells):

```bash
PYTHONPATH=src python -m chronoforge build examples/synthetic -o demo-case
```

## Input support

| Input | Scope |
|---|---|
| JSONL / NDJSON | One JSON object per line; common field aliases and explicit mapping |
| JSON | Single object or array of objects (32 MiB limit) |
| CSV | Header-based comma-delimited text, UTF-8 |
| Windows Event XML | Single Event or Events wrapper; System and EventData |
| SSH/syslog text | ISO timestamped or classic English month/day syslog; SSH authentication extraction |
| ArtifactHog / other exporters | Normalized CSV/JSONL using field mapping, not a verified native integration |

Native binary EVTX, MFT, Prefetch and other proprietary/disk formats are **not parsed directly** in this release. Export them using trusted forensic tooling first, then map explicit timestamp and context fields. Generic ingestion does not assert artifact-specific forensic semantics.

All input files remain untouched. Directories are scanned recursively; unsupported files and symlinks are reported. Do not mix unrelated text logs with SSH inputs. Keep case output separate from your acquisition directory.

### Time and source calibration

```bash
chronoforge build exports/ -o CASE-42 --case-id CASE-42 --timezone Europe/Madrid --syslog-year 2026 --window-seconds 180
```

- Offset-aware ISO-8601 timestamps normalize to UTC. Naive timestamps require an explicit IANA timezone; ambiguous/nonexistent DST times are rejected. Numeric epochs are not guessed.
- Yearless syslog needs an explicit year. Split year-boundary logs into separately interpreted runs or export explicit timestamps.
- Sub-microsecond precision is rejected unless extra digits are zeros. Original timestamps and raw records are retained.
- For Windows systems lacking an IANA database, install the optional `tzdata` package if using named zones.
- `--clock-corrections corrections.json` accepts a JSON dictionary mapping logical source paths to analyst-supplied signed seconds (corrected = observed + offset). It never estimates skew. Run a preliminary import to identify labels such as `input1/exports/host.csv`; use a new output directory for corrected results.
- `--mapping mapping.json` replaces selected input aliases globally for a run; split runs or pre-normalize if different sources need different mappings.

Example mapping:

```json
{"timestamp":"eventTime","host":"device.name","user":"account","source_ip":"clientIp","message":"detail"}
```

## Case deliverables

| File | Purpose |
|---|---|
| timeline.jsonl | Canonical events with stable IDs, UTC, observed timestamps, raw records and provenance |
| timeline.csv | Flat investigator spreadsheet; dangerous formula prefixes escaped |
| correlations.jsonl | Fixed-window shared identifier groups |
| process_links.jsonl | Parent process GUID references scoped to host |
| rejected.jsonl | Record and file parse failures, with source hashes and locators |
| summary.json | Coverage, status, settings and statistics |
| manifest.json | SHA-256 and sizes for inputs and outputs |
| report.html | Offline interactive viewer with event details and evidence pivots |

Load JSONL files individually into AI tools where authorized. Start with `summary.json`, then relevant events/references. All raw content is **untrusted evidence**, including possible embedded instructions. Do not upload sensitive, personal or corporate material without permission; ChronoForge does not anonymize or redact.

## Correlation semantics

- Exact normalized IP, SHA-256, host + user, or host + process GUID.
- Groups use a fixed maximum span from the first record; not a sliding session or proof of attacker identity.
- Process relationships use same-host process GUID references only and require an earlier/equal timestamp; no PID-only guessing.
- Multiple records may describe the same event. They are retained, not silently deduplicated.
- Sources are labeled ordinally by supplied input, and record IDs combine logical path, source SHA-256, and record locator. Repeat the same input paths/order to reproduce IDs.
- The manifest is a consistency check, **not** a signed chain of custody or proof of the original evidence's authenticity.

## Exit codes and scope

- `0`: complete build or successful verification.
- `1`: fatal configuration/I/O error or verification mismatch.
- `2`: bundle created, but rejected or skipped entries require review.

The engine and viewer keep accepted events in memory. Default input limit is 50,000 records, adjustable with `--max-records`; split very large acquisitions. Reports include raw records, so output size and memory may exceed input size. No browser-side uploading or network access is implemented.

## Development

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
```

See [schema](docs/SCHEMA.md), [roadmap](docs/ROADMAP.md), [security](SECURITY.md) and [validation](docs/VALIDATION.md).

The bundled dataset is fictional and uses documentation IP addresses. No real enterprise data is included.
