# ChronoForge

**Evidence-first digital forensics & incident response timeline engineering.**

ChronoForge brings heterogeneous forensic evidence into a single, indexed UTC timeline. Use it entirely from the command line, open a portable HTML preview, or launch a local interactive investigation workspace. No cloud API, telemetry, account or external upload is performed.

**Current version: 0.4.0** · Python 3.10+ · MIT · local/offline

> Analyst tooling for authorized investigations, not certified forensic acquisition software. Shared identifiers and artifact timestamps are investigative observations, not proof of compromise, attribution or causation.

## Quick start

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install .
chronoforge build examples/synthetic --case-id DEMO-001 -o demo-case
chronoforge verify demo-case
chronoforge serve demo-case
```

Open the tokenized localhost URL printed by the CLI. This is the **full indexed GUI**. Alternatively, open `demo-case/report.html` directly for a bounded, self-contained preview with no local server. No framework or frontend package installation is needed.

Optional packages: `python -m pip install ".[evtx,sign,validation]"` enables native EVTX, Ed25519 signatures and schema validation test dependencies. On Windows, install `tzdata` for named IANA timezones if necessary.

## Investigation workflow

```bash
# Headless ingestion
chronoforge build exports/ -o CASE-42 --case-id CASE-42 --timezone Europe/Madrid --syslog-year 2026
# Explicitly resume an interrupted import with identical inputs and settings
chronoforge build exports/ -o CASE-42 --case-id CASE-42 --timezone Europe/Madrid --syslog-year 2026 --resume
# Indexed timeline scoped to an IP and date
chronoforge query CASE-42 --ip 192.0.2.10 --start 2026-01-01T00:00:00Z --limit 50
# Export only selected events without modifying the sealed case
chronoforge export CASE-42 --host lab-ws01 -o selected.jsonl
# Start full GUI or use report.html independently
chronoforge serve CASE-42
# Privacy-minimized AI bundle (inspect before sharing)
chronoforge ai-export CASE-42 --host lab-ws01 --chunk-records 2000 -o CASE-42-ai
```

### Data sources

| Input | Implementation / limitations |
|---|---|
| CSV, JSON, JSONL / NDJSON | General alias-based and per-source field mapping; 32 MiB JSON cap |
| Windows Event XML | System/EventData, original reserialized record |
| Binary EVTX | Optional python-evtx worker, 120s/250k records/256 MiB worker caps; no native fixture validated locally |
| Extracted raw NTFS MFT | Conservative FILE record fixups, resident SI/FN timestamps and parent record refs; default 1024-byte records and 512-byte sectors; no disk image, path reconstruction, attribute list resolution or carving |
| Binary Prefetch | Uncompressed SCCA v17/23/26/30/31 layout readers for execution timestamp metadata; encrypted/compressed MAM not supported; synthetic v26 validated |
| MFT/PF CSV | Explicit ME(C)MD-style timestamp column adapters; check exporter date format and field mappings |
| Plaso | JSON/JSONL derivative with explicit microsecond epoch or ISO timestamp |
| Journal | JSON/JSONL export with __REALTIME_TIMESTAMP (journal reception, not necessarily event occurrence) |
| Chrome/Firefox history | Read-only copied SQLite database; refuse WAL/SHM companions requiring checkpointed copy |
| SSH/syslog | ISO timestamps or classic English month/day, explicit year required |
| ArtifactHog 3.18 | Verify AI-ready derivative folder SHA256SUMS, retain upstream artifact/record/digest and time semantics |

Raw native collectors should be used only on authorized copies. The limited MFT/PF readers are not full filesystem/Prefetch forensic parsers. Unsupported data is recorded, not silently inferred; cross-tool native validation remains pending.

### Per-source profiles

Logical source labels are `input1/filename` for a file and `input1/dirname/relative/path` for a directory. Define configuration as JSON:

```json
{
  "input1/exports/journal.jsonl": {"adapter":"journal"},
  "input1/exports/plaso.jsonl": {"adapter":"plaso"},
  "input1/exports/History": {"adapter":"chrome-history"},
  "input1/exports/$MFT": {"adapter":"mft-native","adapter_options":{"record_size":1024,"sector_size":512}},
  "input1/exports/endpoint.csv": {"adapter":"csv","timezone":"Europe/Madrid","clock_offset":5,"mapping":{"timestamp":"eventTime","host":"device.name"}}
}
```

```bash
chronoforge build exports/ --source-config sources.json -o case-index
chronoforge artifacthog-build artifacthog-ai-ready -o hog-case
```

ArtifactHog integration developed against the actual public 3.18 exporter schema and tested with generated fixtures. It verifies derivative checksums, **not** the authenticity of the underlying acquisition. Non-event inventory, unresolved records and pseudonymized relationships are explicitly distinguished. Upstream IP pseudonyms are related only within the same export ID; their values are never represented as literal IPs.

### Source time interpretation

- Explicit ISO UTC or declared IANA zone; ambiguous/nonexistent DST times rejected.
- Exact fractional precision through nanoseconds in `timestamp_precise_utc`, legacy microsecond field retained for compatibility. Source fractions beyond nanoseconds with nonzero digits are rejected.
- Analyst-supplied clock correction, original and observed timestamps, and time semantics retained. No automatic skew estimation. Timestamp order does not imply causality.
- Generic numeric epochs are deliberately not inferred; explicit artifact adapters define their units.
- Use `--clock-corrections corrections.json` for source-label -> signed seconds mapping or `--source-config` for per-source overrides.

## Case architecture

| File | Purpose |
|---|---|
| case.sqlite3 | Indexed evidence database, entity pivots, sources and lineage |
| timeline.jsonl | Canonical original parsed records with evidence IDs and provenance |
| timeline.csv | Flat investigator spreadsheet, formula-sensitive values escaped |
| correlations.jsonl | Explainable fixed time window identifier groups |
| process_links.jsonl | GUID reference matches and ambiguity records |
| rejected.jsonl | Failed source/record outcomes |
| summary.json | Coverage, status, temporal distribution and configuration |
| manifest.json | SHA-256 and size inventory of case inputs and outputs |
| report.html | Portable bounded preview, no external dependencies |

Full events are exported in order from SQLite rather than materialized in memory. Preview is capped by count and byte policy (1,500 rows / 12 MiB per category); the GUI is paginated against SQLite and supports larger cases. Default ingestion limit: 1,000,000 records, adjustable. Fixed window group segments cap at 2,000 observations. Text search scans evidence payloads; exact host, kind, timestamp and IP filters use indexes. Source-level transactional resume restarts only the interrupted source with identical verified inputs/settings. A hidden work directory is **incomplete**, not a completed case. Keep it private; new completed output is published only on success.

The indexed workspace binds only to 127.0.0.1, requires a random token for data API calls and checks origin for writes. Notes/bookmarks use a sibling SQLite sidecar; no sealed evidence is edited. Do not expose the localhost workspace or token to others. See SECURITY.md.

## AI-ready packages and authenticity

```bash
chronoforge ai-export demo-case -o demo-ai --max-records 10000
chronoforge query demo-case --uid EVENT_UID
# Existing independently managed Ed25519 PEM keys:
chronoforge sign demo-case --key signing-private.pem --signature demo-case.sig
chronoforge verify-signature demo-case --key trusted-public.pem --signature demo-case.sig
# Convert a verified v0.1 case's normalized JSONL, without altering the case:
chronoforge migrate legacy-case -o migrated.jsonl
```

Default AI exports use ephemeral HMAC pseudonyms, never transmit logs or call a model. Raw messages, arbitrary commands and raw records are excluded. Each independently interpretable JSONL chunk has a context header and stable `CF:event_uid` citation pointers to the local case. Scope and omission counts are explicit. Pseudonymization is not anonymity: timestamps and relationships can remain identifying. Review all files and authorization before sharing. Explicit `--include-identifiers --acknowledge-sensitive` reveals selected identifiers, not raw records. See [AI analysis](docs/AI_ANALYSIS.md).

Detached signatures protect a verified manifest relative to an independently trusted public key, not the authenticity of source acquisition. Never commit private signing keys. Schema 1.1 is published under `src/chronoforge/schemas/`; migration yields a derivative JSONL, not a freshly sealed SQLite case.

## Validation and development

```bash
python -m pip install -e ".[sign,validation]"
python -m unittest discover -s tests -v
python benchmarks/run.py --records 100000
```

See [validation](docs/VALIDATION.md), [schema](docs/SCHEMA.md), [changelog](CHANGELOG.md), [roadmap](docs/ROADMAP.md) and [security](SECURITY.md). CI is configured for Windows, Linux and macOS; claims of local validation are limited to the recorded environment. All bundled evidence is fictional with documentation IP ranges. There are no corporate data, credentials, or acquisition dumps in this repository.

## Binary format references

- [libyal NTFS format documentation](https://github.com/libyal/libfsntfs/blob/main/documentation/New%20Technologies%20File%20System%20%28NTFS%29.asciidoc)
- [libyal Prefetch format documentation](https://github.com/libyal/libscca/blob/main/documentation/Windows%20Prefetch%20File%20%28PF%29%20format.asciidoc)
- [ArtifactHog AI-ready guide](https://github.com/Worldsleaks/ArtifactHog/blob/main/analyst/AI_READY_GUIDE.md)

The readers are original, limited implementations based on documented format layouts; no third-party parser source was copied.
