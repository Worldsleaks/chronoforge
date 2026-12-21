# ChronoForge

![ChronoForge — forensic timeline engineering](assets/chronoforge-banner.jpg)

[![CI](https://github.com/Worldsleaks/chronoforge/actions/workflows/ci.yml/badge.svg)](https://github.com/Worldsleaks/chronoforge/actions/workflows/ci.yml) [![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/) [![License](https://img.shields.io/badge/License-MIT-2ea44f)](LICENSE)

**Evidence-first digital forensics & incident response timeline engineering.**

ChronoForge brings heterogeneous forensic evidence into a single, indexed UTC timeline. Use it entirely from the command line, open a portable HTML preview, or launch a local interactive investigation workspace. ChronoForge itself performs no cloud API calls, telemetry or external uploads; optional MCP model clients may process authorized tool results.

**Current version: 0.10.0 · Performance & Validation** · Python 3.10+ · MIT · local/offline

> Analyst tooling for authorized investigations, not certified forensic acquisition software. Shared identifiers and artifact timestamps are investigative observations, not proof of compromise, attribution or causation.

## 🔍 Advanced Forensic Investigation · v0.5.0

| Capability | What it delivers |
|---|---|
| 🖥️ Multi-host correlation | Exact shared IPs, SHA-256 and namespaced upstream pseudonyms with evidence roles |
| ⛓️ Candidate sequences | Remote logon, process and network observations with strict time/GUID rules |
| 🎯 MITRE ATT&CK | Thirteen evidence-gated technique/sub-technique rules with exact `CF:` citations |
| 🔄 Case comparison | Exact UID overlap vs normalized observation differences, counts and sample evidence |
| 📑 Reporting | Executive and technical HTML, JSON and independent derivative integrity manifest |
| 🧠 Analyst review | Reusable scopes and human hypotheses with supporting/contradicting references |
| 🔌 MCP | Optional local read-only stdio model access with case allowlists and pseudonyms by default |

```bash
chronoforge build examples/advanced -o advanced-case
chronoforge investigate advanced-case --language es -o advanced-report
chronoforge verify-derivative advanced-report
chronoforge serve advanced-case --compare-case advanced-case
```

[Advanced investigation guide](docs/ADVANCED_INVESTIGATION.md) · [Local MCP guide](docs/MCP.md) · [Reproducible synthetic fixture](examples/advanced/incident.jsonl)

All advanced outputs are bounded and evidence-linked, not automated compromise judgments. Reports and analyst metadata remain separate from the sealed case.

## 🏢 Enterprise Evidence

19 explicit offline export adapters include Defender XDR, Entra ID, Google SecOps UDM, ArcSight CEF/CSV, Splunk, Elastic ECS, FortiGate, web/WAF JSON, AWS CloudTrail, Azure Activity, GCP Audit/HTTP, Linux auditd and Kubernetes audit. Device timeline CSV exports now retain source alert markers, malware detections and linked evidence metadata. Version 0.9.2 adds exact alert-ID lookup, separate temporal context, conservative initiating-process candidates and an optional compact indexed bundle. Version 0.9.3 preserves flattened Chronicle search CSV rows without timestamps in a separate indexed observation view, with exact IP-role, HTTP and action filtering. See the [adapter guide and limitations](docs/ENTERPRISE_EVIDENCE.md).

```bash
chronoforge build examples/enterprise --source-config examples/enterprise-sources.json -o enterprise-case
chronoforge verify enterprise-case
chronoforge serve enterprise-case
```

## 🌐 Enterprise traffic & multi-source review

Versions 0.9.4–0.9.6 add HTTP/WAF observation intelligence, bounded ZIP/GZIP ingestion, reviewed header detection and exact-value cross-origin correlation. Both new analytical views use the sealed indexed case, include evidence pivots and expose scan/join limits.

```bash
chronoforge inspect-inputs examples/enterprise/arcsight-csv.csv
chronoforge build examples/multisource --source-config examples/multisource-sources.json --compact -o multisource-case
chronoforge traffic multisource-case
chronoforge multisource multisource-case --window-seconds 30
chronoforge serve multisource-case
```

Reported action classes, HTTP responses and candidate associations are not unique HTTP requests or incident verdicts. Shared trace identifiers, identity and asset namespaces require explicit analyst configuration. See the [enterprise evidence guide](docs/ENTERPRISE_EVIDENCE.md) for precise coverage and limitations.

## 🔎 Threat Hunting Workbench (0.9.7)

Search verified timed and undated records with typed bulk IOC lists (IP, CIDR, domain, domain suffix, URL, MD5, SHA-1, SHA-256), bounded structured predicates and a documented single-record Sigma subset. Every result carries a source locator and an exact evidence citation. The indexed workspace supports importing hunt files, saving local specifications and pivoting from matches to the original evidence.

```bash
chronoforge hunt multisource-case --ioc-file examples/hunting/iocs.txt
chronoforge hunt multisource-case --spec examples/hunting/traffic-query.json
chronoforge hunt-save multisource-case traffic-review examples/hunting/traffic-query.json
chronoforge hunt multisource-case --saved traffic-review
# Optional YAML support: python -m pip install ".[hunt]"
chronoforge hunt multisource-case --sigma-rule examples/hunting/traffic-rule.yml --scope-file examples/hunting/traffic-scope.json --confirm-logsource
```

Sigma logsource and field mapping require analyst review; unsupported constructs fail closed. No network lookups, executable rule code, automatic verdicts or publication of case evidence. See [Hunting guide](docs/HUNTING.md).

## ⚡ Performance & Validation (0.10.0)

Create an optional, compact exact-IOC index inside the sealed case. Searches of IPs, domains, URLs and hashes can cover every accepted timed and undated observation without scanning the raw payloads. The same evidence citation and field roles are reconstructed from the original sampled records.

```bash
chronoforge build examples/udm-search/search.csv --source-config examples/udm-search-sources.json --compact --ioc-index -o indexed-case
chronoforge hunt indexed-case --ioc-file examples/hunting/exact-iocs.txt --indexed-full
chronoforge serve indexed-case
```

The full-index path is explicit: exact IOCs only, no scope, CIDR or domain suffix. Existing cases retain bounded hunting without migration. No raw-data duplication or lookup services; the index adds build time and disk usage. Coverage is limited to accepted, projected records and does not prove absence of malicious activity.

Local synthetic validation: see the [performance report](docs/PERFORMANCE.md), [labelled hunting corpus](validation/hunting_corpus.py) and [benchmark campaign](benchmarks/campaign.py).

## 🕸️ Attack Reconstruction

Explore the interactive evidence graph, scope-aware identity relationships, and corroborated remote-access candidates. Each relationship carries exact evidence samples and coverage counters. Graphs are hypotheses and observations, not confirmed attack paths.

```bash
chronoforge graph enterprise-case -o graph-report
chronoforge verify-derivative graph-report
```

[Graph and reconstruction guide](docs/ATTACK_RECONSTRUCTION.md)

## 🧠 AI Investigation

Generate deterministic review proposals, validate exact structured claims and retrieve bounded related evidence. The read-only local MCP server supports eight tools; source text, commands and arbitrary identifiers are not sent by default. Claims are checked for consistency, contradiction or inconclusive evidence, not malicious intent.

[AI investigation guide](docs/AI_INVESTIGATION.md) · [Local MCP configuration](docs/MCP.md)

## 🔐 Forensic Case Management

Explicit verified case catalog, signed multi-analyst review statements using Ed25519, case-manifest-bound digest chains, independently retained signed checkpoints, and signed review packages. The indexed Cases & custody view is read-only. Signatures verify statements relative to trusted public keys, not legal custody or acquisition authenticity.

[Case management and signed custody guide](docs/FORENSIC_CASE_MANAGEMENT.md)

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

### Native EVTX precision

The default `evtx` adapter is backward compatible; python-evtx may round XML SystemTime by a microsecond. The raw record-header FILETIME is preserved separately and may differ from the event's SystemTime. For precision-sensitive timelines explicitly install the Rust-backed extra and select it for each EVTX source:

```bash
python -m pip install ".[evtx-precise]"
```

For `chronoforge build log.evtx ... --source-config sources.json`:

```json
{"input1/log.evtx":{"adapter":"evtx-precise"}}
```

No automatic parser switching: the chosen adapter and parser identity remain auditable. Binary artifact offsets in compressed Prefetch are relative to the decompressed SCCA payload. Reconstructed NTFS paths are candidates relative to the root of the extracted volume, not drive-letter assignments or proof of current existence. Ambiguous, stale, cyclic, missing and deleted paths remain explicit.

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
| Binary EVTX | Optional python-evtx worker; explicit Rust-backed `evtx-precise` adapter retains full SystemTime precision. Both tested with public Windows event fixture; record-header time retained separately. 120s/250k records/256 MiB output caps |
| Extracted raw NTFS MFT | Strict fixups, resident SI/FN timestamps, volume-relative filename candidates with sequence-checked directory ancestry, hardlinks and path-status metadata; default 1024-byte records/512-byte sectors; no disk image, full attribute-list resolution, already-fixed logical records or carving |
| Binary Prefetch | SCCA v17/23/26/30/31 timestamp layouts; standard MAM\x04 XPRESS Huffman decompression in a bounded worker (64 MiB/60s); versions 17/23/26/30 validated on public samples, CRC-bearing/unknown MAM variants rejected; v31 layout not independently validated |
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

**Public corpus:** five Prefetch files (two compressed MAM), three MFT samples (including strict rejection cases), and one EVTX fixture. The seven-source positive replay produced 951 verified events. A separate synthetic 1.1 million-event build completed in 411.77 s (~2,671 events/s), with ~43.5 MiB peak process RSS and ~6.46 GB case output. See [validation details](docs/VALIDATION.md) for precise scope and limitations.

```bash
python -m pip install -e ".[sign,validation]"
python -m unittest discover -s tests -v
python benchmarks/run.py --records 100000
# Explicit opt-in corpus downloads and cross-parser replay:
python -m pip install ".[evtx,evtx-precise]" dissect.util==3.24 dissect.ntfs==3.16
python validation/replay_public.py --download
# Large synthetic build: allow several GB of temporary storage
python benchmarks/run.py --records 1100000 --work-dir benchmark-work
# Plan (no evidence generated), then explicitly execute selected sizes:
python benchmarks/campaign.py
python benchmarks/campaign.py --sizes 1000000 --execute --work-dir benchmark-work
python benchmarks/index_kernel.py --work-dir benchmark-work
python validation/hunting_corpus.py
```

See [validation](docs/VALIDATION.md), [schema](docs/SCHEMA.md), [changelog](CHANGELOG.md), [roadmap](docs/ROADMAP.md) and [security](SECURITY.md). CI covers Windows, Linux and macOS. Public-fixture replay is a separate explicit validation task; fixture bytes are never bundled or uploaded. All bundled evidence is fictional with documentation IP ranges. There are no corporate data, credentials, or acquisition dumps in this repository.

## Binary format references

- [Microsoft MS-XCA XPRESS compression specification](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/26db8e62-bbd8-472c-a09e-623f6de10f0b)
- [libyal NTFS format documentation](https://github.com/libyal/libfsntfs/blob/main/documentation/New%20Technologies%20File%20System%20%28NTFS%29.asciidoc)
- [libyal Prefetch format documentation](https://github.com/libyal/libscca/blob/main/documentation/Windows%20Prefetch%20File%20%28PF%29%20format.asciidoc)
- [ArtifactHog AI-ready guide](https://github.com/Worldsleaks/ArtifactHog/blob/main/analyst/AI_READY_GUIDE.md)

The readers are original, limited implementations based on documented format layouts; no third-party parser source was copied.
