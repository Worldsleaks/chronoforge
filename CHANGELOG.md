# Changelog

## 0.10.0 — Performance & Validation
- Optional sealed exact-IOC membership index across timed and undated evidence, bounded dictionary caches, integer record references and exact field-role reconstruction from samples.
- Full-case opt-in through CLI and local workbench, with explicit covered versus decoded payload rows, compatible bounded scan of older cases, and conservative rejection of incompatible search modes.
- Atomic index construction, source-boundary recovery, SQLite page-cache and disk-backed sort policy, no changes to raw evidence or manifests after sealing.
- Reproducible sharded synthetic campaigns with disk preflight, separate 1/5/10M membership SQL benchmark, independent labelled IOC/query/Sigma fixtures and cross-platform CI. Full-pipeline results are reported separately from SQL-only measurements.

## 0.9.7 — Threat Hunting Workbench
- Typed bulk IOC hunting across verified timed and undated evidence: IP/CIDR, exact domain, domain suffix, exact URL and MD5/SHA-1/SHA-256. Explicit projected fields and roles; no arbitrary substring IOC or external enrichment.
- Bounded structured Boolean query language with exact, substring, prefix, suffix, wildcard, CIDR and existence predicates; missing or unsupported values are indeterminate under conservative three-valued logic.
- Reviewed single-record Sigma JSON and optional YAML subset, explicit logsource scope and field mappings, unsupported conditions/modifiers rejected, bounded wildcard processing.
- Case-bound saved hunt specifications, CLI and token-protected local workspace with import, results, coverage, evidence pivots and origin distributions.
- Correct Windows ZIP traversal regression fixture to write the intended unsafe member bytes rather than relying on platform-dependent ZipInfo name normalization.


## 0.9.6 — Multi-Source Correlation
- Evidence-linked bounded candidate association of exact singleton directed endpoints and HTTP signatures, plus explicitly configured shared request IDs, asset names and accounts in reviewed namespaces.
- Exclude undated and non-occurrence/collector timestamps; do not promote vendor ingestion IDs, identical copied exports, IP coincidence or repeated rows to proven chains.
- Explicit differing recorded fields, prior-match ambiguity, time assumptions and scan/join coverage. Indexed workspace, authenticated loopback API, CLI and fictional positive/negative fixtures.

## 0.9.5 — Universal Log Ingestion
- ZIP/GZIP ingestion into private bounded staging with original archive and decompressed member SHA-256, logical member paths and read-only input verification. Reject unsafe paths, links, duplicate names, unsupported nested archives and expansion limits.
- Source inspection and opt-in unique header signature detection; explicit source mapping and timezone policy remain authoritative.
- Explicit ArcSight Logger/ESM CSV header subset with start/end/receipt-time semantics, named date formats and exact raw-cell preservation. No claim of support for every custom export.

## 0.9.4 — Enterprise Traffic Intelligence
- Bounded aggregation across timed and undated HTTP/WAF records, distribution and exact filter controls for HTTP status/method/action/product/resource and role-specific IPs.
- Observed UTC volume buckets and review-only spikes using a six-bucket preceding median/MAD baseline; no fabricated timestamps or zero-filled gaps.
- Shared repeated signatures across distinct recorded origins, not automatic request deduplication. Evidence samples, coverage counters, CLI, authenticated API and indexed dashboard.
- 0.9.4–0.9.6 ship together in the 0.9.6 enterprise investigation pack.


## 0.9.3 — Chronicle Search Evidence Fidelity
- Explicit flattened `udm.*` search CSV profile within the Chronicle UDM adapter.
- Preserve missing-time rows in a separate integrity-sealed observation index; never infer event time from export range or row order.
- Exact role-specific IP token lookup, HTTP method/status and recorded action-class filters; repeated actions are deduplicated and failure is distinct from blocking.
- Indexed workspace, offline bounded preview, authenticated local API and CLI include undated evidence counts, original records and source locators.
- CSV reconciliation covers both timed events and undated records; review-required status explicitly signals missing chronology.
- Fictional mixed-time corpus and regression tests; nested UDM JSON behavior unchanged.

## 0.9.2 — Defender Evidence Hardening
- Optional compact indexed layout omits redundant timeline CSV/JSONL while retaining complete raw and normalized records and manifest verification; legacy/full bundles remain readable.
- Indexed exact single-token MDE alert identifiers and device/source-scoped link context. Alert markers without IDs expose nearby observations only, never inferred membership.
- Source/device/PID/creation-time initiating process candidates with duplicate, missing, reused PID and chronology guardrails; no synthesized GUID or asserted parentage.
- Distinguish single-source context groups from cross-source file observations; aggregate repeated MDE interpreter behavior with explicit counts and sampled citations.
- Reduce oversized graph noise using recorded tuple candidate nodes and clearly labeled process-name groups.
- Correlation derivation reads indexed source paths instead of repeatedly parsing large original payloads.
- Local viewer, API, CLI and synthetic regression coverage.

## 0.9.1 — Defender Timeline Compatibility
- Explicit Defender device timeline CSV adapter, distinct from Advanced Hunting tables.
- Preserves marker, antivirus detection and vendor technique observations; raw alert linkage, category and severity fields are not inferred.
- Bounded CSV field and aggregate row limits (4 MiB characters), retaining large script and JSON fields intact.
- Dedicated indexed alert/detection pivots and synthetic regression tests.
- Requires explicit timezone for offset-free timestamps; no assumption by default.

## 0.9.0 — Forensic Case Management
- Explicit verified case catalog and read-only indexed cases/custody view.
- Case-manifest-bound multi-signer Ed25519 statement journal with ordered digest links and exact evidence citations. Signing keys remain local and public trust is explicitly specified.
- Independently retained signed head checkpoints, verification of anchored prefixes and explicit unanchored suffix counts.
- Portable signed review package with separate derivative hash manifest and independent signature/checkpoint verification against the original case.
- Adversarial signature, wrong key, truncation, invalid citation and sealed-case immutability tests; synthetic signed browser fixture.
- No certified custody, trusted time, access-control service or automatic unsigned-to-signed migration claimed.

## 0.8.0 — AI Investigation
- Deterministic structured hypothesis proposals derived from exact candidate graph/sequence citations.
- Strict event-field, temporal sequence and corroborated remote-access predicates; explicit consistent/inconsistent/inconclusive assessment, not an attack verdict.
- Bounded additional same-host process/account evidence discovery; exact citation pivots and coverage.
- Indexed AI evidence review view, custom JSON claim checker and additional related evidence.
- Eight local read-only MCP tools, expanded real protocol tests and restricted field checks to prevent guessing protected identifiers. No model API or vendor client integration claimed.

## 0.7.0 — Attack Reconstruction
- Bounded evidence graphs of scoped hosts, accounts, processes, IPs, hashes and resources; edge counts and exact sampled citations.
- Corroborated remote-access candidates based on explicit flow roles, strict chronology and separate address observations; ambiguity and missing bindings reported.
- Interactive indexed graph with node selection, filtered entity search, paginated relationships and evidence pivots.
- Portable graph JSON/HTML derivative with independent integrity manifest.
- Three new ATT&CK behavior mappings (Python, account creation, group membership addition), yielding 13 technique/sub-technique rules.
- Reproducible enterprise scenario and negative tests for conflicting/absent endpoint bindings and capped scopes.

## 0.6.0 — Enterprise Evidence
- 17 explicit offline source profiles for enterprise EDR, identity, SIEM, cloud, firewall, HTTP/WAF, auditd and Kubernetes exports.
- Preserve source record and typed adapter metadata; distinguish source/destination, local/remote and receipt vs occurrence.
- Device-scoped MDE/Elastic process identifiers, explicit RDP logon observations and existing GUID candidate sequences.
- Synthetic enterprise export corpus, per-source configuration, vendor references, GUI enterprise details and regression tests.

## 0.5.1 — Investigation Hardening
- Verify case bundles before CLI query/export/annotation; atomically publish scoped exports without overwriting existing files.
- Reject malformed manifests, deeply nested JSON and contradictory case-insensitive field aliases.
- Do not count duplicate same-time authentication records as multiple distinct attempts; report suppressed observations.
- Check case file metadata after read operations, including exceptions; validate UI query scopes.
- Add integrity and ambiguity regression tests.

## 0.5.0 — Advanced Forensic Investigation
- Bounded cross-host IP/hash/export-scoped leads and strict candidate remote-access/process-network sequences with exact citations and explicit ambiguity/coverage.
- Ten evidence-gated ATT&CK mappings; no automated compromise verdicts.
- Verified case-to-case comparisons (exact UIDs, normalized multiplicities and distribution deltas).
- Offline executive/technical/comparison reports, JSON and separate derivative manifests; English/Spanish report headings.
- Three new indexed GUI investigation/review views, exact evidence pivots and HTML report downloads.
- Case-bound saved scopes and local human hypotheses with supporting/contradicting evidence.
- Optional read-only stdio MCP with five tools, explicit case authorization, session HMAC pseudonyms and protocol tests.
- Fictional 13-event investigation fixture, bounded analysis, privacy and integrity regression tests.

## 0.4.1 — native artifact validation
- Original bounded standard MAM (XPRESS Huffman) Prefetch reader in an isolated worker, tested against independent decompression and public fixtures.
- Sequence-aware NTFS volume-relative paths via a temporary SQLite index, explicit ambiguity, deletion, missing ancestry, cycles and extension-record limitations.
- Backward-compatible EVTX adapter now preserves exact binary record header time; explicit Rust-backed adapter preserves SystemTime precision.
- Public sample replay with pinned source commits and SHA-256, independent reference comparisons, and separate opt-in million-event benchmark.
- New branding, artifact detail fields and privacy-minimized artifact context in AI packages.

## 0.4.0
- Redesigned portable and indexed investigation workspace: overview, activity, distribution, filters, timeline, detail tabs, correlations, lineage, sources, import review and sidecar notes.
- Privacy-minimized, bounded AI chunks with local citation IDs, coverage and SHA-256 inventory.
- JSON Schema 1.1, legacy JSONL migration, Ed25519 manifest signing and signature verification.
- Verified ArtifactHog derivative folder import, upstream pseudonyms namespaced by export; retained original reference metadata.
- Conservative binary NTFS MFT and uncompressed SCCA Prefetch readers with synthetic tests. No compressed MAM reader.
- Expanded validation, source build packaging and CI.

## 0.3.0
- SQLite indexed event and entity store, streaming JSONL/CSV, bounded preview.
- Source-level resume and exact scoped queries/exports.
- Loopback workspace API, sidecar notes/bookmarks, explicit parent GUID ambiguity.
- Correlation segment boundaries and file-level incomplete states.

## 0.2.0
- Optional isolated EVTX worker plus exported MFT/Prefetch CSV, browser SQLite, Plaso, journal, ArtifactHog event chunks.
- Per-source profile configuration, multi-valued IPs, nanosecond-preserving timestamp field and time semantics.

## 0.1.0
- Initial offline forensic timeline engine, basic correlations, hash inventory and portable HTML viewer.
