# Roadmap

0.1.0 foundations, 0.2.0 adapters, 0.3.0 indexed cases and 0.4.0 evidence interoperability are implemented in code. The final 0.4.0 includes limited native MFT/Prefetch readers and the redesigned workspace; see limitations in README.

## 0.4.1 native artifact validation
Implemented standard MAM decompression, sequence-aware NTFS path candidates, explicit EVTX precision adapter and repeatable public sample replay. The large synthetic build is documented in validation, not an enterprise workload guarantee.

## Remaining 0.4.x
- Expand authorized enterprise EVTX/MFT/Prefetch/journal samples, including CRC-bearing MAM, SCCA v31, different sector/record geometries and parser version compatibility.
- Resolve ATTRIBUTE_LIST extension records only with independently verified base references, and add separate disk-image/acquisition support if justified; no carving claim.
- Run native Windows/macOS package campaigns and broader real-use workflow tests; maintain cross-platform CI.
- Improve resume recovery for interrupted database initialization and atomic scoped migration/export.
- Benchmark wide payloads, long absolute-time spans, multi-valued identities, constrained disks and multi-source workloads.

## 0.5.0 — Advanced Forensic Investigation
Implemented bounded multi-host leads, candidate sequences, evidence-gated ATT&CK mapping, case comparison, executive/technical HTML and JSON reports, saved scopes, local human hypotheses, GUI integration and read-only local stdio MCP.

## 0.5.1 — Investigation Hardening · implemented
Verified CLI query/export/annotation, stricter manifests/JSON, conflicting alias rejection, same-timestamp authentication deduplication and additional regression tests.

## 0.6.0 — Enterprise Evidence · implemented, documented subset
17 explicit export adapters and synthetic corpus. Real tenant/production export compatibility campaigns remain pending; no live vendor API integration.

## 0.7.0 — Attack Reconstruction · implemented
Bounded evidence graph, interactive indexed view, graph derivatives and corroborated cross-host remote-access candidates with separate address observations. 13 behavior mappings; no complete attack-graph or malicious verdict claim.

## 0.8.0 — AI Investigation · implemented, structured/local scope
Deterministic proposals, exact structured predicate checks, bounded related evidence discovery, indexed review and eight read-only MCP tools. External model host configuration and vendor-specific ChatGPT/Antigravity workflow validation remain pending. Natural-language claim truth and malicious intent cannot be established by the predicate checker.

## 0.9.0 — Forensic Case Management · implemented, local signed scope
Explicit verified case catalog, multi-signer signed journal, case-manifest-bound digest chain, independently retained signed checkpoints, portable signed review packages and read-only indexed inspection. Not an authenticated collaborative service or certified acquisition/custody authority. External trusted key management and checkpoint retention required.

## 0.9.1 — Defender device timeline compatibility · implemented
Explicit spaced-header CSV profile, alert and antivirus observations, raw vendor linkage, bounded large-field parsing and indexed alert pivots; no automatic timezone/severity/incident verdict.

## 0.9.2 — Defender Evidence Hardening · implemented
Optional compact indexed layout, exact alert pivots and explicitly separate temporal context, bounded device/source-scoped initiating-process tuple candidates, repeated interpreter aggregation and correlation quality labels. No fabricated process GUID or alert membership.

## 0.9.3 — Chronicle Search Evidence Fidelity · implemented
Preserve flattened search CSVs including missing timestamps, with separate integrity-sealed observations, exact UDM IP roles and HTTP/action filters, original-row reconciliation and indexed review. Temporal graph, correlation and ATT&CK exclude undated records. Re-export explicit event timestamps to enable chronology.

## 0.9.4 — Enterprise Traffic Intelligence · implemented
Exact HTTP/WAF observation filters, origin/action/status distribution, observed UTC bucket review candidates and repeated signature context. No automatic request counting or compromise judgment.

## 0.9.5 — Universal Log Ingestion · implemented, bounded scope
ZIP/GZIP member ingestion with container and member digests, explicit ArcSight CSV subsets, reviewed header recommendations and opt-in signature detection. Custom vendor exports require real sample validation.

## 0.9.6 — Multi-Source Correlation · implemented, candidate scope
Exact endpoint and HTTP signature associations across recorded origins, opt-in shared request identifiers and namespace-scoped recorded identities/assets, explicit timing/ambiguity/coverage. No assertion of causal attack paths or unique request reconstruction.

Versions 0.9.4–0.9.6 are delivered together in 0.9.6.

## 0.9.7 — Threat Hunting Workbench · implemented, bounded scope
Typed bulk IOC search, structured Boolean predicates, reviewed Sigma JSON/optional YAML single-record subset, local saved specifications and evidence pivots across timed and undated records. No full Sigma backend or automated verdicts.

## 0.10.0 — Performance & Validation · implemented, measured and bounded
- Optional sealed exact IOC index, full-case CLI/workbench search, compatibility with existing cases, bounded page/dictionary caches and source-boundary recovery.
- Reproducible sharded 1, 5 and 10 million-event campaign, explicit disk preflight, independent membership-kernel benchmark and published measurements. Full-pipeline completion is tracked per size; SQL-only runs are not end-to-end validations.
- Labelled fictional positive/negative/unknown IOC, structured query and Sigma scenarios, precision/recall/F1 on fixture semantics only; independent public native parser replay remains in CI.
- Pending: full-pipeline validation at all larger sizes, richer real-export profiles, index-aware scopes/CIDR/domain suffixes and representative enterprise detection-quality assessment.

## 1.0.0 — Professional DFIR Platform · planned
- Stable schemas/API, release installers, threat model and security audit.
- Native Windows/macOS/Linux validation and documented operational workflows.

Roadmap items are not implemented claims.
