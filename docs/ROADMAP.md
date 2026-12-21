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

## Future work
- Independent, multi-analyst signed annotations and custody ledger; current hypotheses are unsigned local metadata.
- More adapter families (disk, cloud and identity) with strict provenance and optional isolation.
- Case-level signed metadata with independent custody ledger; formal schema compatibility tests.
- Accelerated free-text indexed search when justified by benchmark.

Roadmap items are not implemented claims.
