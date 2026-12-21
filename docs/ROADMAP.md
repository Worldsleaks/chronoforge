# Roadmap

0.1.0 foundations, 0.2.0 adapters, 0.3.0 indexed cases and 0.4.0 evidence interoperability are implemented in code. The final 0.4.0 includes limited native MFT/Prefetch readers and the redesigned workspace; see limitations in README.

## 0.4.x validation and hotfixes
- Validate EVTX, MFT, Prefetch and journal against authorized real fixtures and established independent parsers.
- Add MAM decompression in a bounded isolated worker; support additional SCCA layouts only with ground truth.
- Run native Windows/macOS GUI and package campaigns, mobile layouts and automated browser interaction checks.
- Improve resume recovery for interrupted database initialization and atomic scoped migration/export.
- Benchmark 1M+ records, long absolute time spans, multi-valued identity and very wide sources.

## 0.5
- Case comparison, saved query profiles, incident hypotheses and multi-analyst signed annotations.
- More adapter families (disk, cloud and identity) with strict provenance and optional isolation.
- Case-level signed metadata with independent custody ledger; formal schema compatibility tests.
- Accelerated free-text indexed search when justified by benchmark.

Roadmap items are not implemented claims.
