# Validation — 0.4.0

Local environment: Linux, Python 3.12.16 and Node.js. Data is synthetic, not a substitute for forensic tool validation using authorized evidence and independent ground truth.

- 34 automated Python tests passed: legacy integrity and parsing; strict time/DST/precision; explicit adapter profiles; ArtifactHog schema/derivative checksums; native uncompressed SCCA v26 and NTFS FILE fixture/fixup; browser history; journald and Plaso; indexed search and group pivots; bounded preview; real source interruption/resume; loopback token protection; notes; AI privacy, scope, chunk limits and citation resolution; JSON Schema; Ed25519 signature and tamper test.
- A 100,000-event synthetic SQLite build completed in 31.63 seconds (~3,162 events/s), max RSS 44,344 KiB on Linux (~43 MiB), including 75,000 correlation groups. Full case ~516.6 MB; hash verification passed. Benchmark is workload-specific, not a million-event guarantee. This run preceded the final metadata-field polish; no performance regression campaign was run.
- Generated case HTML embedded JSON and JavaScript syntax checked locally. A Playwright test job covers desktop and mobile viewport, offline filters/pivots, indexed data and notes. Local Chromium executable was unavailable; browser runtime/rendering not independently validated locally.
- Windows/macOS and optional python-evtx native fixture validation remain pending. A matrix and packaging workflow are configured; their GitHub results must be checked separately.
- Native MFT and Prefetch tests use generated binary fixtures, not real disk acquisition ground truth. Compressed MAM is intentionally rejected.
