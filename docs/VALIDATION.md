# Validation — 0.1.0

Local environment: Linux, Python 3.12.16 and Node.js.

- 15 automated standard-library tests: passed (normalization, timezone and DST, precision, four-format integration, deterministic IDs, explicit correction, error accounting, integrity tamper detection, overwrite protection, report injection escaping, CSV formula mitigation, XML DTD rejection, record cap, fixed-window grouping and classic syslog).
- Synthetic demo: 12 accepted events, 4 source files, 5 correlation groups, 1 GUID parent reference, 0 rejections/skipped; manifest verified.
- Package: built and installed with pip using preinstalled build tools; installed module generated and verified a second demo bundle.
- Generated HTML: embedded case JSON validated and inline JavaScript syntax checked using Node.js.
- Browser runtime/rendering: not validated, because neither installed Playwright's browser binary nor the system Chromium executable was available.
- Windows/macOS: not independently tested here. A CI workflow is provided but has not been run on GitHub in this initial local release.

Tests are synthetic, not a substitute for forensic tool validation using authorized evidence and known ground truth.
