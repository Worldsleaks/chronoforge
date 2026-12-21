# Security

Run against authorized copies of evidence. Inputs and all derived fields are untrusted. ChronoForge is not a forensic acquisition or chain-of-custody authority. Binary parsers are intentionally limited; resource-exhaustion and malformed files remain risks. Native EVTX is optional and executed without a shell in a bounded worker. MFT/PF readers do not carve, decompress MAM or reconstruct NTFS paths.

The portable report embeds escaped JSON and uses text-only DOM rendering and restrictive CSP. The indexed GUI binds only to 127.0.0.1, checks the Host header, uses a random session token (URL fragment) for case APIs and verifies the Origin header for writes. Keep the token private; do not proxy or expose the service. This does not isolate malicious users/processes on the same host. Notes are not signed evidence and live in a separate sibling database.

AI export never sends evidence over the network. Default pseudonymization is not full anonymization. Exact dates and correlations remain sensitive. Review packages before sharing; optional identifiers require explicit acknowledgement. No raw messages or command lines are included.

Manifest verification checks consistent hashes. Detached Ed25519 signatures authenticate the manifest only relative to a separately trusted public key. No private signing keys, real case evidence or corporate data should be committed to this repository. Avoid symlinks, untrusted work directories, and modifying source files during parsing. Report security issues privately to the maintainer, without sensitive attachments.
