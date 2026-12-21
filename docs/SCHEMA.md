# Event schema v1.1

Machine-readable Draft 2020-12 JSON Schema: src/chronoforge/schemas/event-1.1.json.

- event_uid is stable SHA-256 of logical source path, source digest and record locator. Original logical input order matters.
- timestamp_utc / observed_utc are legacy microsecond-compatible fields. timestamp_precise_utc / observed_precise_utc preserve nanoseconds; corrected time, not observed time, orders the timeline. fractional_digits records supplied precision (not clock accuracy).
- time_basis / time_semantics and clock_correction_seconds distinguish conversion and analyst adjustment from source occurrence, reception or collector observation.
- host/user/ip/process/event/provider/file metadata are nullable. source_ips, destination_ips preserve multiple valid IPs; scalar field is null if more than one.
- upstream_reference, upstream_event_id, upstream_export_id and upstream_network_tokens preserve ArtifactHog derivative references without asserting original acquisition integrity. Upstream pseudonyms are scoped to one export and are not literal IPs.
- provenance.path / sha256 / locator / adapter point to the exact imported bytes and logical record. raw contains original parsed data or adapter projection with original raw row. For binary MFT/PF the locator and preserved numeric FILETIME refer back to the original input; raw is parsed metadata, not original bytes.
- CSV is a lossy convenience export, escaping formula-sensitive fields; JSONL is authoritative for machine analysis.
- SQLite contains full event payloads, entity index, groups, links and rejected entries. Output manifest verifies bytes relative to the manifest, not authenticity.
- `migrate` writes a v1.1 derivative from sealed v1.0 JSONL without rewriting the case; unavailable upstream precision cannot be restored.

JSON Schema checks representation, not evidentiary authenticity. Keep original input files and externally recorded digests separately.
