# Event schema v1.0

A line of timeline.jsonl is a JSON object. The timestamp is emitted in fixed-width UTC format with microseconds. The original value is preserved. Unknown optional fields are null, not inferred.

- schema_version / event_uid: schema and deterministic SHA-256-based event identifier.
- timestamp_utc: corrected UTC, used for ordering; observed_utc: UTC before analyst correction.
- timestamp_original / time_basis / clock_correction_seconds: interpretation and correction evidence.
- host / user / source_ip / destination_ip: contextual identity fields.
- process / pid / parent_pid / process_guid / parent_process_guid / command_line: process metadata.
- event_type / event_code / provider / message / file_path / sha256: activity and evidence metadata.
- provenance.path / provenance.sha256 / provenance.locator / provenance.adapter: source pointer and source hash.
- raw: original parsed JSON/CSV object; syslog contains original text; Windows XML includes a reserialized event element (not byte-identical). The original file is authoritative.

The canonical timeline retains all accepted records, including likely duplicates; rejected entries point to the source file and record locator. CSV is a lossy convenience export: raw is omitted and formula-sensitive values are prefixed with an apostrophe. JSONL should be used for precise machine analysis.

Logical source paths are relative to the supplied input argument with an ordinal prefix. SHA-256 binds the input bytes as observed before and after the import. Record locators are logical row numbers (CSV also records physical ending lines), not byte offsets.

The case manifest checks output integrity relative to that manifest; protect or externally sign the manifest separately when authenticity matters.
