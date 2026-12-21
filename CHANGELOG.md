# Changelog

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
