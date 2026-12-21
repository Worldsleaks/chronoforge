# Threat Hunting Workbench — 0.9.7

Hunting is local, read-only analysis of a verified sealed case. Saved **specifications** are stored in the case-manifest-bound review sidecar, not the sealed evidence. A hunt is not attribution, an incident verdict, threat intelligence enrichment or a network action. Results retain CF/CFO evidence references, logical source path and source locator. Different source observations are not silently deduplicated.

## Typed IOC lists

```bash
chronoforge hunt CASE --ioc-file examples/hunting/iocs.txt --max-scan 100000 --limit 100
```

Use one `type:value` per line (split at the first colon, so IPv6 and URLs are supported), optional comments beginning with #, or a JSON array of objects with type and value. Supported types: ip, cidr, domain, domain_suffix, url, md5, sha1, sha256. CIDRs require an explicit aligned network. Domains are normalized to lower-case IDNA ASCII, with optional final DNS dot removed. A domain suffix explicitly matches the base domain and subdomains, not arbitrary string suffixes. URLs are exact strings, not fetched or normalized; supported absolute HTTP(S)/FTP URLs may contribute literal host IP/domain observations but do not imply a resolved network endpoint. Hashes require exact hex length.

The projection uses normalized event fields, known enterprise roles, exact named original hash/hostname/URL fields, and selected HTTP resource fields. It does not recursively search arbitrary text or claim an exhaustive mapping of custom fields. Source, destination, local/remote, UDM principal/target/asset and URL-host roles remain distinct. A match counts once per indicator per record even if observed in multiple roles. Duplicate input indicators are canonicalized. A single record can match multiple indicators. Undated observations retain CFO citations and no fabricated event time.

## Query specification

```json
{
  "mode": "query",
  "scope": {"adapter": "web-access-json", "time": "all"},
  "query": {"all": [
    {"field":"http_method","op":"eq","value":"GET"},
    {"field":"http_status","op":"eq","value":403}
  ]}
}
```

Run via `chronoforge hunt CASE --spec query.json`. Scope fields are source (exact logical path), adapter, product, provider, log_type, kind, host, time (all/timed/undated), start/end (explicit-offset ISO-8601). Date bounds exclude undated records; do not infer timestamps. Scope and scan cap are reported in results. Predicates support all/any/not groups and eq, contains, startswith, endswith, glob, cidr, exists. For string comparisons `nocase: true` explicitly requests case-folding. Glob uses * and ?, escaped with backslash; no raw regex or executable expressions. JSON numeric/string types remain distinct. Array matching is existential for each predicate; conjunction does not assert same element membership. Missing, unsupported or oversized predicate values are indeterminate, including under negation; use explicit exists if checking absence.

Canonical fields include source, adapter, provider, product, log_type, kind, host, user, process, command_line, event_code, message, file_path, sha256/sha1/md5, source_ip, destination_ip, ip, domain, url, http_method, http_status, action, time, timestamp, target_host. Explicit `original:Column Name` selects literal original CSV/JSON key, and `original:/nested/field` selects a nested JSON object path (JSON pointer escapes ~0/~1). No automatic arbitrary array traversal. For hashes that refer to different targets/initiators, use a literal original field when the rule requires a particular role.

## Sigma subset

Reference: [official Sigma specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html). This is a conservative, single-record local subset, **not a full Sigma converter/backend**.

```bash
python -m pip install ".[hunt]"
chronoforge hunt CASE --sigma-rule examples/hunting/traffic-rule.yml --scope-file examples/hunting/traffic-scope.json --confirm-logsource
```

JSON rules need no optional dependency. YAML requires PyYAML extra; aliases, anchors, explicit tags, duplicate keys and oversized token streams fail closed. Analyst must confirm logsource, constrain scope to an exact source/adapter/product/provider/log_type and review every field mapping. No automatic Windows, process, source or product inference. Supply `--field-map mapping.json` or include `field_map` in the JSON specification. Canonical field names are accepted directly; others require explicit mapping. For example `{"Image":"process","CommandLine":"command_line"}` is only appropriate for a reviewed process-creation scope; it is not a universal mapping for every event.

Supports named mappings, OR lists of mappings, OR value lists, all modifier for AND value lists, case-insensitive strings and bounded wildcards, contains/startswith/endswith, exists, CIDR, single conditions with and/or/not/parentheses, 1/all of them or prefix*. Rejects unsupported modifiers, regex, keyword-only lists, correlation/aggregation, null values, timeframe and multiple conditions. Numeric/string values are not coerced. Conservative missing-field logic differs from some Sigma backends, especially for negation; an indeterminate predicate does not generate a hit. Review false negatives and unsupported fields before operational use.

## Saving and review

```bash
chronoforge hunt-save CASE traffic-review examples/hunting/traffic-query.json
chronoforge hunt-list CASE
chronoforge hunt CASE --saved traffic-review
chronoforge serve CASE
```

The Threat hunting view supports importing JSON specifications, lists of typed IOC lines and Sigma YAML; review the template's explicit mapping/scope/confirmation before running. YAML needs the optional hunt extra. Use the same verified case for a saved hunt. Files remain local; no automatic upload of IOC lists, rules or results.

Limits: 64 KiB specification, 1,000 indicators, 256 query nodes, depth 16, 512 character predicate patterns (16 wildcard operators, bounded matching work), projected field values up to 16 KiB, URL projection up to 4 KiB, 1,024 values per explicitly projected list, scans up to 1 million accepted records (100,000 workspace cap), at most 500 sample rows (200 workspace cap). Counts and coverage disclose partial scans, indeterminate predicates, limited projections, omitted sample rows and origin bounds. Timed records are scanned first, then undated records; narrower scopes do not move the cap beyond the scanned prefix. Complete accepted-record coverage is not complete source collection coverage if acquisition is incomplete, records were rejected or original fields were not available. No non-match proves absence.


## 0.10.0: optional sealed full exact-IOC index

Build a new case with `--compact --ioc-index` and run `chronoforge hunt CASE --ioc-file IOCs.txt --indexed-full`, or enable the full exact-index checkbox in the local workbench. The flag searches the entire accepted population, not the bounded `--max-scan` prefix. Only an unscoped IOC specification with exact IP, exact domain, exact URL or exact hashes is eligible. CIDR, domain suffix, scoped hunts, structured queries and Sigma remain bounded scans. The default CLI/workbench strategy remains bounded scan. If the index is absent or incompatible, explicit full-index requests fail closed.

The index is constructed after source ingestion within one SQLite transaction, with deduplicated indicator values and source/product origins. Membership references cannot conflate timed and undated rowids. Raw payloads are not copied into the index; display samples are decoded from evidence and their exact matched fields recomputed. The summary and database both declare projection version, coverage and limitations, and the database is sealed by SHA-256. A changed bundle fails verification. Index construction can be restarted with the same resume contract after failure; source transactions are not resumed midway through a file.

`coverage.scanned` means accepted records covered by the search strategy; `payload_rows_read` counts raw record payloads actually decoded by the hunt, excluding initial case verification. `scan_complete` is acceptance/projection coverage only, not a guarantee of absence. The indexed strategy aggregates all matching origins and displays the largest 100 sorted by count, then source/product; the bounded scan retains its existing first-2,000-origin collection cap. Result citations are ordered timed-first by precise timestamp and UID, then undated source row order, as in bounded scan. Frequent IOCs and unions still require membership enumeration, grouping and sorting; elapsed time depends on cardinality and disk.
