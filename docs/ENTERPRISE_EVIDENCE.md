# Enterprise Evidence

ChronoForge reads **offline exported records**, not live vendor services. No
vendor credentials, connectors, upload or API authentication are required.
Explicit adapters are selected by logical input path. Each event retains
the original record in `raw._enterprise_original`, the normalized projection
and vendor-specific metadata in `raw._enterprise`, plus source SHA-256,
logical path and exact record locator in provenance. Do not publish real logs.

## Run the synthetic enterprise corpus

```bash
chronoforge build examples/enterprise --source-config examples/enterprise-sources.json -o enterprise-case
chronoforge verify enterprise-case
chronoforge serve enterprise-case
chronoforge investigate enterprise-case -o enterprise-report
```

The fictional corpus contains 18 source files and 18 events, one per explicit
profile. It tests representative field shapes, including nanosecond times,
multi-valued IPs, wrapped JSON and malformed records. It is not commercial
certification or validation against an enterprise tenant.

## Supported profiles

| Adapter | Supported exported subset / interpretation |
|---|---|
| `mde-timeline` | Defender device timeline CSV (spaced headers). Explicit alert markers, antivirus detections, technique observations and selected process/file/network/authentication actions. Original cells and vendor categories/IDs/severity values preserved. |
| `mde-process` | Advanced hunting DeviceProcessEvents, explicit ProcessCreated; device-scoped ProcessUniqueId and InitiatingProcessUniqueId are namespaced hashes, **not** Windows Sysmon GUIDs; PID alone is not used as process identity. |
| `mde-network` | DeviceNetworkEvents: explicit ConnectionSuccess/ConnectionFailed outbound, InboundConnectionAccepted inbound; unknown direction retains local/remote role metadata but does not invent source/destination. |
| `mde-logon` | DeviceLogonEvents: LogonSuccess/LogonFailed, RemoteInteractive permits narrowly scoped RDP candidates. |
| `entra-signin` | Microsoft Graph sign-in records (`value` array or individual records), status.errorCode, source IP, principal/tenant IDs; absent status is unknown. |
| `entra-audit` | Graph directory audit activity, actor and operation; never maps an app display name to another identity. |
| `chronicle-udm` | UDM JSON (snake_case or protobuf camelCase event fields); RFC 3339 or seconds/nanos timestamp, principal/target role IP arrays. USER_LOGIN alone does not establish authentication success. |
| `arcsight-cef` | CEF 0/1 header, escaped pipes and extensions, explicit ISO or millisecond start/rt. rt alone is collector time, not occurrence. |
| `splunk-json` | Final search JSON/JSONL result envelope or flat row with _time (ISO or explicit decimal epoch seconds); no raw query execution or preview results. |
| `elastic-ecs` | ECS event or Elasticsearch hit/hits wrapper; process starts require process category + start type; process entity IDs scoped by host.id. |
| `fortigate` | FortiGate quoted key-value or JSON/CSV logs, explicit 10-digit seconds / 19-digit ns eventtime or date/time/tz; traffic observation does not imply access granted. |
| `web-access-json` | Defined canonical web/WAF JSON format: timestamp, method, host, src_ip, dst_ip, status, path, action. Export or map vendor-specific logs to this format first. |
| `gcp-http` | Google Cloud Logging HTTP requests including explicitly recorded enforcedSecurityPolicy outcome when present. |
| `aws-cloudtrail` | Individual CloudTrail event or Records array; service/action/identity and actual IPs; missing errorCode is not proof of success. |
| `azure-activity` | Activity Log REST value array or storage records/JSONL; operation, caller, status and resource. |
| `gcp-audit` | Cloud Logging AuditLog protoPayload method/service, caller identity/IP, resource. |
| `linux-auditd` | Raw single-line type/msg=audit(sec.frac:serial) with outer key-value fields; does not merge multi-record audit events or decode architecture-specific syscalls. Complex nested-quoted variants may be rejected. |
| `kubernetes-audit` | Audit Event / items array; stageTimestamp (audit-stage observation), verb, user, sourceIPs, auditID, objectRef. Stages are preserved, not treated as distinct executions. |

Structured inputs use JSON/JSONL; CSV is accepted for flat/scalar fields
(including dotted column names) where the same schema is present. Arrays,
nested objects, wrapped records and multi-valued fields require JSON.
For native CEF and auditd use text lines. FortiGate supports text key-value
or structured input. Compressed containers must be unpacked to authorized
copies outside the case before import. Unknown timestamp formats and
invalid records are rejected, not assigned the collection time.
Nonstandard export variants need an explicit mapping or converter.

Example source configuration:

```json
{
  "input1/exports/process.jsonl": {"adapter": "mde-process"},
  "input1/exports/logon.jsonl": {"adapter": "mde-logon"},
  "input1/exports/udm.jsonl": {"adapter": "chronicle-udm"},
  "input1/exports/firewall.log": {"adapter": "arcsight-cef"}
}
```

Retain the export filters, tenant and time-range information independently.
A hostname, IP or account label is not globally unique; clock offsets,
NAT, IP reuse, logging direction and collection gaps must be reviewed.
Unknown event/action values are retained as neutral observations. No
attacker identity, malicious verdict, or successful operation is inferred
just from an event name. Enterprise detail fields are available in the
indexed UI, and raw content is not returned by the default MCP tool set.

## Defender device timeline CSV (0.9.1)

This portal export is not the Advanced Hunting schema. Unpack the authorized
ZIP outside the case, then configure the logical filename explicitly:

```json
{"input1/timeline.csv": {"adapter": "mde-timeline", "timezone": "UTC"}}
```

```bash
chronoforge build timeline.csv --source-config sources.json -o defender-case
chronoforge verify defender-case
chronoforge query defender-case --kind mde_alert
chronoforge query defender-case --kind mde_antivirus_detection
chronoforge serve defender-case
```

Supply the actual export timezone if known; UTC here is illustrative, never
a default. An offset-free Event Time without an explicit timezone is rejected.
CSV fields and total decoded row values are bounded to 4 MiB characters;
oversized input is reported rather than silently truncated. All original
fields, including script/JSON strings, are retained as untrusted evidence.
Alert markers can lack an ID, title or severity; linked event rows carry
raw Alert Ids, Categories and Severities without interpreting numeric flags.
Antivirus details expose typed source-reported threat name/remediation
fields when valid JSON; no execution or containment verdict is inferred.
Technique rows are vendor labels, not independently established ATT&CK
findings. Unknown actions are generic timeline observations. PID alone
does not identify a process instance; a device can have multiple host labels.
Use the indexed viewer for complete alert queries, not the static preview.
Use only synthetic records in public repositories.

## Evidence hardening (0.9.2)

```bash
chronoforge build timeline.csv --source-config sources.json --compact -o defender-case
chronoforge verify defender-case
chronoforge query defender-case --kind mde_alert
chronoforge query defender-case --alert-id fictional-alert
chronoforge mde-context defender-case <event_uid> --window-seconds 5
chronoforge export defender-case -o selected.jsonl --alert-id fictional-alert
```

With `--compact`, the complete normalized and original rows remain in
`case.sqlite3`; full duplicate timeline JSONL and CSV are not generated.
The explicit manifest layout requires all six compact outputs. Use the
indexed UI or scoped JSONL export; rebuild from original evidence to
upgrade rather than editing an existing sealed case.

Exact alert filtering accepts a bounded, single opaque identifier. Other
representations remain verbatim in raw cells until independently validated.
The context tool separates explicit source-recorded identifier equality
within the same original source/device from nearby alert, detection and
linked rows. An alert marker without an ID is never assigned an inferred
ID. An exact filter may retrieve equal ID values across devices or sources,
but the context tool does not link those records automatically.

Where a source reports both PID and a creation timestamp with at least
millisecond precision, the new case identifies a **candidate** tuple scoped
to the source digest, logical path and machine ID. Initiating process
references require an earlier/equal recorded creation observation; multiple
matches remain ambiguous, and missing, future, coarse or self/reused-PID
parent candidates are not forced. No ProcessUniqueId is manufactured; a
tuple can still collide and an initiating process is not necessarily a
parent or proof of causality. Graphs distinguish grouped tuple candidates
and process-name groups from vendor GUID identities.

Shared-identifier groups are labeled single-source context or cross-source
file observations; neither proves malicious behavior. Repeated MDE shell
and interpreter ATT&CK observations in the scoped source/host are
aggregated by technique with an explicit observation count and up to five
evidence citations. Raw observations are never removed.

For authorized complete CSV inputs, the local aggregate-only regression helper
`python validation/reconcile_csv.py CASE CSV --logical-path input1/export.csv`
verifies the case and original input hash, accepted count, original cells and
exact source locators. Install ChronoForge or set `PYTHONPATH=src` first.
Rejected sources or unsupported formats need a separate validation procedure;
never include real exports in public test fixtures.

## Vendor specifications

- [Defender XDR process events](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table), [network events](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table), [logon events](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicelogonevents-table)
- [Entra sign-in activity details](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-in-log-activity-details)
- [Google SecOps UDM](https://docs.cloud.google.com/chronicle/docs/event-processing/udm-overview)
- [ArcSight CEF format standard](https://www.microfocus.com/documentation/arcsight/arcsight-smartconnectors-8.3/cef-implementation-standard/Content/CEF/Chapter%201%20What%20is%20CEF.htm)
- [Elastic ECS event fields](https://www.elastic.co/docs/reference/ecs/ecs-event)
- [FortiGate log fields](https://docs.fortinet.com/document/fortigate/6.4.0/fortios-log-message-reference/357866/log-message-fields)
- [AWS CloudTrail record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)
- [Azure Activity Log schema](https://learn.microsoft.com/en-us/azure/azure-monitor/platform/activity-log-schema)
- [Google Cloud audit logs](https://docs.cloud.google.com/logging/docs/audit)
- [Kubernetes audit types](https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/)


## Chronicle search CSV (0.9.3)

The `chronicle-udm` adapter accepts the explicit flattened search CSV projection with `udm.metadata.log_type` and UDM identity or event columns. Select it in source configuration; do not treat an arbitrary CSV as UDM.

For forensic chronology, export `udm.metadata.event_timestamp` (with an offset or explicit timezone policy), `udm.metadata.event_type` and `udm.metadata.id` alongside the desired UDM fields. A missing timestamp is not an import error: the observation is preserved separately in the sealed SQLite case, cited by a `CFO:` identifier with source digest and CSV record/line locator. Invalid nonempty timestamps are rejected. The build returns exit code 2 and `review_required` when chronology is incomplete. `event_count` counts only timed events; `undated_observation_count` and `accepted_record_count` expose the remaining coverage. The offline report embeds a bounded preview.

```bash
chronoforge build examples/udm-search/search.csv --source-config examples/udm-search-sources.json --compact -o udm-case
# Expected exit status: 2, because the fictional fixture includes missing timestamps.
chronoforge verify udm-case
chronoforge observations udm-case --action-class block --code 403
chronoforge observations udm-case --ip 192.0.2.1 --role principal
chronoforge serve udm-case
python validation/reconcile_csv.py udm-case examples/udm-search/search.csv --logical-path input1/search.csv
```

The workspace's **Undated observations** view uses local indexed pagination. The observations command and token-protected GET /api/observations filter by log type, HTTP method/status, action class and exact IP in a specified UDM role (default principal), or observation UID. No source IP is asserted to be the original client behind a proxy. Comma-separated IP tokens are independently validated; invalid token counts and raw fields are retained. The action classes distinguish allow, block, failure, mixed, unknown and other; repeating a reported action does not increase the row count. HTTP status is not a compromise verdict, a vendor action is not equivalent to a unique request, and source rows are not deduplicated across products.

Untimed observations are excluded from timeline exports, graphs, temporal correlation, event-only notes and ATT&CK mapping; a re-export with actual timestamps is necessary for temporal analysis. Source rows, including undated rows, can be reconciled exactly with the local CSV. Never upload production evidence, original exports or private cases to a public repository.


## 0.9.4 — Traffic intelligence

Run `chronoforge traffic CASE --method GET --action block`, optionally with `--ip 192.0.2.1 --role principal`, `--status 403`, `--product "Example Proxy"`, `--resource https://example.test/a`, `--log-type SYNTHETIC_PROXY` or `--source LOGICAL_PATH`. Matching is exact, apart from HTTP method case and IP canonicalization. Without a role the IP filter matches any recorded supported role; no attribution is implied.

The analysis reads a bounded prefix of verified case records (timed rows first, then undated). Counts apply to the scanned rows; `scan_complete` and aggregation overflow counters disclose omissions. Top distributions and evidence examples are bounded. Missing fields are distinct from reported action/status values. Resource strings longer than the bounded projection remain only in the raw evidence. A resource and source-IP/method signature repeated across origins is context for review, not a deduplicated request. HTTP 200 does not establish access to sensitive information; a FAIL or HTTP 500 does not establish blocking. IP roles are not inferred through proxies.

Observed occurrence/source-record UTC bins can be configured at 60, 300, 900 or 3600 seconds. A volume-review candidate compares an interior bucket with six consecutive preceding observed interior buckets using a threshold of max(20, three times their median, median + six times max(MAD, 1)). No gaps are filled with zeros, no candidate is produced for a truncated scan/bucket overflow, and the first/last bucket is not assessed as complete coverage. This is a relative observation-count heuristic, not a detection engine or assumed complete collection.

## 0.9.5 — Universal log ingestion

```bash
chronoforge inspect-inputs evidence.zip
chronoforge build evidence.zip --auto-detect --timezone UTC --compact -o case
```

Replace UTC with the explicitly confirmed export timezone; do not guess. Detection is opt-in and limited to unique known CSV signatures (MDE timeline/AH, flattened UDM, ArcSight CSV) and CEF line prefixes. Ambiguous signatures require reviewed explicit configuration. The inspection command prints header recommendations and generic mapping suggestions, not inferred dates or identities. Explicit per-source configurations override detection.

ZIP and GZIP support bounded textual log ingestion. Logical paths are `input1/evidence.zip!folder/log.csv` or `input1/log.csv.gz!log.csv`. The original compressed SHA-256 and member digest/size are recorded in the source inventory; member bytes are read in temporary private files, never extracted over evidence or user paths. Limits: 1,000 archive members across input archives, 512 MiB per extracted member, 2 GiB cumulative expanded bytes, 250:1 compression ratio, 8 MiB ZIP central-directory size. Split/ZIP64, encrypted, nested or non-regular members, duplicate/unsafe paths and corrupt archives fail closed; unsupported textual formats are skipped visibly. GZIP is treated as one logical decompressed stream. These conservative limits may require splitting very large legitimate exports or supplying original uncompressed files. Original archives must be retained separately.

ArcSight CSV uses explicit header aliases for Device Vendor/Product, Start Time, End Time, Manager/Agent Receipt Time, Source/Destination Address, Device Action, HTTP Method/Status, Request URL, Name, Event ID and selected identity fields. Supports ISO-8601 and 13-digit epoch milliseconds; slash dates require a reviewed `adapter_options.timestamp_format` value of `dmy`, `mdy`, `dmy-ms`, or `mdy-ms`, plus timezone when offset-free. Start is preferred; end time is labeled separately, receipt is collector time. Original CSV cells remain intact. Example:

```json
{"input1/evidence.zip!folder/log.csv":{"adapter":"arcsight-csv","timezone":"UTC","adapter_options":{"timestamp_format":"dmy"}}}
```

No real ArcSight customer export was used to verify this new subset; custom fields and alternate date layouts need additional fixtures.

## 0.9.6 — Multi-source candidate review

```bash
chronoforge build examples/multisource --source-config examples/multisource-sources.json --compact -o multisource-case
chronoforge multisource multisource-case --window-seconds 30 --limit 30
```

The join uses timed source-record/occurrence rows only, exact singleton directional recorded endpoint pairs, exact HTTP method/resource and endpoint pairs, and optional explicitly scoped identity/asset/request fields. An exact shared request ID is not a unique request or sufficient proof of traversed layers. The policy must identify the exact original field and common namespace; GCP insertId, vendor event IDs, sessions, and alert IDs are not automatically promoted to request IDs. The source config `correlation` object accepts `layer`, `request_namespace` + `request_id_field`, `asset_namespace`, and `identity_namespace`. An explicit CLI JSON `--policy` can override the sealed source-config policy for a read-only review. The analyst must confirm namespace semantics, exact field capture and known proxy rewriting; no NAT inference, fuzzy hostname/user identity merging, or automatic layer ordering.

Candidate pairs carry exact CF citations, elapsed time, assessments, differing reported values and explicit-offset indicator. Repeated matches are ambiguous; identical copies are not independent origins. Different product/log-type rows in one input may be separate recorded origins, never independent collection proof. The bounded active join keeps at most 10,000 keys and 24 members per key, excludes missing/collector/end timestamps, and reports evictions rather than falsely claiming exhaustive results. A case containing undated observations may support context review but these rows cannot enter temporal links.

The **Traffic intelligence** and **Cross-source review** workspace views use the token-protected local API and show bounded evidence samples. The offline portable report points to the indexed workspace for these analyses. All outputs are local unless the operator explicitly shares them.
