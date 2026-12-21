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
