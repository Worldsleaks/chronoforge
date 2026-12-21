# Advanced Forensic Investigation — 0.5.0

ChronoForge analyzes verified indexed cases locally. Every candidate references
exact normalized event IDs (`CF:<event_uid>`). Candidates are hypotheses for
human review, not incident verdicts. The new tools work on existing indexed
cases; they do not rewrite the evidence or require a rebuild.

## Reproducible walkthrough

```bash
chronoforge build examples/advanced -o advanced-case --case-id SYNTHETIC-ADVANCED
chronoforge verify advanced-case
chronoforge investigate advanced-case -o advanced-report --language es
chronoforge verify-derivative advanced-report
chronoforge serve advanced-case --compare-case advanced-case
```

The deliberately fictional 13-event case produces **2 multi-host leads,
4 candidate sequences and 6 ATT&CK candidates** at default settings. One
sequence contains five authentication failures, a subsequent successful SSH
logon, a later same-recorded-account shell process and an observed network
connection with a matching process GUID. This validates the rule mechanics,
not a real attack or a malicious intent finding. The two identical cases
compare as 13 exact shared event IDs and 13 normalized observations.

Open Advanced investigation, Case comparison or Investigation review in
the local UI. Expand individual candidates and pivot to their exact event
rows; use the timeline detail panel to inspect provenance and raw fields.
For comparisons the **left** case is the active timeline; right-case citations
are shown without a misleading pivot into the left case. Open the right case
independently to investigate. The GUI can download HTML reports; the CLI adds
a separate hash manifest and JSON. The portable preview is intentionally
not a full advanced analysis surface.

## Correlation and candidate sequences

- Cross-host IP, SHA-256 and upstream-export-scoped pseudonym matches use
  exact identifiers and fixed time windows. Roles (source/destination)
  are preserved. No fuzzy username-only match across machines.
- Remote-access sequence: five distinct-timestamp same-host/account/source authentication
  failures within the window, strictly later successful remote logon and/or
  closest subsequent same-host/account execution. Windows RDP requires
  Security event 4624 with LogonType 10; generic provider event IDs are
  insufficient. SSH success is an explicit normalized event type.
- Process/network sequence: strictly later observation on the same recorded
  host and GUID with exactly one prior creation in the scanned scope. No
  PID-only linking. Equal-time and ambiguous creation references do not
  establish a sequence. Scope truncation may conceal other creations.
- Cross-host sequence: earliest observed eligible anchor per host in a
  returned identifier bucket. Equal anchor times do not imply direction.
  Shared services, NAT, clocks, legitimate files and common accounts can
  explain all of these leads. Collector/reception and artifact timestamps
  cannot establish the candidate chronology.

Rule policy `chronoforge-advanced/3` is deterministic. Defaults: 50,000
matched events per case (hard cap 100,000), 200 candidates per category
(cap 1,000), 300-second correlation window and 900-second per-step
sequence window. The indexed GUI defaults to 10,000 events and 60 results
per category, max 20,000; MCP max 10,000 and 30 results. Select a smaller
time window or explicit host/kind scope for large cases. The engine
scans chronologically and retains a bounded feature projection; bucket
splits, identifier/member truncation, omitted results, ambiguous GUIDs,
and scanned/matched counts are reported. This is **not** a comprehensive
graph or SIEM detection engine. Cross-host sequences derive only from
returned leads; candidate counts and comparisons describe the scanned
scope. Status `review_required` denotes incomplete coverage/presentation,
not severity. An import's rejects and skips remain visible.

## Evidence-based MITRE ATT&CK mapping

Thirteen narrow techniques/sub-techniques are supported by this initial
rule set; each mapping includes the technique reference, rule basis and
evidence. The table enumerates the mapping intent, not detection coverage.

| Technique | Required observed behavior |
|---|---|
| T1110 | Five matching authentication failures within the configured window |
| T1021.004 | Explicit SSH successful authentication |
| T1021.001 | Windows Security 4624 with LogonType=10 |
| T1059.001 | Identified PowerShell process creation |
| T1059.003 | Identified cmd.exe process creation |
| T1059.004 | Identified Unix shell process creation |
| T1053.005 | Windows Security 4698 |
| T1543.003 | Service Control Manager 7045 |
| T1547.001 | Sysmon 13 with explicit Run/RunOnce target object |
| T1070.001 | Windows Security 1102 |
| T1059.006 | Identified Python interpreter process creation |
| T1136 | Windows Security 4720 account creation |
| T1098 | Windows Security 4728/4732/4756 group membership addition |

See [MITRE ATT&CK Enterprise techniques](https://attack.mitre.org/techniques/enterprise/).
Authorized shell/remote access, service installation and task creation
can all produce these observations. No attribution, confidence percentages,
or claims of complete ATT&CK coverage. Source field normalization and
provider identity must be validated against each environment.

## Comparison

```bash
chronoforge compare first-case second-case --start 2026-01-02T00:00:00Z -o delta
chronoforge verify-derivative delta
```

Exact event UID overlap is distinct from normalized observation equivalence.
The comparison fingerprint includes selected normalized timestamps, time
semantics, clock correction, host/user, activity, provider, IPs, process
metadata, command/path/hash/message and namespaced upstream tokens. It
excludes raw records and source-specific provenance. Multiplicity matters:
a duplicate observation in one case changes the count. Sample citations
(up to three per distinct unmatched fingerprint), host/kind deltas and
omission counts are provided. Differences do not prove environmental change
and case A/B may vary by collection method, scope, normalization or clocks.

## Analyst review

```bash
chronoforge profile-save advanced-case linux --host fictional-linux
chronoforge profile-list advanced-case
chronoforge investigate advanced-case --profile linux -o linux-review
chronoforge hypothesis-add advanced-case --title "Review remote access" --analyst analyst --status open
chronoforge hypothesis-list advanced-case
```

Optional `--support CF:...` and `--contradict CF:...` accept existing exact
IDs (repeat the option); supported/contradicted assessments require the
corresponding references. A contradiction and supporting ID cannot overlap.
Profiles and append-only application-level hypothesis entries live in a
separate case-manifest-bound sibling `.review.sqlite3`. Analysts may add
their own review states; the software does not decide whether support is
sufficient. The sidecar is editable local metadata, not digitally signed,
tamper-evident or a multi-analyst custody ledger.

## Reports / privacy

Executive HTML summarizes coverage and counts and up to 20 candidates
per section; technical HTML includes returned source/citation references.
Reports have English or Spanish headings (technical rule labels and
values are currently English). HTML is escaped, script-free and offline.
The CLI publishes a separate derivative manifest with the source
manifest hash(es) plus output hashes. `verify-derivative` checks the
report files, not authenticity or independent custody of the original
source. Verify original case(s) independently; reports may contain
identifiers and case metadata and must remain within approved boundaries.

See [MCP integration](MCP.md) for model-facing access and [security](../SECURITY.md).
