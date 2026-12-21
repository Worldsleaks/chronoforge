# Attack Reconstruction — 0.7.0

A bounded, read-only evidence graph, not an automatic causal attack graph.
ChronoForge links exact recorded identifiers, scoped entities and event
references, and reports corroborated remote-access **hypotheses**. Evidence
and role provenance remain available separately for analyst review.

## Reproduce the demonstration

```bash
chronoforge build examples/enterprise --source-config examples/enterprise-sources.json -o enterprise-case
chronoforge graph enterprise-case -o graph-report
chronoforge verify-derivative graph-report
chronoforge serve enterprise-case
```

Navigate to **Evidence graph**. Select a node (or search the entity selector)
to view recorded incident edges, expand evidence samples, and pivot to the
exact timeline record. The diagram shows a bounded overview or neighborhood;
the edge table is paginated. The separate JSON/HTML report contains the
returned graph, candidate observations and source manifest hash. CLI reports
are script-free; the interactive graph is part of the indexed loopback UI.

The fictional enterprise case yields 27 entities, 35 relationships and one
corroborated remote-access candidate (MDE network → MDE RDP logon with nearby
UDM address observation). This is a deterministic synthetic rule check.

## Graph semantics

- Hosts: exact recorded case-folded names, **not** authenticated machine IDs.
- Accounts: host-scoped names; stable cloud principal IDs may link only in
  an explicit issuer + tenant namespace. Hostless labels without that scope
  remain source scoped.
- Processes: host and recorded GUID/vendor-scoped identity; without one,
  process observations remain tied to individual events. No PID-only merge.
- IPs and hashes: exact normalized values; roles describe observations, not
  ownership, control, direction of attack or maliciousness.
- Resource: bounded recorded resource name/object, scoped by provider and
  tenant or source. API observations do not imply success.
- Edges: labeled recorded relationship, multiplicity, UTC interval and up to
  eight exact `CF:` citations. An edge connecting account and process means
  that both were recorded on an event, not that the account started it.

The engine defaults to 50,000 matched events, 1,000 entities, 2,000 edges and
100 remote-access candidates. Hard caps: 100,000 events, 5,000 nodes,
10,000 edges, 1,000 candidates. Edge samples and omitted relationships are
reported. The indexed GUI uses smaller budgets (20,000 events maximum,
400 nodes, 800 edges and up to 60 results at default parameters).
Chronological scan and deterministic caps can omit later events and
entities. Narrow the scope or use CLI budgets; no assertion of complete
coverage is made.

## Cross-host remote-access candidates

1. Explicitly oriented network observation (MDE outbound accepted connection
   or UDM NETWORK_CONNECTION with recorded principal).
2. Singular source/destination IPs, source host and address binding recorded
   by the adapter. Target IP mapped to exactly one recorded host in the
   scanned scope through MDE local or UDM principal/target address roles.
3. Strictly later SSH or evidence-gated RDP logon on the recorded target host
   from the same source IP, within the configured window.
4. A **separate** nearby recorded target-address role observation (may be from
   before or after the logon; not assumed to be a causal step).

If candidate flow times are equal, target bindings missing, address-to-host
mappings conflicting, or multiple differing candidate routes are present,
the engine does not assert a route, and records the relevant ambiguity.
No connection is linked based solely on a firewall observer hostname.
The lookup is bounded to 100 competing observations around a logon.

The result includes the three evidence citations, precise time semantics,
a rule basis and possible alternatives; it is **not proof** of an attacker,
lateral movement, established session causality or compromise. NAT,
shared infrastructure, IP reuse, authorization, duplicate telemetry,
clock correction and partial collection may explain these observations.
A separate evidence record is not necessarily an independent collector.
Scoped uniqueness is not global identity.

## ATT&CK additions

The 0.7.0 investigation rules add Python process creation (T1059.006),
Windows Security 4720 account creation (T1136) and 4728/4732/4756 group
membership addition (T1098). These are evidence-gated behavioral candidates
and can be authorized. They complement the original ten rules. Vendor
RDP mapping is independently restricted to the explicit MDE logon adapter;
arbitrary generic JSON event IDs or event types alone do not trigger it.

See [MITRE ATT&CK](https://attack.mitre.org/techniques/enterprise/) and
[enterprise adapter scope](ENTERPRISE_EVIDENCE.md).
