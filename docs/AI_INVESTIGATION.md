# AI Investigation — 0.8.0

A structured verification layer for human analysts and compatible MCP model
clients. ChronoForge does **not** call a language model, accept natural-language
claims as proof, or infer malicious intent. It calculates bounded review
proposals from the existing deterministic investigation/graph rules and
checks explicit predicates against exact references.

## Reproducible local workflow

```bash
chronoforge build examples/enterprise --source-config examples/enterprise-sources.json -o enterprise-case
chronoforge propose-hypotheses enterprise-case > proposals.json
python -c "import json; d=json.load(open('proposals.json')); json.dump(d['proposals'][0]['claim'],open('claim.json','w'))"
chronoforge validate-claim enterprise-case claim.json
chronoforge serve enterprise-case
```

Open **AI evidence review**. Expand a proposal, check its predicate or find
additional related evidence. You can paste a strict JSON claim into the local
validator; event citations pivot back to the timeline. The existing
Investigation review sidecar holds human-authored hypotheses separately.

This is a non-model test fixture. It produces a corroborated remote-access
proposal and candidate sequence proposals; the exact rule predicates can
be checked without an external model. Reversing the flow and logon references
is inconsistent; missing or out-of-scope corroboration is inconclusive.

## Claim contract

Each citation must be a case event UID, usually written as `CF:<64 hex>`.
No arbitrary expressions, SQL, shell commands, free-text evaluation or
filesystem paths in a claim. Maximum claim length: 16 KiB.

| Predicate | Fields and meaning |
|---|---|
| `event_fields` | `citation`, `expected` (nonempty map of permitted normalized fields). Exact equality, except an IP check tests membership of the explicit source/destination role. Missing field → unknown, recorded different value → contradicted. |
| `sequence` | Two to eight distinct `citations`, optional `requirements` with `same_host`, `same_user`, `same_process` booleans and `max_gap_seconds` (1–86,400, default 900). Strict time order with eligible time semantics. Same process means same recorded host and GUID/vendor identity; same user means recorded label equality, not identity proof. |
| `remote_access` | Distinct `flow`, `logon`, `corroboration` citations. Checks explicit prior flow order and exact returned graph rule candidate in selected scope (bounded scan and returned candidates). Missing rule result is inconclusive, not proof it did not occur. |

Example (replace placeholders with exact case citations):

```json
{
  "type": "sequence",
  "citations": ["CF:EVENT_UID_A", "CF:EVENT_UID_B"],
  "requirements": {
    "same_host": true,
    "same_process": true,
    "max_gap_seconds": 900
  }
}
```

Checks return:

- **consistent_with_predicate**: all requested structural checks matched.
- **inconsistent**: at least one requested check was contradicted.
- **inconclusive**: required evidence or eligible time semantics was missing,
  or the exact reconstructed candidate was not returned.

No status constitutes a malicious-use verdict or validates natural-language
content. A proposal checks stage anchors, not every record in a stage.
Signature/chain-of-custody controls remain separate.

## Additional evidence

```bash
chronoforge related-evidence enterprise-case CF:EVENT_UID --before-seconds 300 --after-seconds 300 --limit 30
```

A bounded same-recorded-host/process-identity pivot when the anchor has a
GUID/vendor identifier, otherwise same exact recorded host/account. It
provides exact citations in the interval, count and omissions, not causal
evidence. Up to 3,600 seconds before and after the anchor and 50 results.
No username-only cross-host merge; missing identifiers return no pivot.

## MCP integration

The read-only local stdio server now includes three additional tools:
`propose_hypotheses`, `validate_claim` and `related_evidence`. It retains
explicit case authorization, session HMAC aliases, response caps and no raw
log, message, command or path output. MCP field checks are deliberately
restricted to public normalized event kinds/codes/time semantics, even in
identifier opt-in mode, to avoid turning the validator into an oracle for
guessing secret identifiers. Exact relationship checks can reveal scoped
relationships and are intentionally authorized evidence data.

Use the [MCP guide](MCP.md) for a representative local client configuration.
The release exercises eight tools through a real SDK stdio session, including
unauthorized aliases and forbidden identifier guessing. ChatGPT cloud and
a specific Antigravity deployment have **not** been configured/tested.

## Untrusted data and privacy

No raw free-text log content is evaluated as instructions or inserted into
proposal titles, check details or follow-up suggestions. MCP output uses
fixed rule text and minimized event metadata by default; local raw evidence
is displayed as text for human review. This reduces exposure to prompt
injection from log text but is not a complete security boundary against a
malicious client, compromised source or model. The host may disclose tool
results to its own model service. Require human verification, approved
processing and independent source authenticity checks. Never expose a
forensic service or key to an unauthorized model.
