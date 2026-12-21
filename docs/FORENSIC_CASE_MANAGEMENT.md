# Forensic Case Management — 0.9.0

A local case catalog and independently-verifiable **signed analyst journal**,
not a certified acquisition system or custodial authority. Original sealed
case files remain unchanged. The journal and review derivatives may contain
sensitive notes, case identifiers and exact evidence references.

## Case catalog

```bash
chronoforge catalog first-case second-case
```

Select 1–50 cases explicitly. Each case is verified, and its manifest digest,
coverage, import status and duplicate manifest indicator are reported.
There is no arbitrary directory discovery, remote synchronization, account
authentication or multi-user access-control system.

## Signed journal

Install the optional signing dependency. Use separately managed and
independently trusted Ed25519 keys; never put private keys in the repository,
case, review package or a model client. The following commands assume the
analysts already have Ed25519 PEM keys and know how their public keys have
been authenticated out of band.

```bash
python -m pip install ".[sign]"

chronoforge custody-append first-case statements.sqlite3 --key analyst-a-private.pem --trusted-key analyst-a-public.pem --analyst analyst-a --action annotation --note "Reviewed source coverage"

chronoforge custody-append first-case statements.sqlite3 --key analyst-b-private.pem --trusted-key analyst-a-public.pem --trusted-key analyst-b-public.pem --analyst analyst-b --action review --note "Reviewed timeline"

chronoforge custody-verify first-case statements.sqlite3 --trusted-key analyst-a-public.pem --trusted-key analyst-b-public.pem
```

Optional `--citation CF:...` may be repeated for up to 100 existing exact
citations. Actions are analyst-supplied statement categories:
annotation, review, verification, transfer, derivative, case_note.
A signature authenticates the signed statement relative to an independently
trusted key, **not** its factual truth, claimed name, actual physical transfer,
acquisition authenticity or legal admissibility.

Entries are signed with domain-separated canonical JSON and linked to
previous entry digest, monotonically numbered, and bound to the exact
sealed case manifest SHA-256. A verifier checks every signature against
explicit trusted public keys, all chain links/order, manifest binding and
existence of every cited event. Multiple signers can append serially via
transactional SQLite; it is application-level append-only, not an immutable
disk or collaborative access-control service. The ledger may be deleted
or rolled back by an actor with local filesystem access. Retain external
checkpoints to detect truncation relative to an independent anchor.

## Independent checkpoints

```bash
chronoforge custody-checkpoint first-case statements.sqlite3 --key analyst-a-private.pem --trusted-key analyst-a-public.pem --trusted-key analyst-b-public.pem -o anchor-001.json

chronoforge custody-verify first-case statements.sqlite3 --trusted-key analyst-a-public.pem --trusted-key analyst-b-public.pem --checkpoint anchor-001.json --require-current-checkpoint
```

A checkpoint signs the case digest, entry count and ledger head. Store its
exact bytes separately, outside the mutable ledger and under independent
control (for example an organizational evidence vault). A valid anchor
detects truncation or modification of its prefix. A newer suffix may remain
unanchored: the verifier makes that count explicit. Without an independently
retained checkpoint an attacker can remove a valid suffix without invalidating
the remaining signatures. The tool does not supply independent trusted time
or key revocation infrastructure.

## Portable review package

```bash
chronoforge custody-package first-case statements.sqlite3 --trusted-key analyst-a-public.pem --trusted-key analyst-b-public.pem --checkpoint anchor-001.json -o review-package

chronoforge verify-derivative review-package

chronoforge custody-verify-package first-case review-package --trusted-key analyst-a-public.pem --trusted-key analyst-b-public.pem --checkpoint anchor-001.json --require-current-checkpoint
```

The package contains signed statements, a copy of the interpreted case
manifest, optional bundled checkpoint and separate SHA-256 derivative
manifest. `verify-derivative` verifies output bytes, **not** signatures.
`custody-verify-package` rechecks entries against the original sealed case
and independently trusted public keys; require a separately retained
external checkpoint for a current-head guarantee. A checkpoint bundled
within a mutable package alone does not establish independent retention.
The package does not contain the original source records or case database.

## Workspace

```bash
chronoforge serve first-case --compare-case second-case --custody-ledger statements.sqlite3 --trusted-key analyst-a-public.pem --trusted-key analyst-b-public.pem --checkpoint anchor-001.json
```

Open **Cases & custody** to inspect authorized case identities, signed
statements, public-key fingerprints, anchored prefix and unanchored suffix.
The ledger is reverified before display; exact citations pivot to raw
timeline evidence. The UI never accepts private signing keys, arbitrary
case paths, signer trust changes or writes to the signed ledger. All signing
takes place in the local CLI. Existing unsigned notes and hypotheses remain
unsigned local metadata and are not silently promoted to signed statements.

Operational caps: 10,000 statements, 20,000 serialized bytes per entry, 100
citations per statement, 32 trusted keys, 50 explicit catalog cases. For
large ledgers verification is linear in entries and referenced events.
Use independent approved acquisition, key management and custody processes.
