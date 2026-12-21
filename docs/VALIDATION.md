# Validation — 0.4.1 / 0.5.0

Validation uses synthetic records and externally published lab/test artifacts,
not production or corporate evidence. It is not a certification of forensic
acquisition or legal admissibility.

## Public corpus replay

`validation/replay_public.py` records source commits and SHA-256 for nine
public test files. It checks hashes before parsing, downloads only on explicit
`--download`, and returns aggregate measurements. Original bytes are never
committed to ChronoForge. Local Linux replay used Python 3.12,
python-evtx 0.8.1, evtx 0.18.0, dissect.util 3.24 and dissect.ntfs 3.16.

| Artifact / external reference | Result |
|---|---|
| Eric Zimmerman's Prefetch test fixtures, Windows XP, Vista, Server 2012 R2 | SCCA 17/23/26: 1/1/2 observations; run counts and exact first timestamp matched |
| Eric Zimmerman's Windows 10 Chrome MAM | 8 observations, run count 20, exact initial timestamp matched. 116,042 declared bytes matched independent Dissect decompression; reference emitted 3 additional zero bytes |
| Dissect.Target Windows 2024 Defender MAM fixture | 8 observations, run count 21; 29,284 declared bytes matched independent Dissect output, with 3 zero bytes beyond declared size in the reference |
| NIST DFR-16 MFT via Eric Zimmerman's MFT test corpus | 924 timestamp observations, no rejects; two known volume-relative paths independently matched with Dissect.NTFS and exact known timestamp matched |
| Mixed/deleted xw MFT via Eric Zimmerman's MFT test corpus | 5,616 timestamp observations, 1,032 deleted-path candidate events; 30 explicit parser rejections (including corrupt/unsupported records) |
| ntfsprogs-generated extracted MFT test fixture | 96 strict fixup rejections, no accepted events; this logical sample does not retain expected raw sector end markers. No bypass or implicit repair |
| pyevtx-rs Security_short_selected fixture | 7 events accepted by both optional EVTX parsers; event IDs, event-record IDs and exact record-header clocks matched. Known XML SystemTime rounding difference in python-evtx exposed; precise Rust adapter matches stated timestamp values |
| Sealed case built from 7 positive sources | 951 events, zero rejects, SHA-256 verification passed |

The XPRESS implementation accepts only ordinary MAM\\x04 with an explicit
output bound. It rejects CRC-bearing and unknown signatures, corrupted Huffman
trees, invalid backwards references, size violations and surplus nonzero data.
The modern v31 layout still needs a real reference sample. Path resolution
uses only valid live base-directory records and parent sequence numbers; it
does not reconstruct a full filesystem, recover attribute lists, or assert
deleted file existence. EVTX worker returns header and XML clocks separately.

Sources and independent comparison references:
- [Eric Zimmerman Prefetch tests](https://github.com/EricZimmerman/Prefetch/tree/36d68bb223944b971dccc38b79a221d10af107b9/Prefetch.Test)
- [Dissect.Target Prefetch test](https://github.com/fox-it/dissect.target/blob/46c4a45c3548df9e6fa87cedf027a55222af6c2d/tests/plugins/os/windows/test_prefetch.py)
- [Eric Zimmerman MFT tests](https://github.com/EricZimmerman/MFT/blob/9e7d413eed467b16789ecd9d0beb6fce43329f25/MFT.Test/MftTests.cs)
- [pyevtx-rs public sample and reference](https://github.com/omerbenamram/pyevtx-rs/tree/b9ab502b596caad46f888a034299903c7acf4810)

## Automated checks

38 local unit tests passed (including adversarial MAM streams, hardlinks,
stale sequence, paths for deleted records, cycles and extension records).
The 0.4.0 GitHub Actions run 50775092262 passed all 7 jobs (Windows, macOS,
Ubuntu on Python 3.10/3.12 and browser smoke). The 0.4.1 matrix additionally
runs pinned public fixture validation on Ubuntu; review the actual CI run.

## Performance

0.4.0: 100,000 synthetic events in 31.63 seconds (~3,162 events/s);
44,344 KiB max RSS on Linux, ~516.6 MB sealed output; 75,000 correlations.
Full SHA-256 verification passed. Benchmark numbers apply only to the
synthetic workload. Use `--work-dir` to choose a disk-backed temporary
directory for large builds; the default million-record ingest cap must
be explicitly raised for larger cases.

### 1.1 million-event campaign

On Linux using the unchanged 0.4.x indexed build engine (run started before
the final native adapter/version changes), the synthetic 1,100,000-event
case completed in **411.77 seconds** (6 min 51.77 sec), **2,671 events/s**,
44,588 KiB peak RSS (~43.5 MiB), **825,000 correlations**, and 6,464,104,392
bytes (~6.46 GB) of sealed output. Every output digest verified, and the
event count matched the generator. Timing excludes fixture generation and
final hash re-verification. The first attempt was intentionally stopped
because the default temporary filesystem lacked capacity; the completed
run used disk-backed workspace storage.

See [raw benchmark measurements](../benchmarks/results/linux-1100000.json).
The dataset has fictional network events, repeated hosts/users/IPs, and
a time span of approximately 12.7 days. It does not characterize wide
production logs, concurrent analysts, native artifact throughput or
all possible correlation cardinalities. The optional GitHub Actions
workflow runs the same workload on demand.

## 0.5.0 advanced investigation

The fictional 13-event fixture yields 2 multi-host leads, 4 candidate sequences and 6 ATT&CK candidates. The self-comparison yields 13 exact shared event IDs and 13 shared normalized observations. The regression suite checks exact evidence resolution, deterministic output, false provider matching, ambiguous GUIDs, scope caps, independent derivative tamper detection and report escaping, review sidecars, authorization of loopback endpoints, and real MCP stdio protocol calls with pseudonymization. The prior 0.4.x public native parser corpus remains separate. These checks do not represent measured detection recall on enterprise incidents or an independent forensic certification.

Local 0.5.0 run: **47 tests passed**, including the MCP SDK protocol test. The pinned public replay was rerun on the same release: 951 events from seven sources, sealed case verified.

## 0.5.1–0.7.0 continued validation

Local suites: 51 tests at 0.5.1, 54 at 0.6.0 and 59 at 0.7.0. The 17-source fictional enterprise corpus parses 17 events without rejection; graph reconstruction yields 27 entities, 35 edges and one candidate with three exact references. Negative tests reject conflicting address mappings, missing separate corroboration, incorrect provider and malformed export records. Real vendor tenant logs are not included.

## 0.8.0 AI Investigation

63 tests passed locally, including three additional MCP tools over a real stdio client, negative tests for reversed sequence order, missing citations, scope truncation, field contradictions, hidden identifier guesses, and reviewer API authorization. Proposals are deterministic, typed and citation-based; this does not measure language model accuracy or vendor-specific client compatibility.

## 0.9.0 Forensic Case Management

67 tests passed locally, including two separate Ed25519 signing keys, case binding, exact signed references, changed statement detection, rollback detection with an external checkpoint, unanchored suffix disclosure, package signature re-verification, and refusal to write inside the sealed case. The signed journal is not a trusted acquisition or legal custody authority.


## 0.10.0 performance and rule semantics

The new [performance report](PERFORMANCE.md) separates full sealed-case
validation and SQL membership-kernel measurements. The synthetic labelled
hunting corpus exercises exact IOC scan/index parity, false substring matches,
structured predicates and reviewed Sigma conditions with unknown-field cases;
its metrics are rule-semantic regression checks, not clinical or operational
incident-detection accuracy. The public external native-parser replay remains
a distinct pinned CI job.
