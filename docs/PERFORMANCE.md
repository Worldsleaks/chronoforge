# Performance & Validation — 0.10.0

## Reproduce

No production evidence is used by these tools. Python 3.10+ and SQLite are sufficient.

```bash
# Plan 1, 5 and 10 million events without allocating a database.
python benchmarks/campaign.py
# Opt-in full pipeline; choose a filesystem with generous free space.
python benchmarks/campaign.py --sizes 1000000 5000000 10000000 --execute --work-dir benchmark-work --report campaign.json
# Independent SQL-only stress test; 1, 5 and 10 million synthetic memberships.
python benchmarks/index_kernel.py --work-dir benchmark-work --report index-kernel.json
python validation/hunting_corpus.py
```

The full campaign generates deterministic fictional JSONL shards of up to
100,000 rows, builds a compact indexed case with an explicit record cap,
verifies all sealed digests, checks rare/common/absent/union exact IOC counts
and verifies scan/sample parity where the bounded scan supports the population.
It records generation, build and initial verification separately, total input
and case size, peak per-process RSS on Unix, and query timings with an already
verified CaseView. Each size uses a separate worker process and temporary
directory. Resource policy reserves 3,000 bytes per synthetic record plus
512 MiB headroom. It explicitly reports skipped sizes rather than consuming
all available disk; real wide telemetry may need considerably more space.
The manual GitHub Actions workflow supports choosing a full-pipeline size.
The kernel job always runs separately and does not claim acquisition validation.

## SQLite and evidence integrity

- Optional exact index dictionaries deduplicate normalized IOC values and
  recorded origins. Memberships use signed integer raw-record rowid references.
  No raw evidence is removed, compressed, or copied into the index.
- Index construction is atomic after committed source ingestion, so interrupted
  builds recover at source boundaries and rebuild the index. The index is part
  of the sealed SQLite output and is never mutated by hunting.
- Connections use an 8 MiB page cache target and file-backed temporary storage;
  dictionary caches are bounded to 8,192 values and 2,048 origins. Indexing
  increases initial build cost and disk use. No universal throughput claim.
- Use `--compact --ioc-index` for newly built cases. Old cases remain compatible
  with bounded scans. The exact full-case path does not support scope, CIDR,
  suffix matching, Sigma or structured queries. No silently truncated result
  is reported as a whole-case indexed search.
- Index coverage is limited to the exact 0.9.7 IOC projection; unprojected
  fields, rejected records and missing acquisition remain outside coverage.

## Measurements

Local Linux full-pipeline campaign (compact sealed case, synthetic fixture):

| Accepted rows | Build seconds | Build rows/s | Peak RSS (MiB) | Case bytes | Rare IOC bounded scan | Rare IOC index |
|---:|---:|---:|---:|---:|---:|---:|
| 100,000 | 20.26 | 4,936 | 80.0 | 227,650,610 | 3.943 s | 2.216 ms |
| 1,000,000 | 258.20 | 3,873 | 126.5 | 2,217,965,605 | 38.432 s | 5.266 ms |
| 5,000,000 | not run (disk preflight) | — | — | — | — | — |
| 10,000,000 | not run (disk preflight) | — | — | — | — | — |

The million-row case verified in 2.088 s after build. The rare IOC
matched exactly 100 rows; only 20 samples were decoded by the index query.
The common IOC matched 800,000 rows in 1.025 s, and the two-IOC union
matched 800,100 rows in 1.792 s. Rare IOC counts and ordered samples
matched the bounded full scan exactly. Query timings exclude initial
digest verification and ingestion. They are single local observations,
not reliability percentiles or a controlled throughput claim.

SQL-only membership kernel (no raw case build):

| Record references | Rare matches | Rare query | Common query | Overlapping union |
|---:|---:|---:|---:|---:|
| 1,000,000 | 100 | 0.166 ms | 0.166 s | 0.253 s |
| 5,000,000 | 500 | 0.218 ms | 0.855 s | 1.662 s |
| 10,000,000 | 1,000 | 0.253 ms | 1.662 s | 3.317 s |

All kernel counts matched the independent fixture arithmetic, including
the overlapping union. Full pipeline 5M and 10M require approximately
15.54 GB and 30.54 GB of free storage by the conservative fixture policy;
only approximately 5.22 GB was available after the smaller run. They
remain unvalidated end to end.

See machine-readable [full campaign](../benchmarks/results/linux-0.10.0-campaign.json)
and [SQL-only kernel](../benchmarks/results/linux-0.10.0-index-kernel.json).
Synthetic fixture size, query cardinality and benchmark mode are essential
context; comparisons against the older, different full-output synthetic workload
are not controlled speed comparisons.

The SQL-only kernel uses the production membership counts/union code but excludes
normalization, origin aggregation, sample retrieval and integrity checks.
A successful kernel run is **not** a successful end-to-end case build.

The labelled eight-record corpus checks four scenarios, all with separately
specified positive/negative/unknown outcomes. Metrics are valid only for
these fixtures. 99 local unit tests passed; the four labelled scenarios also passed.
Native parser comparisons continue through the existing public
validation workflow; vendor detection-quality assessment needs additional
authorized, independently labelled exports.
