# Performance and storage audit — CLI, vault, artifacts

The engine was already tuned where it is expensive (`PRAGMA` set sized from RAM,
per-record indexes dropped for the bulk load, keyset pagination instead of
`OFFSET`, a dictionary probed before it is written, streamed extraction at 8 MiB
RSS). This audit starts where that left off: what every invocation costs, what
the vault keeps forever, and how to measure both instead of arguing about them.

Everything below is either fixed in this change or listed with the reason it is
not, and every number is reproducible with `tools/bench.py`.

```powershell
cargo build --release
python .\tools\bench.py --records 200000 --runs 5 --save before.json
# change something
python .\tools\bench.py --records 200000 --runs 5 --baseline before.json
```

The harness prints one line per metric with the delta against the baseline, and
it *asserts* one property: a read-only command must leave the vault byte
identical (it exits non-zero if that fails).

## 1. Every invocation paid for a schema migration — fixed

`db::init_schema` runs on every `Vault::open`, and for an up-to-date vault it
still executed:

- nine `CREATE INDEX IF NOT EXISTS` statements (`db::ensure_indexes`),
- four `INSERT OR IGNORE` rows into `meta`.

None of them changes anything on a current vault, but each still opens a write
transaction. So `datavault search`, `stats`, `report`, `export`, `verify` and
`jobs` — commands that only read — serialised against each other on the write
lock, could leave WAL frames (and `-wal`/`-shm` files) behind, and could not run
against a vault on read-only media.

**Fixed:** `db::schema_is_current` answers the question with two queries (are the
ten required indexes present? are the six default meta keys present?), and
`init_schema` returns immediately when the answer is yes. A vault that needs
anything — older schema, missing index, missing key — still takes the full,
idempotent path.

**Guarded by** the new battery stage 16, which snapshots every file under the
vault, runs `search`, `stats`, `report`, `verify` and `jobs`, and fails if any
file changed, appeared, or vanished.

## 2. Three tables grew forever — fixed

`processing_jobs`, `processing_errors` and `storage_statistics` are append-only:
a job row per scan, an error row per failed file, a statistics row per
`stats --persist`. Nothing ever deleted one (`prune_exports` covers exports
only), so `jobs`, `report` and `stats` on a long-lived vault get slower every
week and the vault grows with history rather than with data.

**Fixed:** `db::prune_bookkeeping` keeps the newest `job_retention` finished jobs
(200 by default) with their errors, and the newest `stats_retention` statistics
rows (500 by default). A job that has not finished is never pruned — it is the
row a running `control`/`resume` needs. Errors that belong to no job are kept,
because they describe a failure someone may still have to look at.

It runs in two places:

- `datavault optimize` prunes unconditionally and reports what it removed;
- the end of a scan prunes **only when the job table has grown past twice the
  retention**, so an ordinary scan pays a single `COUNT(*)` and no deletes.

Retention is ordinary vault configuration:

```powershell
datavault config --set job_retention=500
datavault config --set stats_retention=2000
datavault config --set job_retention=0      # keep everything
```

## 3. `search --status error` scanned every record — fixed

The index set covered `source_id`, `exact_fp`, `norm_fp` and `class_id`. Error
rows were the one filter with no access path at all: `--status error` compiles to
`r.status != 0`, so a vault with almost no errors still walked `record_index` in
rowid order until it found enough of them.

**Fixed:** a partial index, `idx_ri_status ON record_index(id) WHERE status <> 0`.
Measured on the real query shape (2,000 rows, 10 failures): the failing filter
plans as `SCAN r USING INDEX idx_ri_status` while the healthy filter still plans
as a plain `SCAN r`, and the index occupies 1 page against the table's 12 — the
common case pays nothing, the rare case stops paying for the whole table.
Only failing rows are indexed, so a healthy vault stores essentially no entries
for it and a bulk load pays almost nothing; a vault with errors gets an index
that is proportional to the failures, not to the corpus. It is created with the
rest of the record indexes and dropped/rebuild alongside them during a bulk load.

## 4. Index coverage, query by query

| query path | access path | verdict |
| --- | --- | --- |
| `search` default (`ORDER BY r.id LIMIT n`) | rowid order + filters | good — `LIMIT` stops the scan |
| `search --status error` | `idx_ri_status` (new) | fixed |
| `search --duplicate` | `idx_ri_norm` (covering) for the grouped subquery | works, but the plan drives from the index and then sorts (`USE TEMP B-TREE FOR ORDER BY`), so the row limit does not stop the scan early |
| `search --path <text>` | `s.path LIKE '%text%'` | full scan of `source_files` — small table, unavoidable without a trigram index |
| `search --classification` | `cd.classification LIKE '%X%'` | full scan of the dictionary — small table |
| `search --status <tag>` | `cd.tags LIKE '%TAG%'` | same |
| `search --type email` | `r.category_mask & ?` | bitmask, not indexable; `LIMIT` bounds the work |
| `organize` | keyset cursor on `id`, one page at a time | good — no `OFFSET` re-walk |
| `organize` field lookup | dictionary point lookups, batched | good |
| `stats --persist` | size files + one insert | fine |
| `report` | aggregate scans over `record_index` | one pass per report, not per section |

Deliberately **not** done, with the reason:

- **a `record_category` join table** to index `--type`: it adds a row per
  (record, category) and two indexes to maintain, which is exactly the cost the
  bulk-load index-drop exists to avoid. The bitmask scan is bounded by `LIMIT`.
- **FTS5 for `search --pattern`**: content search reads the archived source, not
  the database, and building an FTS index over every file would double the vault.
- **materialising duplicate groups** into a table: `dedup` already computes them
  on demand; a table means writing during every scan and a second source of truth
  that can go stale. It would also fix the sort seen above in `--duplicate`, which
  is why it stays on the list rather than off it.
- **`--read-only` connection flag**: the fast path already removes the writes, and
  a genuinely read-only open of a WAL database needs `-shm` handling (or
  `immutable=1`) that deserves its own change and its own test rather than a flag
  nobody measured.

## 4b. How the SQL in this change was checked

No Rust toolchain existed in the environment that made these changes, so the
statements were verified directly against SQLite (`migrations/004` schema, the
exact `DELETE`/`COUNT` text, the partial index) and the query plans above are the
planner's own output for this schema: currency queries return 10/10 indexes and
6/6 meta keys on a complete vault, the prune keeps the newest `job_retention`
finished jobs plus any unfinished job, drops only the pruned jobs' errors, and
leaves statistics at `stats_retention`. The Rust plumbing around them is what
`cargo test` and the battery verify.

## 5. What was already right (kept, not touched)

- The bulk-load path: indexes are dropped before the load and rebuilt after
  (`ingest::ScanIndexes`), and the guard rebuilds them from `Drop`, so no exit
  path can leave the vault without query indexes.
- `checkpoint(TRUNCATE)` after a scan, so the vault directory does not keep a
  large `-wal` next to it.
- `ANALYZE; PRAGMA optimize;` after bulk work, so the planner has statistics.
- `extract` streams at constant memory (8 MiB peak on 200k lines) and writes
  through a staging file that is renamed only on success.
- `organize` builds its artifact with `journal_mode=OFF`, batches inserts and
  flushes through a writable handle before the rename.

## 6. Measuring it

`tools/bench.py` builds a deterministic corpus (six structures, every delimiter,
noise prefixes, duplicates, blanks), then records:

| metric family | what it answers |
| --- | --- |
| `scan.seconds`, `scan.lines_per_second` | bulk load throughput |
| `search/stats/report/verify/export/organize/extract/optimize.seconds` | command latency, min and median over repeated runs |
| `storage.db_bytes`, `wal_bytes`, `shm_bytes`, `vault_bytes` | what the vault costs on disk |
| `storage.export_bytes`, `artifact_bytes`, `jsonl_bytes` | what each output costs |
| `purity.read_only_writes` | 0 unless a read command wrote the vault |

Flags: `--records N`, `--runs N`, `--save file.json`, `--baseline file.json`,
`--keep` (keep the work directory), `--json`. Compare only runs with the same
`--records`; the deltas are percentages, negative is faster/smaller.

The verification battery (`tools/verify_extract.py`, rev 7) also runs the purity
stage, so a regression there fails `RESULT: … 0 failed` rather than waiting for
someone to benchmark.
