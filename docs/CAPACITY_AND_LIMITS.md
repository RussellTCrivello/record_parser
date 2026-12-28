# Capacity, limits, and how the data is organized

Answers to "how much can this hold?", "how many rows can be imported?", and "how
is the data laid out?", with the number for each answer and where it comes from.
Every figure below is either **measured** (on this project's own test corpus), a
**constant in the source** (file named), or **SQLite's documented limit** — no
number here is a guess. Where a figure is an extrapolation from your own run, it
says so.

---

## 1. The short answer

| Question | Answer |
|---|---|
| Is there a ceiling on how much the **vault** can hold? | Not one this program imposes. It is one SQLite database; the ceiling is SQLite's page space (**≈4.0 TiB** at the vault's 4 KiB pages), then your disk, then time. |
| Is there a ceiling on how much **one artifact** can hold? | Yes: **1,000,000 records** per run (`--record-limit`, clamped to `[1, 1_000_000]`). |
| Is there a ceiling on the **whole corpus**? | No. `--after-record-id` continues after the last record a run reached, so any number of artifacts covers any corpus exactly once. |
| Maximum **rows** in one artifact? | `1,000,000 × --max-expansions` (32) in theory; on your data **1.11 rows per record read** — about 1.1 M rows per artifact, ~200 MB. |
| Maximum **rows** per import job on the server? | No cap by default (`limit = 0`). The real ceiling is **time**: 2-hour job timeout, and the app imports ~25 rows/s per lane (its own measured figure). |
| What actually limits your job? | **Import time**, not capacity — see §5. |

---

## 2. The vault database (what `scan` wrote)

`<vault>\vault.db`, beside `vault.key` and (in archive/hybrid mode) an `archive/`
directory. Schema version 5.

**Pragmas** (`src/db.rs::pragmas`): `page_size=4096`, `journal_mode=WAL`,
`synchronous=NORMAL`, `foreign_keys=ON`, `temp_store=MEMORY`,
`busy_timeout=10000`, `cache_size` scaled to RAM (64 MiB…1 GiB),
`mmap_size=256 MiB`, `journal_size_limit=64 MiB`,
`wal_autocheckpoint=10000` pages.

**Tables** (`migrations/001_init.sql`):

| Table | One row is | Grows with |
|---|---|---|
| `source_files` | one ingested path (or its `hmac:` id) | files, not lines |
| `content_objects` | one distinct file payload (deduplicated by fingerprint) | *unique* files |
| `archive_blocks` | one 64 KiB DEFLATE block of a stored payload | payload bytes, archive mode only |
| `record_index` | **one recognised line** | records — the only table that grows with your data |
| `field_dictionary` | one distinct **value** per category, keyed by `hmac(category, normalized value)` | *unique* values |
| `classification_dictionary` | one distinct (classification, tags) pair | dozens |
| `processing_jobs`, `processing_errors`, `storage_statistics`, `report_statistics`, `meta` | bookkeeping | tiny |

**A record row** (`record_index`) is: `id`, `source_id`, `line_no`,
`byte_offset`, `length`, `exact_fp` (32 B), `norm_fp` (32 B), `class_id`,
`category_mask`, `field_data`, `confidence`, `status`, `content_id`.
`field_data` is a packed blob — per field: varint ordinal, varint dictionary id,
`u16` confidence, one byte for "ambiguous" (`src/util.rs::pack_fields`), so a
record with five fields carries ~25–40 bytes of it, not the values themselves.

**The values** are *not* in the record row. They live once in
`field_dictionary`, so 88 million records that share 3 million distinct
passwords store 3 million password rows, not 88 million. That is what keeps the
vault far smaller than the corpus.

Five indexes are maintained on `record_index` (`idx_ri_source`, `idx_ri_exact`,
`idx_ri_norm`, `idx_ri_class`, and a *partial* `idx_ri_status` holding only
non-ok rows). They are dropped during the bulk load of a scan and rebuilt before
it returns; a scan that was killed leaves them missing, and the next open of the
vault rebuilds them automatically (`db::init_schema` → `ensure_record_indexes`).

**What is not stored as a record:** blank lines (skipped, counted in the scan
summary). A line longer than `--max-line-bytes` (default **1 MiB**) is stored as
a record with classification `INVALID_OVERSIZED` and its fingerprints/offsets —
no fields, because it was never parsed, but it is never dropped silently.

**What `--mode` changes** (`src/archive.rs`):

| Mode | The original line's bytes are | Vault size | Retrieval needs |
|---|---|---|---|
| `reference` (default) | re-read from the source file at `byte_offset` | smallest | the corpus to stay where it is |
| `archive` | compressed into `archive_blocks` inside the vault | + compressed corpus | nothing |
| `hybrid` | archived only when the source has disappeared | in between | nothing |

`--mode` does **not** affect what `organize` can emit: values come from
`field_dictionary`, not from the payload. Organizing a `reference` vault works
even if the corpus is gone — only content retrieval and byte verification need
the files.

Without `--keep-source-paths` the vault stores `hmac:<hex>` instead of a path,
and `apply_path_policy` (`src/main.rs`) then promotes `reference` to `archive`,
because a payload whose path is unknown cannot be re-read.

---

## 3. Every per-item cap in the engine

| Cap | Value | Flag / constant | What happens at the limit |
|---|---|---|---|
| Records in one artifact | **1,000,000** | `--record-limit`, clamped `1..=1_000_000` | run stops, prints `record limit reached … the next chunk starts with --after-record-id N` |
| Rows one record may produce | **32** | `--max-expansions` | extra rows dropped, counted as `capped_rows` / `capped_records` |
| Characters per value handed to Frappe | **140** (code points) | `MAX_FIELD_CHARS`, `organize.rs` | value rejected, counted as `value_too_long` |
| Bytes per non-sensitive value kept in the vault | **256** | `--max-display-bytes` | value stored with `…[truncated]` appended (passwords are **not** truncated: they are stored encrypted in full) |
| Bytes per line | **1 MiB** | `--max-line-bytes` | record kept as `INVALID_OVERSIZED` |
| Characters in a password | none | — | passwords are opaque and lossless |
| Files | none | — | only extension / glob / hidden / symlink filters apply |
| Records in the vault | none | — | SQLite page space: **1,073,741,823 pages × 4 KiB ≈ 4.0 TiB** |

Row id space is 64-bit (`INTEGER PRIMARY KEY`), so ids are not a limit either.

---

## 4. The artifact (`organize --output`)

Three tables, one file, and nothing else:

```sql
frappe_import(row_id INTEGER PRIMARY KEY, source_record_id, source_path, source_line,
              entry_id, naming_series, type, url_name, domain_name, email_address,
              username, phone, password, ipv4_or_ipv6, unknown)
import_skipped(source_record_id, reason)     -- closed set: missing_password, missing_identifier
organize_summary(key, value)                 -- format = frappe_import/1, all counts
```

**Written for reading, not for querying** (`organize.rs::SCHEMA_SQL` +
pragmas): `page_size=16384`, `journal_mode=OFF`, `synchronous=OFF`,
`temp_store=MEMORY`, 64 MiB cache, `locking_mode=EXCLUSIVE`, **no secondary
index**, one insert transaction per 10,000 rows, built in a staging file and
renamed into place. The importer does one `rowid`-order pass, so an index would
be pure cost. 16 KiB pages raise the file's own ceiling to
**1,073,741,823 × 16 KiB ≈ 16 TiB**, which the 1,000,000-record cap makes
unreachable in practice.

**Measured size:** 200,074 rows = **37.09 MB**, i.e. **185 bytes/row**, verified
on the benchmark artifact (`COUNT/MIN/MAX` in 6–29 ms, 466–481 k rows/s read).
Expect ~200 MB per full 1 M-record artifact; the exact figure depends on value
lengths.

**What one record becomes:** 0 rows (skipped, with a reason in
`import_skipped`), or 1…32 rows, one per value combination. Your first run:
`records_read=1000000 organized=737108 skipped=262892 rows=1107666` — 1.50 rows
per *organized* record, 1.11 per record *read*, 26.3 % skipped.

---

## 5. The server side: what actually limits the job

The app does not bulk-load SQL. Each row becomes **one `Datavault Entry`** plus
a Link to each value document it needs (`URL Datavault`, `Domain Datavault`,
`Email Datavault`, `Username Datavault`, `Phone Datavault`, `Password Datavault`,
`IP Datavault`, `Unknown Datavault`). Value documents are shared by value, so a
password used by a million entries is one document with a million links.

| Setting | Value | Effect |
|---|---|---|
| `batch_size` | default **500**, max **5000** | one commit per batch |
| `CHECKPOINT_ROWS` | 100 | status/progress write cadence |
| `JOB_TIMEOUT_SECONDS` | **7,200** (2 h) | the background worker is killed; the job keeps `last_row_id` and resumes |
| `MAX_ROWS_PER_SECOND` | 10,000 | *pacing ceiling you may set*; `0` = unpaced |
| `limit` | **0 = no cap** | a row cap is opt-in |
| Value length | **140** characters | longer value → row refused, reported per row |
| Failures kept | 200 details, 900 row ids | reporting only; counts cover every failure |
| Worker lanes | **2.2.0 and later**: auto ≤8, hard max 16 | parallel slices of the artifact |

**The measured throughput, from the app's own documentation**
(`docs/DB_IMPORT_OPERATIONS.md` §2.12 of the Datavault app): a single lane does
**~25 rows/s**, "which is 12 hours for 1.1 million rows". Lanes are the fix —
each is a thread with its own connection and its own contiguous `row_id` range.

So: **rows are not capped; hours are.** With 2.1.x (no lanes) 1.1 M rows is a
12-hour job. Check the installed version with `bench version` (the app is
`datavault`); anything ≥ 2.2.0 has lanes and a capacity probe:

```bash
bench --site <site> execute datavault.db_import.get_database_import_capacity
```

Note on the artifact contract: releases 2.2.0 → 2.3.2 all state *"No DocType,
column, or validation changes"*, so a file this organizer writes stays valid
however far the app is upgraded.

On MariaDB, a value that differs only by case, accent, or trailing space from one
already stored is **refused by the unique index** (the collation treats them as
equal). The row is counted as a failure with its reason, not lost silently;
PostgreSQL stores both. On 88 M rows expect that family of failures to be
numerous — read them from `failure_reasons`, not row by row.

---

## 6. Arithmetic for a 4,000 MiB corpus

Anchors, all from your own runs:

* **22,000 records per MiB** of input (1,162,774 records from 52.7 MiB);
* **1.11 rows per record read**, 26.3 % of records skipped;
* **185 bytes per artifact row**.

| Quantity | Estimate | Basis |
|---|---|---|
| Records in the finished vault | **~88 M** | 4,000 MiB × 22,000/MiB — *if* the density of the first file holds |
| Artifact rows | **~97 M** (or ~65 M if the skip rate holds) | × 1.11 |
| Artifacts at the default cap | **~88 files** | ÷ 1,000,000 |
| Artifact bytes | **~16–18 GB** | × 185 B/row |
| Vault size | measure it: `datavault stats` → `Database (incl. WAL/SHM)` ÷ records | bytes/record is corpus-dependent (value dedupe dominates) |
| Import time, 1 lane (2.1.x) | **~45 days** | 97 M ÷ 25 rows/s |
| Import time, 8 lanes (≥2.2.0) | **~5.6 days** | linear scaling, as the app documents |
| Import time, 16 lanes | **~2.8 days** | hard maximum |

The last three lines are the ones to decide on before spending a night scanning.
If five days is too long, the levers that actually change it are **lanes**
(upgrade to ≥2.2.0) and **importing less** (`--type`, `--path`, `--status`,
`--classification` on `organize`), not a faster artifact — reading the file is
already 466–481 k rows/s and is under 1 % of the wall clock.

Disk to have free before starting: corpus 4 GB (already there) + vault (a few
GB, measure with `stats`) + artifacts 16–18 GB + the app's own database, where
97 M entries with ~97 M passwords and their links is a database measured in
hundreds of GB. Size the MariaDB/PostgreSQL volume and the backup window from
that, not from the 4 GB corpus.

---

## 7. Where the plaintext lives (relevant to any capacity plan)

* `field_dictionary.ciphertext` — passwords, XORed with a counter-mode
  SHA-256 keystream and tagged with HMAC-SHA256 (12-byte nonce, 32-byte tag),
  keyed by `vault.key`. **The key sits beside the database**, so the pair only
  protects the values if `vault.key` is protected (`0600` on POSIX; on Windows
  the ACLs of the vault directory). It is a custom construction, not a standard
  AEAD — treat a copied vault directory as a copied corpus.
* `frappe_import.password` — **plaintext** in a plain SQLite file, by design:
  the app has to write it into a `Data` column. Shred each artifact as soon as
  its import has finished, and keep them off shared drives.
* `--mode reference` keeps the corpus itself as the plaintext copy — moving or
  deleting it breaks content retrieval (not organize).

---

## 8. Measuring your own numbers

```powershell
# Sizes, dedupe savings, index cost, records — measured, not estimated.
& .\target\release\datavault.exe --vault "C:\Users\P\Music\datavault-data" stats

# The same as JSON, for arithmetic.
& .\target\release\datavault.exe --vault "C:\Users\P\Music\datavault-data" stats --json
```

Bytes per record for *your* corpus = `Database (incl. WAL/SHM)` ÷ `Records`.
Multiply by the record count the finished scan reports. Index cost is reported
separately, so you can see what a searchable vault costs over a bare one.
