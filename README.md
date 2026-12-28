# datavault

`datavault` is a local, storage-first Rust command-line application for
discovering text files, recognizing heterogeneous records, indexing compact
metadata, deduplicating repeated content, exporting organized CSV/XLSX files on
demand, and building a SQLite file that the Frappe "Datavault" app imports
directly.

The executable is `datavault` on Linux and `datavault.exe` on Windows.

**Complete command reference:** [COMMAND_REFERENCE.md](COMMAND_REFERENCE.md) documents every command — verbatim `--help` text plus every setting, default, and behaviour.

**Windows PowerShell reference:** [POWERSHELL_REFERENCE.md](POWERSHELL_REFERENCE.md) gives every command as a complete, long-form PowerShell invocation — the full command first, then a description of each parameter.

## Implemented capabilities

- Recursive multi-root discovery with extension, include/exclude, hidden-file, symlink, and depth controls.
- Streaming line processing with configurable read buffers, batch transactions, worker counts, and per-file error isolation.
- Extensible recognition for URLs, domains, IPv4, IPv6, ports, emails, usernames, passwords, numeric/account identifiers, timestamps, tokens, API keys, password hashes, phone numbers, metadata, and unknown fields.
- Precision recognition: values are classified by actual type and stored as original text plus a canonical key. Emails keep local-part case (RFC 5321) with lowercased IDN-capable domains and dot-atom validation; phones canonicalize to E.164 only when a `+` country code is present (extensions excluded, `(0)` trunk removed, national formats kept verbatim); IPv4 rejects octal-looking octets, IPv6 uses strict RFC 4291 parsing with RFC 5952 canonical keys; timestamps cover ISO-8601, epoch, day/month-first (ambiguous order is flagged, never guessed), year-first, and Apache/CLF log times, converted to UTC only when a zone is known; UUIDs map to account identifiers; URLs lowercase scheme/host and drop default ports while path/query/fragment stay verbatim; every URL and subdomain host also stores its registrable domain (eTLD+1) as a separate field. Unconfident values keep the raw text and are marked for reclassification.
- Colon, pipe, semicolon, comma, tab, whitespace, equals, mixed delimiters, quoted values, JSON, XML, CSV, and TSV recognition.
- Reference, compressed-archive, and hybrid storage modes.
- SHA-256 content fingerprints with byte-for-byte verification before content sharing.
- Packed field references, dictionary-encoded classifications, and on-demand duplicate reporting.
- Metadata and streaming content search with literal/regex, case-insensitive, whole-word, context, line-number, JSON, pagination, sorting, and parallel file workers.
- On-demand CSV/XLSX export with separate field columns, selected columns, worksheet splitting, Unicode/RTL support, redaction, and retention pruning.
- Analytics and data-quality reporting with classification/category/confidence breakdowns, invalid and partial-record accounting, per-source and UTC time-series views, duplicate analysis, and text/JSON/Markdown/CSV output with persisted JSON snapshots.
- Progress reporting during scan/import/resume, including within large files.
- Incremental ingestion, pending-job recovery, integrity verification, backup, restore, and optimization.
- Compatibility options observed in the supplied reference binary: `--input`, `--sink`, `--status-filter`, `--buffer-kb`, `--max-line-bytes`, `--threads`, and `--include-binary`.
- Source paths are not stored by default; records use keyed HMAC source identifiers. `--keep-source-paths` is an explicit provenance opt-in. `--max-display-bytes` caps stored non-sensitive dictionary values.

No credential validation, authentication, network upload, or external recognition service is performed.

## Performance and storage

`tools/bench.py` measures what the project used to only assert: command latency,
scan throughput, the size of the vault and of every artifact, and whether a
read-only command touched the vault at all. It takes a deterministic corpus, runs
each command several times, and can diff a run against a saved baseline:

```powershell
cargo build --release
python .\tools\bench.py --records 200000 --runs 5 --save before.json
python .\tools\bench.py --records 200000 --runs 5 --baseline before.json
```

`docs/PERFORMANCE.md` records what that measurement found and what was done about
it: opening a vault no longer runs a schema migration for every command (so
`search`, `stats`, `report`, `export`, `verify` and `jobs` are side-effect free
and no longer queue behind a write lock), the append-only job/error/statistics
tables are bounded by `job_retention`/`stats_retention` instead of growing
forever, and `search --status error` now has a partial index instead of scanning
every record.

## Build

### Linux

```sh
cargo build --release
./target/release/datavault --help
cargo test
```

A C compiler is required for the bundled SQLite build. The checked-in lockfile pins versions that also compiled with Rust 1.63 during development; a current stable toolchain is recommended.

### Windows 10 / Windows 11

Install the MSVC Rust toolchain and Visual Studio C++ Build Tools, then run in Developer PowerShell:

```powershell
cargo build --release
.\target\release\datavault.exe --help
```

Supplied Windows logs (not retained in this repository) reported a successful release compilation and CLI help output; that result has not been re-validated here. An offline Windows build from vendored dependencies is currently unverified: the vendor set used for offline Linux builds contains resolution-only stubs for `windows-sys`, `windows-link`, and `hermit-abi`, which must be replaced with the real crates, together with a Windows std toolchain, before a genuine offline Windows build can be produced. Full runtime smoke testing on Windows remains pending. Before production use there, replace the documented non-`/dev/urandom` random fallback with an OS CSPRNG.

## Usage

Every command takes `--vault <PATH>` (or the `DATAVAULT_HOME` environment
variable) naming the vault directory; it is created on first use. Without
either, the vault lives at `<home>/.datavault`. The examples below assume
`datavault` is on `PATH` — in a source checkout it is
`./target/release/datavault`.

### End-to-end workflow

```sh
# 1. Index a corpus. Originals are never modified.
datavault scan /data/corpus --mode reference --extensions txt,log,csv

# 2. Watch or steer a running scan from another terminal.
datavault jobs --watch 10
datavault control --job 3 --pause       # then --resume or --cancel

# 3. Recover from interruption (crash, reboot, kill -9): safe at any point.
datavault resume

# 4. Search the metadata index (works without touching source files).
datavault search --type email --limit 100
datavault search --classification PASSWORD --json --limit 500

# 4b. Search original file contents (scan with --keep-source-paths first;
#     default hmac-keyed paths cannot be opened for content search).
datavault scan /data/corpus --keep-source-paths
datavault search --pattern "password=" --literal -i -n --context 1

# 5. Export on demand (never a permanent copy).
datavault export --format csv  --output organized.csv
datavault export --format xlsx --output organized.xlsx \
    --columns url,email,password --redact

# 6. Verify integrity (exit 3 if problems are found).
datavault verify --integrity

# 7. Measured storage accounting.
datavault stats --storage-breakdown

# 8. Analytics and data-quality report (text, JSON, Markdown, or CSV).
datavault report --format markdown --output report.md
datavault report --format json --persist

# 9. Snapshot and restore. Restore is DESTRUCTIVE: it replaces the vault
#    at --vault with the contents of the backup directory.
datavault backup  /mnt/backups/datavault-2026-12-19
datavault --vault "$HOME/.datavault" restore /mnt/backups/datavault-2026-12-19
```

Long-running corpora: scans are interruption-safe and resumable (see
*Incremental processing and recovery*), `-j 0` (the default) uses every
core, `--rate-limit` caps ingest, `--queue-capacity` applies backpressure,
and `--quiet` silences progress. Every command accepts `--help` for its
full flag list.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success — also `--help`, `--version`, and a user-cancelled scan. |
| `1` | Runtime failure: vault/SQLite/IO errors, invalid content-search regex. |
| `2` | Usage error, unknown flag/value, or a scan/search matching nothing. |
| `3` | `verify` completed but found integrity problems. |

Per-file scan errors are isolated: they are recorded and listed in the
summary, and the scan still exits 0. The full table and edge cases are in
[COMMAND_REFERENCE.md](COMMAND_REFERENCE.md).

## Commands

All 20 subcommands of `datavault` (`datavault <command> --help` prints the
complete flag list and defaults for each):

| Command | Purpose |
|---|---|
| `scan` | Discover files, recognise records, build the compact index |
| `import` | Scan an explicit list of files |
| `resume` | Continue interrupted / pending scan jobs |
| `jobs` | List running and completed jobs with live metrics (`--watch N`) |
| `control` | Pause, resume, or cancel a running job (`--job ID`) |
| `search` | Metadata search, or ripgrep-style original-content search (`--pattern`) |
| `export` | On-demand CSV/XLSX export (filters, `--columns`, `--redact`, `--prune`) |
| `organize` | Prepare recognized records as a Frappe "Datavault" import database (`--output`, `--type`, `--max-expansions`, `--extra-as-unknown`, `--record-limit`, `--after-record-id`, `--dry-run`) |
| `extract` | Classify raw text files into structured JSON Lines (`--output`, `--valid-only`, `--rejects-output`, `--keep-unclassified`, `--record-limit`, `--max-line-bytes`) |
| `verify` | Verify database, archive blocks, and source references (`--integrity`) |
| `stats` | Measured storage accounting (`--storage-breakdown`, `--json`, `--persist`) |
| `report` | Analytics and data-quality report (`--format` text, JSON, Markdown, or CSV; `--output`; `--persist`) |
| `dedup` | Recompute file/record/normalised duplicate groups |
| `index` | Rebuild duplicate groups and SQLite query statistics |
| `classify` | Re-run recognition on already-indexed records |
| `compress` | Migrate reference-mode sources into compressed archival storage |
| `optimize` | WAL checkpoint, ANALYZE, optional `--vacuum` / `--compact` |
| `config` | Show or change vault configuration (`--list`, `--get`, `--set KEY=VALUE`) |
| `backup` | Snapshot the vault to a directory |
| `restore` | Restore a vault snapshot (destructive to the target vault) |
| `help` | Print help for a subcommand |

[COMMAND_REFERENCE.md](COMMAND_REFERENCE.md) reproduces every command's
`--help` output verbatim and documents every setting, default, behaviour,
and exit code.

## PowerShell quick start

For the complete PowerShell form of **every** command — the full command
first, followed by a description of each parameter — see
[POWERSHELL_REFERENCE.md](POWERSHELL_REFERENCE.md). The snippet below is a
minimal end-to-end taste.

```powershell
$DV = ".\target\release\datavault.exe"
$VAULT = "C:\Users\P\Music\datavault-data"
$SourceDir = Read-Host "Folder containing your .txt files"

# Create the vault and import the records. Originals remain untouched.
& $DV --vault $VAULT scan $SourceDir --mode reference --extensions txt

# Inspect and export organized data.
& $DV --vault $VAULT search --limit 50
& $DV --vault $VAULT search --classification URL_EMAIL_PASSWORD --json
& $DV --vault $VAULT export --format csv  --output ".\organized.csv"
& $DV --vault $VAULT export --format xlsx --output ".\organized.xlsx"
& $DV --vault $VAULT stats --storage-breakdown
& $DV --vault $VAULT verify --integrity
```

`--vault` is the destination repository, not the input folder. The database is `$VAULT\vault.db`. Missing paths and zero-file scans return exit code 2 rather than creating empty exports. A scan cancelled by the user — even before any file is seen — is the exception: it exits 0 and records the job as cancelled. To use `datavault` without a path in the current PowerShell session:

```powershell
$env:PATH = "$PWD\target\release;$env:PATH"
```

## Organized exports

Default exports are wide rather than combining everything into one `fields` value. Columns are:

```text
record_id, source, line, classification, confidence,
url, domain, ipv4, ipv6, email, username, phone, port,
numerical_id, account_id, timestamp, token, api_key, access_token,
password_hash, password, metadata, unknown
```

Only categories present in the result are included. Every category gets exactly one uniquely-named column: when a record contains several values of the same category (two URLs, three emails, ...), they are joined into that category's single cell with ` | ` (exact duplicates collapse to one) instead of spilling into `url_2`-style overflow columns. Sensitive values are exported exactly as stored unless `--redact` is given. Use `--columns` to select a subset; legacy overflow names such as `url_2` are folded back to their category, and `--columns fields` explicitly requests the combined field list.

`export` is a reporting view of the vault, not an import file for the Frappe "Datavault" app: its cells join multi-value fields with ` | ` and it carries engine columns the app has no field for (an unmapped column is an import error there). Use `organize` for that — the app reads its SQLite artifact directly ([docs/FRAPPE_COMPATIBILITY.md](docs/FRAPPE_COMPATIBILITY.md)).

## Frappe "Datavault" import

`datavault organize --output <FILE>` turns indexed records into a SQLite file
that the Frappe `Datavault` app reads **directly** (`datavault/db_import.py`,
2.1.0+): one read-only connection, rows in `row_id` order, one commit per batch,
every row validated by the app's own import provider. The vault itself is never
modified. The file holds `frappe_import` (one row per credential; columns
`row_id, source_record_id, source_path, source_line, entry_id, naming_series,
type, url_name, domain_name, email_address, username, phone, password,
ipv4_or_ipv6, unknown`), `import_skipped` (records that could not become a row,
with a reason) and `organize_summary` (counts). It is built as 16 KiB pages with
no secondary index — 19.5% smaller than the indexed layout, same scan plan — and
written through a staging file, so a failed run never damages an existing output.

```powershell
& $DV --vault .\vault organize --output .\import.sqlite
python .\tools\verify_frappe_compat.py --upstream ..\Datavault --artifact .\import.sqlite
```

**[docs/RUNBOOK_WINDOWS_TO_DEBIAN.md](docs/RUNBOOK_WINDOWS_TO_DEBIAN.md) is the
step-by-step version**: build and organise on the workstation, carry one file to
the server, check it, import it, watch it, resume it, and delete it. Read that
before the first real load.

```bash
# on the site; copy the artifact to the server first
bench --site <site> execute datavault.db_import.artifact_summary \
  --kwargs "{'source_path': '/srv/datavault/import.sqlite'}"

bench --site <site> execute datavault.db_import.import_database \
  --kwargs "{'source_path': '/srv/datavault/import.sqlite', 'import_type': 'insert', 'batch_size': 5000, 'background': True}"
```

The first call is *Check artifact*: the app reports the file's row count, its
`format` marker (`frappe_import/1`, which it refuses to guess at), the organizer's
own summary, and the records that could not become rows, by reason.

Reading the artifact is not what limits an import: 200,074 rows scan at ~466,000
rows/s (2.1 µs per row), so a million rows cost about two seconds of reading
against hours of provider work. `batch_size` (500 → 5000), `background`, and
`start_after` for resuming are the knobs that matter.
[docs/FRAPPE_COMPATIBILITY.md](docs/FRAPPE_COMPATIBILITY.md) is the audit:
the field mapping, the 56 combination types, the value rules pinned by a fixture
generated from the app's source, the import-speed measurements, and the two
documented cases where the database itself refuses a row.

[docs/CAPACITY_AND_LIMITS.md](docs/CAPACITY_AND_LIMITS.md) answers "how much can
it hold?" with numbers: what each store contains and how big it grows, every
per-item cap in the engine and in the app, SQLite's own page-space ceiling for
both files, and the arithmetic that turns a corpus size into artifacts, gigabytes
and import hours.

**Provenance.** `source_path` is whatever the scan stored, and a scan stores
`hmac:<hex>` keyed identifiers by default — so an artifact carries no plaintext
paths unless that vault was scanned with `--keep-source-paths`. Keyed identifiers
still let a failed-row report point at the same record across runs, without
putting a directory tree on the server. `source_record_id` and `source_line` come
from the vault unchanged.

Sites older than 2.1.0 have no `db_import`; for those the artifact projects to a
spreadsheet with `python .\tools\organize_to_import.py --artifact .\import.sqlite
--csv .\import.csv --xlsx .\import.xlsx` and is loaded through Data Import.

Multi-value fields explode into one row per value — two emails produce two
rows, never a joined cell — and `--max-expansions` caps that per record with
the capped rows reported. A row exists only if it has a password and at least
one login identifier (email address, username, or phone); records without one
go to `import_skipped` with `missing_password` / `missing_identifier`. Values are
imported verbatim: a password that is literally `[REDACTED]` is imported as
that text, and a vault scanned with `--no-store-secrets` imports its
`[REDACTED]` placeholders the same way. `type` is one of the 56 Frappe combination names when the populated
fields match exactly, and stays empty (Frappe infers the type) when they do not. The artifact is written
through a staging file in batches (flat memory for any vault size) and renamed
into place, so a failed run never damages an existing output file, and
`--dry-run` writes nothing. On Unix the artifact is
created owner-only (`0600`) because it holds plaintext passwords. Values are
never printed: the summary reports counts and reasons only.

```sh
datavault organize --output import.sqlite --classification PASSWORD --max-expansions 16
```

## Structured extraction (JSON Lines)

`datavault extract <PATH>... --output <FILE>` reads files you name — no vault is
opened or created — and writes one JSON object per line. Each record is
classified into one of six primary structures (`URL_EMAIL_PASSWORD`,
`EMAIL_PASSWORD`, `URL_PHONE_PASSWORD`, `PHONE_PASSWORD`,
`URL_USERNAME_PASSWORD`, `USERNAME_PASSWORD`) or `UNCLASSIFIED`, with labelled
forms (`URL=… | EMAIL=… | PASS=…`) parsed by meaning.

Every record carries at most one identifier (email XOR phone XOR username);
when several appear the record is kept whole and marked `NEEDS_REVIEW` rather
than one being picked. URLs are decomposed into `url_original` (exact),
`url_normalized`, `hostname`, `domain`, `subdomain`, `scheme`, `port`, `path`,
`query`, `fragment` — the registrable domain comes from a vendored Public
Suffix List snapshot and stays `null` when it cannot be determined, so nothing
is ever inferred. Passwords are opaque and lossless: every byte after the
separator is preserved, including spaces and any `:`, `;`, `|` or `=` inside
it, and a delimiter a password had to absorb is disclosed with a note. Records are never merged and the artifact is verified by reading it back before
the run reports `verified=ok`. `python3 tools/verify_extract.py` exercises the
whole engine (400 checks: the six structures, every delimiter, the URL and
identifier matrices, noise harmonisation, disposition, the five duplicate
levels, CRLF/BOM/non-UTF-8/overlong input, schema conformance, determinism and a
streaming run at scale) and prints a single pass/fail report. It runs each test
target separately and names every failing test with its panic line, so one red
target cannot hide the others.

Real dumps are noisy, so the engine harmonises each line before judging it: row
numbers (`42. `, `[7] `, `Row 12: `, `123|`), timestamps, log levels, bullets,
wrappers and trailing debris are enumerated as candidate readings, each one is
parsed, and the best wins — with every removal named in `validation_notes` and
the original line kept in `raw_record`. A line that already parses is never
rewritten. Lines that are not credentials at all (prose, log messages, lone
URLs, bare emails, IP lists) are not records: they are counted by reason and
written to a rejects artifact beside the output (`records.rejects.jsonl`), so
the main artifact holds only records and nothing is lost.

```sh
datavault extract ./dump.txt --output records.jsonl
datavault extract ./corpus --output records.jsonl --valid-only --no-duplicate-scan
# complete stream, nothing separated out
datavault extract ./corpus --output records.jsonl --keep-unclassified
```

Peak memory does not grow with the input: 4,000,000 records stream in 34 s at
6 MiB RSS (release build).

## Worker pipeline and job control

Ingestion uses a bounded producer/worker pipeline rather than an unbounded fan-out. `-j`/`--threads` (alias `--workers`) selects how many files are processed simultaneously; the default `0` uses all CPU cores. Workers overlap whole-file IO: hashing, byte comparison, and payload compression run outside the shared database lock, so throughput scales with worker count instead of serializing on the first file. `--rate-limit RECORDS_PER_SECOND` caps aggregate processing speed across all workers (`0` = unlimited, the default). `--queue-capacity` applies backpressure, and `--max-memory-mb` can further reduce the queue. `--retry-limit` requeues failed files, and `--shutdown-timeout-ms` controls how long workers are given to finish current jobs.

`datavault jobs` lists live job state, files, and records. `datavault jobs --watch N` refreshes those metrics every second for N seconds. `datavault control --job ID --pause`, `--resume`, or `--cancel` updates the persistent control plane; workers poll it and pause or stop at batch boundaries. Completed, interrupted, paused, cancel-requested, and cancelled states are distinguished.

## Progress and speed

`scan`, `import`, and `resume` write a throttled progress line to stderr showing files completed, byte percentage, records, bytes, throughput, and current file. Updates occur per insert batch, so progress advances within large files. `--quiet` disables progress and summaries.

Recognition patterns are compiled once per scan, with an ASCII fast path and Unicode patterns for non-ASCII records. Content search uses a Rayon pool across files (`--threads`) and reuses recognition results on displayed lines instead of tokenizing them twice.

## Performance

datavault is built to use the hardware it runs on:

- **Release profile** — `opt-level = 3`, Fat LTO, and a single codegen unit so
  cross-crate inlining (hashing, regex, DEFLATE) lands in one pipeline. Build
  with `RUSTFLAGS="-C target-cpu=native"` to pick up your CPU's crypto/AVX2/
  AVX-512 instructions (e.g. SHA extensions on recent Intel/AMD).
- **Parallel discovery** — directory traversal walks breadth-first in rayon
  batches with `read_dir` sorted at each level (stable, deterministic queue),
  skipping hidden/system entries in parallel.
- **Parallel change detection** — file hashing runs in 512-file rayon batches
  through a thread-local SHA-256 context (no per-file allocator traffic).
- **Parallel analysis** — record classification processes complete lines
  (1 MB chunks per file) with ASCII fast paths that avoid regex entirely for
  common shapes (identifiers, hex blobs, opaque keys).
- **Intra-file parallel analysis** — files larger than
  `DATAVAULT_CHUNK_BYTES` (default 32 MiB) are split into line-aligned byte
  ranges analysed on all cores concurrently, so one giant file saturates the
  machine without splitting it by hand; results match the serial pass
  exactly (line numbers, offsets, fields, classifications, line counts —
  only record ids / row order may differ). `DATAVAULT_CHUNK_BYTES=0`
  disables the split.
- **SQLite pragmas** — WAL + `synchronous=NORMAL` + a RAM-scaled page cache
  (1/8 of physical memory) so scans are not fsync-bound and hot reads stay
  cached.
- **Queueing** — a shared work-stealing queue with retry-aware admission lets
  `--rate-limit` backpressure the whole pipeline without dropping work.
- **Storage writes** — archive mode hashes, compresses, and writes blocks
  outside the connection lock (`put_content_parallel`), so workers never hold
  SQLite during file IO.
- **Hardware detection and adaptive strategy** — startup detection (CPU
  model/arch/cores, RAM, storage class, GPU via `nvidia-smi`/DRM) classifies
  the machine into a tier and derives the execution strategy: insert batch
  (measured 2000, or 1000 below 2 GiB RAM), worker threads, queue depth, read
  buffer, and SQLite page cache — no fixed config. The profile is cached in
  vault meta for 24 h (hostname-checked; `DV_HW_REDETECT=1` forces
  re-detection), printed on the `hw:` stderr line at scan start, and reported
  by `stats` (text and `--json`). GPUs are detected and reported, but the
  policy is `cpu-only` unless measurement shows a benefit: the hot path
  (regex classification + single-writer SQLite insert) is CPU-bound, so no
  GPU is forced where it cannot help.
- **Index deferral** — secondary indexes are (re)created after the scan
  completes instead of being maintained on every insert; `IF NOT EXISTS`
  guards keep the query path intact and a no-op rescan of an unchanged
  corpus costs ~157 ms instead of rebuilding indexes up front.
- **Search** — metadata search decrypts field dictionaries in chunks and issues
  one grouped query per chunk; content search fans out across rayon workers
  with context and redaction applied only to printed lines.
- **Organize** — the vault is streamed in `id`-ordered keyset pages (no
  `OFFSET` re-walks), a reader thread fills the next page while the current one
  is planned and inserted, and rows go into the staging artifact in 10,000-row
  transactions built with `journal_mode=OFF`/`synchronous=OFF` so the build is
  not fsync-bound; the completed file is fsynced and renamed once, so a crash
  never exposes a partial artifact. Measured on a 2-vCPU sandbox: 200,000
  records / 260,250 rows in 5.7 s at 117 MiB peak (was 7.9 s / 410 MiB), and
  400,000 records / 520,368 rows in 10.3 s at 158 MiB (was 15.5 s / 806 MiB) —
  byte-identical artifacts either way.
- **Verify** — integrity checks hash chunks and DEFLATE streams in parallel.
- **Export** — row/cell rendering and sheet XML generation run across cores;
  output order is preserved byte-for-byte.
- **Stats** — `stats --storage-breakdown` runs its per-index scratch-copy
  probes in parallel (each probe owns a unique temp file).

### Benchmark

2-vCPU sandbox, 2,550 files / ~47 MB text corpus, warm page cache, default
flags; baseline is the unmodified tree at the same commit:

| Path | Before | After | Δ |
|---|---|---|---|
| Fresh scan (reference mode) | 52.7 s | 40.9 s | −22% |
| Fresh scan (keep-source-paths) | 61.6 s | 37.5 s | −39% |
| Fresh scan (archive mode) | 63.0 s | 41.6 s | −34% |
| Incremental rescan (no changes) | 0.31 s | 0.21 s | −32% |
| Metadata search (5,000-row window) | 0.45 s | 0.07 s | 6.1× |
| Content search | 1.05 s | 0.57 s | −45% |
| Verify (archive, 701,770 records) | 4.21 s | 2.70 s | −36% |
| Export (100,000 rows) | 0.90 s | 0.75 s | −18% |

Outputs are identical between builds (record counts, export contents, verify
PASS). Record *ids* can differ between runs because parallel workers insert in
completion order — that nondeterminism predates these changes. The table is a
2-core floor: the parallel paths (discovery, hashing, analysis, verify,
export, per-index stats probes) scale out with core count.

Intra-file chunking on the same tree: one dense 512 MB single file
(4,678,441 lines) scans in **254 s** with the default 32 MiB chunks vs
**328 s** with `DATAVAULT_CHUNK_BYTES=0` (−23% on this 2-vCPU box; the gap
widens with core count until the single-writer insert path saturates). Both
vaults hold byte-identical rows modulo record id (SQL `EXCEPT` in both
directions: 0 differing rows) and equal line counts.

### Index deferral, adaptive batching and precision (2026-12-24)

Same 2-vCPU / 3.8 GiB sandbox, release build (Fat LTO), synthetic corpora
generated by `bench/gen_corpus.py` (30 MiB, 8 files each):

| Corpus | Records | Branch base | + index deferral | + hardware-adaptive batch & precision |
|---|---|---|---|---|
| low-end mix | 358,690 | 37.4 s | 16.3 s (−56%) | 16.4 s (neutral) |
| high volume | 284,201 | 31.9 s | 19.7 s (−38%) | 18.0 s (−8.5%) |

- Batch sweep on the low-end corpus (records per insert transaction):
  500 → 18.8 s, 1000 → 17.7 s, **2000 → 17.6 s**, 4000 → 20.1 s,
  8000 → 18.6 s. The measured optimum (2000; 1000 below 2 GiB RAM) is now
  applied automatically whenever `--batch-size` is omitted.
- The precision-recognition pass (case-preserving emails, E.164 phones,
  strict IP parsing, multi-format timestamps with ambiguity flagging,
  UUID/name labels, derived registrable domains) costs ≈0 on the low-end
  corpus and measured faster on the high-volume corpus.
- Phase timings for the low corpus after the change (`DV_TIMING=1`):
  analyze 10.1 s, insert 17.5 s (upsert 9.5 s / record 0.6 s / commit
  3.0 s), progress 1.6 s, archive 1.0 s. No-op rescan: **157 ms**.

## Storage model

- `source_files`: keyed source identifier by default (full path only with `--keep-source-paths`), fingerprint, size, line count, mode, and content reference.
- `content_objects`: one verified unique byte sequence per logical source content.
- `archive_blocks`: independently compressed 64 KiB blocks with offsets and checksums; payloads live outside SQLite.
- `record_index`: source ID, line, byte offset, length, exact/normalized fingerprints, classification-dictionary ID, category bitmask, packed field references, confidence, and field count. There is no raw-record column.
- `classification_dictionary`: distinct classification/tags combinations stored once.
- `field_dictionary`: non-sensitive values dictionary-encoded once; sensitive values retained exactly, encrypted at rest (`--no-store-secrets` keeps only keyed fingerprints).
- `processing_jobs`, `processing_errors`, `storage_statistics`, and `report_statistics`: recovery, storage accounting, and persisted analytics snapshots.

### Modes

**Reference** leaves originals untouched and stores no archive payload. Retrieval seeks to the recorded source byte offset. Because path-free records cannot be retrieved from a source path, selecting reference while paths are omitted automatically uses the content-addressed archive; use `--keep-source-paths` for a true reference-only vault.

**Archive** stores unique content once in independently compressed blocks. Originals are not removed.

**Hybrid** retains source references and archive payloads, using an existing source as a fast path and the archive as fallback.

### Migration

```sh
datavault scan /data --mode reference
datavault compress --mode archive
datavault compress --mode hybrid
datavault verify --integrity
datavault stats --storage-breakdown
```

Migrations `002_drop_unused_indexes.sql`, `003_packed_fields.sql`, `004_compact_columns.sql`, and `005_report_statistics.sql` plus the Rust migrations in `db.rs` convert older vaults, remove unused/on-demand-only indexes, pack field associations, dictionary-encode classifications, drop materialized duplicate groups, remove `field_count`, `delimiter_id`, `ref_count`, `modified_ns`, and `created_at`, add persistent analytics snapshots, and reclaim free pages with `VACUUM`. No migration deletes source files. Path removal is a separate explicit operation:

```sh
datavault optimize --compact --remove-source-paths
```

## Deduplication and integrity

File content uses SHA-256. A fingerprint match is only a candidate: existing content is compared byte-for-byte before references are shared. Exact and normalized record fingerprints are separate. Sharing an email, username, domain, or IP alone is not treated as proof that two complete records are duplicates.

`verify --integrity` checks SQLite integrity, foreign keys, archive block checksums, reconstructed content hashes, encrypted-field authentication, and packed field dictionary references.

## Security

Passwords, tokens, API keys, access tokens, and password hashes are sensitive. By default their exact values — case and special characters preserved — are retained, encrypted at rest (SHA-256 counter-mode keystream with HMAC-SHA256 encrypt-then-MAC), and shown exactly in search results and exports. `--no-store-secrets` opts out: only keyed fingerprints are retained and outputs show `[REDACTED]`; `export --redact` redacts sensitive values in that export only. Vaults scanned under the old hash-only default keep fingerprint-only rows until the file is reprocessed (`scan --force`) or reclassified, which backfills the encrypted value. This is a self-contained authenticated construction, not a vetted AEAD library; production deployments should replace it with `aes-gcm` or `ring` and a platform key manager.

The vault key is generated locally and set to mode `0600` on Unix. Audit/provenance data excludes secret values. Originals are never deleted automatically.

## Incremental processing and recovery

Each scan creates a job. Sources remain pending until their final batch commits, so interrupted files are reprocessed instead of silently skipped. Unchanged complete files are fingerprint-checked and skipped. Content identity uses SHA-256, not modification timestamps; the current implementation still reads files to establish identity while avoiding reparsing unchanged files.

## Backup and recovery

```sh
datavault backup /secure/backup-location
datavault --vault /path/to/restored-vault restore /secure/backup-location
datavault --vault /path/to/restored-vault verify --integrity
```

Backup checkpoints and copies the database, key, and archive tree. It is a file-level snapshot, not the SQLite Online Backup API. Restore is handled before opening a live destination connection. Keep the key available for encrypted fields.

## Configuration

```sh
datavault config --list
datavault config --set export_retention_days=7
datavault config --get export_retention_days
datavault export --prune
```

`export_retention_days=0` retains exports until the user removes them. Pruning occurs only when `--prune` is explicitly supplied and retention is greater than zero.

## Measured storage results

These are measured results from synthetic corpora, not promises for other datasets:

- Small-record corpus (64 files, 35,200 records, 2,710,080 input bytes): schema v3 reference database **5,238,784 bytes**, net savings **-2,528,704 bytes (-93.31%)**. This remains negative because compact metadata and SQLite overhead exceed the small input.
- Long-record corpus (32 files, 6,400 records, 14,780,800 input bytes): reference net savings **+10,848,640 bytes (73.40%)**; archive and hybrid **+10,817,640 bytes (73.19%)**. All modes passed integrity verification.
- Schema v1 to v2 index pruning saved a measured **2,097,152 bytes** on the small-record corpus. Schema v3 then removed per-field rows, materialized duplicate groups, repeated classification/tag text, and on-demand-only fingerprint indexes.
- Additional v4 measurement (fresh synthetic corpora, path-free default): a 64-file/35,200-record small corpus measured **4,993,024 database bytes + 23,937 archive bytes**; a 32-file/6,400-record long corpus measured **3,899,392 database bytes + 26,081 archive bytes**, for **+10,957,407 net bytes (about 73.6%)**. These are separate fresh measurements, not a direct comparison against the earlier corpus.

The correct storage target is corpus-dependent. `stats --storage-breakdown` reports the actual input, unique content, database, index, archive, export, and net-savings values, including negative results.

## Reference assessment

The supplied GitHub repository contains only a 15-byte README and `record_parser.exe`, not source code. The executable was statically inspected without execution. Embedded strings identify `rusqlite 0.32.1`, `rayon 1.12.0`, `csv 1.4.0`, `rust_xlsxwriter 0.79.4`, `clap_builder 4.6.7`, and `flate2 1.1.11`, plus a `parsed_records` table storing parsed fields and `raw_line`, with indexes on `status` and `identifier_value`. That layout explains the reported database growth: raw records and parsed values are stored together per row, with additional index storage. datavault deliberately does not store `raw_line` in the database.

## Remaining limitations

- SQLite is implemented; PostgreSQL is not.
- Archive blocks use measured DEFLATE compression, not Zstandard.
- Windows release compilation and CLI help were reported in supplied logs (not retained in this repository) and have not been re-validated; offline Windows builds from vendored sources are unverified (resolution-only dependency stubs). Full Windows runtime testing is pending.
- This is not a claim of complete `rg.exe` compatibility.
- Archive-only full-text search is not implemented; archive-backed record retrieval is implemented for reclassification and integrity verification.
- The small-record benchmark remains net-negative; no universal compression ratio or production-readiness claim is made.
