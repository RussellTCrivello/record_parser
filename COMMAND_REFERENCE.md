`validation_notes` vocabulary: `missing_identifier`, `missing_password`,
`empty_password`, `invalid_email`, `invalid_phone`, `invalid_url`,
`invalid_host`, `invalid_port`, `unresolved_domain`, `ip_host`, `idn_host`,
`trailing_dot`, `userinfo_present`, `phone_without_country_code`,
`password_contains_delimiter`, `password_edge_whitespace`,
`identifier_whitespace_trimmed`, `weak_identifier_evidence`,
`multiple_identifiers`, `prose_password`, `unparsable_structure`,
`empty_record`, `line_truncated`, `non_utf8_replaced`, `duplicate_label`, `duplicate_exact`, `duplicate_same_account`,
`identifier_seen_on_other_domain`, `domain_seen_with_other_identifier`,
`related_identifier_for_review`, `trailing_comment_suspected`, and the harmonisation notes
`leading_line_number_removed`, `leading_timestamp_removed`,
`leading_log_level_removed`, `leading_marker_removed`, `wrapper_removed`,
`trailing_separator_removed`, `trailing_counter_removed`,
`trailing_whitespace_removed`. A comment marker inside a password is *never*
removed: the record carries `trailing_comment_suspected` and the bytes stay.

# datavault — Complete Command Reference

`datavault` 2.0.0 is a storage-first, deduplicating record index: it discovers
text files, recognises structured values inside each line (URLs, emails,
domains, IPs, credentials, tokens, …), stores a compact dictionary-encoded
index in SQLite, keeps original payloads in a compressed block archive, and
produces on-demand CSV/XLSX exports.

This document covers **every command** and **every setting of every command**.
For each command it first reproduces the full `--help` text exactly as printed
by the built binary (`datavault 2.0.0`), followed by a complete description of
each setting: syntax, default value, and effect. Behaviour that is not visible
in `--help` (exit codes, defaults applied in code, side effects, edge cases)
is documented from the source. Each command section also carries worked
**examples** — complete command variations covering its main use cases —
between the settings table and the behaviour notes.

Companion documents: `README.md` (overview, usage workflow, full command
list, storage model, security model), `POWERSHELL_REFERENCE.md` (every
command as a complete long-form PowerShell invocation with each parameter
described), `ACCEPTANCE_REPORT.md` (verification history).

---

## Global options, environment, and exit codes

### Global help text (`datavault --help`)


```text
datavault 2.0.0
Storage-first, deduplicating record index with on-demand CSV/XLSX exports.

USAGE:
    datavault [OPTIONS] <SUBCOMMAND>

OPTIONS:
    -h, --help            Print help information
    -V, --version         Print version information
        --vault <PATH>    Vault directory (DATAVAULT_HOME, or <home>/.datavault)

SUBCOMMANDS:
    backup      Snapshot the vault to a directory
    classify    Re-run recognition on already indexed records
    compress    Migrate reference-mode sources into compressed archival storage
    config      Show or change vault configuration
    control     Pause, resume, or cancel a running job
    dedup       Recompute file/record/normalized duplicate groups
    export      Generate a CSV or XLSX export on demand (never a permanent copy)
    extract     Extract structured, classified records from raw text into JSON Lines
    help        Print this message or the help of the given subcommand(s)
    import      Scan an explicit list of files into the vault
    index       Rebuild duplicate groups and SQLite query statistics
    jobs        List running and completed jobs with live metrics
    optimize    WAL checkpoint, ANALYZE and optional VACUUM
    organize    Prepare recognized records as a Frappe "Datavault" import database
    report      Analytics and data-quality report for indexed records
    restore     Restore a vault snapshot
    resume      Continue interrupted / pending scan jobs
    scan        Discover files, recognise records and build the compact index
    search      Search recognised records or stream original source content
    stats       Report measured storage accounting
    verify      Verify database, archive blocks and source references
```

### Global settings

| Setting | Default | Description |
|---|---|---|
| `--vault <PATH>` | resolved as below | Vault directory. **Global**: accepted before or after the subcommand (`datavault --vault V scan …` and `datavault scan … --vault V` are equivalent). |
| `-h`, `--help` | — | Print help and exit 0. `datavault help <command>` prints the same long help for a subcommand. |
| `-V`, `--version` | — | Print `datavault 2.0.0` and exit 0. |

**Vault resolution** (when `--vault` is omitted), in order:

1. `$DATAVAULT_HOME` if set (even if empty-relative; used verbatim as a path).
2. `$HOME/.datavault` (Unix) or `$USERPROFILE/.datavault` (Windows).
3. `./.datavault` in the current directory.

### Global examples

```text
# Create/index a vault from a corpus (the vault is created on first scan)
datavault --vault <VAULT> scan <PATH>

# Inspect what was indexed
datavault --vault <VAULT> stats
datavault --vault <VAULT> search --type email --limit 50

# Produce an export and verify integrity
datavault --vault <VAULT> export --format xlsx --output <FILE> --limit 100000
datavault --vault <VAULT> verify --integrity

# Any command can print its own complete help
datavault help scan
```

### Environment variables

| Variable | Effect |
|---|---|
| `DATAVAULT_HOME` | Default vault path (see above). Overridden by `--vault`. |
| `DATAVAULT_TRACE` | If set to **any** value (including empty), scans emit stage-trace lines to stderr at pipeline boundaries: discovery counts, `pipeline_start` (attempt, pending files, worker count, queue capacity), `pipeline_stats` (submitted/received/discarded/handed-to-worker/left-in-queue/never-submitted counters), retry attempts, cancellation aborts, and finalisation counts. Intended for diagnosing a scan that stops progressing. |
| `DATAVAULT_CHUNK_BYTES` | Intra-file analysis chunk size in bytes (default `33554432`, i.e. 32 MiB; read when `ScanConfig` is built, so `scan`, `import`, and `resume` all inherit it). A file larger than this is analysed in parallel across line-aligned byte ranges using all cores; set to `0` to force the serial single-threaded pass. Results are identical to serial apart from row arrival order (record ids). |
| `DV_TIMING` | If set to **any** value, a scan prints one `[timing]` line to stderr at the end breaking wall time into phase totals: `analyze`, `read`, `insert` (`upsert`/`record`/`commit`), `progress`, `ranges`, and `archive`. Development diagnostic for locating ingest bottlenecks; no effect when unset. |
| `HOME` / `USERPROFILE` | Home directory used to form the default vault path. |

### Vault creation rule

Only `scan`, `import`, and `resume` create a missing vault (directory,
`vault.db`, `vault.key`, `archive/`, `exports/`). Every other command requires
an existing vault and fails with exit code 1 (`vault does not exist; run
\`datavault scan\` first`) if `vault.db` is absent. `backup` also requires an
existing `vault.db`; `restore` creates the destination directory if needed.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success. Also: `--help`/`-h`/`--version`; a user-cancelled scan (even if it processed nothing). |
| `1` | Runtime failure: vault/SQLite/IO errors, backup/restore errors, invalid content-search regex, vault-open failure. A message `error: …` is printed to stderr. |
| `2` | Usage/input errors: unknown flags or missing required arguments (clap), unknown `--mode`/`--type` values, `scan`/`import` with no roots, nonexistent input path, malformed `config --set`, `control` without an action or with an unknown job id, and a scan/import that matched **zero files** (unless cancelled). |
| `3` | `verify` completed but found integrity problems (see the `verify` section). |

Per-file scan failures (unreadable file, processing error) do **not** change
the exit code: they are isolated, recorded in `processing_errors`, listed in
the scan summary, and the scan still exits 0 (provided at least one file was
seen).

### Scan progress and summary output

During `scan`/`import`/`resume` (unless `-q`), a progress line is written to
**stderr** with `\r` updates:

```text
scan progress: {done}/{total} files ({pct}%) | {records} records | {bytes_done} / {total_bytes} | {rate}/s | {current_file}
```

At the end of a `scan`, stdout receives a summary line
(`mode=… files_seen=… indexed=… skipped_unchanged=… records=… new_content_objects=… retries=… elapsed_ms=…`),
a `formats={…}` line counting records per detected format, optionally a
`diagnostic_kinds=… top=[…]` line (three most frequent warnings), and up to ten
isolated per-file errors. `import` prints `imported files=… records=…`;
`resume` always prints `resume: files=… records=… elapsed_ms=…` even with `-q`.

### Interruption safety

All writes are batched in SQLite transactions over a WAL database. Killing a
scan at any point (including `kill -9`) cannot corrupt the vault: fully
processed files are indexed, the in-flight file is left marked partial and is
reprocessed by the next `scan`/`resume`. Job state is updated continuously, so
`jobs`/`control` work against a running scan from another process.

### Storage modes

| Mode | Code | Payload (`archive/*.blk`) | Source path stored | Notes |
|---|---|---|---|---|
| `reference` | 0 | No | Yes (plaintext) | Smallest vault; retrieval/verification read the original files. |
| `archive` | 1 | Yes | Only with `--keep-source-paths` | Self-contained: retrieval works from the archive alone. |
| `hybrid` | 2 | Yes | Yes (plaintext) | Payload plus provenance paths. |

**Path policy (important):** by default source paths are *not* stored
(`--keep-source-paths` off). In that configuration `reference` mode is silently
upgraded to `archive`, because reference retrieval needs a real path. The
effective mode is printed in the scan summary (`mode=…`).

### Field categories

Every recognised value has exactly one category. Names below are used in
exports, `--type` filters, and search output. “Sensitive” categories are
retained encrypted and are replaced by `[REDACTED]` only under
`--no-store-secrets` storage or `export --redact`.

| Category | Code | Sensitive | Typical values |
|---|---|---|---|
| `url` | 1 | – | `https://host/path` |
| `domain` | 2 | – | `example.com` |
| `ipv4` | 3 | – | `10.0.0.1` |
| `ipv6` | 4 | – | `2001:db8::1` |
| `email` | 5 | – | `user@example.com` |
| `username` | 6 | – | account names |
| `password` | 7 | ✓ | label-detected passwords |
| `port` | 8 | – | service ports (with host context or `port` label) |
| `numerical_id` | 9 | – | bare numbers in id contexts |
| `account_id` | 10 | – | numeric account identifiers |
| `timestamp` | 11 | – | RFC-3339-like timestamps |
| `token` | 12 | ✓ | bearer/session-style tokens |
| `api_key` | 13 | ✓ | API keys |
| `access_token` | 14 | ✓ | access tokens |
| `password_hash` | 15 | ✓ | bcrypt/hex/MD5-style hashes |
| `phone` | 16 | – | phone numbers |
| `metadata` | 17 | – | labelled key/value metadata |
| `unknown` | 0 | – | unmatched tokens |

### Job states

`processing_jobs.state` values, as printed by `jobs` and `control`:

| Code | Name | Meaning |
|---|---|---|
| 0 | `running` | Scan in progress (also the state `control --resume` writes). |
| 1 | `done` | Completed successfully. |
| 2 | `interrupted` | Process died or was killed before finishing; the job is resumable. |
| 3 | `paused` | Paused via `control --pause`; workers block at batch boundaries. |
| 4 | `cancel_requested` | `control --cancel` recorded; the scan process acts on it at its next poll. |
| 5 | `cancelled` | Scan process observed the request and stopped cleanly. |

### Vault configuration keys (`meta` table)

Keys are free-form `key = value` string pairs managed by `config`. The
following are written or read by the program itself:

| Key | Written by | Read by | Meaning |
|---|---|---|---|
| `schema_version` | vault open/migrations | vault open | Schema version (`5` current). Older vaults are migrated automatically on open. Do not hand-edit. |
| `store_secrets` | every scan (`1`/`0`) | — (record) | Whether the last scan retained sensitive values exactly (encrypted). Seeded `1` on new vaults. |
| `no_source_paths` | every scan (`1`/`0`) | `compress` | Whether the last scan stored keyed path identifiers instead of plaintext paths. |
| `max_display_bytes` | every scan | `classify` | Display truncation applied by the last scan; `classify` reuses it. |
| `export_retention_days` | you (`config --set`) | `export --prune` | Exports older than this many days are deleted by `--prune`. Unset/`0` = retain forever. |
| `last_export_at` | every export | — (record) | Unix seconds of the most recent export. |
| `job_retention` | seeded `200` on new vaults | `optimize`, end of a scan | Finished jobs kept in `processing_jobs` (with their errors); older ones are pruned. `0` keeps everything. A scan prunes only after the table passes twice this value. |
| `stats_retention` | seeded `500` on new vaults | `optimize` | `storage_statistics` rows kept (newest first). `0` keeps everything. |

Any other keys you set are stored and listed but have no program effect.

---

## Commands

### `scan` — discover files, recognise records, build the index


```text
datavault-scan 
Discover files, recognise records and build the compact index

USAGE:
    datavault scan [OPTIONS] [PATH]...

ARGS:
    <PATH>...    Root directories or individual files

OPTIONS:
        --batch-size <N>
            Records per insert transaction; omitted = hardware-adaptive (measured: 2000, or 1000
            below 2 GiB RAM)

        --buffer-kb <BUFFER_KB>
            Read buffer size in KiB [default: 64]

        --compression-level <COMPRESSION_LEVEL>
            DEFLATE level 1..9 [default: 6]

        --custom-recognizers
            Register the demo extension recognizer

        --exclude <LIST>
            Comma-separated exclude globs

        --extensions <LIST>
            Comma-separated extensions, e.g. txt,log,csv

        --follow-links
            Follow symbolic links

        --force
            Re-index unchanged files

    -h, --help
            Print help information

        --hidden
            Include hidden files and directories

        --include <LIST>
            Comma-separated include globs

        --include-binary
            Process binary files containing NUL bytes instead of skipping them

        --input <PATH>
            Input root (alternative to positional PATH)

    -j, --threads <THREADS>
            Parallel scan workers; 0 = all cores [default: 0] [aliases: workers]

        --keep-source-paths
            Keep full source paths for provenance (default: keyed identifiers only)

        --max-depth <MAX_DEPTH>
            [default: 64]

        --max-display-bytes <MAX_DISPLAY_BYTES>
            Maximum bytes stored per non-sensitive dictionary value [default: 256]

        --max-line-bytes <MAX_LINE_BYTES>
            Maximum bytes per line before treating it as oversized/invalid [default: 1048576]

        --max-memory-mb <MAX_MEMORY_MB>
            Approximate memory budget in MiB; 0 = unlimited [default: 0]

        --mode <MODE>
            [default: reference] [possible values: reference, archive, hybrid]

        --no-store-secrets
            Do not retain sensitive values; store only keyed hashes (shown as [REDACTED])

    -q, --quiet
            

        --queue-capacity <QUEUE_CAPACITY>
            Maximum queued file jobs (backpressure) [default: 128]

        --rate-limit <RECORDS_PER_SECOND>
            Cap aggregate processing speed at N records/second across all workers (0 = unlimited)
            [default: 0]

        --retry-limit <RETRY_LIMIT>
            Retry failed files up to N times [default: 0]

        --shutdown-timeout-ms <SHUTDOWN_TIMEOUT_MS>
            Worker shutdown wait in milliseconds [default: 5000]

        --store-secrets
            Retain sensitive values exactly, encrypted at rest (default)

        --vault <PATH>
            Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

#### Settings

| Setting | Default | Description |
|---|---|---|
| `PATH…` (positional) | *(required)* | Root directories (walked recursively) and/or individual files. At least one root is required overall (positional or `--input`), otherwise exit 2. Any root that does not exist aborts the scan before it starts with exit 2. |
| `--input <PATH>` | *(none)* | Additional input root, alternative/complement to positional `PATH`. All roots are combined into one job. |
| `--mode <MODE>` | `reference` | Storage mode: `reference`, `archive`, or `hybrid` (see *Storage modes*). With the default no-plaintext-paths policy, `reference` is upgraded to `archive`. |
| `--extensions <LIST>` | *(all files)* | Comma-separated file extensions to include, given **bare** (no dot): `txt,log,csv`. Matching is case-insensitive. When set, files with other or no extensions are skipped. |
| `--include <LIST>` | *(all pass)* | Comma-separated globs (`*` = any run, `?` = single character). A file must match at least one glob, matched against the file **name** or the full **path**. Patterns starting with `!` are ignored in this list. |
| `--exclude <LIST>` | *(none excluded)* | Comma-separated globs as above; a match on name or full path excludes the file. A leading `!` negates that single pattern. |
| `--hidden` | off | Include hidden files/directories (any path component starting with `.`, except `.`/`..`). Default: hidden entries are skipped. |
| `--follow-links` | off | Follow symlinks while walking (descend into symlinked directories). Default: do not follow. |
| `--max-depth <N>` | `64` | Maximum directory depth below each root. |
| `-j`, `--threads`, `--workers <N>` | `0` | Number of files processed simultaneously by parallel workers. `0` = all CPU cores (fallback 4 if the core count is unavailable; explicit values are clamped to at most 1024). More workers help most on large multi-file corpora because file IO and payload compression now run in parallel (see *Behaviour*). |
| `--rate-limit <RECORDS_PER_SECOND>` | `0` | Aggregate processing-speed cap across **all** workers, in records/second. `0` = unlimited. Implemented as a shared token bucket fed back into the insert path: throughput is smoothed to the cap (an initial burst of one second's worth of tokens is allowed), and pause/cancel stay responsive while throttled. |
| `--batch-size <N>` | *hardware-adaptive* (measured: `2000`, or `1000` below 2 GiB RAM) | Records per insert transaction. Omitting the flag lets the hardware profile pick the measured sweet spot; larger batches are faster but update progress/control checkpoints less often; the rate limiter also acquires tokens in batch-sized steps. |
| `--buffer-kb <N>` | `64` | Line-reader buffer size in KiB, per worker file handle. |
| `--compression-level <N>` | `6` | DEFLATE level (1–9; values outside are clamped) for archive payload blocks in `archive`/`hybrid` modes. |
| `--store-secrets` | *(on by default)* | Retain sensitive values **exactly**, encrypted at rest. This is the default behaviour; the flag exists for explicitness/compatibility. |
| `--no-store-secrets` | off | Do **not** retain sensitive values: only keyed hashes are stored and outputs show `[REDACTED]`. Precedence: retention is on unless `--no-store-secrets` is given and `--store-secrets` is not (`store_secrets = --store-secrets \|\| !--no-store-secrets`). The effective choice is written to meta `store_secrets` (`1`/`0`) on every scan. Reprocessing a file later with retention on backfills exact values into existing hash-only rows. |
| `--force` | off | Re-index files even when unchanged (fingerprint matches and fully indexed). Reprocessing also backfills legacy hash-only sensitive rows with encrypted exact values. |
| `--custom-recognizers` | off | Register the demo extension recognizer: 22-character values starting with `DE` followed by 20 digits are classified as `account_id` (confidence 930). Demonstrates the recognizer registry; off by default. |
| `--max-line-bytes <N>` | `1048576` | Lines longer than N bytes are not fully recognised; they are indexed as oversized/invalid records instead. `0` disables the limit. |
| `--include-binary` | off | Also process files whose first 8 KiB contain a NUL byte. Default: such files are skipped and counted as a `binary file skipped` warning. |
| `--keep-source-paths` | off | Store full plaintext source paths. Default: paths are stored as `hmac:<hex>` keyed identifiers (the vault key never leaves the vault, so these cannot be reversed or opened). Plaintext paths are required for `reference` mode, useful for `--path` filters and content search, and make the export `source` column appear. |
| `--max-display-bytes <N>` | `256` | Maximum bytes of a non-sensitive value stored in the field dictionary's display column; longer values are truncated for dictionary display. Recorded in meta `max_display_bytes` on every scan and reused by `classify`. |
| `--queue-capacity <N>` | `128` | Maximum number of discovered file jobs buffered between discovery and workers (backpressure; discovery never materialises unbounded work). With `--max-memory-mb > 0` the effective capacity is reduced to `floor(memory_mb × 1 MiB / 65536)` (minimum 1). |
| `--retry-limit <N>` | `0` | After the main pass, retry the failed files up to N additional rounds. Each round requeues only files that failed in the previous round. |
| `--shutdown-timeout-ms <N>` | `5000` | How long (milliseconds) the pipeline waits for workers to finish current files during shutdown/cancellation before proceeding. |
| `--max-memory-mb <N>` | `0` | Approximate memory budget in MiB; `0` = unlimited. Its only effect is capping the effective queue capacity as described under `--queue-capacity`. |
| `-q`, `--quiet` | off | Suppress the stderr progress line and the stdout summary block. Errors, if any, are still recorded in the vault (`processing_errors`). |

#### Examples

```text
# Basic: index one or more roots with defaults (vault is created on first scan)
datavault --vault <VAULT> scan <PATH>
datavault --vault <VAULT> scan <PATH1> <PATH2> --mode archive

# File selection: extensions, include/exclude globs, hidden files, symlinks, depth
datavault --vault <VAULT> scan <PATH> --extensions "txt,log,csv" --include "*.txt,*.log" --exclude "*.tmp,*.bak" --hidden --follow-links --max-depth 8

# Throughput tuning and pacing: workers, batches, buffers, compression, backpressure, rate cap
datavault --vault <VAULT> scan <PATH> --threads 8 --batch-size 1000 --buffer-kb 256 --compression-level 9 --queue-capacity 256 --rate-limit 5000

# Privacy and robustness: hashed-only secrets, forced re-index, retries, memory budget, quiet
datavault --vault <VAULT> scan <PATH> --no-store-secrets --force --retry-limit 2 --max-memory-mb 4096 --shutdown-timeout-ms 10000 --quiet

# Provenance and extras: keep plaintext paths, named --input root, oversized lines, binary files, demo recognizers
datavault --vault <VAULT> scan --input <PATH> --keep-source-paths --max-line-bytes 2097152 --include-binary --custom-recognizers
```

#### Behaviour

- Creates the vault if it does not exist. One `processing_jobs` row per run
  (`kind = scan`, `root` = first root, `mode` = effective mode after the path
  policy upgrade).
- **Change detection:** a file whose fingerprint and size match a fully
  indexed (`status = 0`) source row is skipped (`skipped_unchanged`) unless
  `--force`. Partially indexed files (interrupted mid-file) are always
  reprocessed from scratch (their partial records are deleted first).
- **Intra-file parallel analysis:** a file larger than
  `DATAVAULT_CHUNK_BYTES` (default 32 MiB) is split into line-aligned byte
  ranges and analysed on all cores at once — a single giant file no longer
  needs manual pre-splitting, and originals are never modified. Line numbers,
  byte offsets, field values, classifications, warnings, progress byte
  totals, and the final line count are identical to the serial pass; only
  row arrival order (hence record ids) may differ, the same nondeterminism
  the pipeline already has across files. Set `DATAVAULT_CHUNK_BYTES=0` to
  disable the split and always run serially.
- Per-file failures are isolated: recorded in `processing_errors`, counted in
  the summary's `errors (N, isolated):` list (first 10 shown), and the scan
  continues; exit code stays 0 if at least one file was seen.
- **Zero matched files** (empty roots/filters) → exit 2 with an explanatory
  message — *unless* the scan was cancelled by the user, which always exits 0
  and leaves the job in state `cancelled`.
- Control plane: workers poll pause/cancel requests (throttled refresh,
  ~400 ms). Pause blocks workers at file/batch boundaries; cancel discards
  queued files and aborts in-flight files at their next checkpoint — a file
  aborted mid-processing keeps `status = 2` and is finished by a later
  scan/`resume`, never counted as an error.
- Hashing, dedup byte-comparison, and payload compression run **outside** the
  database lock; only short SQL phases (candidate fetch, inserts, ref-count
  bumps) take it, with rechecks that make concurrent identical content
  converge on a single stored object — exactly as a fully serial scan would.
- Every run writes meta keys `store_secrets`, `no_source_paths`, and
  `max_display_bytes` reflecting the effective settings.

### `search` — metadata search and original-content search


```text
datavault-search 
Search recognised records or stream original source content

USAGE:
    datavault search [OPTIONS]

OPTIONS:
    -C, --context <CONTEXT>
            Context lines before and after [default: 0]

        --classification <CLASSIFICATION>
            

        --duplicate
            Only records in a normalized duplicate group

    -h, --help
            Print help information

    -i, --ignore-case
            

    -j, --threads <THREADS>
            Content-search worker threads; 0 = all cores [default: 0]

        --json
            

        --limit <LIMIT>
            [default: 50]

        --literal
            Treat pattern as a literal string

    -n, --line-numbers
            

        --offset <OFFSET>
            [default: 0]

        --path <PATH>
            

        --pattern <PATTERN>
            Search original source content (ripgrep-inspired)

        --regex
            Treat pattern as a regular expression (default)

        --sort <SORT>
            [default: id] [possible values: id, path, confidence]

        --status <STATUS>
            ok/valid, error, partial, unknown, or a structural tag

        --type <CATEGORY>
            email, url, domain, ipv4, password, token, ...

        --vault <PATH>
            Vault directory (DATAVAULT_HOME, or <home>/.datavault)

    -w, --whole-word
            
```

#### Settings

`search` has two modes. With `--pattern` it streams **original source files**
(ripgrep-style). Without `--pattern` it queries the **metadata index** of
recognised records. Filters behave identically in `export`.

| Setting | Default | Description |
|---|---|---|
| `--pattern <PATTERN>` | *(none)* | Content-search mode: search original file contents for PATTERN (a regular expression by default). Without it, metadata mode runs. |
| `--type <CATEGORY>` | *(all)* | Metadata mode: only records containing at least one field of this category (case-insensitive; any name from the *Field categories* table; there is no `--category` alias). Unknown names exit 2. |
| `--path <SUBSTRING>` | *(all)* | Metadata: keep records whose **stored** path contains the substring (SQL `LIKE %…%`, ASCII case-insensitive). Content mode: same substring pre-filter on stored paths (case-sensitive). With keyed `hmac:` paths neither can match plaintext — use `--keep-source-paths` vaults for path-oriented search. |
| `--classification <SUBSTRING>` | *(all)* | Metadata only: keep records whose classification contains the substring; the input is upper-cased first (classifications are stored upper-case, e.g. `USERNAME_EMAIL_URL`). |
| `--status <STATUS>` (alias `--status-filter`) | *(all)* | `ok` or `valid` → records with status 0; `error` → status ≠ 0; any other value → records whose classification **tags** contain it (upper-cased), e.g. `partial`, `unknown`, `invalid`, or a custom structural tag. |
| `--duplicate` | off | Metadata only: keep only records whose normalised fingerprint occurs in a duplicate group (count > 1). |
| `--limit <N>` | `50` | Maximum rows/hits returned. Metadata mode clamps to `[1, 1_000_000]`; content mode likewise caps total hits (and per-file matches). |
| `--offset <N>` | `0` | Metadata mode: rows to skip before returning results (pagination). Ignored by content search. |
| `--sort <MODE>` | `id` | Metadata mode ordering: `id` (insertion order), `path` (stored path, then id), `confidence` (descending, then id). |
| `--json` | off | Emit one JSON object per line instead of text (shapes below). |
| `--literal` | off | Content mode: treat the pattern as a literal string (regex-escaped). Ignored if `--regex` is also given. |
| `--regex` | off | Content mode: explicitly treat the pattern as a regular expression. Regex is already the default; this flag mainly overrides `--literal` when both are present. |
| `-i`, `--ignore-case` | off | Content mode: case-insensitive matching. |
| `-w`, `--whole-word` | off | Content mode: match whole words only (pattern wrapped in `\b(?:…)\b`). |
| `-C`, `--context <N>` | `0` | Content mode: lines of context printed before/after each match; clamped to at most 20. |
| `-n`, `--line-numbers` | off | Content mode: include the line number in match lines (`path:line:text [CLASS]` instead of `path:text [CLASS]`). Context lines always show line numbers. |
| `-j`, `--threads <N>` | `0` | Content mode: worker threads of the internal Rayon pool. `0` = Rayon default (all cores). Metadata mode is single-query and ignores this. |

#### Examples

```text
# Metadata search: category filter, paging, ordering
datavault --vault <VAULT> search --type email --limit 100 --offset 0 --sort confidence

# Metadata search: path/classification/status filters, duplicates only, JSON output
datavault --vault <VAULT> search --path <SUBSTRING> --classification PASSWORD --status error --duplicate --json

# Content search (requires --pattern): literal, case-insensitive, whole-word, context, line numbers
datavault --vault <VAULT> search --pattern "secret" --literal --ignore-case --whole-word --context 2 --line-numbers

# Content search: regular expression with dedicated worker threads
datavault --vault <VAULT> search --pattern "(api[_-]?key|token)\s*=" --regex --threads 8 --limit 50
```

#### Behaviour and output formats

- **Metadata text output**, per record: `#<id> <path> :<line> [<classification>] conf=<n>[ duplicate]`
  followed by one indented `    <category> = <value>` line per field. Values
  are the exact stored values (decrypted when retained); hash-only sensitive
  values print as `[REDACTED]`. A trailing `-- <N> record(s)` line is printed.
- **Metadata JSON output**, per record, one object per line:
  `{"record_id":…,"source":"…","line":…,"classification":"…","confidence":…,"fields":["url","email",…]}`
  — note `fields` contains category **names only**, not values.
- **Content text output**, per hit: context-before lines as
  `<path>-<line>-<text>`, the match as `<path>:<text> [<classification>]`
  (or `<path>:<line>:<text> [<classification>]` with `-n`), context-after
  lines as `<path>+<line>-<text>`. Hits are sorted by path, then line number,
  and truncated to `--limit`. A trailing `-- <N> match(es)` line is printed.
- **Content JSON output**, per hit:
  `{"path":"…","line":…,"classification":"…","text":"…","context_before":<count>,"context_after":<count>}`.
- Content search opens the **original files** via their stored paths. In
  vaults scanned without `--keep-source-paths`, stored paths are keyed
  `hmac:` identifiers that cannot be opened, so content search silently
  yields no hits there (metadata search over the index still works fully).
  Unreadable/missing files are likewise skipped silently. An invalid regular
  expression exits 1.
- The classification shown for a content hit is recomputed on the displayed
  line (patterns are compiled once per search).

### `export` — on-demand CSV/XLSX export


```text
datavault-export 
Generate a CSV or XLSX export on demand (never a permanent copy)

USAGE:
    datavault export [OPTIONS]

OPTIONS:
        --classification <CLASSIFICATION>
            

        --columns <LIST>
            Selected columns (comma-separated)

        --format <FORMAT>
            [default: csv] [possible values: csv, xlsx]

    -h, --help
            Print help information

        --limit <LIMIT>
            [default: 100000]

        --max-rows-per-file <ROWS>
            Split the export into multiple part files after N data rows (0 = single file) [default:
            0]

        --max-rows-per-sheet <MAX_ROWS_PER_SHEET>
            Rows per XLSX worksheet [default: 100000]

    -o, --output <OUTPUT>
            

        --path <PATH>
            

        --prune
            Delete exports older than export_retention_days

        --redact
            Redact sensitive values in this export (default: exact stored values)

        --rtl
            Right-to-left worksheet view (Arabic / Hebrew)

        --status <STATUS>
            

        --type <CATEGORY>
            

        --vault <PATH>
            Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

#### Settings

| Setting | Default | Description |
|---|---|---|
| `--format <csv\|xlsx>` (alias `--sink`) | `csv` | Output format. |
| `-o`, `--output <PATH>` | `<vault>/exports/export-<unix_seconds>.<csv\|xlsx>` | Destination file. Parent directories are created. With no `--output`, the file lands in the vault's `exports/` directory named by the current Unix time. |
| `--type <CATEGORY>` | *(all)* | Category filter, identical to `search --type`. |
| `--status <STATUS>` (alias `--status-filter`) | *(all)* | Status filter, identical to `search --status`. |
| `--classification <SUBSTRING>` | *(all)* | Classification substring filter (upper-cased), identical to `search`. |
| `--path <SUBSTRING>` | *(all)* | Stored-path substring filter, identical to `search`. |
| `--columns <LIST>` | *(dynamic)* | Comma-separated output columns, in order. Recognised names: the base columns `record_id`, `source`, `line`, `classification`, `confidence`; the special columns `tags` (pipe-joined structural tags) and `fields` (combined `category=value` list joined with `; `); and any category name. **Consolidation:** legacy overflow names (`url_2`, `email_3`, …) are folded back to their category, and the list is deduplicated, so header names are always unique. Unknown names produce empty cells. When omitted, columns are computed from the result set (see *Behaviour*). |
| `--max-rows-per-sheet <N>` | `100000` | XLSX only: maximum data rows per worksheet (further sheets are named `Records_2`, `Records_3`, …). Clamped to the range 1–1,048,575 (Excel's worksheet limit); out-of-range values print a note. Ignored for CSV. |
| `--max-rows-per-file <ROWS>` | `0` (single file) | Split the export into multiple sibling files after N data rows: `<name>.part001.<ext>`, `<name>.part002.<ext>`, … (part-number width grows with the part count; every part carries its own header / sheet structure). Applies to CSV **and** XLSX — combine with `--max-rows-per-sheet` for XLSX (files roll every N rows, sheets every M rows). When the whole result fits in one file it is written to the exact `--output` path with no `.part` suffix, so small exports behave exactly as before. |
| `--limit <N>` | `100000` | Maximum records exported (clamped to `[1, 1_000_000]` by the query layer). Offset is always 0 and ordering is always by record id for exports. |
| `--redact` | off | Replace sensitive-category values (`password`, `token`, `api_key`, `access_token`, `password_hash`) with `[REDACTED]` in this export only. Default exports contain the exact stored values. |
| `--rtl` | off | XLSX only: right-to-left worksheet view (`sheetView rightToLeft=1`) for Arabic/Hebrew layouts. No effect on CSV. |
| `--prune` | off | After writing, delete files in `<vault>/exports/` older than meta `export_retention_days` days (unset/`0` prunes nothing). Counts are reported in the summary line. Deletion is best-effort: files that cannot be removed (open in Excel, permission denied) are skipped with a `[warn]` line and never fail the export. |

#### Examples

```text
# Plain CSV to the default location (<vault>/exports/export-<unix_seconds>.csv)
datavault --vault <VAULT> export

# Filtered CSV with explicit columns and a record cap
datavault --vault <VAULT> export --format csv --output <FILE> --type email --status ok --classification PASSWORD --path <SUBSTRING> --columns "record_id,source,line,classification,confidence,email,password" --limit 50000

# XLSX with worksheet rolling, right-to-left view, redaction and pruning of old exports
datavault --vault <VAULT> export --format xlsx --output <FILE> --max-rows-per-sheet 100000 --rtl --redact --prune

# Split a very large CSV into multiple part files (files=3 for 250k rows at 100k per file)
datavault --vault <VAULT> export --format csv --output <FILE> --limit 1000000 --max-rows-per-file 100000

# Split XLSX: files roll every N rows while sheets roll every M rows inside each file
datavault --vault <VAULT> export --format xlsx --output <FILE> --limit 1000000 --max-rows-per-file 500000 --max-rows-per-sheet 100000
```

#### Behaviour

- **Default (dynamic) columns:** the five base columns — with `source`
  omitted entirely when no row has a plaintext path (all paths keyed `hmac:`
  or empty) — followed by **exactly one column per category present** in the
  result, in canonical category order (`url, domain, ipv4, ipv6, email,
  username, phone, port, numerical_id, account_id, timestamp, token, api_key,
  access_token, password_hash, password, metadata, unknown`), then any other
  categories alphabetically. Header names are unique by construction.
- **Repeated values:** when a record contains several values of one category,
  they are joined into that category's single cell with ` | `; exact duplicate
  values collapse to one. Under `--redact`, sensitive values collapse to a
  single `[REDACTED]`.
- CSV files start with a UTF-8 BOM (spreadsheet autodetection) and use
  standard quoting. XLSX cells are inline strings. An empty result still
  produces a header-only CSV / single-sheet XLSX.
- On success prints
  `export: <format> -> <path> rows=<n> sheets=<n> bytes=<n> files=<n> pruned=<n> pruned_bytes=<n>`
  and records meta `last_export_at` (Unix seconds). Exports are generated on
  demand; the file in `exports/` is a disposable artefact (subject to
  `--prune`), never the only copy of anything.
- **Atomic, lock-aware writes:** the destination is written through a
  staging file beside it (`<name>.tmp-<pid>`) that is renamed into place, so
  a failed or interrupted export never leaves a truncated file at `--output`.
  When the destination is locked (for example open in Excel on Windows), the
  rename is retried briefly and then fails with an error that **names the
  path and the remedy** ("close it, or choose a different --output path");
  the completed export is kept at the staging path and the error says where.
  If the staging file itself cannot be written, it is cleaned up
  automatically.
- **XLSX text is XML-safe:** characters that XML 1.0 forbids (control
  bytes such as `0x01`–`0x08`, `0x0B`, `0x0C`, `0x0E`–`0x1F`, and the
  noncharacters `U+FFFE`/`U+FFFF`) are replaced with `U+FFFD` in XLSX cell
  text. Written verbatim they make Excel reject the sheet ("Illegal xml
  character") and repair the file by dropping its content; CSV exports keep
  the exact stored bytes.
- **Splitting into multiple files:** with `--max-rows-per-file N` the result
  rolls into sibling files `<name>.part001.<ext>`, `<name>.part002.<ext>`, …
  with identical columns in every part. A result that fits in a single file
  is always written to the exact `--output` path (no `.part` suffix), so
  existing scripts keep working when they stay under the threshold. Without
  the flag, exports of 256 MiB or more print a stderr hint suggesting
  `--max-rows-per-file`.



### `organize` — prepare a Frappe "Datavault" import database


```text
datavault-organize
Prepare recognized records as a Frappe "Datavault" import database

USAGE:
    datavault organize [OPTIONS] --output <PATH>

OPTIONS:
        --after-record-id <ID>     Start after this vault record id (chunk a vault larger than
                                   --record-limit; the summary prints where the next chunk starts)
                                   [default: 0]
        --classification <TEXT>    Only records whose classification contains TEXT
        --dry-run                  Report counts without creating the output file
        --extra-as-unknown         Also write non-credential categories (tokens, ports, timestamps,
                                   ...) into the unknown column
    -h, --help                     Print help information
        --max-expansions <N>       Maximum output rows per record (multi-value fields explode into
                                   one row per value) [default: 32]
    -o, --output <PATH>            Output SQLite file; written to a temp file and renamed (the vault
                                   is never modified)
        --path <TEXT>              Only records whose source path contains TEXT
        --quiet                    Suppress the summary
        --record-limit <N>         Maximum records to organize [default: 1000000]
        --status <TEXT>            Only records with this status (ok, error, or a tag)
        --type <TYPE>              Force one of the 56 Frappe combination types; values outside it
                                   are pruned (default: derive per record, empty when unknown)
        --vault <PATH>             Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

#### Settings

| Setting | Default | Description |
|---|---|---|
| `-o`, `--output <PATH>` | *(required)* | Destination SQLite file. Parent directories are created. The file is built in a hidden staging file beside it (`.\<name>.\<pid>.\<nanos>.tmp`) and renamed into place only once it is complete. |
| `--type <TYPE>` | *(derive per record)* | Force one of the 56 Frappe combination types (`TYPE_FIELDS` in the Frappe app's `datavault_config.py`), matched case-insensitively. Values whose field is not part of the forced type are pruned (Frappe's `clear_irrelevant` rule) and counted in the `pruned values:` line. An unknown name exits 2. |
| `--status <STATUS>` (alias `--status-filter`) | *(all)* | Status filter, identical to `search --status`. |
| `--classification <SUBSTRING>` | *(all)* | Classification substring filter (upper-cased), identical to `search --classification`. |
| `--path <SUBSTRING>` | *(all)* | Stored-path substring filter, identical to `search --path`. |
| `--record-limit <N>` | `1000000` | Maximum records read from the vault (clamped to `[1, 1_000_000]` by the query layer). It counts **records read**, skipped ones included, so `rows` is normally larger. When the limit is reached the summary says so and prints the `--after-record-id` the next chunk starts with. |
| `--after-record-id <ID>` | `0` | Start strictly after this vault record id. This is how a vault larger than `--record-limit` is organized in several artifacts: run again with the id the previous run printed. Ids are the vault's own, so chunks cannot overlap or skip; `0` starts at the first record and is what every pre-2.2 run did. |
| `--max-expansions <N>` | `32` | Maximum `frappe_import` rows a single record may produce. Rows beyond the cap are dropped and reported as `capped_rows` / `capped_records`. `0` exits 2. |
| `--extra-as-unknown` | off | Also place non-credential categories (`port`, `numerical_id`, `account_id`, `timestamp`, `token`, `api_key`, `access_token`, `password_hash`, `metadata`) into the `unknown` column. Without it those categories are dropped. Password *hashes* are never treated as passwords. |
| `--dry-run` | off | Plan and report counts without creating the output file. Nothing is written anywhere, and no directory content is created. |
| `--quiet` | off | Suppress the summary line and skip/reject lines (errors are still printed to stderr). |

#### Examples

```text
# Straightforward artifact for the Frappe importer
datavault --vault <VAULT> organize --output <FILE>

# Only password-classified records, at most 8 rows per record, quiet
datavault --vault <VAULT> organize --output <FILE> --classification PASSWORD --max-expansions 8 --quiet

# What would be written? (counts only; no file)
datavault --vault <VAULT> organize --output <FILE> --dry-run

# Force one type for a clean bulk import, and keep tokens in the unknown column
datavault --vault <VAULT> organize --output <FILE> --type EMAIL_PASSWORD --extra-as-unknown
```

#### Behaviour

- **Read-only on the vault.** Records come from the same metadata reader
  `search` and `export` use (`search::query_records`); the vault database is
  never modified and no schema/migration is involved. Organizing does not
  create a vault: with a missing vault the command exits 1.
- **Artifact schema.** `frappe_import(row_id INTEGER PRIMARY KEY,
  source_record_id, source_path, source_line, entry_id, naming_series, type,
  url_name, domain_name, email_address, username, phone, password,
  ipv4_or_ipv6, unknown)`, plus `import_skipped(skip_id, source_record_id,
  reason)` and `organize_summary(key, value)`. `entry_id` and `naming_series`
  are left empty so the app assigns them. `row_id` is dense (1..N) because the
  app reads and commits in that order and uses it as a resume point.
- **Provenance.** `source_path` is the stored value from the vault: an
  `hmac:<hex>` keyed identifier by default, a plaintext path only for a vault
  scanned with `--keep-source-paths`. `source_record_id` and `source_line` are
  the vault's own. Nothing in the artifact is re-derived here.
- **The artifact carries no secondary index and uses 16 KiB pages.** The app
  reads it with one `SELECT … WHERE row_id > ? ORDER BY row_id` pass, which is a
  rowid range scan; indexing the provenance columns measured 19.5% larger files
  and no faster scan. `PRAGMA integrity_check` passes, there is no `-wal`/`-shm`
  sidecar, and the file opens read-only.
- **Row contract.** A row is produced only when the record has a password
  **and** at least one login identifier (email address, username, or phone).
  Everything else becomes an `import_skipped` row with one of these reasons:

  | Reason | Meaning |
  |---|---|
  | `missing_password` | The record holds no recognized password at all. |
  | `missing_identifier` | No email address, username, or phone survives (a password alone is not importable). |

- **Values are imported verbatim.** Whatever text the vault returns is written
  to the artifact as-is. There is no filtering of the vault's `[REDACTED]`
  placeholder: a password (or email, username, …) that is literally
  `[REDACTED]` in the source is imported as that text, and a vault scanned with
  `--no-store-secrets` therefore imports its placeholders verbatim as well.
  Only the two contract rules above can turn a record into a skip.
- **Multi-value fields explode.** Two emails produce two rows, never one
  joined cell; no cell ever contains ` | `. Values are deduplicated per field
  the way Frappe compares them: domain, email, and IP ignore case; everything
  else, including passwords, must match exactly. `--max-expansions` caps the
  cartesian product per record, and the summary reports exactly what was
  capped.
- **Type derivation.** `type` is the combination whose field set exactly
  matches the record's populated fields; otherwise the column is empty so
  Frappe infers the type. `unknown` never contributes to the type. The 56
  names are verified against the Frappe app's `TYPE_FIELDS`.
- **Value normalization.** Non-password values are trimmed, passwords keep
  their whitespace exactly. Blank values are absent. NUL characters, values
  longer than 140 characters (characters, not bytes), and unparseable
  IPv4/IPv6 values cannot be stored by Frappe, so they are rejected and
  counted per reason (`rejected_value_too_long`, `rejected_value_unstorable`,
  `rejected_value_invalid_ip`) — never echoed. No value is rejected for its
  text.
- **Streaming reads.** The vault is read in `id`-ordered pages through the same
  reader `search`/`export` use, with a keyset cursor (`id > last`) rather than
  `OFFSET`, so the cost per page stays constant on a large vault. A reader
  thread fills the next page while the current one is planned and written, and
  only two pages exist at a time: peak memory is a few MiB plus the write
  buffer, independent of vault size (measured 158 MiB on a 400,000-record
  vault, against 806 MiB when the whole result set was materialized). The
  reader also skips the duplicate-fingerprint pass, which `organize` never
  reads.
- **Atomic replacement.** Rows stream into a hidden staging file beside the
  output in batches of 10,000, so peak memory stays flat however many rows a
  vault produces. The staging file is flushed, closed, and only then renamed
  over `--output`; a rename that fails transiently (another program briefly
  holding the file) is retried eight times, and a destination that stays
  locked keeps the finished artifact and names it in the error instead of
  destroying it. A run that fails at any point deletes its staging file and
  leaves an existing `--output` byte-identical; a successful run replaces the
  file wholesale and sweeps staging files left by earlier interrupted runs.
  The finished file is created owner-only (`0600`) on Unix because it holds
  plaintext passwords. `--dry-run` creates nothing. The staging database is
  built with `journal_mode=OFF`, `synchronous=OFF`, `temp_store=MEMORY`,
  `cache_size=64 MiB` and `locking_mode=EXCLUSIVE`: it is scratch space and is
  never observed half-written, so per-transaction journalling and fsync buy
  nothing. Durability is provided once, at the end — the completed file is
  fsynced, closed, renamed, and the parent directory is fsynced. A crash at any
  point during the build leaves a staging file that the next successful run
  sweeps, and an untouched `--output`.
- **Value rules match the app.** `tools/frappe_parity.py` executes the Frappe
  app's own `datavault_config.py` and writes
  `tests/fixtures/frappe_parity.tsv`: 399 (field, value) pairs plus every
  combination type, its visibility set, and type derivation. The unit test
  `frappe_value_rules_match_the_upstream_app` replays that fixture, so trimming
  (Python's `str.strip()` also treats U+001C–U+001F as whitespace), code-point
  counting for the 140-character limit, Unicode case folding for dedupe, NUL
  rejection, and IP syntax — including an RFC 4007 `%zone` suffix, which
  `std::net` does not parse — cannot drift from the importer. Regenerate the
  fixture when the app's rules change.
- **Values are never printed.** The summary reports counts and reasons only
  (`organize: records_read=… organized=… skipped=… rows=… planned_rows=…
  capped_rows=… capped_records=…`, then `skip reasons:`, `pruned values:`,
  `rejected values:`). The output path is not printed either, and every value
  in `organize_summary` is a count or a fixed token.
- **Exit codes.** `0` success; `1` the vault cannot be opened or the artifact
  cannot be written; `2` invalid option value (unknown `--type`,
  `--max-expansions 0`).

#### Getting the artifact into the app

The Frappe `Datavault` app (2.1.0+) reads this artifact directly through
`datavault.db_import`, one read-only connection and one commit per batch, with
every row validated by the app's own import provider:

```bash
# what the app sees: rows, format marker, the organizer's summary, skipped records
bench --site <site> execute datavault.db_import.artifact_summary \
  --kwargs "{'source_path': '/srv/datavault/import.sqlite'}"

bench --site <site> execute datavault.db_import.import_database \
  --kwargs "{'source_path': '/srv/datavault/import.sqlite', 'import_type': 'insert', 'batch_size': 5000, 'background': True}"
```

`organize_summary` carries `format = frappe_import/1`; the app refuses a marker it
does not know and reads `import_skipped` to report why records were left out. The
whole Windows-to-Debian sequence, including the preflight, is
[docs/RUNBOOK_WINDOWS_TO_DEBIAN.md](docs/RUNBOOK_WINDOWS_TO_DEBIAN.md).

Use `batch_size` 5000 (the app's cap) rather than its default 500, `background`
so a dropped session cannot interrupt a long load, and `start_after` to resume at
the last reported `row_id`. Reading the artifact costs about 2 µs per row, so its
share of an import is negligible; [docs/FRAPPE_COMPATIBILITY.md](docs/FRAPPE_COMPATIBILITY.md)
has the measurements.

The app still cannot *host* SQLite — its site database is MariaDB or PostgreSQL,
and SQLite is refused at installation — so sites older than 2.1.0 take data
through Data Import (CSV/XLS/XLSX). Two tools cover that fallback:

```text
python .\tools\organize_to_import.py --artifact .\import.sqlite --csv .\import.csv --xlsx .\import.xlsx
python .\tools\verify_frappe_compat.py --upstream ..\Datavault --artifact .\import.sqlite --csv .\import.csv --xlsx .\import.xlsx
```

`organize_to_import.py` writes the nine label headers the importer maps (`Type`,
`Url Name`, `Domain Name`, `Email Address`, `Username`, `Phone`, `Password`,
`Ipv4 OR Ipv6`, `Unknown`) with Frappe's CSV escaping and literal-string XLSX
cells, refuses to write a file that would have to change a value, and reports
the rows the target database will refuse as duplicates (`--db mariadb|postgres`).
`verify_frappe_compat.py` runs the app's own analyzer over every row and cell
(`--upstream`), or, without a checkout, the committed contract fixture plus an
artifact → CSV/XLSX → read-back projection. [docs/FRAPPE_COMPATIBILITY.md](docs/FRAPPE_COMPATIBILITY.md)
is the audit behind both.


### `extract` — structured, classified records out of raw text

```text
datavault-extract 
Extract structured, classified records from raw text into JSON Lines

USAGE:
    datavault extract [OPTIONS] --output <PATH> [PATH]...

ARGS:
    <PATH>...    Files or directories to read (one record per line)

OPTIONS:
    -h, --help                     Print help information
        --keep-unclassified        Write non-records into the main artifact too (complete stream)
                                   instead of separating them
        --max-line-bytes <N>       Maximum bytes read from one line; longer lines are truncated and
                                   flagged [default: 65536]
        --no-duplicate-scan        Skip duplicate analysis (faster; no duplicate notes)
        --no-rejects               Do not write a rejects file (non-records are then only counted)
    -o, --output <PATH>            Output JSON Lines file; written to a temp file and renamed when
                                   complete
        --quiet                    Suppress the summary
        --record-limit <N>         Stop after N records (0 = no limit); stopping early is reported
                                   [default: 0]
        --rejects-output <PATH>    Where lines that are not records are written, with their reason
                                   [default: <output>.rejects.jsonl]
        --valid-only               Write only records that need no review (VALID /
                                   VALID_WITH_WARNINGS); the rest are counted
        --vault <PATH>             Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

#### Settings

| Setting | Default | Description |
|---|---|---|
| `-o`, `--output <PATH>` | *(required)* | Destination JSON Lines file. Parent directories are created. The file is built in a hidden staging file beside it (`.<name>.<pid>.tmp`) and renamed into place only once every record is written and the file has been read back and counted. |
| `<PATH>...` | *(required)* | Files and/or directories. A directory is walked recursively in sorted order, so the output is deterministic. A path that does not exist exits 1 *before* anything is written. |
| `--record-limit <N>` | `0` (no limit) | Stop after `N` written records. Reaching the limit prints `extract: stopped at the record limit of N records; the input was not exhausted`, so a truncated run can never be mistaken for a complete one. |
| `--valid-only` | off | Write only records that need no human review (`classification_status` `VALID` or `VALID_WITH_WARNINGS`). Everything else is dropped and counted in `filtered=`. |
| `--no-duplicate-scan` | off | Skip the duplicate analysis. The artifact then carries no `duplicate_*` notes. |
| `--max-line-bytes <N>` | `65536` | Bytes read from a single line. A longer line is cut at the boundary (never mid-UTF-8 sequence, because the cut is at a byte boundary and the tail is replaced lossily), marked `line_truncated`, and counted. Minimum 16. |
| `--rejects-output <PATH>` | `<output-stem>.rejects.jsonl` | Where lines that are not records are written (see *Disposition*). Staged and verified like the main artifact. |
| `--no-rejects` | off | Write no rejects file; non-records are then only counted in the summary. |
| `--keep-unclassified` | off | Write non-records into the main artifact as well (the complete stream), instead of separating them. Implies `--no-rejects`. |
| `--quiet` | off | Print no summary (the artifact is still written and verified). |

#### Examples

```text
# Classify a dump into JSON Lines
datavault extract ./dump.txt --output ./records.jsonl

# A directory tree, only the records that need no review
datavault extract ./corpus --output ./records.jsonl --valid-only

# Fast pass without duplicate analysis, at most 10,000 records
datavault extract ./corpus --output ./records.jsonl --no-duplicate-scan --record-limit 10000
```

#### The record schema (28 keys, in this order)

| Key | Type | Meaning |
|---|---|---|
| `record_id` | integer | 1-based, contiguous, in output order. |
| `record_type` | string | `URL_EMAIL_PASSWORD`, `EMAIL_PASSWORD`, `URL_PHONE_PASSWORD`, `PHONE_PASSWORD`, `URL_USERNAME_PASSWORD`, `USERNAME_PASSWORD`, or `UNCLASSIFIED`. |
| `source_format` | string | `delimiter_pipe`, `delimiter_semicolon`, `delimiter_comma`, `delimiter_tab`, `delimiter_space`, `delimiter_colon`, `labelled`, `single_field`, `unparsable`, or `empty`. A record only reaches the artifact with one of the first six; the last three describe lines that are counted and rejected (or written with `--keep-unclassified`). |
| `source_line` | integer | 1-based line number in `source_file`. |
| `url_original` | string \| null | The URL exactly as it appeared in the record. Never rewritten. |
| `url_normalized` | string \| null | Lower-cased scheme/host, host in A-labels, IPv6 hosts bracketed. No scheme invention, no default-port stripping, no trailing-slash insertion. |
| `hostname` | string \| null | Host as written, lower-cased, without a trailing dot. IP literals are canonical (`2001:db8::1`, no brackets). |
| `domain` | string \| null | Registrable domain (public suffix + one label) from the vendored Public Suffix List. **`null` when it cannot be determined** (`localhost`, `co.uk`, any IP) — never inferred. |
| `subdomain` | string \| null | Everything before the registrable domain; `null` when there is nothing. |
| `scheme` | string \| null | Lower-cased scheme; `null` when the record wrote none. |
| `port` | integer \| null | Port when one was written. Default ports are not added and not removed. |
| `path`, `query`, `fragment` | string \| null | Exactly as written, without their delimiter. |
| `identifier_type` | string | `EMAIL`, `PHONE`, `USERNAME`, `UNCLASSIFIED`. |
| `email`, `username`, `phone_original` | string \| null | Exactly one of the three is populated (none for `UNCLASSIFIED`). |
| `phone_normalized` | string \| null | `+<digits>` when the number carries a country code; otherwise `null` plus a `phone_without_country_code` note. |
| `password` | string \| null | Every byte after the separator (see *Passwords*). |
| `classification_status` | string | `VALID`, `VALID_WITH_WARNINGS`, `INVALID`, `NEEDS_REVIEW`, `UNCLASSIFIED`. |
| `validation_status` | string | Syntactic verdict without the ambiguity dimension: `VALID`, `VALID_WITH_WARNINGS`, `INVALID`, `UNCLASSIFIED`. |
| `review_required` | boolean | `true` unless `classification_status` is `VALID` or `VALID_WITH_WARNINGS` — so `INVALID` and `NEEDS_REVIEW` both need a human. |
| `validation_notes` | array of strings | Sorted, deduplicated vocabulary below. |
| `duplicate_of` | null | Reserved; duplicates are reported as notes, and nothing is ever merged or rewritten. |
| `source_file` | string | Path of the file the record came from, as given. |
| `raw_record` | string | The input line, byte-for-byte (apart from the line terminator and replacement of invalid UTF-8). |

`validation_notes` vocabulary: `missing_identifier`, `missing_password`,
`empty_password`, `invalid_email`, `invalid_phone`, `invalid_url`,
`invalid_host`, `invalid_port`, `unresolved_domain`, `ip_host`, `idn_host`,
`trailing_dot`, `userinfo_present`, `phone_without_country_code`,
`password_contains_delimiter`, `password_edge_whitespace`,
`identifier_whitespace_trimmed`, `multiple_identifiers`, `unparsable_structure`,
`empty_record`, `line_truncated`, `non_utf8_replaced`, `duplicate_label`,
`duplicate_exact`, `duplicate_same_account`, `identifier_seen_on_other_domain`,
`domain_seen_with_other_identifier`.

#### Behaviour

- **Identifiers need evidence.** A token is a username only when it could be
  one: three to 64 characters, no whitespace, not prose, not a log level, not a
  date, not an address, not a bare hostname, not a run of fewer than four
  digits. A bare word on both sides of the separator (`admin:admin`) is stored
  but disclosed as `weak_identifier_evidence`; a username-shaped word followed
  by a sentence is not stored at all (`prose_password`).
- **One identifier per record, or none.** The identifier is the field in the
  identifier position: an optional URL, then exactly one email / phone /
  username, then the password. When a strong identifier (email or phone) turns
  up *inside* what would be the password, the record is kept whole and marked
  `NEEDS_REVIEW` with `multiple_identifiers` — the engine never picks one
  account out of several.
- **Six primary structures.** `URL_EMAIL_PASSWORD`, `EMAIL_PASSWORD`,
  `URL_PHONE_PASSWORD`, `PHONE_PASSWORD`, `URL_USERNAME_PASSWORD`,
  `USERNAME_PASSWORD`, plus labelled forms (`URL=… | EMAIL=… | PASS=…`, also
  with `:`/`;`/`,`), which are parsed by meaning rather than position.
- **A URL is a URL only when its host can be named.** `example.com` is a URL
  (`.com` is a public suffix) but `john.doe` is a username, because `.doe` is
  not. Schemes, `www.`, `//`, IP literals and `localhost` need no such check.
  An unbracketed `host:port:field` split always prefers the shorter URL, so a
  port is never confused with a field separator.
- **Registration is never guessed.** `domain`/`subdomain` come from the
  vendored Public Suffix List (`data/public_suffix_list.dat`, generated by
  `tools/build_psl.py`; the header records the upstream commit, date and
  SHA-256, and `extract` prints `public_suffix: rules=… snapshot=…`). A host
  that *is* a suffix, an IP literal, and `localhost` have `domain: null` and
  an `unresolved_domain`/`ip_host` note.
- **Passwords are opaque and lossless.** The password is every byte after the
  separator, including spaces at either end, `:`, `;`, `|`, `=`, quotes and
  backslashes. Nothing is trimmed, lower-cased, decoded or interpreted. When a
  password had to absorb a delimiter (`EMAIL:pa:ss`), the delimiter is kept,
  the record is marked `NEEDS_REVIEW` with `password_contains_delimiter`, and
  `raw_record` disambiguates it. Leading/trailing whitespace in a password is
  preserved and reported as `password_edge_whitespace`. A password is never
  used as an identifier, and no password is ever tested against anything.
- **Noise is harmonised, never silently.** Real dumps wrap records in
  scaffolding: row numbers (`42. `, `[7] `, `Row 12: `, `123|`), timestamps
  (`2026-12-26 12:00:01 `, `…T12:00:01.123Z `), log levels (`INFO `, `WARN: `),
  bullets (`- `, `* `, `> `), wrappers (`"…"`, `'…'`, `<…>`, `(…)`, `[…]`) and
  trailing debris (` |`, `,,`, ` # comment`, ` [12]`). None of it is matched by
  one blessed pattern: the engine *enumerates* the plausible readings of the
  line — the line itself, plus every combination of a recognised leading and
  trailing decoration — parses each one, and keeps the best by structure first,
  then verdict, then fewest notes, then least context removed. Two guarantees
  come out of that design: a line that already parses cleanly is **never**
  rewritten (the search only runs when the raw reading is unusable or
  self-contradicting), and every removal that is accepted is named in
  `validation_notes` (`leading_line_number_removed`, `leading_timestamp_removed`,
  `leading_log_level_removed`, `leading_marker_removed`, `wrapper_removed`,
  `trailing_separator_removed`, `trailing_counter_removed`,
  `trailing_whitespace_removed`) while `raw_record` always keeps the original
  bytes. A *comment* after a password (`pw # old login`) is not removed: the
  password keeps its bytes and the record says `trailing_comment_suspected`.
- **Only records are records.** A line becomes a record only when it really is
  one of the six structures: exactly one primary identifier *and* a password.
  Everything else — prose, log lines, headers, comments, a lone URL, a bare
  email, an IP list — is counted by reason and written to the rejects artifact
  with its exact text and the reason it was not stored: `no_fields` (nothing
  credential-like), `no_password` (an identifier but no password), `no_identifier`
  (a password but no identifier), `url_only` (a URL and nothing else),
  `prose_password` (a username-shaped word followed by a sentence). Nothing is
  dropped: `--keep-unclassified` writes the complete stream into the main
  artifact instead, `--no-rejects` keeps the counts only, and `--rejects-output`
  relocates the file.
- **A bare `Word: word` line is a credential.** `User-Agent: Mozilla/5.0` is
  structurally identical to `admin:hunter2`, so the engine stores it (flagged
  when the evidence is thin) rather than pretending it can tell a header from a
  login. The rejects artifact is where the lines that are *definitely* not
  credentials go; `--valid-only` is how a reviewer gets a set that needs no
  attention at all.
- **Nothing is discarded.** Blank lines are counted (`blank=`), bytes that are
  not UTF-8 are replaced (JSON must be UTF-8) and counted (`non_utf8=`), overlong
  lines are cut and flagged, and a record limit stops the run with an explicit
  message. Text that survives harmonisation is preserved in `raw_record`; text
  that is not a record survives in the rejects artifact.
- **Duplicate analysis has five levels**, all reported as notes on the record
  that follows the first occurrence: `duplicate_exact` (same line, plus
  `duplicate_of` pointing at the earlier `record_id`), `duplicate_same_account`
  (same identifier, different password), `identifier_seen_on_other_domain`,
  `domain_seen_with_other_identifier`, and `related_identifier_for_review`
  (`j.doe`, `jdoe` and `jdoe@example.com` share one name shape, so a reviewer
  sees them together; that finding alone raises the record to `NEEDS_REVIEW`).
  Records are never merged, passwords are never used as identity, and a bounded
  index (`4,000,000` entries) turns on `dedupe_saturated` rather than growing
  without limit.
- **Fifteen stages, each independently testable.** Input acquisition, record
  boundary, noise harmonisation, format identification, URL identification,
  identifier classification, password boundary detection, hostname/domain
  separation, field validation, normalisation, duplicate analysis, classification
  and review, output generation, integrity verification, and the summary. The
  code is laid out the same way (`src/extract/{mod,sanitize,layout,url,tokens,psl,emit}.rs`),
  so a defect points at a stage.
- **Streaming.** Files are read line by line through a `BufReader`; each record
  is serialised straight into the staging file. Measured on this machine
  (release build): 2,000,000 records in 18 s at 6 MiB peak RSS without the
  duplicate pass, 22.6 s at 91 MiB with it, and 4,000,000 records in 34 s at
  6 MiB. Peak memory does not grow with the input.
- **Verified artifact.** After the last record the staging file is fsynced,
  renamed into place, then read back: the line count must match, the first line
  must carry all 28 keys in order, and `identifier_type` must be one of the four
  values. The summary ends with `verified=ok`; anything else is an error.
- **Secrets are never printed.** The summary is counts only (record types,
  statuses, notes, files, lines, blank lines, filtered, bytes, verification).
- **Read-only, and vault-free.** `extract` reads the files you name and nothing
  else; it never opens, creates or modifies a vault, and it never fetches or
  authenticates to any URL it finds.
- **Exit codes.** `0` success; `1` a missing input path or an artifact that
  cannot be written/verified; `2` invalid option value.

### `stats` — measured storage accounting


```text
datavault-stats 
Report measured storage accounting

USAGE:
    datavault stats [OPTIONS]

OPTIONS:
    -h, --help                 Print help information
        --json                 
        --persist              Store this measurement in storage_statistics
        --storage-breakdown    
        --vault <PATH>         Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

#### Settings

| Setting | Default | Description |
|---|---|---|
| `--storage-breakdown` | off | Add the extended breakdown section: per-index storage costs measured by separate scratch-copy experiments (explicitly *not additive*) and, when savings are negative, a list of diagnosed causes. |
| `--json` | off | Print a single-line JSON object instead of the text report (keys below). Also implies the breakdown computations. |
| `--persist` | off | Insert this measurement as a row into `storage_statistics` (`captured_at`, `mode` 0, input/db/archive/export bytes, unique files/records, dedup bytes saved, net savings) before printing. |

#### Examples

```text
# Summary accounting for the whole vault
datavault --vault <VAULT> stats

# Per-category / per-mode breakdown
datavault --vault <VAULT> stats --storage-breakdown

# Machine-readable output, persisted as a storage_statistics row
datavault --vault <VAULT> stats --json --persist
```

#### Behaviour

The text report always prints the core measured lines: original input size,
unique source content, file-level dedup savings, compressed payload size and
block count, database size (incl. WAL) split into measured index cost vs
metadata+tables, archive file bytes, on-demand export bytes, total managed
storage, and `Net savings = input - managed` with a percentage (plus a
`*** NEGATIVE SAVINGS ***` warning when managed storage exceeds the corpus).
It also prints the retention note (originals are never deleted; savings compare
managed storage to the corpus size, not to a post-migration disk total), the
effective disk footprint (managed + retained originals), and
files/unique-files, records/unique-records, and exact/normalized duplicate
group counts. Sizes are human-formatted (B / KiB / MiB). JSON keys:
`original_input_bytes`, `unique_content_bytes`, `dedup_saved_bytes`,
`compressed_source_bytes`, `database_bytes`, `index_bytes`, `metadata_bytes`,
`archive_bytes`, `export_bytes`, `total_managed_bytes`, `net_savings_bytes`,
`savings_percentage`, `external_originals_retained_bytes`,
`effective_footprint_bytes`, `files`, `unique_files`, `records`,
`unique_records`. Requires an existing vault; creates nothing.

### `report` — analytics and data-quality reporting


```text
datavault-report 
Analytics and data-quality report for indexed records

USAGE:
    datavault report [OPTIONS]

OPTIONS:
        --format <FORMAT>    Report format [default: text] [possible values: text, json, markdown,
                             csv]
    -h, --help               Print help information
        --output <PATH>      Write to PATH instead of stdout; - means stdout
        --persist            Store a canonical JSON snapshot in report_statistics
        --vault <PATH>       Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

#### Settings

| Setting | Default | Description |
|---|---|---|
| `--format <FORMAT>` | `text` | Output format: `text`, `json`, `markdown`, or `csv`. JSON is one object on stdout; Markdown and text are human-readable reports; CSV is a tidy, machine-readable metric stream. |
| `--output <PATH>` | stdout | Write the rendered report to `PATH`, creating missing parent directories. `-` explicitly means stdout. No report file is created implicitly. |
| `--persist` | off | Insert the canonical JSON representation into `report_statistics` (`id`, `captured_at`, `payload`) and print the snapshot id to stderr. This happens regardless of the selected display format. |
| `--vault <PATH>` | global default | Existing vault to analyse. Like other observation commands, `report` does not create a missing vault. |

#### Examples

```text
# Human-readable report on stdout
datavault --vault <VAULT> report

# Machine-readable JSON, including all detail sections
datavault --vault <VAULT> report --format json

# Markdown file for sharing or archival
datavault --vault <VAULT> report --format markdown --output report.md

# Tidy CSV for spreadsheets or SQL/import pipelines
datavault --vault <VAULT> report --format csv --output report.csv

# Persist a canonical JSON snapshot while displaying Markdown
datavault --vault <VAULT> report --format markdown --persist
```

#### Behaviour and output schema

All sections are computed from one SQLite read snapshot, so a concurrent scan
cannot make the summary and detail rows describe different moments. The report
reads indexed metadata and processing errors; it does not read or decrypt
record values. It requires an existing vault and uses the normal exit codes
(`0` success, `1` vault/SQLite/IO failure, `2` command-line usage failure).

- **`summary`**: source count, total records, status-valid and status-invalid
  records, distinct normalized and exact fingerprints, processing-error and
  distinct-error-path counts, sources with nonzero `source_files.status`, and
  the minimum/maximum source `indexed_at` timestamps. `unique_records` means
  distinct `norm_fp`; `unique_exact_records` means distinct `exact_fp`.
- **`quality`**: `malformed_records` counts status-invalid rows plus rows whose
  classification or tags explicitly contain `INVALID`. Unknown-format,
  partially-recognized, partial-record, ambiguous-boundary, and confidence
  below 500 counts are separate independent flags. `needs_review_records` is
  their union; it is a review queue, not an assertion that every such row is
  corrupt. Status-valid rows can still need review.
- **`classifications`**: mutually exclusive composite classification labels
  from `classification_dictionary`, with record/valid/invalid counts, distinct
  normalized fingerprints, and average confidence. Orphaned class ids are
  reported as `UNKNOWN_FORMAT` rather than dropped.
- **`categories`**: field-category counts expanded from `category_mask`.
  These counts overlap because one record can contain several categories.
  Bits outside the current recognizer are retained under `unmapped`.
- **`confidence_bands`**: mutually exclusive bands `0-499`, `500-799`,
  `800-949`, `950-1000`, and defensive `>1000`, with counts and percentages.
- **`duplicates`**: file, exact-record, and normalized-record duplicate group
  counts, rows belonging to those groups, and excess rows (`total - distinct`).
  These are computed on demand; no duplicate table is created.
- **`sources`**: every source, including zero-record and failed sources, with
  stored path/id, indexing timestamp and UTC day, source status, record and
  duplicate counts, distinct normalized records, and nullable average
  confidence. A zero-record source has `average_confidence: null` in JSON/CSV.
- **`time_series`**: per-UTC-day aggregates derived from
  `source_files.indexed_at` (not record creation time), including zero-record
  days and an `unknown` bucket if a timestamp cannot be formatted.
- **`tags`**: structural dictionary tags with overlapping record counts.
- **`errors`**: processing errors grouped by `error_kind`, with error/path
  counts and first/last timestamps.

CSV uses the header `section,key,metric,value`. Each row is one metric, for
example `classification,REPORT_URL_EMAIL,records,3` or
`source,/data/a.log,duplicate_records,2`. This long-form representation keeps
all report sections in one valid CSV file without losing their different
schemas. JSON and persisted payloads use the same field names as the sections
above; Markdown contains the corresponding tables.

### `verify` — integrity verification


```text
datavault-verify 
Verify database, archive blocks and source references

USAGE:
    datavault verify [OPTIONS]

OPTIONS:
    -h, --help            Print help information
        --integrity       Verify archive block checksums and content hashes
        --vault <PATH>    Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

#### Settings

| Setting | Default | Description |
|---|---|---|
| `--integrity` | off | Accepted for compatibility. **Currently has no effect**: the full check suite below always runs. |

#### Examples

```text
# Default: database consistency plus source-reference checks
datavault --vault <VAULT> verify

# Full: additionally verify archive block checksums and content hashes
datavault --vault <VAULT> verify --integrity
```

#### Behaviour

Runs, in order: SQLite `PRAGMA integrity_check`; foreign-key violation count;
per-content-object verification (payload hash recomputation for archived
objects, existence of referenced `.blk` files and reference paths); existence
of indexed source files; decryption check of every encrypted dictionary field;
and a packed-field reference check for every record. The printed report lists:
integrity_check result (`ok`/`FAILED` + messages), foreign key violations,
content objects verified/failed, missing archive files, missing reference
paths, missing source files, encrypted fields verified/failed, field
references checked/failed, and indexed record count. **Exit code 3** iff
integrity_check is not `ok`, or foreign-key violations > 0, or content objects
failed > 0, or missing archive files > 0, or encrypted fields failed > 0, or
field references failed > 0. (Missing reference/source files are reported but
do not by themselves fail verification.) Requires an existing vault.

### `resume` — continue interrupted/pending scan jobs


```text
datavault-resume 
Continue interrupted / pending scan jobs

USAGE:
    datavault resume [OPTIONS]

OPTIONS:
    -h, --help                 Print help information
    -j, --threads <THREADS>    [default: 0]
        --keep-source-paths    Keep full source paths for provenance
        --mode <MODE>          [default: reference] [possible values: reference, archive, hybrid]
    -q, --quiet                
        --vault <PATH>         Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

#### Settings

Only these scan settings can be overridden; everything else uses scan defaults
(`ScanConfig` defaults: batch hardware-adaptive (2000, or 1000 below 2 GiB RAM),
buffer 64 KiB, compression 6, queue 128, secrets retained, no rate limit,
display cap 256, line cap 1 MiB).

| Setting | Default | Description |
|---|---|---|
| `--mode <MODE>` | `reference` | Storage mode for newly processed files; same path-policy upgrade as `scan` (see *Storage modes*). |
| `-j`, `--threads <N>` | `0` | Parallel workers; `0` = all cores. |
| `--keep-source-paths` | off | Store plaintext source paths for newly processed files. |
| `-q`, `--quiet` | off | Accepted for symmetry; the final `resume: files=… records=… elapsed_ms=…` line is printed regardless. |

#### Examples

```text
# Continue all interrupted/pending scan jobs with default settings
datavault --vault <VAULT> resume

# Resume with explicit mode, worker count and provenance policy
datavault --vault <VAULT> resume --mode archive --threads 8 --keep-source-paths

# Silent resume (no progress line, no summary block)
datavault --vault <VAULT> resume --quiet
```

#### Behaviour

Collects the distinct roots of all unfinished jobs (`state != done` with a
non-empty root) and runs a normal scan over them: already-indexed files are
skipped by change detection, partially indexed files are reprocessed, so a
`resume` after `kill -9`, a crash, or a cancel converges to a complete index.
Creates the vault if missing. There is no zero-files exit-2 rule (unlike
`scan`); with nothing pending it simply completes with zeroes.

### `backup` — snapshot the vault to a directory


```text
datavault-backup 
Snapshot the vault to a directory

USAGE:
    datavault backup [OPTIONS] <DIR>

ARGS:
    <DIR>    

OPTIONS:
    -h, --help            Print help information
        --vault <PATH>    Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

#### Settings

| Setting | Default | Description |
|---|---|---|
| `DIR` (positional) | *(required)* | Destination directory (created if needed). |

#### Examples

```text
# Snapshot the vault (vault.db + vault.key + archive + sidecars) into DIR
datavault --vault <VAULT> backup <DIR>
```

#### Behaviour

Runs a WAL checkpoint, then copies `vault.db`, `vault.key` (if present), and
the entire `archive/` tree (all `.blk` payloads) into `DIR`, overwriting
same-named files. The disposable `exports/` directory and the live `-wal`/`-shm`
sidecars are **not** copied (their contents are folded into `vault.db` by the
checkpoint). Fails with exit 1 if the vault has no `vault.db`. Handled without
opening the vault as a database. For a scan running in another process, back
up a quiesced vault — the database copy itself is checkpoint-consistent, but
files indexed after the checkpoint are not included.

### `restore` — restore a vault snapshot


```text
datavault-restore 
Restore a vault snapshot

USAGE:
    datavault restore [OPTIONS] <DIR>

ARGS:
    <DIR>    

OPTIONS:
    -h, --help            Print help information
        --vault <PATH>    Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

#### Settings

| Setting | Default | Description |
|---|---|---|
| `DIR` (positional) | *(required)* | Source backup directory (as produced by `backup`). |

#### Examples

```text
# Restore a snapshot into the destination given by --vault
datavault --vault <DESTINATION_VAULT> restore <SNAPSHOT_DIR>
```

#### Behaviour

**Destructive.** Requires `DIR/vault.db` (exit 1 otherwise). Creates the vault
directory if needed, checkpoints/closes any existing vault state, replaces
`vault.db` and `vault.key` (if the backup has one; a backup without a key
leaves the current key in place — note encrypted fields then cannot be
decrypted), **deletes the existing `archive/` tree wholesale** and copies the
backup's tree, and removes stale `vault.db-wal`/`vault.db-shm` sidecars so the
restored database opens cleanly. `exports/` is left untouched. Handled without
opening the vault as a database; do not restore over a vault with a scan
currently running in another process.

### `optimize` — WAL checkpoint, ANALYZE, optional VACUUM/compaction


```text
datavault-optimize 
WAL checkpoint, ANALYZE and optional VACUUM

USAGE:
    datavault optimize [OPTIONS]

OPTIONS:
        --compact                Reclaim free pages after schema compaction
    -h, --help                   Print help information
        --remove-source-paths    Replace stored source paths with keyed identifiers
        --vacuum                 
        --vault <PATH>           Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

Bookkeeping retention (`job_retention`, `stats_retention`) is applied here: finished jobs
older than the newest `job_retention`, their errors, and statistics rows older than the
newest `stats_retention` are deleted, and the counts are printed when anything was removed.
A job that has not finished is never pruned.

#### Settings

| Setting | Default | Description |
|---|---|---|
| `--compact` | off | Same as `--vacuum`, named for its intent: reclaim free pages left by schema compaction. |
| `--remove-source-paths` | off | Replace stored source paths with keyed identifiers before the checkpoint. |
| `--vacuum` | off | After the standard steps, run `VACUUM` (rebuild the database file, reclaiming free pages) and prune orphan `.blk` files not referenced by any `archive_blocks` row; prints reclaimed archive bytes. |
| `--compact` | off | Same effect as `--vacuum` in the current implementation (the two flags are alternatives that trigger the identical VACUUM + orphan-archive reclaim path). |
| `--remove-source-paths` | off | Replace every plaintext `source_files.path` with its keyed identifier `hmac:<hex(HMAC-SHA256(vault_key, path))>` and print how many rows changed. **Irreversible** for the stored rows (the plaintext paths cannot be recovered from the vault; re-scanning with `--keep-source-paths` recreates them). |

#### Examples

```text
# Default: WAL checkpoint + ANALYZE + PRAGMA optimize
datavault --vault <VAULT> optimize

# Reclaim disk space: full VACUUM
datavault --vault <VAULT> optimize --vacuum

# Post-maintenance compaction plus de-identification of stored paths
datavault --vault <VAULT> optimize --compact --remove-source-paths
```

#### Behaviour

Always runs first: WAL checkpoint, then `ANALYZE; PRAGMA optimize;`. Then, in
order: optional path removal, then optional VACUUM + orphan reclaim when
`--vacuum` or `--compact` is set. Prints `optimize complete` (with reclaim
detail when applicable). Requires an existing vault.

### `config` — show or change vault configuration (`meta` table)


```text
datavault-config 
Show or change vault configuration

USAGE:
    datavault config [OPTIONS]

OPTIONS:
        --get <KEY>          
    -h, --help               Print help information
        --list               
        --set <KEY=VALUE>    
        --vault <PATH>       Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

#### Settings

| Setting | Default | Description |
|---|---|---|
| `--set <KEY=VALUE>` | *(none)* | Set one key. The value is everything after the first `=`. A `--set` argument without `=` exits 2. Takes precedence over `--get`/`--list` if several are given. Prints `<KEY> = <VALUE>`. |
| `--get <KEY>` | *(none)* | Print `<KEY> = <value>`, or `<KEY> is not set` when absent (exit 0 either way). |
| `--list` | off | List all keys sorted by key, one `<KEY> = <VALUE>` per line. This listing is also the default when neither `--set` nor `--get` is given (the flag is accepted but not required). |

See *Vault configuration keys* for the keys the program itself maintains
(`schema_version`, `store_secrets`, `no_source_paths`, `max_display_bytes`,
`export_retention_days`, `last_export_at`). Keys are unvalidated free-form
strings; setting them does not restart anything — values are read by later
command invocations. Requires an existing vault.

#### Examples

```text
# List every configuration key
datavault --vault <VAULT> config --list

# Read one key
datavault --vault <VAULT> config --get export_retention_days

# Write one key (value is everything after the first '=')
datavault --vault <VAULT> config --set export_retention_days=30
```

### `dedup` — duplicate-group report


```text
datavault-dedup 
Recompute file/record/normalized duplicate groups

USAGE:
    datavault dedup [OPTIONS]

OPTIONS:
    -h, --help            Print help information
        --vault <PATH>    Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

#### Settings

None. The command takes no arguments.

#### Examples

```text
# Compute file/record/normalized duplicate groups on demand
datavault --vault <VAULT> dedup
```

#### Behaviour

Computes duplicate groups on demand (nothing is materialised) and prints:

```text
duplicate groups (computed on demand): files=<g> exact=<g> normalized=<g> exact_records=<n> normalized_records=<n>
```

`files` = groups of source files sharing a content fingerprint; `exact` =
groups of records sharing an exact fingerprint; `normalized` = groups sharing
a normalised fingerprint (identical after recognition-normalisation);
`*_records` = total member records/files inside groups of size > 1. Requires
an existing vault.

### `compress` — migrate reference-mode sources into archival storage


```text
datavault-compress 
Migrate reference-mode sources into compressed archival storage

USAGE:
    datavault compress [OPTIONS]

OPTIONS:
        --compression-level <COMPRESSION_LEVEL>
            [default: 6]

    -h, --help
            Print help information

        --mode <MODE>
            [default: archive] [possible values: archive, hybrid]

        --vault <PATH>
            Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

#### Settings

| Setting | Default | Description |
|---|---|---|
| `--mode <MODE>` | `archive` | Target mode: `archive` or `hybrid` only (`reference` is rejected by clap's possible-values). |
| `--compression-level <N>` | `6` | DEFLATE level 1–9 (out-of-range values clamped) used for the newly written payload blocks. |

#### Examples

```text
# Migrate every remaining reference-mode source into the archive (level 6)
datavault --vault <VAULT> compress

# Hybrid target mode with maximum compression
datavault --vault <VAULT> compress --mode hybrid --compression-level 9
```

#### Behaviour

For every `source_files` row still in reference mode (code 0), in id order:
if the stored path exists on disk, its content is stored into the archive
(deduplicated against existing content), and both `source_files.mode` /
`content_id` and every `record_index.content_id` of that source are updated.
Sources whose files have moved or vanished are **skipped silently** (this
includes keyed `hmac:` paths, which are not openable). Whether new payloads
keep a reference path follows the vault meta `no_source_paths`. Ends with a
WAL checkpoint and prints `migrated <N> source(s) to <mode> mode`. Already
archived sources are untouched; re-running is a no-op. Requires an existing
vault.

### `index` — database index maintenance


```text
datavault-index 
Rebuild duplicate groups and SQLite query statistics

USAGE:
    datavault index [OPTIONS]

OPTIONS:
    -h, --help            Print help information
        --vault <PATH>    Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

#### Settings

None. The command takes no arguments.

#### Examples

```text
# Refresh SQLite query-planner statistics and checkpoint the WAL
datavault --vault <VAULT> index
```

#### Behaviour

Runs `ANALYZE; PRAGMA optimize;` (refresh SQLite query-planner statistics) and
a WAL checkpoint, then prints `index maintenance complete`. Despite the
one-line help description, there are no materialised duplicate-group tables to
rebuild in schema v4 — duplicate groups are always computed on demand (see
`dedup`). Requires an existing vault.

### `classify` — re-run recognition on already-indexed records


```text
datavault-classify 
Re-run recognition on already indexed records

USAGE:
    datavault classify [OPTIONS]

OPTIONS:
    -h, --help                Print help information
        --limit <LIMIT>       [default: 10000]
        --no-store-secrets    Do not retain sensitive values; keep keyed hashes only
        --store-secrets       Retain sensitive values exactly, encrypted at rest (default)
        --vault <PATH>        Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

#### Settings

| Setting | Default | Description |
|---|---|---|
| `--limit <N>` | `10000` | Maximum records (re)classified per invocation, taken from the **lowest record ids upward**. Because the window always starts at the same head of the table, raise `--limit` to reach later records; repeated runs with the same limit largely redo the same prefix (useful to backfill it after a retention-policy change). |
| `--store-secrets` | *(on by default)* | Retain sensitive values exactly, encrypted at rest, during reclassification. |
| `--no-store-secrets` | off | Recognise with hash-only sensitive storage. Same precedence formula as `scan`: retention is on unless `--no-store-secrets` is given without `--store-secrets`. Note this never *erases* values already stored encrypted — dictionary backfill only fills empty fields. |

#### Examples

```text
# Re-run recognition over already-indexed records (default batch 10000)
datavault --vault <VAULT> classify

# Larger batch
datavault --vault <VAULT> classify --limit 50000

# Keep only keyed hashes for sensitive values while reclassifying
datavault --vault <VAULT> classify --no-store-secrets
```

#### Behaviour

For each selected record, the original line is retrieved (from the reference
file, or from the archive payload at the record's byte offset/length according
to its source mode), re-analysed with the current recognizer (display values
truncated at meta `max_display_bytes`, default 256), and the packed record is
updated in place (classification, field references — backfilling encrypted
sensitive values into previously hash-only dictionary rows — confidence,
normalised fingerprint, status). Records whose source line cannot be retrieved
are skipped silently. Prints `reclassified <N> record(s)` where N counts
records actually updated. Requires an existing vault.

### `import` — scan an explicit list of files


```text
datavault-import 
Scan an explicit list of files into the vault

USAGE:
    datavault import [OPTIONS] [PATH]...

ARGS:
    <PATH>...    Explicit files to import

OPTIONS:
    -h, --help                 Print help information
        --keep-source-paths    Keep full source paths for provenance
        --mode <MODE>          [default: reference] [possible values: reference, archive, hybrid]
    -q, --quiet                
        --vault <PATH>         Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

#### Settings

| Setting | Default | Description |
|---|---|---|
| `PATH…` (positional) | *(required)* | Explicit files to import (each must exist, else exit 2 before starting; at least one required). Unlike `scan`, roots are intended as files; directory handling follows the same walker. |
| `--mode <MODE>` | `reference` | Storage mode, with the same path-policy upgrade as `scan`. |
| `--keep-source-paths` | off | Store plaintext paths (see `scan`). |
| `-q`, `--quiet` | off | Suppress the final `imported files=… records=…` line (progress reporting follows the scan rules). |

#### Examples

```text
# Import an explicit list of files (no directory walk)
datavault --vault <VAULT> import <FILE1> <FILE2> <FILE3>

# Archive mode, provenance kept, quiet
datavault --vault <VAULT> import <FILE> --mode archive --keep-source-paths --quiet
```

#### Behaviour

Runs the normal ingestion pipeline with `ScanConfig` defaults for everything
not listed above (workers = all cores, batch 500, queue 128, secrets retained,
no rate limit, no retries). Creates the vault if missing. Zero matched files
exits 2 (unless cancelled). Prints `imported files=<done> records=<n>` unless
quiet. Job rows are recorded with `kind = scan` (shared pipeline).

### `jobs` — list processing jobs with live metrics


```text
datavault-jobs 
List running and completed jobs with live metrics

USAGE:
    datavault jobs [OPTIONS]

OPTIONS:
    -h, --help             Print help information
        --vault <PATH>     Vault directory (DATAVAULT_HOME, or <home>/.datavault)
        --watch <WATCH>    Refresh job metrics every second for N seconds [default: 0]
```

#### Settings

| Setting | Default | Description |
|---|---|---|
| `--watch <SECONDS>` | `0` | Refresh mode: print the listing once per second, N times in total (each print is followed by a 1-second sleep). `0` = print once and exit. |

#### Examples

```text
# List jobs once
datavault --vault <VAULT> jobs

# Live-refresh job metrics every second for 30 seconds
datavault --vault <VAULT> jobs --watch 30
```

#### Behaviour

Lists up to the 50 most recent jobs, newest first, one per line:
`#<id> <kind> state=<state-name> files=<done>/<seen> records=<n> root=<root>`
(files_seen is checkpointed during a scan, so a running job's totals advance
live). The scan process updates `files_done`/`records_done` continuously;
streams from other processes are read-only. Requires an existing vault.

### `control` — pause, resume, or cancel a running job


```text
datavault-control 
Pause, resume, or cancel a running job

USAGE:
    datavault control [OPTIONS] --job <ID>

OPTIONS:
        --cancel          
    -h, --help            Print help information
        --job <ID>        Job ID from `datavault jobs`
        --pause           
        --resume          
        --vault <PATH>    Vault directory (DATAVAULT_HOME, or <home>/.datavault)
```

#### Settings

| Setting | Default | Description |
|---|---|---|
| `--job <ID>` | *(required)* | Job ID from `datavault jobs`. |
| `--pause` | off | Set the job state to `paused` (3). |
| `--resume` | off | Set the job state to `running` (0), waking paused workers. |
| `--cancel` | off | Set the job state to `cancel_requested` (4); the scan process finishes pending work cleanly and transitions the job to `cancelled`. |

Exactly one action is expected: with none of the three flags the command exits
2; if several are given, precedence is `--pause`, then `--resume`, then
`--cancel`. An unknown job id exits 2. On success prints `job <ID> -> <state>`.

#### Examples

```text
# Pause a running job (ID from `datavault jobs`)
datavault --vault <VAULT> control --job 3 --pause

# Resume a paused job
datavault --vault <VAULT> control --job 3 --resume

# Cancel a job
datavault --vault <VAULT> control --job 3 --cancel
```

#### Behaviour

This only flips the persistent state in `processing_jobs`; the running scan
polls it (throttled, ~400 ms) and reacts at file/batch boundaries: pause blocks
workers until resumed; cancel discards queued files and aborts in-flight files
at their next checkpoint (without recording per-file errors), then finalises
the job as `cancelled` and exits 0. `--resume` is only meaningful while a scan
process is alive and paused — if no process is running, use the `resume`
command (or a fresh `scan`) to continue the work.

### `help` — built-in help command


```text
datavault 2.0.0
Storage-first, deduplicating record index with on-demand CSV/XLSX exports.

USAGE:
    datavault [OPTIONS] <SUBCOMMAND>

OPTIONS:
    -h, --help            Print help information
    -V, --version         Print version information
        --vault <PATH>    Vault directory (DATAVAULT_HOME, or <home>/.datavault)

SUBCOMMANDS:
    backup      Snapshot the vault to a directory
    classify    Re-run recognition on already indexed records
    compress    Migrate reference-mode sources into compressed archival storage
    config      Show or change vault configuration
    control     Pause, resume, or cancel a running job
    dedup       Recompute file/record/normalized duplicate groups
    export      Generate a CSV or XLSX export on demand (never a permanent copy)
    extract     Extract structured, classified records from raw text into JSON Lines
    help        Print this message or the help of the given subcommand(s)
    import      Scan an explicit list of files into the vault
    index       Rebuild duplicate groups and SQLite query statistics
    jobs        List running and completed jobs with live metrics
    optimize    WAL checkpoint, ANALYZE and optional VACUUM
    organize    Prepare recognized records as a Frappe "Datavault" import database
    report      Analytics and data-quality report for indexed records
    restore     Restore a vault snapshot
    resume      Continue interrupted / pending scan jobs
    scan        Discover files, recognise records and build the compact index
    search      Search recognised records or stream original source content
    stats       Report measured storage accounting
    verify      Verify database, archive blocks and source references
```


#### Settings

| Setting | Default | Description |
|---|---|---|
| `[COMMAND]` (positional) | *(none)* | When given, prints the long help of that subcommand (equivalent to `datavault <COMMAND> --help`). With no argument, prints the top-level help (equivalent to `datavault --help`). Unknown command names exit 2. |

Additionally, every command accepts `-h`/`--help` (exit 0) and the top level
accepts `-V`/`--version` (prints `datavault 2.0.0`, exit 0).

#### Examples

```text
# Top-level help (same as `datavault --help`)
datavault help

# Long help for one command (same as `datavault scan --help`)
datavault help scan

# Version
datavault --version
```

---

## Appendix: where things live in a vault

```text
<vault>/
  vault.db              SQLite database (schema v5, WAL mode: vault.db-wal / vault.db-shm sidecars)
  vault.key             32 random bytes, mode 0600 (Unix): HMAC key for keyed paths/fingerprints
                        and keystream/MAC key for encrypted sensitive values. Losing it makes
                        encrypted values and keyed paths unrecoverable — back it up with the vault.
  archive/<2 hex>/<sha256 hex>.blk
                        Deduplicated payloads: concatenated DEFLATE blocks (64 KiB raw each)
                        for `archive`/`hybrid` content, named by content SHA-256.
  exports/              On-demand export artefacts (see `export --prune`); disposable.
```

Key tables in `vault.db`: `meta` (configuration keys, above),
`content_objects` (one row per unique byte sequence), `archive_blocks` (block
offsets/lengths/checksums into the `.blk` files), `source_files` (per-source
fingerprint, mode, line count, status), `classification_dictionary`,
`field_dictionary` (category + keyed value hash → display and/or encrypted
value), `record_index` (packed per-record metadata and field references),
`processing_jobs`, `processing_errors`, `storage_statistics` (snapshots from
`stats --persist`), and `report_statistics` (canonical JSON snapshots from
`report --persist`).

