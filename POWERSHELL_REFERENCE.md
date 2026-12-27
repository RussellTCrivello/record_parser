# datavault — Windows PowerShell Command Reference

Every `datavault` command, spelled out in **complete, long-form PowerShell**:
the full command first, then a description of every parameter it accepts.
This is the Windows companion to [README.md](README.md) (usage workflow and
command list) and [COMMAND_REFERENCE.md](COMMAND_REFERENCE.md) (verbatim
`--help` text, behaviour, output formats, and edge cases).

## Conventions

- **Executable:** examples use `.\datavault.exe` (the build output directory
  or the current directory). If it is on `PATH`, drop the `.\` prefix. From a
  source checkout the binary is `.\target\release\datavault.exe`.
- **Vault selection:** every command below passes `--vault "C:\Datavault\vault"`.
  You can instead set it once per session with
  `$env:DATAVAULT_HOME = "C:\Datavault\vault"`. Without either, the vault is
  created under `<home>\.datavault`.
- **Complete commands** list **every** parameter of the command in long form
  (`--threads`, never `-j`; `--ignore-case`, never `-i`) with example values.
  Boolean switches are opt-in: delete any you do not want — each table row
  states the default when the parameter is omitted. `--help` is never shown
  inside a complete command (it short-circuits every other parameter) but is
  listed in every table.
- **Line continuation:** a trailing backtick continues the command on the
  next line. The backtick must be the last character on its line.
- **Placeholders:** `<...>` marks values to replace with your own.
- **Exit codes:** listed at the end of this document; full detail and edge
  cases are in [COMMAND_REFERENCE.md](COMMAND_REFERENCE.md).

## Global options

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" --version
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `--vault <PATH>` | `<home>\.datavault` (or `$env:DATAVAULT_HOME`) | Global: vault directory, accepted by **every** command. Created on first use by `scan`/`import`/`resume`; read-only commands fail with `error: … vault does not exist` (exit 1) if it is missing. |
| `--help`, `-h` | — | Global: print help for the given command and exit 0. At top level prints the command list shown in `datavault help`. |
| `--version`, `-V` | — | Print `datavault 2.0.0` and exit 0. |

---

## `scan` — Discover files, recognise records and build the compact index

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" scan "C:\Corpus" `
    --input "C:\Corpus-Extra" `
    --mode "reference" `
    --extensions "txt,log,csv" `
    --include "*.txt,*.log" `
    --exclude "*.tmp,*.bak" `
    --hidden `
    --follow-links `
    --max-depth 64 `
    --threads 0 `
    --buffer-kb 64 `
    --compression-level 6 `
    --max-line-bytes 1048576 `
    --max-display-bytes 256 `
    --queue-capacity 128 `
    --max-memory-mb 0 `
    --retry-limit 0 `
    --shutdown-timeout-ms 5000 `
    --rate-limit 0 `
    --force `
    --include-binary `
    --keep-source-paths `
    --store-secrets `
    --custom-recognizers `
    --quiet
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `<PATH>...` (positional) | *(required — at least one root overall)* | Root directories (walked recursively) and/or individual files. Every root must exist or the scan aborts before starting (exit 2). Zero matched files also exits 2, unless the scan was cancelled by the user (exit 0). |
| `--input <PATH>` | *(none)* | Additional input root, an alternative or complement to the positional `PATH`; all roots combine into one job. |
| `--mode <MODE>` | `reference` | Storage mode: `reference`, `archive`, or `hybrid`. With the default no-plaintext-paths policy, `reference` is upgraded to `archive`. |
| `--extensions <LIST>` | *(all files)* | Comma-separated extensions to include, bare with no dot (`txt,log,csv`); case-insensitive. Files with other or no extensions are skipped when set. |
| `--include <LIST>` | *(all pass)* | Comma-separated globs (`*` any run, `?` one character) matched against the file name **or** full path; a file must match at least one. Patterns starting with `!` are ignored in this list. |
| `--exclude <LIST>` | *(none excluded)* | Comma-separated globs as above; a match on name or full path excludes the file. A leading `!` negates that single pattern. |
| `--hidden` | off | Include hidden files and directories (any path component starting with `.`). Default: hidden entries are skipped. |
| `--follow-links` | off | Follow symbolic links while walking. Default: links are not followed. |
| `--max-depth <N>` | `64` | Maximum directory depth below each root. |
| `--threads <N>` (alias `--workers`, short `-j`) | `0` | Number of files processed simultaneously. `0` = all CPU cores (fallback 4 if the core count is unavailable; explicit values clamped to at most 1024). |
| `--rate-limit <RECORDS_PER_SECOND>` | `0` | Aggregate processing-speed cap across all workers in records/second; `0` = unlimited. Pause and cancel stay responsive while throttled. |
| `--batch-size <N>` | *hardware-adaptive* (measured: `2000`, or `1000` below 2 GiB RAM) | Records per insert transaction. Omitting the flag lets the hardware profile pick the measured sweet spot; larger batches are faster but update progress/control checkpoints less often. |
| `--buffer-kb <N>` | `64` | Line-reader buffer size in KiB, per worker file handle. |
| `--compression-level <N>` | `6` | DEFLATE level 1–9 (out-of-range values clamped) for archive payload blocks in `archive`/`hybrid` modes. |
| `--store-secrets` | *(on by default)* | Retain sensitive values exactly, encrypted at rest. The default behaviour; the flag exists for explicitness. |
| `--no-store-secrets` | off | Alternative to `--store-secrets`: store only keyed hashes of sensitive values; outputs show `[REDACTED]`. Retention is on unless `--no-store-secrets` is given without `--store-secrets`. |
| `--force` | off | Re-index files even when their fingerprint matches a fully indexed row. Also backfills legacy hash-only sensitive rows with encrypted exact values. |
| `--custom-recognizers` | off | Register the demo extension recognizer (22-character values starting with `DE` + 20 digits → `account_id`, confidence 930). |
| `--max-line-bytes <N>` | `1048576` | Lines longer than N bytes are not fully recognised; they are indexed as oversized/invalid records. `0` disables the limit. |
| `--include-binary` | off | Also process files whose first 8 KiB contain a NUL byte. Default: such files are skipped and counted as a `binary file skipped` warning. |
| `--keep-source-paths` | off | Store full plaintext source paths. Default: paths are stored as `hmac:<hex>` keyed identifiers that cannot be reversed. Plaintext paths are required for content search and `--path` filters, and make the export `source` column appear. |
| `--max-display-bytes <N>` | `256` | Maximum bytes of a non-sensitive value stored in the field dictionary display column; longer values are truncated. Recorded in vault meta and reused by `classify`. |
| `--queue-capacity <N>` | `128` | Maximum discovered file jobs buffered between discovery and workers (backpressure). With `--max-memory-mb > 0` the effective capacity becomes `floor(memory_mb × 1 MiB / 65536)` (minimum 1). |
| `--retry-limit <N>` | `0` | After the main pass, retry failed files up to N additional rounds; each round requeues only the previous round's failures. |
| `--shutdown-timeout-ms <N>` | `5000` | Milliseconds the pipeline waits for workers to finish current files during shutdown/cancellation. |
| `--max-memory-mb <N>` | `0` | Approximate memory budget in MiB; `0` = unlimited. Its only effect is capping the effective queue capacity (see `--queue-capacity`). |
| `--quiet`, `-q` | off | Suppress the stderr progress line and the stdout summary block. Per-file errors are still recorded in the vault. |
| `--vault <PATH>` | see *Global options* | Vault directory for this command. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

---

## `search` — Search recognised records or stream original source content

`search` has two modes: **metadata** (no `--pattern`) queries the index;
**content** (`--pattern`) streams the original files. Both complete commands
are given; the parameter table covers all parameters of both.

### Complete command (metadata mode)

```powershell
.\datavault.exe --vault "C:\Datavault\vault" search `
    --type "email" `
    --classification "PASSWORD" `
    --path "C:\Corpus" `
    --status "ok" `
    --duplicate `
    --limit 50 `
    --offset 0 `
    --sort "id" `
    --json
```

### Complete command (content mode)

```powershell
.\datavault.exe --vault "C:\Datavault\vault" search `
    --pattern "password=" `
    --regex `
    --literal `
    --ignore-case `
    --whole-word `
    --context 1 `
    --line-numbers `
    --threads 0 `
    --path "C:\Corpus" `
    --limit 50 `
    --json
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `--pattern <PATTERN>` | *(none)* | Content mode: search original file contents for `PATTERN` (a regular expression by default). Without it, metadata mode runs. |
| `--type <CATEGORY>` | *(all)* | Metadata mode: only records containing at least one field of this category (case-insensitive; e.g. `email`, `url`, `domain`, `ipv4`, `password`, `token`). Unknown names exit 2. There is no `--category` alias. |
| `--path <SUBSTRING>` | *(all)* | Metadata: keep records whose **stored** path contains the substring (SQL `LIKE`, ASCII case-insensitive). Content mode: same pre-filter on stored paths (case-sensitive). With default `hmac:` keyed paths neither can match plaintext — use `--keep-source-paths` vaults for path-oriented search. |
| `--classification <SUBSTRING>` | *(all)* | Metadata only: keep records whose classification contains the substring; input is upper-cased first (classifications are stored upper-case, e.g. `USERNAME_EMAIL_URL`). |
| `--status <STATUS>` (alias `--status-filter`) | *(all)* | `ok` or `valid` → records with status 0; `error` → status ≠ 0; any other value → records whose classification tags contain it (upper-cased), e.g. `partial`, `unknown`, `invalid`. |
| `--duplicate` | off | Metadata only: keep only records whose normalised fingerprint occurs in a duplicate group (count > 1). |
| `--limit <N>` | `50` | Maximum rows/hits returned. Both modes clamp to `[1, 1_000_000]`. |
| `--offset <N>` | `0` | Metadata mode: rows to skip (pagination). Ignored by content search. |
| `--sort <MODE>` | `id` | Metadata mode ordering: `id` (insertion order), `path` (stored path, then id), `confidence` (descending, then id). |
| `--json` | off | Emit one JSON object per line instead of text. |
| `--literal` | off | Content mode: treat the pattern as a literal string (regex-escaped). Ignored if `--regex` is also given. |
| `--regex` | off | Content mode: explicitly treat the pattern as a regular expression (already the default; mainly overrides `--literal`). |
| `--ignore-case`, `-i` | off | Content mode: case-insensitive matching. |
| `--whole-word`, `-w` | off | Content mode: match whole words only. |
| `--context <N>` (short `-C`) | `0` | Content mode: context lines printed before/after each match, clamped to at most 20. |
| `--line-numbers`, `-n` | off | Content mode: include the line number in match lines. Context lines always show line numbers. |
| `--threads <N>` (short `-j`) | `0` | Content mode: worker threads of the internal Rayon pool; `0` = all cores. Metadata mode is a single query and ignores it. |
| `--vault <PATH>` | see *Global options* | Vault directory for this command. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

Content search opens original files via their **stored** paths: in vaults
scanned without `--keep-source-paths` it silently yields no hits (metadata
search still works fully). An invalid regular expression exits 1.

---

## `export` — Generate a CSV or XLSX export on demand (never a permanent copy)

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" export `
    --format "xlsx" `
    --output "C:\Exports\organized.xlsx" `
    --type "email" `
    --status "ok" `
    --classification "PASSWORD" `
    --path "C:\Corpus" `
    --columns "record_id,source,line,classification,confidence,email,password" `
    --max-rows-per-sheet 100000 `
    --max-rows-per-file 100000 `
    --limit 100000 `
    --redact `
    --rtl `
    --prune
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `--format <csv\|xlsx>` (alias `--sink`) | `csv` | Output format. |
| `--output <PATH>` (short `-o`) | `<vault>\exports\export-<unix_seconds>.<csv\|xlsx>` | Destination file; parent directories are created. Without it the file lands in the vault's `exports\` directory named by the current Unix time. |
| `--type <CATEGORY>` | *(all)* | Category filter, identical to `search --type`. |
| `--status <STATUS>` (alias `--status-filter`) | *(all)* | Status filter, identical to `search --status`. |
| `--classification <SUBSTRING>` | *(all)* | Classification substring filter (upper-cased), identical to `search`. |
| `--path <SUBSTRING>` | *(all)* | Stored-path substring filter, identical to `search`. |
| `--columns <LIST>` | *(dynamic)* | Comma-separated output columns in order. Recognised: base columns `record_id`, `source`, `line`, `classification`, `confidence`; special columns `tags` and `fields`; and any category name. Legacy overflow names (`url_2`, …) fold back to their category and the list is deduplicated. Unknown names produce empty cells. When omitted, columns are computed from the result set (one column per category present). |
| `--max-rows-per-sheet <N>` | `100000` | XLSX only: maximum data rows per worksheet (further sheets named `Records_2`, …); clamped to 1–1,048,575 (Excel's worksheet limit). Ignored for CSV. |
| `--max-rows-per-file <ROWS>` | `0` (single file) | Split the export into sibling part files (`<name>.part001.<ext>`, `<name>.part002.<ext>`, …) after N data rows; applies to CSV and XLSX. A result that fits in one file is written to the exact `--output` path with no `.part` suffix, so the default (0) keeps the single-file behaviour. Combine with `--max-rows-per-sheet` for XLSX. |
| `--limit <N>` | `100000` | Maximum records exported (clamped to `[1, 1_000_000]`). Ordering is always by record id, offset always 0. |
| `--redact` | off | Replace sensitive values (`password`, `token`, `api_key`, `access_token`, `password_hash`) with `[REDACTED]` **in this export only**. Default exports contain exact stored values. |
| `--rtl` | off | XLSX only: right-to-left worksheet view for Arabic/Hebrew layouts. No effect on CSV. |
| `--prune` | off | After writing, delete files in `<vault>\exports\` older than vault meta `export_retention_days` (unset/`0` prunes nothing). |
| `--vault <PATH>` | see *Global options* | Vault directory for this command. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

CSV files start with a UTF-8 BOM and use standard quoting; XLSX cells are
inline strings. The file is written through a staging file and renamed into
place: a destination locked by Excel fails with an error that names the
path and the fix (and keeps the completed staging file), instead of a bare
access-denied message. XLSX cell text is XML-safe: characters XML 1.0
forbids (control bytes such as `0x01`–`0x1F`) are replaced with `U+FFFD`
so Excel never has to repair the file; CSV keeps the exact stored bytes.
Success prints
`export: <format> -> <path> rows=<n> sheets=<n> bytes=<n> files=<n> pruned=<n> pruned_bytes=<n>`.

---

## `organize` — Prepare recognized records as a Frappe "Datavault" import database

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" organize `
    --output "C:\Exports\import.sqlite" `
    --type "EMAIL_PASSWORD" `
    --status "ok" `
    --classification "PASSWORD" `
    --path "C:\Corpus" `
    --record-limit 1000000 `
    --max-expansions 32 `
    --extra-as-unknown `
    --dry-run `
    --quiet
```

### Chunking a vault larger than one artifact

```powershell
$after = 0
$chunk = 0
while ($true) {
    $chunk++
    $out  = "C:\Users\P\Data\import-$chunk.sqlite"
    $text = (& .\datavault.exe --vault "C:\Datavault\vault" organize --output $out --after-record-id $after) -join "`n"
    "$text"
    if ($text -match 'the next chunk starts with --after-record-id (\d+)') {
        $after = [int64]$Matches[1]
    } else { break }   # the vault is exhausted
}
```

Each file is a complete artifact covering a distinct range of vault ids; together
the chunks cover the vault exactly once. A `--type` filter cannot do this — it
drops every record of another type.

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `--output <PATH>` (short `-o`) | *(required)* | Destination SQLite file for the Frappe import. Parent directories are created; the file is built in a hidden staging file beside it and renamed into place when complete, so a failed run leaves an existing file untouched. Never the vault database — the vault is only read. |
| `--type <TYPE>` | *(derive per record)* | Force one of the 56 Frappe combination types (matched case-insensitively, e.g. `EMAIL_PASSWORD`, `URL_DOMAIN_USERNAME_PASSWORD_IP`). Values whose field the forced type does not include are pruned and counted; an unknown name exits 2. |
| `--status <STATUS>` (alias `--status-filter`) | *(all)* | Status filter, identical to `search --status` (`ok`, `error`, or a classification tag). |
| `--classification <SUBSTRING>` | *(all)* | Classification substring filter (input upper-cased), identical to `search --classification`. |
| `--path <SUBSTRING>` | *(all)* | Stored-path substring filter, identical to `search --path`. Plaintext matching needs a `--keep-source-paths` vault. |
| `--record-limit <N>` | `1000000` | Maximum records read from the vault (clamped to `[1, 1_000_000]`). It counts records read, skipped ones included, so `rows` is normally larger. Reaching the limit is reported in the summary, together with the `--after-record-id` the next chunk starts with. |
| `--after-record-id <ID>` | `0` | Start strictly after this vault record id — how a vault larger than `--record-limit` is organized in several artifacts. The next id is printed by the run that hits the limit. `0` starts at the first record. |
| `--max-expansions <N>` | `32` | Maximum import rows one record may produce. Multi-value fields explode into one row per value; rows beyond the cap are dropped and reported. `0` exits 2. |
| `--extra-as-unknown` | off | Also place non-credential categories (ports, tokens, timestamps, hashes, ...) in the `unknown` column instead of dropping them. |
| `--dry-run` | off | Report the counts without creating the output file (nothing is written). |
| `--quiet` | off | Suppress the summary; errors still go to stderr. |
| `--vault <PATH>` | see *Global options* | Vault directory for this command. It must already exist (organize never creates a vault). |
| `--help`, `-h` | — | Print this command's help and exit 0. |

The artifact contains `frappe_import` (columns `row_id`, `source_record_id`,
`source_path`, `source_line`, `entry_id`, `naming_series`, `type`,
`url_name`, `domain_name`, `email_address`, `username`, `phone`, `password`,
`ipv4_or_ipv6`, `unknown`; no secondary index, 16 KiB pages),
`import_skipped` (`skip_id`, `source_record_id`, `reason`) and
`organize_summary` (`key`, `value`). A row is produced only when the record
has a password and at least one login identifier; no cell ever holds a joined
list. Records without a password or without an identifier are written to
`import_skipped` with the reason `missing_password` or `missing_identifier`.
Values are imported verbatim: a password that is literally `[REDACTED]` is
imported as that text, and a `--no-store-secrets` vault imports its
placeholders the same way. The vault is streamed in `id`-ordered pages (a reader thread fills the next
page while the current one is written), so memory stays flat in both the vault
size and the row count — 400,000 records peak at 158 MiB. Rows stream into a
staging file (batched) and the destination is replaced only after the artifact
is complete and fsynced. On Unix the
artifact is created owner-only (`0600`) because it holds plaintext passwords.
The step-by-step path from this command to rows on a Debian server is
[docs/RUNBOOK_WINDOWS_TO_DEBIAN.md](docs/RUNBOOK_WINDOWS_TO_DEBIAN.md).
The file is what the Frappe `Datavault` app (2.1.0+) imports directly:
`bench --site <site> execute datavault.db_import.import_database --kwargs
"{'source_path': '<path>', 'import_type': 'insert', 'batch_size': 5000}"`.
The command prints counts and reasons only — never a value. Exit codes: `0`
success, `1` vault cannot be opened or artifact cannot be written, `2` invalid
option value.

---

## `stats` — Report measured storage accounting

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" stats `
    --storage-breakdown `
    --json `
    --persist
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `--storage-breakdown` | off | Add the extended breakdown: per-index storage costs measured by separate scratch-copy experiments (not additive) and, when savings are negative, a list of diagnosed causes. |
| `--json` | off | Print a single-line JSON object instead of the text report; also implies the breakdown computations. |
| `--persist` | off | Insert this measurement into the `storage_statistics` table before printing. |
| `--vault <PATH>` | see *Global options* | Vault directory for this command; requires an existing vault and creates nothing. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

The text report always prints measured lines for input size, unique content,
dedup savings, compressed payload, database size (index cost vs metadata),
archive/export bytes, total managed storage, net savings with percentage,
effective disk footprint, and file/record duplicate-group counts.

---

## `report` — Analytics and data-quality reporting

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" report `
    --format "markdown" `
    --output "C:\Reports\datavault-report.md" `
    --persist
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `--format <FORMAT>` | `text` | `text`, `json`, `markdown`, or `csv`. CSV uses the tidy `section,key,metric,value` representation documented in `COMMAND_REFERENCE.md`. |
| `--output <PATH>` | stdout | Write the report to a file, creating parent directories; `-` means stdout. |
| `--persist` | off | Store the canonical JSON snapshot in `report_statistics`, independently of the display format. |
| `--vault <PATH>` | see *Global options* | Existing vault to analyse; creates nothing when missing. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

The report includes summary and quality counts, composite classifications,
overlapping field categories and structural tags, confidence bands, duplicate
analysis, every source, UTC source-indexing time series, and processing errors
by kind. All sections use one SQLite read snapshot. See `COMMAND_REFERENCE.md`
for exact field definitions and examples.

---

## `verify` — Verify database, archive blocks and source references

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" verify --integrity
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `--integrity` | off | Accepted for compatibility; currently has **no effect** — the full check suite always runs (SQLite `integrity_check`, foreign keys, per-object payload hashes and `.blk` existence, source-file existence, decryption of every encrypted field, packed-field references for every record). |
| `--vault <PATH>` | see *Global options* | Vault directory for this command; requires an existing vault. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

**Exit 3** when verification finds integrity problems (failed integrity
check, foreign-key violations, failed content objects, missing archive
files, failed encrypted fields, or failed field references); otherwise 0.

---

## `resume` — Continue interrupted / pending scan jobs

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" resume `
    --mode "reference" `
    --threads 0 `
    --keep-source-paths `
    --quiet
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `--mode <MODE>` | `reference` | Storage mode for newly processed files; same path-policy upgrade as `scan`. |
| `--threads <N>` (short `-j`) | `0` | Parallel workers; `0` = all cores. |
| `--keep-source-paths` | off | Store plaintext source paths for newly processed files. |
| `--quiet`, `-q` | off | Accepted for symmetry; the final `resume: files=… records=… elapsed_ms=…` line is printed regardless. |
| `--vault <PATH>` | see *Global options* | Vault directory for this command. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

All other scan settings use their defaults (batch hardware-adaptive, buffer
64 KiB, compression 6, queue 128, secrets retained, no rate limit). `resume`
collects the roots of all unfinished jobs and runs a normal scan over them;
with nothing pending it simply completes with zeroes (there is no
zero-files exit-2 rule). Every other parameter uses the `scan` default.

---

## `jobs` — List running and completed jobs with live metrics

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" jobs --watch 10
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `--watch <N>` | `0` | Refresh mode: print the listing once per second, N times in total; `0` prints once and exits. |
| `--vault <PATH>` | see *Global options* | Vault directory for this command; requires an existing vault. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

Lists up to the 50 most recent jobs, newest first, one per line:
`#<id> <kind> state=<state-name> files=<done>/<seen> records=<n> root=<root>`.

---

## `control` — Pause, resume, or cancel a running job

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" control --job 3 --pause
```

(`--resume` and `--cancel` are alternative actions to `--pause` — see the
table; pass exactly one action per invocation.)

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `--job <ID>` | *(required)* | Job ID from `datavault jobs`. Unknown id exits 2. |
| `--pause` | off | Set the job state to `paused` (3); workers block until resumed. |
| `--resume` | off | Set the job state to `running` (0), waking paused workers. |
| `--cancel` | off | Set the job to `cancel_requested` (4); the scan finishes pending work cleanly and finalises as `cancelled`, exiting 0. |
| `--vault <PATH>` | see *Global options* | Vault directory for this command. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

With none of the three action flags the command exits 2; if several are
given, precedence is `--pause`, then `--resume`, then `--cancel`. On success
it prints `job <ID> -> <state>`. The running scan polls the state
(throttled, ~400 ms) and reacts at file/batch boundaries. `--resume` only
meaningful while a scan process is alive and paused — otherwise use the
`resume` command.

---

## `backup` — Snapshot the vault to a directory

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" backup "C:\Backups\datavault-2026-12-19"
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `<DIR>` (positional) | *(required)* | Destination directory (created if needed). The snapshot receives `vault.db`, `vault.key` (if present), and the entire `archive\` tree; `exports\` and the live `-wal`/`-shm` sidecars are not copied (the WAL checkpoint folds them into `vault.db`). |
| `--vault <PATH>` | see *Global options* | Vault directory to back up; fails with exit 1 if it has no `vault.db`. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

Back up a quiesced vault: the database copy is checkpoint-consistent, but
files indexed after the checkpoint are not included.

---

## `restore` — Restore a vault snapshot

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" restore "C:\Backups\datavault-2026-12-19"
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `<DIR>` (positional) | *(required)* | Source backup directory as produced by `backup`; must contain `vault.db` (otherwise exit 1). |
| `--vault <PATH>` | see *Global options* | **Target** vault directory — **destructive**: replaces `vault.db` and `vault.key` (if the backup has one), deletes the existing `archive\` tree wholesale, copies the backup's tree, and removes stale `-wal`/`-shm` sidecars. `exports\` is left untouched. Do not restore over a vault with a scan running in another process. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

---

## `optimize` — WAL checkpoint, ANALYZE and optional VACUUM

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" optimize --vacuum --compact --remove-source-paths
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `--vacuum` | off | After the standard steps (WAL checkpoint, `ANALYZE`, `PRAGMA optimize`), run `VACUUM` to reclaim free pages and prune orphan `.blk` files referenced by no `archive_blocks` row; prints reclaimed archive bytes. |
| `--compact` | off | Same effect as `--vacuum` in the current implementation (the two flags are alternatives triggering the identical VACUUM + orphan-reclaim path). |
| `--remove-source-paths` | off | Replace every plaintext `source_files.path` with its keyed `hmac:<hex>` identifier and print how many rows changed. **Irreversible** for those rows (re-scanning with `--keep-source-paths` recreates them). |
| `--vault <PATH>` | see *Global options* | Vault directory for this command; requires an existing vault. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

Order of operations: WAL checkpoint and `ANALYZE` first, then optional path
removal, then optional VACUUM + orphan reclaim. Prints `optimize complete`.

---

## `config` — Show or change vault configuration

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" config --set "export_retention_days=30" --get "export_retention_days" --list
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `--set <KEY=VALUE>` | *(none)* | Set one key; the value is everything after the first `=`. A `--set` argument without `=` exits 2. Takes precedence over `--get`/`--list` if several are given. Prints `<KEY> = <VALUE>`. |
| `--get <KEY>` | *(none)* | Print `<KEY> = <value>`, or `<KEY> is not set` when absent (exit 0 either way). |
| `--list` | off | List all keys sorted, one `<KEY> = <VALUE>` per line. This listing is also the default when neither `--set` nor `--get` is given. |
| `--vault <PATH>` | see *Global options* | Vault directory for this command; requires an existing vault. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

Keys maintained by the program: `schema_version`, `store_secrets`,
`no_source_paths`, `max_display_bytes`, `export_retention_days`,
`last_export_at`. Keys are unvalidated free-form strings; values are read by
later command invocations (setting one does not restart anything).

---

## `dedup` — Recompute file/record/normalized duplicate groups

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" dedup
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `--vault <PATH>` | see *Global options* | Vault directory for this command; requires an existing vault. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

No other parameters. Computes duplicate groups on demand (nothing is
materialised) and prints
`duplicate groups (computed on demand): files=<g> exact=<g> normalized=<g> exact_records=<n> normalized_records=<n>`.

---

## `compress` — Migrate reference-mode sources into compressed archival storage

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" compress --mode "archive" --compression-level 6
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `--mode <MODE>` | `archive` | Target mode: `archive` or `hybrid` only (`reference` is rejected). |
| `--compression-level <N>` | `6` | DEFLATE level 1–9 (out-of-range values clamped) for the newly written payload blocks. |
| `--vault <PATH>` | see *Global options* | Vault directory for this command; requires an existing vault. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

For every source still in reference mode: if the stored path exists on disk
its content is archived (deduplicated against existing content) and the
source and its records are repointed; sources whose files moved, vanished,
or are keyed `hmac:` paths are skipped silently. Ends with a WAL checkpoint
and prints `migrated <N> source(s) to <mode> mode`. Re-running is a no-op.

---

## `index` — Rebuild duplicate groups and SQLite query statistics

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" index
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `--vault <PATH>` | see *Global options* | Vault directory for this command; requires an existing vault. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

No other parameters. Runs `ANALYZE; PRAGMA optimize;` (refreshes SQLite
query-planner statistics) plus a WAL checkpoint, then prints
`index maintenance complete`. Duplicate groups are always computed on
demand (see `dedup`) — there are no materialised group tables in schema v4.

---

## `classify` — Re-run recognition on already indexed records

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" classify --limit 10000 --store-secrets
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `--limit <N>` | `10000` | Maximum records reclassified per invocation, taken from the **lowest record ids upward**. The window always starts at the head of the table: raise `--limit` to reach later records; repeated runs with the same limit largely redo the same prefix. |
| `--store-secrets` | *(on by default)* | Retain sensitive values exactly, encrypted at rest, during reclassification. |
| `--no-store-secrets` | off | Alternative to `--store-secrets`: recognise with hash-only sensitive storage (never erases values already stored encrypted). |
| `--vault <PATH>` | see *Global options* | Vault directory for this command; requires an existing vault. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

For each selected record the original line is retrieved (reference file or
archive payload), re-analysed with the current recognizer, and the packed
record updated in place. Records whose source line cannot be retrieved are
skipped silently. Prints `reclassified <N> record(s)`.

---

## `import` — Scan an explicit list of files into the vault

### Complete command

```powershell
.\datavault.exe --vault "C:\Datavault\vault" import "C:\Corpus\a.txt" "C:\Corpus\b.log" `
    --mode "reference" `
    --keep-source-paths `
    --quiet
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `PATH...` (positional) | *(required — at least one file)* | Explicit files to import; each must exist (else exit 2 before starting). Unlike `scan`, roots are intended as files; directory handling follows the same walker. |
| `--mode <MODE>` | `reference` | Storage mode, with the same path-policy upgrade as `scan`. |
| `--keep-source-paths` | off | Store plaintext source paths (see `scan`). |
| `--quiet`, `-q` | off | Suppress the final `imported files=… records=…` line (progress follows the scan rules). |
| `--vault <PATH>` | see *Global options* | Vault directory for this command; created if missing. |
| `--help`, `-h` | — | Print this command's help and exit 0. |

All other settings use `scan` defaults (workers = all cores, batch
hardware-adaptive, queue 128, secrets retained, no rate limit, no retries). Zero matched files
exits 2 unless cancelled. Job rows are recorded with `kind = scan`.

---

## `help` — Print this message or the help of the given subcommand(s)

### Complete command

```powershell
.\datavault.exe help scan
```

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `[COMMAND]` (positional) | *(none)* | Command name whose long help to print (equivalent to `datavault <COMMAND> --help`). With no argument, prints the top-level help (equivalent to `datavault --help`). Unknown command names exit 2. |
| `--vault <PATH>` | see *Global options* | Accepted globally; irrelevant to help output. |
| `--help`, `-h` | — | Print help and exit 0. |

---

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success — also `--help`, `--version`, and a user-cancelled scan (even if it processed nothing). |
| `1` | Runtime failure: vault/SQLite/IO errors, backup/restore errors, invalid content-search regex, vault-open failure. A message `error: …` is printed to stderr. |
| `2` | Usage/input errors: unknown flags or missing required arguments, unknown `--mode`/`--type` values, `scan`/`import` with no roots, nonexistent input path, malformed `config --set`, `control` without an action or with an unknown job id, and a scan/import that matched **zero files** (unless cancelled). |
| `3` | `verify` completed but found integrity problems. |

Per-file scan failures (unreadable file, processing error) do **not** change
the exit code: they are isolated, recorded in `processing_errors`, listed in
the scan summary, and the scan still exits 0 (provided at least one file was
seen).

---

## See also

- [README.md](README.md) — overview, end-to-end usage workflow, full command
  list, storage model, security model, performance.
- [COMMAND_REFERENCE.md](COMMAND_REFERENCE.md) — verbatim `--help` text for
  every command plus every setting, default, behaviour, output format, and
  edge case, documented from source.
