# Runbook: Windows workstation → Debian server

The job in one line: **build the artifact on Windows, carry the file to the
server, let the app import it there.** The workstation recognises and writes a
single SQLite file; the Debian box runs `bench` and does the database work. The
two machines share exactly one thing — the file — and nothing about it depends on
which OS wrote it.

```
Windows: corpus ──► datavault scan ──► vault ──► datavault organize ──► import.sqlite
                                                                              │
                                                                         scp / WinSCP
                                                                              │
Debian:  bench execute datavault.db_import.import_database ──► MariaDB/PostgreSQL
```

Every command below is complete and idempotent unless it says otherwise. Nothing
in this runbook fetches, authenticates to, or tests anything that was extracted.

---

## 0. Which side does what

| | Windows (workstation) | Debian (server) |
|---|---|---|
| Owns | the corpus, the vault, the recogniser | the Frappe site and its database |
| Runs | `cargo`, `datavault.exe`, the Python tools | `bench`, `frappe`, MariaDB/PostgreSQL |
| Needs | Rust toolchain, Python 3.10+ | bench, the `datavault` app **2.1.0 or newer** |
| Produces | `import.sqlite` | `Datavault Entry` rows |

The artifact is a *file*, not a database service: the server never opens it as a
database, only reads it (`mode=ro`, `PRAGMA query_only=ON`) through
`datavault/db_import.py`. So the Windows SQLite version does not have to match the
Debian one — the file format is the same on both.

---

## 1. Fix the checkout (Windows)

Your last `git pull` failed with

```
error: cannot lock ref 'refs/remotes/origin/main': is at bf7ceb5... but expected f63f2d8...
 ! f63f2d8..bf7ceb5  main -> origin/main  (unable to update local ref)
```

That is a stale remote-tracking ref, not a broken repository: the old value is
still in `.git/packed-refs` while a newer one exists loose. Nothing is lost, and
the branch you are on is untouched. Repair it by reading the remote's real value
and setting the local ref to it:

```powershell
cd C:\Users\P\Videos\record_parser

# 1. try the ordinary path first
git fetch --prune origin
git status -sb

# 2. if it still reports the branch as behind (or repeats the "cannot lock ref"
#    error), point the stale remote-tracking ref at what the remote really has.
#    The hash is put in a variable: in PowerShell a bare <...> is a redirection.
$hash = (git ls-remote origin refs/heads/main).Split()[0]
$hash
git update-ref refs/remotes/origin/main $hash

# 3. now a normal fast-forward works
git switch main
git pull --ff-only
git log --oneline -1
```

If `git status` shows a staged deletion of a file that exists on the remote
(`D POWERSHELL_REFERENCE.md`), restore it; the pull does this for you, but it is
cheaper to know:

```powershell
git restore --staged --worktree -- POWERSHELL_REFERENCE.md
```

If the pull stops because of your modified `Cargo.lock` (it is modified locally
from an earlier build), park it and restore it afterwards:

```powershell
git stash push -- Cargo.lock
git pull --ff-only
git stash pop
```

**Check before going on.** The tree must contain `docs/RUNBOOK_WINDOWS_TO_DEBIAN.md`
(this file) and must **not** contain `web\` or `vendor\oracle\`:

```powershell
Get-ChildItem .\docs
Test-Path .\web            # must print False
Test-Path .\vendor\oracle  # must print False
```

If either prints `True`, you are still on an older commit — repeat step 1.

---

## 2. Build and test (Windows)

```powershell
cd C:\Users\P\Videos\record_parser
cargo build --release
cargo test
python .\tools\verify_extract.py
```

* `cargo test` must end with `0 failed` in all four targets (unit, migration,
  regression, report).
* `verify_extract.py` ends with `RESULT: N checks, 0 FAILED`. It also fails if the
  checkout is behind `origin/main`, which is why step 1 comes first.

The battery is the long one (~2 minutes); every later failure in this runbook is
easier to place when it is green.

---

## 3. Scan the corpus into a vault (Windows)

The artifact is built from the **vault**, not from raw files, so the corpus is
indexed once and can be re-organised as often as you like. One thing to decide
first, because it changes where the bytes live:

| Choice | Command | Vault holds | `source_path` in the artifact |
|---|---|---|---|
| **A. leave the corpus where it is** | `--mode reference --keep-source-paths` | a path per file | the real path (`C:\…`) |
| **B. keep paths out (default policy)** | `--mode archive` | a **copy** of every file | an `hmac:…` identifier |

The default policy stores no plaintext paths, and a vault without a path cannot
re-open a reference — so `--mode reference` is silently upgraded to `archive`
unless you pass `--keep-source-paths`. Both are fine for this job; pick A if you
do not want the vault to duplicate the corpus, and pick B if the artifact must not
carry your directory layout:

```powershell
$DV    = ".\target\release\datavault.exe"
$VAULT = "C:\Users\P\Data\vault"

# A: corpus stays where it is, real paths are stored
& $DV --vault $VAULT scan "C:\Users\P\Data\corpus" --mode reference --keep-source-paths --extensions "txt,csv,log"

# B: keyed paths only, corpus is archived inside the vault (check free space)
& $DV --vault $VAULT scan "C:\Users\P\Data\corpus" --mode archive --extensions "txt,csv,log"

& $DV --vault $VAULT stats
& $DV --vault $VAULT verify --integrity
```

* `--extensions` is a filter on file names (bare, no dot); widen it if your corpus
  holds other text formats.
* The scan prints counts and per-file errors, never values. A second run over the
  same tree processes only what changed.
* `verify --integrity` is the cheap check that the index and any archive blocks
  agree before you spend time organising.

Sanity check that records actually arrived:

```powershell
& $DV --vault $VAULT search --limit 5
```

## 4. Write the artifact (Windows)

```powershell
& $DV --vault $VAULT organize --output "C:\Users\P\Data\import.sqlite"
```

The summary line looks like:

```
organize: records_read=120000 organized=118400 skipped=1600 rows=118400 planned_rows=118400 capped_rows=0 capped_records=0
```

* `records_read` → `organized` + `skipped`: nothing disappears silently.
* `skipped` are records that are not credentials (no password, or no login
  identifier). They are listed by reason in the artifact's `import_skipped` table
  and are **not** imported.
* `rows` is what the server will insert: multi-value records explode into one row
  per value, so `rows` can exceed `organized`.
* **`--record-limit` stops a pass after 1,000,000 records — and it counts
  *records read*, not rows.** One record can explode into several rows, so
  `rows` is normally larger than `organized` (on the first real corpus,
  1,000,000 records read produced 1,107,666 rows). A pass that stops at the limit
  prints

  ```
  record limit reached: only the first 1000000 record(s) were organized; the next chunk starts with --after-record-id 1234567
  ```

  and records `record_limit_reached=1` in the summary and in the artifact.
* **A vault larger than the limit is organized in chunks; the summary tells you
  where the next chunk starts.** `--after-record-id <ID>` begins strictly after
  that vault record id, so a pass continues exactly where the previous one
  stopped — no record is read twice, none is skipped:

  ```powershell
  $after = 0
  $chunk = 0
  while ($true) {
      $chunk++
      $out  = "C:\Users\P\Data\chunks\import-$chunk.sqlite"
      # -join, because the summary is several lines: an array would test each
      # line separately instead of the whole output.
      $text = (& $DV --vault $VAULT organize --output $out --after-record-id $after) -join "`n"
      $text
      if ($text -match 'the next chunk starts with --after-record-id (\d+)') {
          $after = [int64]$Matches[1]
          Write-Host "chunk $chunk written; next chunk starts after record $after"
      } else {
          Write-Host "done: the vault is exhausted, the last artifact is import-$chunk.sqlite"
          Write-Host "if that file reports rows=0 it covered nothing -- delete it"
          break
      }
      if ($chunk -ge 500) { Write-Error 'chunking is not converging'; break }
  }
  ```

  Every chunk is a complete, independently importable artifact covering a
  distinct range of vault ids, and the ranges together cover the vault exactly
  once (the regression suite asserts this over a real scan). Import them in
  any order (§9) — they cannot overlap, because the boundary is a record id and
  chunk *k+1* starts after the last id chunk *k* read. Chunk sizes are yours to
  choose: `--record-limit 5000000` gives fewer, larger files and fewer imports.

  **Do not try to cover a large vault with `--type` passes.** A type filter
  *drops* every record whose type does not match, so a sequence of `--type` runs
  does not add up to the vault — it silently loses whatever no pass selected.
  `--after-record-id` is the only filter-free way to walk the whole vault.

  What to expect: the interrupted scan session (§3) read 1,162,774 records from
  52.7 MiB of a 4,000 MiB corpus, i.e. roughly 22,000 records per MiB. If that
  density holds, the finished vault holds on the order of **80–90 million
  records** — about 90 chunks at the default limit, and (at the 185 bytes/row
  measured on the 200,074-row benchmark artifact) **15–20 GB of SQLite** to
  transfer and import. Measure after the scan (§3 prints the record count) and
  size your disk, transfer and import window from the real number, not from this
  estimate.
Useful knobs, if you need them:

```powershell
# one type only
& $DV --vault $VAULT organize --output "C:\Users\P\Data\import-only-email.sqlite" --type EMAIL_PASSWORD

# also carry non-credential categories in the `unknown` column
& $DV --vault $VAULT organize --output "C:\Users\P\Data\import-extra.sqlite" --extra-as-unknown

# raise the per-record row cap (default 32)
& $DV --vault $VAULT organize --output "C:\Users\P\Data\import-wide.sqlite" --max-expansions 128
```

The file is written to a staging name and renamed only when complete, so an
interrupted run never leaves you a half artifact. It is one file with no journal,
no WAL and no `-shm` sidecar — nothing else needs to travel with it.

`source_path` in the artifact is an `hmac:…` identifier by default (a scan stores
keyed identifiers unless it was run with `--keep-source-paths`), so the file does
not carry your directory layout to the server while still letting a failed row be
traced back on the workstation.

---

## 5. Verify the artifact before it leaves the machine (Windows)

```powershell
python .\tools\verify_frappe_compat.py --artifact "C:\Users\P\Data\import.sqlite"
```

Expect the last line to be `FRAPPE COMPATIBLE` with `0 failed`. This runs the
contract offline and the whole-database reader checks against **your** file: the
table and column order, the integer `row_id`, `PRAGMA integrity_check`, the paged
`row_id` query and its plan, dense row ids for resuming, the format marker in
`organize_summary`, the skip reasons in `import_skipped`, and read throughput.

If you also keep a checkout of the consuming app, run the version that executes
the app's own code, including its `artifact_summary()` preflight — this is the
same check the Desk page's **Check artifact** button performs:

```powershell
git clone https://github.com/josuecano22222-rgb/Datavault ..\Datavault
python .\tools\verify_frappe_compat.py --upstream ..\Datavault --artifact "C:\Users\P\Data\import.sqlite"
```

Expect a few hundred checks, `0 failed`.

---

## 6. Transfer the file (Windows → Debian)

```powershell
# record the checksum: it is the only proof that the bytes arrived intact
Get-FileHash "C:\Users\P\Data\import.sqlite" -Algorithm SHA256

# copy it (scp ships with Windows 10+; WinSCP or pscp work the same way)
scp "C:\Users\P\Data\import.sqlite" deploy@server.example:/srv/datavault/import.sqlite
```

On the server, compare the two hashes before doing anything else:

```bash
sha256sum /srv/datavault/import.sqlite
```

They must be identical. If they are not, the copy went through something that
translated line endings (an editor, a text-mode FTP client, a chat client) and the
file is unusable — copy it again, binary, and never open it in an editor.

---

## 7. Server preflight (Debian)

Run everything below from the bench directory, as the user that owns it (usually
`frappe`). Nothing here writes to the database.

```bash
cd /home/deploy/datavault-bench
ls -ld sites                       # the owner of this directory runs bench
```

**7a. The app must be 2.1.0 or newer.** `db_import` does not exist before that.

```bash
bench --site <site> list-apps
git -C apps/datavault log --oneline -1
grep -n "__version__" apps/datavault/datavault/__init__.py
```

If it is older, either update it (`git -C apps/datavault fetch && git -C apps/datavault checkout <branch> && bench --site <site> migrate`) or use the
spreadsheet fallback in §12.

**7b. The bench user must be able to read the file.**

```bash
sudo chown frappe:frappe /srv/datavault/import.sqlite   # the owner from step 7a
sudo chmod 600 /srv/datavault/import.sqlite
ls -l /srv/datavault/import.sqlite
```

**7c. Ask the app what it sees** — this is *Check artifact*, from the command
line. It reads no stored value.

```bash
bench --site <site> execute datavault.db_import.artifact_summary \
  --kwargs "{'source_path': '/srv/datavault/import.sqlite'}"
```

Read the answer:

| Field | Must be |
|---|---|
| `rows` | the `rows=` number from step 4 |
| `first_row_id` / `last_row_id` | `1` and `rows` — dense ids, so resuming never skips a row |
| `format` | `frappe_import/1` |
| `summary.rows_written` | the same `rows` |
| `summary.record_limit_reached` | `0` — a `1` means the artifact is a prefix: continue it with `--after-record-id <ID>`, see §4 |
| `skipped.total` + `skipped.reasons` | the `skipped=` count and its reasons |
| `columns` | 15 names, `row_id` first |

If `format` is empty while `rows` is right, the artifact was written by an older
`datavault.exe` — rebuild on Windows and regenerate; the app still imports it, but
you lose the format guard.

---

## 8. Dry run a sample (Debian)

`dry_run` validates every row exactly as a real run would, and commits nothing.
It is not free — it runs the provider per row — so sample it rather than running
the whole file twice:

```bash
bench --site <site> execute datavault.db_import.import_database \
  --kwargs "{'source_path': '/srv/datavault/import.sqlite', 'import_type': 'insert', 'batch_size': 5000, 'dry_run': True, 'limit': 5000}"
```

The returned dictionary ends with `state`, `processed`, `created`, `updated`,
`failed`, and `failures` (each failure carries its `row_id`, `source_line`, and
the reason — never a value). `failed: 0` on 5,000 rows means the value rules and
the type derivation agree with the site's DocType configuration.

If failures appear, read the reason:

| Reason | Meaning |
|---|---|
| `Password is not valid for this type` | the row's `type` and its values disagree — regenerate on Windows |
| `A field is not valid for this type` | same |
| `... is longer than 140 characters` | a value the app will not store; the organizer rejects those, so this means a hand-edited artifact |
| `You do not have permission ...` | you are not the user that may import (see §7a) |

---

## 9. Run the import (Debian)

**Preferred: background**, so a dropped SSH session cannot interrupt it.

```bash
bench --site <site> execute datavault.db_import.import_database \
  --kwargs "{'source_path': '/srv/datavault/import.sqlite', 'import_type': 'insert', 'batch_size': 5000, 'background': True}"
```

It returns immediately with `job_id`. Background work runs on Frappe's **long
queue**, so a worker for that queue has to be alive — on a standard bench install
that is supervisor's job:

```bash
supervisorctl status | grep long                       # a worker must be RUNNING
bench --site <site> worker --queue long                # or start one in the foreground
```

If none is running, either start it under supervisor (`supervisorctl status`
shows the programs your install defines) or skip the queue and run in the
foreground below.

**Alternative: foreground inside tmux**, if you have no worker:

```bash
tmux new -s import
bench --site <site> execute datavault.db_import.import_database \
  --kwargs "{'source_path': '/srv/datavault/import.sqlite', 'import_type': 'insert', 'batch_size': 5000}"
# detach with Ctrl-b then d; re-attach with: tmux attach -t import
```

`batch_size 5000` is the app's ceiling and the default is 500 — ten times fewer
commits is the single biggest speed change available on the server side. Reading
the artifact costs about 2 µs per row, so the time you wait is the site's own
per-entry work, not the file.

**One job per chunk.** §4 can hand you several artifacts (`import-1.sqlite`,
`import-2.sqlite`, …). Import them one job at a time and let each finish before
starting the next — the queue will happily accept them all at once, and `N`
concurrent imports of `batch_size 5000` is an easy way to overload the site's own
database. Order does not matter: each chunk covers a distinct range of vault ids
and none of them overlaps another, so `start_after` is not needed between chunks
(it is only for resuming *one* artifact at a row, see §10). Delete each chunk as
soon as its import is finished (§11).

---

## 10. Watch, steer, resume (Debian)

```bash
# progress (also the return value of the call in §9)
bench --site <site> execute datavault.db_import.get_database_import_status \
  --kwargs "{'job_id': '<job-id>'}"

# every recent import of this user
bench --site <site> execute datavault.db_import.list_database_import_jobs

# steering, mid-run
bench --site <site> execute datavault.db_import.pause_database_import  --kwargs "{'job_id': '<job-id>'}"
bench --site <site> execute datavault.db_import.resume_database_import --kwargs "{'job_id': '<job-id>'}"
bench --site <site> execute datavault.db_import.cancel_database_import --kwargs "{'job_id': '<job-id>'}"
bench --site <site> execute datavault.db_import.set_database_import_pacing \
  --kwargs "{'job_id': '<job-id>', 'rows_per_second': 200}"
```

States are `queued`, `running`, `paused`, `cancelled`, `failed`, `completed`, and
`completed_with_errors`. Three behaviours worth knowing, all from the app's own
`docs/DB_IMPORT_OPERATIONS.md`:

* `pause` and `cancel` take effect at the **next checkpoint**, so a pause lands at a
  batch boundary (about one `batch_size` of rows), not instantly.
* `row_limit` belongs to the **job**, not to a session: resuming passes what is left
  of it, so a `limit` survives a pause/resume cycle (this was fixed in 2.1.2).
* `is_stale` turns true when the worker has not reported for 180 s; it means the
  worker stopped, not that the import finished.

A run that finishes with `failed > 0` keeps the ids it could retry:

```bash
bench --site <site> execute datavault.db_import.retry_failed_database_import \
  --kwargs "{'job_id': '<job-id>'}"
```

**After an interruption** (a 2-hour background job timeout, a reboot, a cancelled
run), resume from where it stopped instead of starting over. `last_row_id` from
the status is the resume point, and `upsert` makes a re-run harmless:

```bash
bench --site <site> execute datavault.db_import.import_database \
  --kwargs "{'source_path': '/srv/datavault/import.sqlite', 'import_type': 'upsert', 'batch_size': 5000, 'start_after': <last_row_id>, 'background': True}"
```

`upsert` re-uses an existing entry instead of creating a duplicate, so this is also
the safe choice for *any* second run of the same artifact.

---

## 11. Confirm the result (Debian)

```bash
bench --site <site> execute frappe.db.count --args '["Datavault Entry"]'
bench --site <site> execute frappe.db.count --args '["Password Datavault"]'
bench --site <site> execute frappe.db.count --args '["Email Datavault"]'
```

The first number must equal the artifact's `rows` plus whatever the site already
had — with several chunks, the sum of their `rows` (`artifact_summary` reports one
per file). The value DocTypes grow with the distinct values, so they are usually
smaller. Then spot-check one entry in the Desk: it should show its password link
and one login identifier, with the type label the organizer derived.

When you are satisfied, delete the artifact **on both machines** — it holds
plaintext passwords:

```bash
shred -u /srv/datavault/import.sqlite
```

```powershell
Remove-Item "C:\Users\P\Data\import.sqlite"
```

---

## 12. Fallback: a site older than 2.1.0

No `db_import` module means the app takes bulk data through Data Import only. The
artifact still converts, on Windows:

```powershell
python .\tools\organize_to_import.py `
  --artifact "C:\Users\P\Data\import.sqlite" `
  --csv      "C:\Users\P\Data\import.csv" `
  --xlsx     "C:\Users\P\Data\import.xlsx" `
  --db mariadb

python .\tools\verify_frappe_compat.py `
  --upstream ..\Datavault `
  --artifact "C:\Users\P\Data\import.sqlite" `
  --csv      "C:\Users\P\Data\import.csv" `
  --xlsx     "C:\Users\P\Data\import.xlsx"
```

Then in the Desk: **Datavault Entry → Import** → choose `import.xlsx` → *Insert
New Records*. The converter refuses to write a file that would have to change a
value, and `--db mariadb|postgres` reports the rows the target database will
refuse as duplicates.

---

## 13. Troubleshooting, by the message you will see

| Message | Cause | Fix |
|---|---|---|
| `No module named datavault.db_import` | app older than 2.1.0 | update the app (§7a) or use §12 |
| `The SQLite artifact does not exist: /…` | path is the *server's* path | pass the Linux path, not `C:\…`; check §7b |
| `The artifact is locked by another process; try again once it is free` | a copy still in flight, or a file on a busy share | wait, then re-run the preflight |
| `The artifact is not a readable SQLite database` | the transfer altered the file | re-copy binary, compare SHA-256 (§6) |
| `The artifact is missing columns: …` | artifact from an older `datavault.exe` | rebuild on Windows, regenerate (§4) |
| `The artifact's row_id column must be an integer, not TEXT` | hand-edited artifact | regenerate; never edit the file |
| `This artifact is format X; this app reads frappe_import/1` | artifact written by a newer organizer | update the app, or regenerate with a matching binary |
| `You do not have permission to import Datavault Entry` | wrong user | run as Administrator/System Manager (§7a) |
| `Invalid Datavault import type` | typo in `import_type` | `insert`, `update`, or `upsert` |
| `Set at most 10000 rows per second` | pacing above the cap | use `0` for no ceiling |
| job stays `queued` | no long-queue worker | start one, or run in the foreground (§9) |
| job `failed` after ~2 hours | background job timeout | resume with `start_after` + `upsert` (§10) |
| `This import is still running` on resume | the pause has not reached a checkpoint yet | wait for `paused`, then resume |
| `This import has already finished` | the job ended (or was cancelled) | start a new job, or `retry_failed_database_import` |
| `This import reached its row limit` | the job's own `limit` is used up | start a new job with `start_after` = `last_row_id` |
| `completed_with_errors` | some rows were refused | read `failures`, then `retry_failed_database_import` |

---

## 14. What to keep, and what to delete

Keep on Windows: the corpus, the vault (it is the index — re-organising needs no
rescan), and the artifact if you want to re-run the import. Delete from the
server: the artifact, always, once the import is confirmed.

The app ships its own operator's guide — `docs/DB_IMPORT_OPERATIONS.md` in the
Datavault checkout — which covers the state machine, the API controls and the
Desk page. This runbook is the part upstream cannot know: how the file is made and
what it must contain. Read them together.

Nothing about the artifact depends on the OS that wrote it, and nothing in the
import path writes to the file — the server opens it read-only, so a half-finished
import can never corrupt your staging copy.
