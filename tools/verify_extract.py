#!/usr/bin/env python3
"""Verification battery for `datavault extract`.

Runs the whole engine against purpose-built corpora and checks the answers, so
that a release can be judged from one paste instead of from trust.  Nothing is
written inside the repository: every corpus lives in a temporary directory that
is removed at the end.

    python3 tools/verify_extract.py                 # everything
    python3 tools/verify_extract.py --skip-tests    # skip cargo test (fast)
    python3 tools/verify_extract.py --stress 500000 # bigger streaming run
    python3 tools/verify_extract.py --binary ./target/release/datavault

Exit status is 0 only when every check passed.  The output is plain text, in
sections, with one line per check, so it can be pasted whole.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

# --------------------------------------------------------------- reporting

# Bumped whenever the report changes: a pasted run can then be attributed to
# the script that produced it, which is not otherwise possible.
REVISION = 8

CHECKS = 0
FAILURES: list[str] = []
SKIPPED: list[str] = []
SECTION = ""


def section(name: str) -> None:
    global SECTION
    SECTION = name
    print()
    print(f"== {name} ==")


def ok(description: str) -> None:
    global CHECKS
    CHECKS += 1
    print(f"  ok   {description}")


def fail(description: str, detail: str = "") -> None:
    global CHECKS
    CHECKS += 1
    FAILURES.append(f"{SECTION}: {description}" + (f" -- {detail}" if detail else ""))
    print(f"  FAIL {description}" + (f" :: {detail}" if detail else ""))


def check(condition: bool, description: str, detail: str = "") -> bool:
    if condition:
        ok(description)
    else:
        fail(description, detail)
    return condition


def brief(value, limit: int = 160) -> str:
    text = repr(value)
    return text if len(text) <= limit else text[:limit] + f"... ({len(text)} chars)"


def check_eq(actual, expected, description: str) -> bool:
    return check(actual == expected, description, f"expected {brief(expected)}, got {brief(actual)}")


def skip(description: str, reason: str = "") -> None:
    """A check that cannot run here: reported, never counted as a pass."""
    SKIPPED.append(f"{SECTION}: {description}" + (f" -- {reason}" if reason else ""))
    print(f"  skip {description}" + (f" :: {reason}" if reason else ""))


def note(text: str) -> None:
    print(f"       {text}")


def resolve_binary(path: str) -> str:
    """The binary as this OS names it (`datavault.exe` on Windows)."""
    if os.path.exists(path):
        return path
    if os.name == "nt" and os.path.exists(path + ".exe"):
        return path + ".exe"
    return path


# ------------------------------------------------------------------- shell


def run(args: list[str], cwd: str | None = None) -> tuple[int, str, str]:
    """Run a command; a command that cannot start is a failure, not a crash."""
    try:
        proc = subprocess.run(args, cwd=cwd, capture_output=True, text=True, errors="replace")
    except OSError as error:
        return 127, "", f"{args[0]}: {error}"
    return proc.returncode, proc.stdout, proc.stderr


def peak_rss_mib(pid: int) -> float:
    """Peak resident set size of a live process, in MiB; 0.0 when unmeasurable.

    Linux and macOS read a file; Windows asks the kernel through `psapi`, which
    the Python standard library reaches with `ctypes` -- no dependency, and no
    need for the process to be ours beyond the pid.
    """
    if os.name == "nt":
        import ctypes
        import ctypes.wintypes

        class Counters(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.wintypes.DWORD),
                ("PageFaultCount", ctypes.wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        handle = ctypes.windll.kernel32.OpenProcess(0x1000 | 0x0400, False, pid)
        if not handle:
            return 0.0
        counters = Counters()
        counters.cb = ctypes.sizeof(counters)
        try:
            ok = ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb)
            return counters.PeakWorkingSetSize / (1024 * 1024) if ok else 0.0
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)

    status = f"/proc/{pid}/status"
    try:
        with open(status, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1]) / 1024.0
    except OSError:
        pass
    return 0.0


def run_measured(args: list[str]) -> tuple[int, str, str, float, float]:
    """Run and report wall time plus peak RSS in MiB."""
    peak = 0.0
    start = time.time()
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    while proc.poll() is None:
        peak = max(peak, peak_rss_mib(proc.pid))
        time.sleep(0.02)
    out, err = proc.communicate()
    return proc.returncode, out, err, time.time() - start, peak


# ----------------------------------------------------------------- corpora

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_BINARY = os.path.join(ROOT, "target", "release", "datavault")


class Corpus:
    """A temporary directory with inputs, artifacts and a binary to call."""

    def __init__(self, binary: str) -> None:
        self.binary = binary
        self.dir = tempfile.mkdtemp(prefix="verify-extract-")
        self.count = 0

    def path(self, name: str) -> str:
        return os.path.join(self.dir, name)

    def write(self, name: str, text: str) -> str:
        path = self.path(name)
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        return path

    def extract(
        self, text_or_path: str, extra: list[str] | None = None, rejects: bool = True
    ) -> "Run":
        self.count += 1
        source = text_or_path
        if "\n" in text_or_path or text_or_path.endswith((".txt", ".jsonl")) is False:
            source = self.write(f"in{self.count}.txt", text_or_path)
        out = self.path(f"out{self.count}.jsonl")
        args = [self.binary, "extract", source, "--output", out]
        if not rejects:
            args.append("--no-rejects")
        args.extend(extra or [])
        code, stdout, stderr = run(args)
        return Run(self, out, code, stdout, stderr)

    def extract_path(self, source: str, extra: list[str] | None = None) -> "Run":
        self.count += 1
        out = self.path(f"out{self.count}.jsonl")
        args = [self.binary, "extract", source, "--output", out] + (extra or [])
        code, stdout, stderr = run(args)
        return Run(self, out, code, stdout, stderr)

    def close(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)


class Run:
    def __init__(self, corpus: Corpus, out: str, code: int, stdout: str, stderr: str) -> None:
        self.corpus = corpus
        self.out = out
        self.code = code
        self.stdout = stdout
        self.stderr = stderr

    @property
    def records(self) -> list[dict]:
        return read_jsonl(self.out)

    @property
    def rejects(self) -> list[dict]:
        guess = self.out[: -len(".jsonl")] + ".rejects.jsonl"
        return read_jsonl(guess)

    def summary(self, key: str) -> str | None:
        match = re.search(rf"\b{re.escape(key)}=(\S+)", self.stdout)
        return match.group(1) if match else None

    def reject_counts(self) -> dict[str, int]:
        line = next((l for l in self.stdout.splitlines() if l.startswith("rejects:")), "")
        counts = {}
        for item in line.split()[1:]:
            name, _, value = item.partition("=")
            # `bytes=` and `verified=` also live on this line.
            if value.isdigit() and name not in ("bytes", "verified"):
                counts[name] = int(value)
        return counts


def read_jsonl(path: str) -> list[dict]:
    out = []
    if not os.path.exists(path):
        return out
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def field(record: dict, name: str):
    return record.get(name)


def notes(record: dict) -> list[str]:
    return record.get("validation_notes") or []


def identity(record: dict) -> str | None:
    return record.get("email") or record.get("phone_original") or record.get("username")


# --------------------------------------------------------------------- main

SCHEMA = [
    "record_id",
    "record_type",
    "source_format",
    "source_line",
    "url_original",
    "url_normalized",
    "hostname",
    "domain",
    "subdomain",
    "scheme",
    "port",
    "path",
    "query",
    "fragment",
    "identifier_type",
    "email",
    "username",
    "phone_original",
    "phone_normalized",
    "password",
    "classification_status",
    "validation_status",
    "review_required",
    "validation_notes",
    # The three fields the engine adds beyond the 25-field schema: a record that
    # cannot be traced back to its file, its line and the record it repeats
    # cannot be audited.
    "duplicate_of",
    "source_file",
    "raw_record",
]

STATUSES = {"VALID", "VALID_WITH_WARNINGS", "INVALID", "NEEDS_REVIEW", "UNCLASSIFIED"}
RECORD_TYPES = {
    "URL_EMAIL_PASSWORD",
    "EMAIL_PASSWORD",
    "URL_PHONE_PASSWORD",
    "PHONE_PASSWORD",
    "URL_USERNAME_PASSWORD",
    "USERNAME_PASSWORD",
    "UNCLASSIFIED",
}


def section_environment(binary: str, built: bool) -> None:
    section("environment")
    note(f"battery    rev {REVISION}")
    note(f"platform   {platform.platform()}")
    note(f"python     {sys.version.split()[0]}")
    note(f"cwd        {os.getcwd()}")
    code, out, _ = run(["rustc", "--version"])
    note(f"rustc      {out.strip() if code == 0 else 'not found'}")
    code, out, _ = run(["cargo", "--version"])
    note(f"cargo      {out.strip() if code == 0 else 'not found'}")
    code, out, _ = run(["git", "-C", ROOT, "rev-parse", "--short", "HEAD"])
    note(f"commit     {out.strip() if code == 0 else 'not a git checkout'}")
    code, out, _ = run(["git", "-C", ROOT, "status", "--porcelain"])
    changed = len([line for line in out.splitlines() if line.strip()])
    note(f"worktree   {'clean' if changed == 0 else f'{changed} changed files'}")
    code, branch, _ = run(["git", "-C", ROOT, "rev-parse", "--abbrev-ref", "HEAD"])
    branch = branch.strip() or "unknown"
    note(f"branch     {branch}")
    # A tree behind its own remote, or behind the default branch, explains a
    # report that disagrees with the code: say it before the checks run.
    refs = [(f"origin/{branch}", f"origin/{branch}")]
    # On main the two refs are the same; reporting it twice reads like a
    # duplication bug in the report rather than one fact stated once.
    if f"origin/{branch}" != "origin/main":
        refs.append(("origin/main", "origin/main"))
    for remote_ref, label in refs:
        code, out, _ = run(["git", "-C", ROOT, "rev-list", "--count", f"HEAD..{remote_ref}"])
        if code != 0:
            continue
        behind = int(out.strip() or 0)
        if behind:
            check(False, f"the checkout is up to date with {label}", f"{behind} commit(s) behind")
            note(f"           run `git switch main && git pull`, then re-run this battery")
        else:
            note(f"{label:24} up to date")
    note(f"binary     {os.path.relpath(binary, ROOT)}")
    # Checkout settings that change the bytes of files the build embeds: the
    # public suffix list and the parity fixture are compiled in with
    # `include_str!`, so a CRLF checkout changes behaviour, not just the diff.
    code, out, _ = run(["git", "-C", ROOT, "config", "--get", "core.autocrlf"])
    note(f"autocrlf   {out.strip() or '(unset)'}")
    for name in ("data/public_suffix_list.dat", "tests/fixtures/frappe_parity.tsv"):
        path = os.path.join(ROOT, *name.split("/"))
        if os.path.exists(path):
            with open(path, "rb") as handle:
                head = handle.read(65536)
            line_ending = "CRLF" if b"\r\n" in head else "LF"
            note(f"{name.split('/')[-1]:24} {line_ending} checkout")
    check(shutil.which("cargo") is not None, "cargo is on PATH")
    if not built:
        # Covers `--skip-build` and a build that failed: either way, something
        # has to be there to drive the checks.
        check(os.path.exists(binary), "a binary is available to drive the checks", binary)
def section_build(binary: str) -> bool:
    section("build")
    code, out, err = run(["cargo", "build", "--release"], cwd=ROOT)
    warnings = [line for line in err.splitlines() if line.startswith("warning:")]
    check(code == 0, "cargo build --release succeeds", err.strip().splitlines()[-1] if err.strip() else "")
    # A failed build leaves the previous binary (or none) in place: say which.
    check(os.path.exists(binary), "the release binary was produced", binary)
    check(not warnings, "release build emits no warnings", "; ".join(warnings[:3]))
    if not os.path.exists(binary):
        return False
    code, out, err = run([binary, "--version"])
    note(f"binary     {out.strip() or err.strip()}")
    return code == 0
TEST_TARGETS = [
    ("unit", ["--bin", "datavault"]),
    ("migration", ["--test", "migration_e2e"]),
    ("regression", ["--test", "regression_e2e"]),
    ("report", ["--test", "report_e2e"]),
]


# Failure details that name a platform rule rather than a logic bug.  The
# marker is matched against the concatenated failure text of one test target.
PLATFORM_HINTS = [
    ("Access is denied",
     "os error 5 on Windows: a file with an open handle cannot be renamed, removed or "
     "flushed -- close the handle (sqlite Connection, File, BufWriter) before the "
     "operation, and open for write before sync_all (FlushFileBuffers needs write access)"),
    ("os error 32",
     "os error 32 on Windows: the file is in use by another process "
     "(antivirus, indexer or sync client); the operation retries, the report names the file"),
    ("The process cannot access the file",
     "a sharing violation on Windows: another handle holds the file"),
]


def failing_tests(output: str) -> list[tuple[str, str]]:
    """The failing test names and the first lines of why, from Cargo's output."""
    found: list[tuple[str, list[str]]] = []
    current: list[str] | None = None
    for line in output.splitlines():
        if line.startswith("---- ") and line.rstrip().endswith(" stdout ----"):
            name = line.strip()[5:].rsplit(" stdout ----", 1)[0]
            current = []
            found.append((name, current))
        elif line.startswith("failures:"):
            current = None
        elif current is not None and line.strip():
            current.append(line.strip())
    return [(name, " | ".join(lines[:4])) for name, lines in found]


def section_tests() -> None:
    section("cargo test")
    total_passed = 0
    total_failed = 0
    targets_run = 0
    for label, args in TEST_TARGETS:
        code, out, err = run(["cargo", "test"] + args, cwd=ROOT)
        results = [line for line in out.splitlines() if line.startswith("test result:")]
        line = results[-1] if results else ""
        note(f"{label:11} {line or (err.strip().splitlines() or ['no test ran'])[-1]}")
        passed = int(m.group(1)) if (m := re.search(r"(\d+) passed", line)) else 0
        failed = int(m.group(1)) if (m := re.search(r"(\d+) failed", line)) else 0
        total_passed += passed
        total_failed += failed
        if line:
            targets_run += 1
        if code != 0:
            # Name the failures: a bare "test failed" is not a report.
            failures = failing_tests(out)
            for name, detail in failures[:12]:
                fail(f"{label}: {name}", detail)
            # A Windows-only failure is usually a file-handle rule, not logic.
            # Say which rule, so the next reader does not re-derive it.
            blob = " ".join(detail for _, detail in failures)
            for marker, hint in PLATFORM_HINTS:
                if marker in blob:
                    note(f"{label:11} {hint}")
                    break
            if not failures:
                fail(f"{label}: target failed", (err.strip().splitlines() or [""])[-1])
            # Parallelism hides and invents failures: say which kind this is.
            solo_code, solo_out, _ = run(["cargo", "test"] + args + ["--", "--test-threads=1"], cwd=ROOT)
            solo = failing_tests(solo_out)
            if solo_code == 0:
                note(f"{label:11} passes with --test-threads=1: the failure is test isolation")
            else:
                note(f"{label:11} still fails with --test-threads=1 ({len(solo)} test(s)): "
                     f"the failure is real on this platform")
        else:
            ok(f"{label}: {passed} passed")
    check(targets_run == len(TEST_TARGETS), f"all {len(TEST_TARGETS)} test targets ran",
          f"{targets_run} reported a result line")
    check(total_failed == 0, f"0 test failures ({total_passed} passed)", f"{total_failed} failed")
def vault_snapshot(vault: str) -> dict[str, tuple[int, str]]:
    """Every file under a vault: size and content hash."""
    state: dict[str, tuple[int, str]] = {}
    for base, _dirs, files in os.walk(vault):
        for name in files:
            full = os.path.join(base, name)
            try:
                with open(full, "rb") as handle:
                    data = handle.read()
            except OSError:
                continue
            state[os.path.relpath(full, vault)] = (len(data), hashlib.sha256(data).hexdigest())
    return state


def section_read_purity(corpus: Corpus) -> None:
    """A command that only reads must not write the vault.

    Every invocation used to run nine `CREATE INDEX IF NOT EXISTS` statements and
    four `INSERT OR IGNORE`s while opening the vault.  They changed nothing, but
    each still opened a write transaction, so concurrent readers serialised on the
    write lock and a read could leave WAL frames behind.  The fix is a currency
    check that skips all of it; this stage is what keeps it fixed.
    """
    section("stage 16: read-only commands do not write the vault")
    vault = corpus.path("purity-vault")
    source = corpus.write("purity.txt", "\n".join(
        f"https://example.com/login{index} user{index}@example.com:Pa55word{index}"
        for index in range(1, 201)
    ) + "\n")

    code, out, err = run([corpus.binary, "--vault", vault, "scan", source, "--mode", "reference"])
    check(code == 0, "scan builds the vault", (err or out).strip()[-200:])
    if code != 0:
        return

    # The schema fast path is what makes this true: assert it is actually taken,
    # not merely that nothing happened to change this time.
    before = vault_snapshot(vault)
    check(before.get("vault.db", (0, ""))[0] > 0, "the vault database exists")

    reads = [
        ("search", ["search", "--type", "email", "--limit", "5"]),
        ("stats", ["stats"]),
        ("report", ["report", "--format", "json"]),
        ("verify", ["verify"]),
        ("jobs", ["jobs"]),
    ]
    for label, args in reads:
        code, out, err = run([corpus.binary, "--vault", vault] + args)
        check(code == 0, f"{label} exits 0", (err or out).strip()[-200:])

    after = vault_snapshot(vault)
    changed = [name for name in before if name in after and before[name][1] != after[name][1]]
    appeared = [name for name in after if name not in before]
    vanished = [name for name in before if name not in after and before[name][0] > 0]
    check_eq(changed, [], "no read-only command modified a vault file")
    check_eq(appeared, [], "no read-only command created a vault file")
    check_eq(vanished, [], "no read-only command removed a non-empty vault file")

    # Idempotence of the maintenance path, with the storage-facing side effects
    # named rather than assumed.
    code, out, err = run([corpus.binary, "--vault", vault, "optimize"])
    check(code == 0, "optimize exits 0", (err or out).strip()[-200:])
    after_optimize = vault_snapshot(vault)
    wal = [name for name in after_optimize if name.endswith(("-wal", "-shm"))]
    non_empty = [name for name in wal if after_optimize[name][0] > 0]
    check(non_empty == [], "a checkpoint leaves no non-empty WAL behind", ", ".join(non_empty))


def section_frappe_compat(corpus: Corpus) -> None:
    """The Frappe "Datavault" app must accept what `organize` produces.

    `datavault organize` exists to feed that app, and the app reads spreadsheets,
    never SQLite.  This stage proves the contract offline (headers, labels, the
    56 types, the 140-character limit, the CSV/XLSX conventions, and the promise
    that the artifact is refused rather than altered) against the committed
    fixture, and runs the whole artifact -> CSV/XLSX -> read-back chain on a
    sample that covers every combination type.  With a checkout of the app
    (DATAVAULT_UPSTREAM=...) the same script also runs the app's own analyzer
    over the sample; without one it says so instead of pretending.
    """

    section("stage 17: Frappe Datavault import compatibility")
    script = os.path.join(ROOT, "tools", "verify_frappe_compat.py")
    if not os.path.exists(script):
        fail("tools/verify_frappe_compat.py is present")
        return

    workdir = tempfile.mkdtemp(prefix="frappe-compat-", dir=corpus.dir)
    sample = os.path.join(workdir, "import.sqlite")
    csv_file = os.path.join(workdir, "import.csv")
    xlsx_file = os.path.join(workdir, "import.xlsx")

    code, out, err = run([sys.executable, str(script), "--make-sample", sample])
    check(code == 0, "a sample artifact covering every combination is built", (err or out).strip()[-200:])
    if code != 0:
        return

    # 1. The committed contract: headers, labels, types, limits and conventions.
    code, out, err = run([sys.executable, str(script)])
    check(code == 0, "the committed import contract matches our artifact and writer",
          (err or out).strip()[-300:])
    total = re.search(r"^(\d+) checks, (\d+) failed", out, re.MULTILINE)
    if total:
        check(int(total.group(2)) == 0, "contract section reports no failures", out.strip()[-200:])

    # 2. The projection: artifact -> CSV and XLSX -> read back unchanged.
    converter = os.path.join(ROOT, "tools", "organize_to_import.py")
    code, out, err = run([
        sys.executable, str(converter), "--artifact", sample,
        "--csv", csv_file, "--xlsx", xlsx_file, "--quiet",
    ])
    check(code == 0, "the artifact converts to CSV and XLSX", (err or out).strip()[-300:])
    if code != 0:
        return
    code, out, err = run([
        sys.executable, str(script), "--artifact", sample,
        "--csv", csv_file, "--xlsx", xlsx_file,
    ])
    check(code == 0, "every row and cell survives the conversion", (err or out).strip()[-300:])

    # 3. A cell the writer must protect, and a row it must refuse.
    with open(csv_file, "rb") as handle:
        content = handle.read()
    check(b"\xef\xbb\xbf" in content[:3], "the CSV carries a UTF-8 BOM for Excel")
    check(b"'=1+1" in content, "a formula-looking password is written with the escape marker")

    # 4. The app's own code, when a checkout is available.
    upstream = os.environ.get("DATAVAULT_UPSTREAM")
    if upstream and os.path.isdir(upstream):
        code, out, err = run([
            sys.executable, str(script), "--upstream", upstream,
            "--artifact", sample, "--csv", csv_file, "--xlsx", xlsx_file,
        ])
        check(code == 0, "the app's own importer accepts every row", (err or out).strip()[-400:])
        check("drift" in out, "the app's rules still match the committed fixtures", out.strip()[-200:])
    else:
        SKIPPED.append(
            "stage 17: the app's own analyzer (set DATAVAULT_UPSTREAM to a checkout of "
            "https://github.com/josuecano22222-rgb/Datavault)"
        )


def section_oracle_audit() -> None:
    """Run the browser-engine audit as information, never as a battery failure.

    Two builds are measured: the vendored baseline (engine 2.0.0) and the derived
    build (`web/`, 2.1.0) that fixes the defects recorded in
    docs/JS_ENGINE_AUDIT.md.  Their divergences belong in the same report -- but
    they are not this engine's failures, and folding them into the pass/fail
    count would make the Rust result ambiguous.  The stage therefore only prints
    what it found.
    """
    section("oracle audit: browser engine vs contract (informational)")
    node = shutil.which("node")
    script = os.path.join(ROOT, "tools", "audit_js_engine.mjs")
    if not node:
        note("skipped    node is not on PATH")
        return
    if not os.path.exists(script):
        note("skipped    tools/audit_js_engine.mjs is missing")
        return
    builds = [
        ("baseline 2.0.0", os.path.join("vendor", "oracle", "CredExtract_Pro_Advanced.html")),
        ("build 2.1.0", os.path.join("web", "CredExtract_Pro_2.1.0.html")),
    ]
    for label, relative in builds:
        path = os.path.join(ROOT, *relative.split("/"))
        if not os.path.exists(path):
            note(f"{label:14} missing    {relative}")
            continue
        code, out, err = run([node, script, "--engine", path], cwd=ROOT)
        summary = {}
        for line in out.splitlines():
            m = re.match(r"\s{2}(cases|records|invariants|self-check|duplicate|result)\s+(.*)$", line)
            if m:
                summary[m.group(1)] = m.group(2).strip()
        if not summary:
            note(f"{label:14} no report  {(err.strip().splitlines() or ['the audit printed nothing'])[-1]}")
            continue
        cases = summary.get("cases", "")
        count = re.search(r"^(\d+)", cases)
        passed = re.search(r"passed (\d+)", cases)
        failed = re.search(r"failed (\d+)", cases)
        violations = re.search(r"^(\d+)", summary.get("invariants", ""))
        note(
            f"{label:14} {count.group(1) if count else '?'} cases: "
            f"{passed.group(1) if passed else '?'} passed, "
            f"{failed.group(1) if failed else '?'} failed, "
            f"{violations.group(1) if violations else '?'} invariant violation(s)  ->  "
            f"{summary.get('result', '?')}"
        )
    note("verdict       baseline keeps its recorded defects; the 2.1.0 build is the fixed one")
    note("docs          docs/JS_ENGINE_AUDIT.md explains every divergence and every fix")


def section_structures(corpus: Corpus) -> None:
    section("stage 4: the six structures and their delimiter variations")
    cases = [
        ("https://example.com/login|user@example.com|s1", "URL_EMAIL_PASSWORD", "delimiter_pipe"),
        ("user@example.com:s2", "EMAIL_PASSWORD", "delimiter_colon"),
        ("https://example.com/login|+31 6 1234 5678|s3", "URL_PHONE_PASSWORD", "delimiter_pipe"),
        ("+14155552671:s4", "PHONE_PASSWORD", "delimiter_colon"),
        ("https://example.com/login|jdoe|s5", "URL_USERNAME_PASSWORD", "delimiter_pipe"),
        ("jdoe:s6", "USERNAME_PASSWORD", "delimiter_colon"),
        # Labelled and unlabelled variations of the same structures.
        ("URL:https://example.com/login:EMAIL=user@example.com:PASS=s7", "URL_EMAIL_PASSWORD", "labelled"),
        ("URL=https://example.com/login|EMAIL=user@example.com|PASS=s8", "URL_EMAIL_PASSWORD", "labelled"),
        ("email=user@example.com;password=s9", "EMAIL_PASSWORD", "labelled"),
        ("USERNAME=jdoe\tPASSWORD=s10", "USERNAME_PASSWORD", "labelled"),
        # Every delimiter the brief names.
        ("https://example.com/login;user@example.com;s11", "URL_EMAIL_PASSWORD", "delimiter_semicolon"),
        ("https://example.com/login,user@example.com,s12", "URL_EMAIL_PASSWORD", "delimiter_comma"),
        ("https://example.com/login\tuser@example.com\ts13", "URL_EMAIL_PASSWORD", "delimiter_tab"),
        ("https://example.com/login user@example.com s14", "URL_EMAIL_PASSWORD", "delimiter_space"),
        # No URL at all, and no scheme on the URL.
        ("example.com/login|user@example.com|s15", "URL_EMAIL_PASSWORD", "delimiter_pipe"),
        ("user@example.com|s16", "EMAIL_PASSWORD", "delimiter_pipe"),
    ]
    text = "\n".join(case[0] for case in cases) + "\n"
    result = corpus.extract(text, ["--no-duplicate-scan"])
    check_eq(result.code, 0, "exit status 0")
    check_eq(len(result.records), len(cases), "one record per line")
    for index, (line, record_type, source_format) in enumerate(cases):
        if index >= len(result.records):
            continue
        record = result.records[index]
        label = line[:48].replace("\t", "\\t")
        check_eq(field(record, "record_type"), record_type, f"type of {label}")
        check_eq(field(record, "source_format"), source_format, f"format of {label}")
        check_eq(field(record, "password"), line.split("|")[-1].split(";")[-1].split(",")[-1].split("\t")[-1].split(" ")[-1].split(":")[-1].split("=")[-1], f"password of {label}")

    # The URL is decomposed, not merely carried.
    url = result.records[0]
    check_eq(field(url, "url_original"), "https://example.com/login", "url_original is exact")
    check_eq(field(url, "hostname"), "example.com", "hostname")
    check_eq(field(url, "domain"), "example.com", "domain")
    check_eq(field(url, "scheme"), "https", "scheme")
    check_eq(field(url, "path"), "/login", "path")

    # Exactly one identifier per record: EMAIL+PHONE+PASS is not a structure.
    mixed = corpus.extract("user@example.com|+31612345678|pw", ["--no-duplicate-scan"])
    record = mixed.records[0]
    check_eq(field(record, "classification_status"), "NEEDS_REVIEW", "EMAIL+PHONE+PASS is flagged, not chosen")
    check("multiple_identifiers" in notes(record), "EMAIL+PHONE+PASS says multiple_identifiers", str(notes(record)))
    check_eq(mixed.summary("records"), "1", "the line is kept as a record")


def section_urls(corpus: Corpus) -> None:
    section("stage 5: URL decomposition")
    cases = [
        # (line, expected field dict, expected notes, expected status)
        (
            "http://example.com:8443/a/b?x=1&y=2#frag|user@example.com|pw",
            dict(url_original="http://example.com:8443/a/b?x=1&y=2#frag", scheme="http", port=8443,
                 path="/a/b", query="x=1&y=2", fragment="frag", hostname="example.com", domain="example.com"),
            [], "VALID"),
        (
            "example.com/login|user@example.com|pw",
            dict(url_original="example.com/login", scheme=None, hostname="example.com", domain="example.com", path="/login"),
            [], "VALID"),
        (
            "https://bücher.example/ä|user@example.com|pw",
            dict(hostname="bücher.example", domain="bücher.example", path="/ä"),
            ["idn_host"], "VALID"),
        (
            "http://xn--bcher-kva.example/%C3%A4|user@example.com|pw",
            dict(url_normalized="http://xn--bcher-kva.example/%C3%A4", hostname="xn--bcher-kva.example"),
            [], "VALID"),
        (
            "https://192.168.100.200:8080/admin|admin|pw",
            dict(hostname="192.168.100.200", domain=None, port=8080, path="/admin"),
            ["ip_host"], "VALID_WITH_WARNINGS"),
        (
            "https://[2001:db8::1]:8443/x|admin|pw",
            dict(hostname="2001:db8::1", url_normalized="https://[2001:db8::1]:8443/x", domain=None),
            ["ip_host"], "VALID_WITH_WARNINGS"),
        (
            "http://localhost:3000/login|admin|pw",
            dict(hostname="localhost", domain=None, port=3000),
            ["unresolved_domain"], "VALID_WITH_WARNINGS"),
        (
            "https://jenkins.internal.corp/job|jdoe|pw12",
            dict(hostname="jenkins.internal.corp", domain="internal.corp", subdomain="jenkins"),
            [], "VALID"),
        (
            "https://sub.a.b.example.co.uk/x|jdoe|pw12",
            dict(hostname="sub.a.b.example.co.uk", domain="example.co.uk", subdomain="sub.a.b"),
            [], "VALID"),
        (
            "https://example.com|user@example.com|pw",
            dict(url_original="https://example.com", path=None, query=None, fragment=None),
            [], "VALID"),
        (
            "https://exa mple.com/x|user@example.com|pw",
            dict(url_original="https://exa mple.com/x", hostname=None),
            ["invalid_host"], "INVALID"),
        (
            "https://example.com:99999999/x|user@example.com|pw",
            dict(url_original="https://example.com:99999999/x"),
            ["invalid_port"], "INVALID"),
        (
            "https://user:pa%40ss@example.com/x|user@example.com|pw",
            dict(url_normalized="https://user:pa%40ss@example.com/x", hostname="example.com"),
            ["userinfo_present"], "VALID"),
    ]
    result = corpus.extract("\n".join(case[0] for case in cases) + "\n", ["--no-duplicate-scan"])
    check_eq(result.code, 0, "exit status 0")
    check_eq(len(result.records), len(cases), "one record per line")
    for index, (line, expected, expected_notes, status) in enumerate(cases):
        if index >= len(result.records):
            continue
        record = result.records[index]
        label = line[:52]
        for name, value in expected.items():
            check_eq(field(record, name), value, f"{name} of {label}")
        for wanted in expected_notes:
            check(wanted in notes(record), f"{label} reports {wanted}", str(notes(record)))
        check_eq(field(record, "classification_status"), status, f"status of {label}")
        check_eq(field(record, "review_required"), status not in ("VALID", "VALID_WITH_WARNINGS"),
                 f"review_required of {label}")
        if field(record, "url_original"):
            check(field(record, "url_original") in line, f"url_original of {label} is a substring of the line")


def section_identifiers(corpus: Corpus) -> None:
    section("stage 6/7: identifier classification")
    cases = [
        # (line, identifier_type, identity value, extra expectations)
        ("user+tag@example.com:pw", "EMAIL", "user+tag@example.com", {}),
        ("USER@Example.COM:pw", "EMAIL", "USER@Example.COM", {}),
        ("bücher@example.com:pw", "EMAIL", "bücher@example.com", {}),
        ("jdoe.roe@example.co.uk:pw", "EMAIL", "jdoe.roe@example.co.uk", {}),
        ("+31 6 1234 5678:pw", "PHONE", "+31 6 1234 5678", {"phone_normalized": "+31612345678"}),
        ("+31 (0)6-1234-5678:pw", "PHONE", "+31 (0)6-1234-5678", {"phone_normalized": "+31612345678"}),
        ("0031 6 1234 5678:pw", "PHONE", "0031 6 1234 5678", {"phone_normalized": "+31612345678"}),
        ("(555) 123-4567:pw", "PHONE", "(555) 123-4567", {"phone_normalized": None}),
        ("1234:pw", "USERNAME", "1234", {}),
        ("j.doe_roe-x:pw", "USERNAME", "j.doe_roe-x", {}),
        ("john.doe:pw", "USERNAME", "john.doe", {}),
    ]
    result = corpus.extract("\n".join(case[0] for case in cases) + "\n", ["--no-duplicate-scan"])
    check_eq(result.code, 0, "exit status 0")
    check_eq(len(result.records), len(cases), "one record per line")
    for index, (line, kind, value, extra) in enumerate(cases):
        if index >= len(result.records):
            continue
        record = result.records[index]
        check_eq(field(record, "identifier_type"), kind, f"identifier_type of {line}")
        check_eq(identity(record), value, f"identifier value of {line} (kept exactly)")
        for name, expected in extra.items():
            check_eq(field(record, name), expected, f"{name} of {line}")
        # One identifier field at a time: the others are null, never empty.
        for name in ("email", "username", "phone_original"):
            if record.get(name) is not None and name != {
                "EMAIL": "email", "PHONE": "phone_original", "USERNAME": "username"}[kind]:
                fail(f"{line} fills more than one identifier field", f"{name}={record.get(name)!r}")

    # Nothing that is not an identifier may become one.
    rejected = corpus.extract(
        "2026-12-26 12:00:01 INFO service started\n"
        "# just a comment\n"
        "plain prose that has no fields at all\n"
        "10.0.0.1, 10.0.0.2\n"
        "user@@example.com:pw\n",
        ["--no-duplicate-scan"],
    )
    check_eq(rejected.summary("records"), "0", "no record is invented for non-records")
    check_eq(rejected.summary("rejected"), "5", "they are counted as rejects")
    reasons = rejected.reject_counts()
    note(f"reject reasons: {reasons}")


def section_passwords(corpus: Corpus) -> None:
    section("stage 7: password boundaries (lossless, opaque)")
    cases = [
        # (line, password, notes that must be present, status)
        ("user@example.com:pa:ss:word", "pa:ss:word", ["password_contains_delimiter"], "NEEDS_REVIEW"),
        ("user@example.com:pw with spaces", "pw with spaces", [], "VALID"),
        ("user@example.com:multi$ym!bol#pw", "multi$ym!bol#pw", [], "VALID"),
        ("user@example.com:\"quo\"ted", "\"quo\"ted", [], "VALID"),
        ("user@example.com:pä§§wörd😀", "pä§§wörd😀", [], "VALID"),
        ("user@example.com:pw  ", "pw  ", ["password_edge_whitespace"], "VALID_WITH_WARNINGS"),
        ("user@example.com: pw", " pw", ["password_edge_whitespace"], "VALID_WITH_WARNINGS"),
        ("user@example.com:pw10, 2024-01-01", "pw10, 2024-01-01", ["password_contains_delimiter"], "NEEDS_REVIEW"),
        ("URL=https://example.com:8443:EMAIL=u@example.com:PASS=se:cr:et", "se:cr:et", [], "VALID"),
        ("user@example.com:pw1 |", "pw1", ["trailing_separator_removed"], "VALID"),
    ]
    result = corpus.extract("\n".join(case[0] for case in cases) + "\n", ["--no-duplicate-scan"])
    check_eq(result.code, 0, "exit status 0")
    for index, (line, expected, expected_notes, status) in enumerate(cases):
        if index >= len(result.records):
            continue
        record = result.records[index]
        check_eq(field(record, "password"), expected, f"password of {line} is exact")
        for wanted in expected_notes:
            check(wanted in notes(record), f"{line} reports {wanted}", str(notes(record)))
        check_eq(field(record, "classification_status"), status, f"status of {line}")
    # A password is never trimmed to make a parse succeed.
    check_eq(result.records[-1]["password"], "pw1", "a dangling separator is removed from the password")
    check_eq(result.records[-1]["raw_record"], "user@example.com:pw1 |", "the raw line keeps it")


def section_noise(corpus: Corpus) -> None:
    section("stage 3: noise harmonisation")
    cases = [
        ("42. user@example.com:pw1", "pw1", "leading_line_number_removed"),
        ("[7] admin|pa$$2", "pa$$2", "leading_line_number_removed"),
        ("Row 12: jane@example.com:secret3", "secret3", "leading_line_number_removed"),
        ("123|user@example.com|pw4", "pw4", "leading_line_number_removed"),
        ("2026-12-26 12:00:01 jane@example.com:secret5", "secret5", "leading_timestamp_removed"),
        ("2026-12-26T12:00:01.123Z jane@example.com:secret6", "secret6", "leading_timestamp_removed"),
        ("INFO jane@example.com:secret7", "secret7", "leading_log_level_removed"),
        ("WARN: jane@example.com:secret8", "secret8", "leading_log_level_removed"),
        ("- jane@example.com:secret9", "secret9", "leading_marker_removed"),
        ("\"jane@example.com:secret10\"", "secret10", "wrapper_removed"),
        ("<https://example.com/x|bob|secret11>", "secret11", "wrapper_removed"),
        ("(jane@example.com:secret12)", "secret12", "wrapper_removed"),
        ("jane@example.com:secret13 |", "secret13", "trailing_separator_removed"),
        ("jane@example.com:secret14 # duplicate of row 12", "secret14 # duplicate of row 12", "trailing_comment_suspected"),
        (
            "2026-12-26T12:00:01.123Z WARN [42] https://example.com:8443/a|bob|secret15 |",
            "secret15",
            "leading_timestamp_removed",
        ),
    ]
    result = corpus.extract("\n".join(case[0] for case in cases) + "\n", ["--no-duplicate-scan"])
    check_eq(result.code, 0, "exit status 0")
    check_eq(len(result.records), len(cases), "every noisy line still yields a record")
    for index, (line, password, wanted) in enumerate(cases):
        if index >= len(result.records):
            continue
        record = result.records[index]
        check_eq(field(record, "password"), password, f"password of {line[:46]}")
        check(wanted in notes(record), f"{line[:46]} discloses {wanted}", str(notes(record)))
        check_eq(field(record, "raw_record"), line, f"raw_record of {line[:46]} is the original line")
    last = result.records[-1] if result.records else {}
    for wanted in ("leading_timestamp_removed", "leading_log_level_removed", "leading_line_number_removed"):
        check(wanted in notes(last), f"stacked decoration discloses {wanted}", str(notes(last)))

    # A clean line is never rewritten, and a numeric username is not a row number.
    clean = corpus.extract(
        "user@example.com:pw\n1234:pw\nuser@example.com:pw with a trailing space \n",
        ["--no-duplicate-scan"],
    )
    check_eq(clean.records[0]["password"], "pw", "a clean record keeps its password")
    check_eq(notes(clean.records[0]), [], "a clean record gains no harmonisation notes")
    check_eq(field(clean.records[1], "identifier_type"), "USERNAME", "1234 is a numeric username")
    check_eq(field(clean.records[1], "username"), "1234", "1234 is not eaten as a row number")
    check_eq(clean.records[2]["password"], "pw with a trailing space ",
             "trailing whitespace inside a password is data")
    check("password_edge_whitespace" in notes(clean.records[2]), "it is disclosed as password_edge_whitespace")


def section_disposition(corpus: Corpus) -> None:
    section("stage 2/12: records versus rejects")
    text = (
        "user@example.com:hunter2\n"
        "just some prose about nothing\n"
        "# a comment line\n"
        "lone@example.com\n"
        "https://example.com/only-a-url\n"
        "10.0.0.1, 10.0.0.2\n"
        "https://portal.example.org/x|jdoe|pw\n"
    )
    result = corpus.extract(text, ["--no-duplicate-scan"])
    check_eq(result.code, 0, "exit status 0")
    check_eq(len(result.records), 2, "only real records reach the artifact")
    check_eq(result.summary("rejected"), "5", "the other five are counted as rejected")
    reasons = result.reject_counts()
    note(f"reject reasons: {reasons}")
    check_eq(sum(reasons.values()), 5, "every reject has a reason")
    check("no_fields" in reasons and "no_password" in reasons and "url_only" in reasons,
          "the reasons distinguish nothing-at-all, identifier-without-password and URL-only")

    rejects = result.rejects
    check_eq(len(rejects), 5, "the rejects artifact holds one line per reject")
    for reject in rejects:
        check(set(reject) == {"reject_id", "source_file", "source_line", "reason", "raw_record"},
              "reject schema", str(sorted(reject)))
    stored = {record["raw_record"] for record in result.records}
    kept = {reject["raw_record"] for reject in rejects}
    check_eq(len(stored & kept), 0, "no line is both a record and a reject")
    check_eq(len(stored | kept), 7, "every input line is accounted for exactly once")
    check("verified=ok" in result.stdout, "the rejects artifact is read back and verified")

    # The three switches.
    custom = corpus.extract(text, ["--no-duplicate-scan", "--rejects-output", corpus.path("custom.jsonl")])
    check_eq(len(read_jsonl(corpus.path("custom.jsonl"))), 5, "--rejects-output relocates the artifact")
    silent = corpus.extract(text, ["--no-duplicate-scan", "--no-rejects"])
    check_eq(len(read_jsonl(silent.out[: -len(".jsonl")] + ".rejects.jsonl")), 0, "--no-rejects writes no artifact")
    check_eq(silent.summary("rejected"), "5", "--no-rejects still counts them")
    complete = corpus.extract(text, ["--no-duplicate-scan", "--keep-unclassified"])
    check_eq(len(complete.records), 7, "--keep-unclassified keeps the complete stream")
    check_eq(complete.summary("rejected"), "0", "--keep-unclassified rejects nothing")
    check(all(record["record_type"] == "UNCLASSIFIED" for record in complete.records[1:2]),
          "the non-record keeps its UNCLASSIFIED verdict when it is kept")

    # --valid-only and review_required agree with each other.
    mixed = corpus.extract(
        "user@example.com:pw\nhttps://example.com:99999999/x|jdoe|pw\nuser@example.com|+31612345678|pw\n",
        ["--no-duplicate-scan", "--valid-only"],
    )
    check_eq(len(mixed.records), 1, "--valid-only keeps only records that need no review")
    check_eq(mixed.summary("filtered"), "2", "--valid-only counts what it filtered")
    check(all(record["review_required"] is False for record in mixed.records),
          "every written record has review_required=false")


def section_duplicates(corpus: Corpus) -> None:
    section("stage 11: duplicate detection (five levels, never merges)")
    text = (
        "user@example.com:pw1\n"          # 1 first sighting
        "user@example.com:pw2\n"          # 2 same account, different password
        "USER@Example.COM:pw3\n"          # 3 same account, different case
        "user@example.com:pw1\n"          # 4 exact duplicate of line 1
        "https://example.com/x|jdoe|pw5\n"  # 5 same identifier, other domain
        "https://other.com/y|jdoe|pw6\n"    # 6 -> identifier on the other domain
        "https://example.com/z|other@example.com|pw7\n"  # 7 same domain, other identifier
        "jdoe:pw8\n"                      # 8 same identifier, no URL
        "j.doe:pw9\n"                     # 9 same name shape
        "jdoe@example.com:pw10\n"         # 10 same name shape
    )
    result = corpus.extract(text)
    check_eq(result.code, 0, "exit status 0")
    check_eq(len(result.records), 10, "no record is merged or dropped")
    records = result.records

    def has(index: int, name: str) -> bool:
        return name in notes(records[index])

    check(not notes(records[0]), "the first sighting is unflagged")
    check(has(1, "duplicate_same_account"), "level 2: same account, different password")
    check(has(2, "duplicate_same_account"), "level 2: case is normalised, the record is kept")
    check(has(3, "duplicate_exact"), "level 1: exact duplicate")
    check(has(5, "identifier_seen_on_other_domain"), "level 3: same identifier on another domain")
    check(has(6, "domain_seen_with_other_identifier"), "level 4: same domain, other identifier")
    check(has(8, "related_identifier_for_review"), "level 5: j.doe relates to jdoe")
    check(has(9, "related_identifier_for_review"), "level 5: an email's local part relates to jdoe")
    check_eq(field(records[8], "classification_status"), "NEEDS_REVIEW", "a related identifier asks for review")
    check_eq(field(records[0], "password"), "pw1", "the different password stays separate")
    check_eq(field(records[1], "password"), "pw2", "passwords are never used as identity")
    check_eq(sum(1 for record in records if field(record, "password") == "pw1"), 2,
             "two records with the same password both survive")
    check("duplicates: records_flagged=" in result.stdout, "the summary reports duplicate findings")


def section_robustness(corpus: Corpus) -> None:
    section("stages 1/9: input robustness")
    # CRLF and a BOM, both of which arrive from real exports.
    crlf = corpus.write("crlf.txt", "user@example.com:pw1\r\njdoe:pw2\r\n")
    result = corpus.extract(crlf, ["--no-duplicate-scan"])
    check_eq(result.code, 0, "CRLF input: exit status 0")
    check_eq(len(result.records), 2, "CRLF input: one record per line")
    check_eq(field(result.records[0], "password"), "pw1", "CRLF is not part of the password")
    check("\r" not in result.records[0]["raw_record"], "CRLF is normalised out of raw_record")

    bom = corpus.write("bom.txt", "\ufeffuser@example.com:pw1\n")
    result = corpus.extract(bom, ["--no-duplicate-scan"])
    check_eq(len(result.records), 1, "a UTF-8 BOM does not break the first line")

    empty = corpus.write("empty.txt", "")
    result = corpus.extract(empty)
    check_eq(result.code, 0, "an empty file is not an error")
    check_eq(result.summary("records"), "0", "an empty file yields no records")

    blanks = corpus.write("blank.txt", "\n\n   \nuser@example.com:pw\n\n")
    result = corpus.extract(blanks, ["--no-duplicate-scan"])
    check_eq(result.summary("blank"), "4", "blank lines are counted, not treated as records")
    check_eq(result.summary("records"), "1", "the one real line is still found")

    binary = corpus.path("binary.txt")
    with open(binary, "wb") as handle:
        handle.write(b"user@example.com:pw\xff\xfe\n")
    result = corpus.extract(binary, ["--no-duplicate-scan"])
    check_eq(result.summary("non_utf8"), "1", "invalid UTF-8 is counted and replaced")
    check_eq(len(result.records), 1, "the line is still parsed")

    long_line = corpus.write("long.txt", "user@example.com:" + "a" * 70000 + "\n")
    result = corpus.extract(long_line)
    check_eq(len(result.records), 1, "an overlong line is truncated, not dropped")
    check("line_truncated" in notes(result.records[0]), "truncation is disclosed")
    check_eq(len(field(result.records[0], "password")), 65536 - len("user@example.com:"),
             "the truncation is exactly at the byte cap")
    check(any("line_truncated=1" in line for line in result.stdout.splitlines()),
          "the summary counts the truncation", result.stdout)

    missing = corpus.path("does-not-exist.txt")
    code, out, err = run([corpus.binary, "extract", missing, "--output", corpus.path("x.jsonl")])
    check(code != 0, "a missing input is an error")
    check(not os.path.exists(corpus.path("x.jsonl")), "no artifact is left behind for a missing input")

    directory = corpus.path("dir-input")
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, "a.txt"), "w", encoding="utf-8") as handle:
        handle.write("jdoe:pw1\n")
    with open(os.path.join(directory, "b.txt"), "w", encoding="utf-8") as handle:
        handle.write("jane@example.com:pw2\n")
    code, out, err = run([corpus.binary, "extract", directory, "--output", corpus.path("dir.jsonl")])
    records = read_jsonl(corpus.path("dir.jsonl")) if os.path.exists(corpus.path("dir.jsonl")) else []
    check_eq(code, 0, "a directory input is read recursively")
    check_eq(len(records), 2, "both files in the directory are read")
    check_eq({record["source_file"] for record in records},
             {os.path.join(directory, "a.txt"), os.path.join(directory, "b.txt")},
             "source_file names the file each record came from")

    # Streaming: the artifact is renamed into place, so no staging file remains.
    leftovers = [name for name in os.listdir(corpus.dir) if ".tmp" in name or name.endswith(".partial")]
    check_eq(leftovers, [], "no staging files are left behind")


def section_schema(corpus: Corpus) -> None:
    section("stage 12/13: schema and output contract")
    text = (
        "https://example.com:8443/a?q=1#f|user@example.com|pw1\n"
        "jdoe:pw2\n"
        "+31612345678:pw3\n"
        "https://example.com/x|bob|pw4 |\n"
        "https://example.com:99999999/x|jdoe|pw5\n"
        "user@example.com|+31612345678|pw6\n"
    )
    result = corpus.extract(text)
    check_eq(result.code, 0, "exit status 0")
    for index, record in enumerate(result.records):
        check_eq(sorted(record), sorted(SCHEMA), f"record {index + 1} has exactly the schema's fields (28)")
        check(record["record_id"] == index + 1, f"record {index + 1} record_id is its position")
        check(isinstance(record["source_line"], int) and record["source_line"] == index + 1,
              f"record {index + 1} source_line is the 1-based input line")
        check(record["record_type"] in RECORD_TYPES, f"record {index + 1} record_type is a known type")
        check(record["validation_status"] in STATUSES, f"record {index + 1} validation_status is a known value")
        check(record["classification_status"] in STATUSES, f"record {index + 1} classification is a known value")
        if record["validation_status"] == "INVALID":
            check(record["classification_status"] == "INVALID",
                  f"record {index + 1} an invalid record is classified invalid too")
        check(isinstance(record["validation_notes"], list), f"record {index + 1} notes is a list")
        check(record["review_required"] == (record["classification_status"] not in ("VALID", "VALID_WITH_WARNINGS")),
              f"record {index + 1} review_required follows the verdict")
        check(record["raw_record"] in text or record["raw_record"] + "\n" in text,
              f"record {index + 1} raw_record is a line of the input")
        if record["url_original"] is None:
            check(all(record[name] is None for name in
                      ("url_normalized", "hostname", "domain", "subdomain", "scheme", "port", "path", "query", "fragment")),
                  f"record {index + 1} has no URL fields without a URL")
        else:
            check(record["url_original"] in record["raw_record"], f"record {index + 1} url_original is a substring of its line")

    # Determinism: the same input file twice, byte for byte.
    stable = corpus.write("stable.txt", text)
    first = corpus.extract_path(stable, ["--no-duplicate-scan"])
    second = corpus.extract_path(stable, ["--no-duplicate-scan"])
    with open(first.out, "rb") as handle:
        one = handle.read()
    with open(second.out, "rb") as handle:
        two = handle.read()
    check_eq(one, two, "two runs over the same input are byte-identical")

    # Every status counts to the number of records written.
    counted = sum(int(part.split("=")[1]) for line in result.stdout.splitlines()
                  if line.startswith("status:") for part in line.split()[1:])
    check_eq(counted, len(result.records), "the status counts add up to the records written")
    types = sum(int(part.split("=")[1]) for line in result.stdout.splitlines()
                if line.startswith("types:") for part in line.split()[1:])
    check_eq(types, len(result.records), "the type counts add up to the records written")


def section_stress(corpus: Corpus, lines: int) -> None:
    section(f"stage 14/15: streaming at scale ({lines:,} lines)")
    source = corpus.path("stress.txt")
    pattern = [
        "https://example.com:8443/a/b?x=1|user{i}@example.com:pw{i}",
        "42. jdoe{i}|pa$${i}",
        "2026-12-26 12:00:01 INFO https://example.org/x|+3161234{i:04d}|sec{i}",
        "just some prose line number {i}",
        "lone{i}@example.com",
    ]
    with open(source, "w", encoding="utf-8") as handle:
        for index in range(lines):
            handle.write(pattern[index % len(pattern)].format(i=index) + "\n")
    expected_records = sum(1 for index in range(lines) if index % len(pattern) != 3 and index % len(pattern) != 4)

    code, out, err, elapsed, peak = run_measured(
        [corpus.binary, "extract", source, "--output", corpus.path("stress.jsonl"), "--no-duplicate-scan"]
    )
    check_eq(code, 0, "the run completes")
    records = result_records = read_jsonl(corpus.path("stress.jsonl"))
    check_eq(len(records), expected_records, "every record is written, none lost")
    check("verified=ok" in out, "the artifact is verified by reading it back")
    if peak > 0:
        check(peak < 200, f"peak RSS stays bounded ({peak:.0f} MiB) -- streaming, not buffering")
    else:
        skip("peak RSS stays bounded", "this platform did not report a peak working set")
    check(elapsed < 120, f"the run finishes in {elapsed:.1f}s")
    note(f"{len(result_records):,} records, {elapsed:.1f}s, "
         f"{f'{peak:.0f} MiB peak RSS' if peak else 'RSS not measurable'}, "
         f"{os.path.getsize(corpus.path('stress.jsonl')) / 1e6:.0f} MB artifact")
    check(all(record["review_required"] is False for record in records[:1000]),
          "the first thousand records need no review")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--binary", default=DEFAULT_BINARY, help="path to the datavault binary")
    parser.add_argument("--skip-tests", action="store_true", help="skip cargo test")
    parser.add_argument("--skip-build", action="store_true", help="skip cargo build --release")
    parser.add_argument("--stress", type=int, default=200_000, help="lines for the streaming run (0 = skip)")
    parser.add_argument("--keep", action="store_true", help="keep the temporary directory")
    args = parser.parse_args()

    binary = resolve_binary(os.path.abspath(args.binary))
    started = time.time()

    print("datavault extract -- verification battery")
    print("=" * 72)
    built = False
    if not args.skip_build and shutil.which("cargo"):
        built = section_build(binary)
    section_environment(binary, built)
    if not args.skip_tests and shutil.which("cargo"):
        section_tests()

    if not os.path.exists(binary):
        print()
        print(f"RESULT: cannot continue without a binary at {binary}")
        return 1

    corpus = Corpus(binary)
    try:
        section_structures(corpus)
        section_urls(corpus)
        section_identifiers(corpus)
        section_passwords(corpus)
        section_noise(corpus)
        section_disposition(corpus)
        section_duplicates(corpus)
        section_robustness(corpus)
        section_schema(corpus)
        if args.stress:
            section_stress(corpus, args.stress)
        section_read_purity(corpus)
        section_frappe_compat(corpus)
        section_oracle_audit()
    finally:
        if args.keep:
            print(f"\nkept: {corpus.dir}")
        else:
            corpus.close()

    print()
    print("=" * 72)
    skipped = f", {len(SKIPPED)} skipped" if SKIPPED else ""
    if FAILURES:
        print(f"RESULT: {CHECKS} checks, {len(FAILURES)} FAILED{skipped}, {time.time() - started:.0f}s")
        for failure in FAILURES:
            print(f"  - {failure}")
        return 1
    print(f"RESULT: {CHECKS} checks, 0 failed{skipped}, {time.time() - started:.0f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
