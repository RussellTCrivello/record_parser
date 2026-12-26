#!/usr/bin/env python3
"""Benchmark the datavault CLI: command latency, throughput and storage size.

The verification battery answers "is it correct?"; nothing answered "is it
faster, and does it use less space?" — so a change to the storage layout or the
command path was judged by reading the diff.  This harness makes the comparison
mechanical: it builds a deterministic corpus, measures each command, records the
size of everything the vault writes, and can diff a run against a saved
baseline.

It also *asserts* one property rather than measuring it: a read-only command
must leave the vault byte-identical.  Before the schema fast path every
invocation ran nine `CREATE INDEX IF NOT EXISTS` statements and four
`INSERT OR IGNORE`s, so `search` and `report` opened write transactions on a
vault they never change.

    python tools/bench.py                          # 20k records, 3 runs, table
    python tools/bench.py --records 200000 --runs 5
    python tools/bench.py --save baseline.json     # keep this run
    python tools/bench.py --baseline baseline.json # compare, with deltas

Windows/PowerShell:

    python .\\tools\\bench.py --records 200000 --save before.json
    # ... change something ...
    python .\\tools\\bench.py --records 200000 --baseline before.json

stdlib only, no dependencies, no shell.  Exit code 1 only when a property is
violated (read-only purity, or the binary is missing); slow numbers never fail.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

EXE = "datavault.exe" if os.name == "nt" else "datavault"


# --------------------------------------------------------------- corpus

def write_corpus(path: Path, records: int, seed: int = 7) -> None:
    """A deterministic corpus with the shapes a real dump has.

    Six structures, every delimiter, noise prefixes, duplicates and junk — so a
    command cannot look fast by skipping work it would do on real input.
    """
    rng = random.Random(seed)
    domains = ["example.com", "login.example.net", "a.b.example.co.uk", "192.168.1.5:8080"]
    forms = "url_email email phone user noise blank csv".split()
    lines: list[str] = []
    for i in range(records):
        form = forms[i % len(forms)]
        n = i + 1
        if form == "url_email":
            lines.append(f"https://{domains[i % len(domains)]}/login user{n}@example.com:Pa55word-{n}")
        elif form == "email":
            lines.append(f"user{n}@example.com:P@ssw0rd{n}")
        elif form == "phone":
            lines.append(f"+3161{n:07d}:geheim{n}")
        elif form == "user":
            lines.append(f"jdoe{n}:hunter{n}")
        elif form == "noise":
            prefix = rng.choice(["12.", "[7]", "INFO", "2026-12-26 10:00:00", "-"])
            lines.append(f"{prefix} user{n}@example.com:noisy{n}")
        elif form == "blank":
            lines.append("")
        else:
            # duplicates and near-duplicates, so dedup work is paid for
            lines.append(f"user{n - 1}@example.com:Pa55word-{n}" if n > 1 else "user1@example.com:x")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# --------------------------------------------------------------- measuring

class Run:
    """One measured invocation."""

    def __init__(self, argv: list[str], seconds: float, code: int, out: str, err: str) -> None:
        self.argv = argv
        self.seconds = seconds
        self.code = code
        self.out = out
        self.err = err


def invoke(exe: Path, args: list[str], cwd: Path | None, timeout: int = 3600) -> Run:
    argv = [str(exe)] + args
    started = time.perf_counter()
    try:
        done = subprocess.run(
            argv,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        elapsed = time.perf_counter() - started
        return Run(argv, elapsed, done.returncode, done.stdout, done.stderr)
    except subprocess.TimeoutExpired:
        return Run(argv, time.perf_counter() - started, 124, "", f"timed out after {timeout}s")


def digest_tree(paths: list[Path]) -> dict[str, str]:
    """sha256 of each file, plus the file set, so a stray `-wal` shows up."""
    state: dict[str, str] = {}
    for path in paths:
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file():
                    state[str(child)] = hashlib.sha256(child.read_bytes()).hexdigest()
        elif path.exists():
            state[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
    return state


def dir_bytes(path: Path) -> int:
    if not path.exists():
        return 0
    if path.is_file():
        return path.stat().st_size
    return sum(child.stat().st_size for child in path.rglob("*") if child.is_file())


# --------------------------------------------------------------- the run

def measure(exe: Path, work: Path, records: int, runs: int) -> tuple[dict, list[str]]:
    metrics: dict[str, float] = {}
    problems: list[str] = []
    corpus = work / "corpus.log"
    vault = work / "vault"
    write_corpus(corpus, records)

    def note(key: str, value: float) -> None:
        metrics[key] = round(float(value), 4)

    def timed(key: str, args: list[str], expect: int = 0, repeat: int = 1) -> Run:
        samples = []
        last: Run | None = None
        for _ in range(repeat):
            last = invoke(exe, args, cwd=work)
            samples.append(last.seconds)
            if last.code != expect:
                problems.append(
                    f"{key}: exit {last.code} (expected {expect}) for `{' '.join(args)}`: "
                    f"{(last.err or last.out).strip().splitlines()[:1]}"
                )
                break
            if repeat > 1:
                # keep the FS cache warm for repeat runs, cold-start value is the first
                time.sleep(0.02)
        if samples:
            note(f"{key}.seconds", min(samples))
            if repeat > 1:
                note(f"{key}.median_seconds", statistics.median(samples))
        return last  # type: ignore[return-value]

    print(f"  corpus   {records:,} lines, {corpus.stat().st_size / 1e6:.1f} MB")

    scan = timed("scan", ["--vault", str(vault), "scan", str(corpus), "--mode", "reference"])
    if scan and scan.code == 0:
        for line in scan.out.splitlines():
            if "records" in line and "=" in line:
                print(f"  scan     {scan.out.strip().splitlines()[-1][:110]}")
                break

    db = vault / "vault.db"
    note("storage.db_bytes", dir_bytes(db))
    note("storage.wal_bytes", dir_bytes(Path(str(db) + "-wal")))
    note("storage.shm_bytes", dir_bytes(Path(str(db) + "-shm")))
    note("storage.vault_bytes", dir_bytes(vault))

    # Read-only commands: latency, and the purity property.
    read_before = digest_tree([vault])
    timed("search", ["--vault", str(vault), "search", "--type", "email", "--limit", "50"], repeat=runs)
    timed("stats", ["--vault", str(vault), "stats"], repeat=runs)
    timed("report", ["--vault", str(vault), "report", "--format", "json"], repeat=runs)
    read_after = digest_tree([vault])
    if read_before != read_after:
        changed = sorted(set(read_before) ^ set(read_after))
        modified = sorted(k for k in read_before if k in read_after and read_before[k] != read_after[k])
        problems.append(
            "read-only purity: search/stats/report changed the vault "
            f"(added/removed: {changed or 'none'}; modified: {modified or 'none'})"
        )
    note("purity.read_only_writes", 0 if read_before == read_after else 1)

    timed("search_content", ["--vault", str(vault), "search", "--pattern", "Pa55word", "--limit", "20"])
    timed("verify", ["--vault", str(vault), "verify"])

    export = work / "export.csv"
    timed("export_csv", ["--vault", str(vault), "export", "--format", "csv", "-o", str(export)])
    note("storage.export_bytes", dir_bytes(export))

    artifact = work / "frappe.sqlite"
    timed("organize", ["--vault", str(vault), "organize", "-o", str(artifact)])
    note("storage.artifact_bytes", dir_bytes(artifact))

    timed("extract", ["extract", str(corpus), "-o", str(work / "records.jsonl")])
    note("storage.jsonl_bytes", dir_bytes(work / "records.jsonl"))

    timed("optimize", ["--vault", str(vault), "optimize"])
    note("storage.vault_after_optimize", dir_bytes(vault))

    if records:
        scan_seconds = metrics.get("scan.seconds", 0.0)
        if scan_seconds > 0:
            note("scan.lines_per_second", records / scan_seconds)
    return metrics, problems


# --------------------------------------------------------------- reporting

ORDER = [
    "scan.seconds", "scan.lines_per_second", "search.seconds", "search.median_seconds",
    "stats.seconds", "report.seconds", "search_content.seconds", "verify.seconds",
    "export_csv.seconds", "organize.seconds", "extract.seconds", "optimize.seconds",
    "storage.db_bytes", "storage.wal_bytes", "storage.shm_bytes", "storage.vault_bytes",
    "storage.export_bytes", "storage.artifact_bytes", "storage.jsonl_bytes",
    "storage.vault_after_optimize", "purity.read_only_writes",
]

UNITS = {"seconds": "s", "median_seconds": "s", "lines_per_second": "lines/s",
         "bytes": "B", "read_only_writes": ""}


def unit_of(key: str) -> str:
    if key.endswith("_bytes") or key.endswith(".bytes") or key.startswith("storage."):
        return "B"
    tail = key.rsplit(".", 1)[-1]
    return UNITS.get(tail, "")


def fmt(value: float, unit: str) -> str:
    if unit == "B":
        for scale, suffix in ((1 << 30, "GiB"), (1 << 20, "MiB"), (1 << 10, "KiB")):
            if abs(value) >= scale:
                return f"{value / scale:.2f} {suffix}"
        return f"{value:.0f} B"
    if unit == "s":
        return f"{value * 1000:.1f} ms" if value < 1 else f"{value:.2f} s"
    if unit == "lines/s":
        return f"{value:,.0f}"
    return f"{value:g}"


def print_table(metrics: dict, baseline: dict | None) -> None:
    keys = [k for k in ORDER if k in metrics] + sorted(k for k in metrics if k not in ORDER)
    width = max(len(k) for k in keys) + 2
    header = f"{'metric'.ljust(width)}{'value':>14}"
    if baseline is not None:
        header += f"{'baseline':>14}{'delta':>16}"
    print()
    print(header)
    print("-" * len(header))
    for key in keys:
        unit = unit_of(key)
        line = f"{key.ljust(width)}{fmt(metrics[key], unit):>14}"
        if baseline is not None:
            before = baseline.get(key)
            if isinstance(before, (int, float)):
                line += f"{fmt(before, unit):>14}"
                if before:
                    change = (metrics[key] - before) / abs(before) * 100.0
                    arrow = "faster" if change < 0 else "slower"
                    if unit == "B":
                        arrow = "smaller" if change < 0 else "larger"
                    line += f"{change:+13.1f}% {arrow[:2]}"
                else:
                    line += f"{'—':>14}"
            else:
                line += f"{'—':>14}{'—':>16}"
        print(line)


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark the datavault CLI.")
    parser.add_argument("--binary", default=os.path.join("target", "release", EXE),
                        help="path to the datavault binary")
    parser.add_argument("--records", type=int, default=20_000, help="corpus size in lines")
    parser.add_argument("--runs", type=int, default=3, help="repeat read commands N times")
    parser.add_argument("--work", default=None, help="keep everything in this directory")
    parser.add_argument("--keep", action="store_true", help="do not delete the work directory")
    parser.add_argument("--save", default=None, help="write this run's metrics to JSON")
    parser.add_argument("--baseline", default=None, help="compare against a saved JSON run")
    parser.add_argument("--json", action="store_true", help="print metrics as JSON only")
    args = parser.parse_args()

    exe = Path(args.binary)
    if not exe.is_absolute():
        exe = Path(__file__).resolve().parent.parent / exe
    if not exe.exists():
        print(f"error: no binary at {exe}", file=sys.stderr)
        print("build it first:  cargo build --release", file=sys.stderr)
        return 1

    baseline = None
    if args.baseline:
        try:
            baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8")).get("metrics", {})
        except (OSError, json.JSONDecodeError) as error:
            print(f"error: cannot read baseline {args.baseline}: {error}", file=sys.stderr)
            return 1

    work = Path(args.work) if args.work else Path(tempfile.mkdtemp(prefix="datavault-bench-"))
    work.mkdir(parents=True, exist_ok=True)
    owned = args.work is None and not args.keep

    print("datavault CLI benchmark")
    print(f"  binary   {exe}")
    print(f"  work     {work}")
    print(f"  runs     {args.runs} per read command")
    try:
        metrics, problems = measure(exe, work, args.records, max(1, args.runs))
    finally:
        if owned:
            shutil.rmtree(work, ignore_errors=True)

    payload = {
        "binary": str(exe),
        "records": args.records,
        "runs": args.runs,
        "platform": sys.platform,
        "metrics": metrics,
        "problems": problems,
    }
    if args.save:
        Path(args.save).write_text(json.dumps(payload, indent=2), encoding="utf-8")

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print_table(metrics, baseline)
        if baseline is not None:
            print()
            print("deltas are against the baseline: negative is faster/smaller; "
                  "compare only runs with the same --records")
        if problems:
            print()
            for problem in problems:
                print(f"PROPERTY VIOLATED: {problem}")
        else:
            print()
            print("properties: read-only commands left the vault untouched")
        if args.save:
            print(f"saved: {args.save}")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
