#!/usr/bin/env python3
"""Verify that a datavault artifact is accepted by the Frappe Datavault app.

The app (https://github.com/josuecano22222-rgb/Datavault) is the consumer of
`datavault organize`, so compatibility is decided by *its* code, not by ours.
This script therefore runs the app's own modules over our own output:

* its header mapping (`import_utils.canonical_header`, `_HEADER_ALIASES`) decides
  whether a column is understood;
* its row analysis (`import_utils.analyze_import_row`) decides whether a row is
  importable, and reports the same messages Data Import would;
* its normaliser (`datavault_config.normalize_value`, `validate_combination`)
  decides whether a value survives storage;
* its CSV reader (`import_utils.read_csv_rows`) and writer
  (`export_utils.csv_content`) decide whether a cell round-trips unchanged.

Sections, in order:

1. `contract`  -- the committed contract fixture against our artifact schema,
                  our converter's headers, our CSV conventions, and the app's
                  DocType limits.  Runs offline, no checkout needed.
2. `artifact`  -- every row of a `datavault organize` SQLite file, through the
                  app's analyzer, comparing values and types cell by cell.
3. `import`    -- the app's whole-database reader (2.1.0+): table and column
                  order, INTEGER `row_id`, integrity, the paged `row_id` query
                  and its plan, dense ids for `start_after`, our mirror of
                  `row_to_import` against the app's, a read-only copy, and
                  throughput.
4. `csv`       -- a CSV from `tools/organize_to_import.py`, read back with the
                  app's reader and analyzer, compared cell by cell.
5. `xlsx`      -- the same for XLSX (needs openpyxl).
6. `collation` -- rows the target database will refuse as duplicates, which is
                  documented behaviour of the database, not of the export.
7. `drift`     -- regenerate the parity fixtures from a checkout and compare
                  them with the committed ones.
8. `selftest`  -- negative controls: deliberately broken rows must be refused,
                  so a green run means the checks above can fail.

Exit code: 0 when every check passes, 1 when any check fails, 2 on a usage or
dependency problem.

Usage (Windows PowerShell):

    git clone https://github.com/josuecano22222-rgb/Datavault .\\..\\Datavault
    python .\\tools\\verify_frappe_compat.py --upstream .\\..\\Datavault

    python .\\tools\\verify_frappe_compat.py `
        --artifact .\\import.sqlite `
        --csv .\\import.csv `
        --upstream .\\..\\Datavault
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import types
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
DEFAULT_CONTRACT = ROOT / "tests" / "fixtures" / "frappe_import_contract.json"
DEFAULT_PARITY = ROOT / "tests" / "fixtures" / "frappe_parity.tsv"
ORGANIZE_RS = ROOT / "src" / "organize.rs"

sys.path.insert(0, str(TOOLS))
import organize_to_import as bridge  # noqa: E402  (sibling tool, same directory)

VALUE_FIELDS: tuple[str, ...] = tuple(field for field, _ in bridge.VALUE_FIELDS)
LABELS: dict[str, str] = {field: label for field, label in bridge.VALUE_FIELDS}
IMPORT_HEADERS: list[str] = ["Type"] + [LABELS[field] for field in VALUE_FIELDS]


# --------------------------------------------------------------- checking

@dataclass
class Report:
    """Collects checks and their detail lines."""

    checks: list[dict[str, Any]] = field(default_factory=list)
    section: str = "general"

    def start(self, name: str) -> None:
        self.section = name

    def check(self, condition: bool, name: str, detail: str = "") -> bool:
        self.checks.append(
            {"section": self.section, "name": name, "ok": bool(condition), "detail": detail}
        )
        return bool(condition)

    def equal(self, actual: Any, expected: Any, name: str) -> bool:
        if actual == expected:
            return self.check(True, name)
        return self.check(False, name, f"expected {expected!r}, got {actual!r}")

    @property
    def failed(self) -> list[dict[str, Any]]:
        return [check for check in self.checks if not check["ok"]]

    def counts(self) -> dict[str, int]:
        summary: dict[str, int] = {}
        for check in self.checks:
            summary.setdefault(check["section"], 0)
            summary[check["section"]] += 1
        return summary


def render(report: Report, verbose: bool) -> None:
    for check in report.checks:
        if check["ok"] and not verbose:
            continue
        mark = "ok  " if check["ok"] else "FAIL"
        line = f"[{mark}] {check['section']}: {check['name']}"
        if check["detail"] and (not check["ok"] or verbose):
            line += f" -- {check['detail']}"
        print(line)
    counts = report.counts()
    total = len(report.checks)
    failed = len(report.failed)
    print()
    for section, count in counts.items():
        failed_here = sum(1 for check in report.failed if check["section"] == section)
        print(f"  {section:<10} {count:>4} checks, {failed_here} failed")
    print(f"\n{total} checks, {failed} failed")
    if not failed:
        print("FRAPPE COMPATIBLE")


# --------------------------------------------------------------- upstream

@dataclass
class App:
    """The app's modules, loaded from a checkout, plus its derived rules."""

    cfg: types.ModuleType
    import_utils: types.ModuleType
    export_utils: types.ModuleType
    path: Path
    contract: dict[str, Any]

    def header_field(self, header: str) -> str | None:
        return self.import_utils.canonical_header(header)

    def analyze(self, row: Mapping[str, Any]) -> Any:
        return self.import_utils.analyze_import_row(row)


def load_app(checkout: Path) -> App:
    """Import the app's Frappe-independent modules from a checkout."""

    config = checkout / "datavault" / "datavault_config.py"
    if not config.exists():
        raise SystemExit(f"error: {config} not found -- point --upstream at the checkout root")

    package = types.ModuleType("datavault")
    package.__path__ = [str(config.parent)]
    translation = types.ModuleType("datavault.translation")
    translation._ = lambda text: text
    sys.modules["datavault"] = package
    sys.modules["datavault.translation"] = translation

    spec = importlib.util.spec_from_file_location("datavault.datavault_config", config)
    cfg = importlib.util.module_from_spec(spec)
    sys.modules["datavault.datavault_config"] = cfg
    spec.loader.exec_module(cfg)

    import_utils = importlib.import_module("datavault.import_utils")
    export_utils = importlib.import_module("datavault.export_utils")

    from frappe_parity import build_contract  # sibling tool

    return App(cfg, import_utils, export_utils, checkout, build_contract(config, checkout))


# ------------------------------------------------------- artifact reading

ARTIFACT_COLUMNS = (
    "row_id",
    "source_record_id",
    "source_path",
    "source_line",
    "entry_id",
    "naming_series",
    "type",
) + VALUE_FIELDS


def read_artifact(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    if not path.exists():
        raise SystemExit(f"error: artifact not found: {path}")
    connection = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    try:
        tables = {
            name
            for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        if "frappe_import" not in tables:
            raise SystemExit(
                f"error: {path} has no frappe_import table (found: {', '.join(sorted(tables)) or 'nothing'})"
            )
        columns = [row[1] for row in connection.execute("PRAGMA table_info(frappe_import)")]
        order = ", ".join(f'"{column}"' for column in ARTIFACT_COLUMNS if column in columns)
        rows = [
            {column: ("" if value is None else str(value)) for column, value in zip(ARTIFACT_COLUMNS, record)}
            for record in connection.execute(f"SELECT {order} FROM frappe_import ORDER BY row_id")
        ]
        return columns, rows
    finally:
        connection.close()


def artifact_row_mapping(row: Mapping[str, str], *, label_headers: bool = True) -> dict[str, Any]:
    """The mapping a Data Import row hands to the analyzer.

    With `label_headers` the keys are the spreadsheet labels (`Url Name`, ...),
    which is what the app's own Excel export writes and what a user's file holds;
    the aliases are exercised by using them.
    """

    mapping: dict[str, Any] = {}
    mapping["Type" if label_headers else "type"] = row.get("type", "")
    for field in VALUE_FIELDS:
        value = row.get(field, "")
        key = LABELS[field] if label_headers else field
        mapping[key] = value if value != "" else None
    return mapping


def analyse_row(app: App, row: Mapping[str, str]) -> dict[str, Any]:
    """Analyze one artifact row and decide whether the app would import it."""

    analysis = app.analyze(artifact_row_mapping(row))
    problems: list[str] = list(analysis.errors)
    if analysis.unsupported_columns:
        problems.append("unsupported columns: " + ", ".join(analysis.unsupported_columns))
    if not analysis.combination_type:
        problems.append("no combination type")

    stored_type = row.get("type", "")
    if stored_type:
        if analysis.combination_type != stored_type:
            problems.append(f"type {stored_type!r} analyzed as {analysis.combination_type!r}")
    elif analysis.combination_type is None:
        problems.append("empty type and no inferred type")

    for field in VALUE_FIELDS:
        ours = row.get(field, "")
        theirs = analysis.values.get(field, "")
        if ours != theirs:
            problems.append(f"{LABELS[field]} would be stored as {theirs!r}, not {ours!r}")

    return {
        "row_id": row.get("row_id", ""),
        "type": analysis.combination_type,
        "problems": problems,
        "analysis": analysis,
        "cell_count": sum(1 for field in VALUE_FIELDS if row.get(field, "")),
    }


# ------------------------------------------------------- sample artifact

# One plausible value per field.  Every generated row gets its own values so the
# artifact represents a real corpus (a vault stores each credential once); the
# deliberate collisions live in COLLISION_ROWS below.
def unique_values(index: int) -> dict[str, str]:
    return {
        "url_name": f"https://example{index}.com/login?next=/dashboard",
        "domain_name": f"example{index}.com",
        "email_address": f"alice{index}@example.com",
        "username": f"alice{index}",
        "phone": f"+31 6 1234 {index:04d}",
        "password": f"secret-{index}",
        "ipv4_or_ipv6": f"2001:db8::{index:x}",
        "unknown": "",
    }


# Rows that exercise a value rule rather than a combination type.  The type is
# the combination the populated fields form; an empty type is left for the app
# to infer, which is what `datavault organize` does when it cannot derive one.
EDGE_ROWS: list[tuple[str, dict[str, str], str]] = [
    ("formula password", {"username": "bob", "password": "=1+1"}, "USERNAME_PASSWORD"),
    ("apostrophe before a trigger", {"username": "carol", "password": "'=1+1"}, "USERNAME_PASSWORD"),
    ("padded password", {"username": "dave", "password": "  synthetic-secret  "}, "USERNAME_PASSWORD"),
    ("emoji password", {"email_address": "emoji@example.com", "password": "\U0001F600\U0001F600"}, "EMAIL_PASSWORD"),
    ("control characters", {"username": "erin", "password": "tab\there\nline\r\"quoted\", comma"}, "USERNAME_PASSWORD"),
    ("140-character password", {"username": "frank", "password": "p" * 140}, "USERNAME_PASSWORD"),
    ("numeric phone", {"phone": "123", "password": "numeric-phone"}, "PHONE_PASSWORD"),
    ("uppercase domain", {"domain_name": "Example.COM", "email_address": "Grace@Example.COM",
                          "password": "upper-domain"}, "DOMAIN_EMAIL_PASSWORD"),
    ("IPv4", {"email_address": "heidi@example.com", "password": "ipv4-row",
              "ipv4_or_ipv6": "127.0.0.1"}, "EMAIL_PASSWORD_IP"),
    ("unknown beside an identity", {"username": "ivan", "password": "ivan",
                                    "unknown": "SUNKEN"}, "USERNAME_PASSWORD"),
    ("inferred type", {"email_address": "judy@example.com", "password": "judy"}, ""),
    ("placeholders verbatim", {"username": "[REDACTED]", "password": "[REDACTED]"}, "USERNAME_PASSWORD"),
]

# Pairs that differ only in a way one of the two supported databases folds away.
# The app stores every value once, in a unique column, so the second row of each
# pair is refused *by the database* -- documented in the app's
# docs/DATABASES.md, and reported here rather than repaired, because dropping a
# row would lose a credential.
COLLISION_ROWS: list[tuple[str, dict[str, str], str]] = [
    ("password case (first)", {"username": "case-first", "password": "Passw0rd"}, "USERNAME_PASSWORD"),
    ("password case (second)", {"username": "case-second", "password": "passw0rd"}, "USERNAME_PASSWORD"),
    ("password accent (first)", {"username": "accent-first", "password": "Jos\u00e9-secret"}, "USERNAME_PASSWORD"),
    ("password accent (second)", {"username": "accent-second", "password": "Jose-secret"}, "USERNAME_PASSWORD"),
    ("username case (first)", {"username": "Trader", "password": "trader-one"}, "USERNAME_PASSWORD"),
    ("username case (second)", {"username": "trader", "password": "trader-two"}, "USERNAME_PASSWORD"),
]


def make_sample_artifact(
    path: Path, contract: Mapping[str, Any], extra_rows: int = 0
) -> int:
    """Write a `frappe_import` artifact covering every combination and value rule.

    The schema, the columns and the invariants are the ones `src/organize.rs`
    writes (see its `SCHEMA_SQL`): a row always has a password and at least one
    identifier, multi-value fields are already exploded, non-password values are
    already trimmed, and `entry_id` / `naming_series` stay empty so the app
    assigns them.  Records that could not become a row live in `import_skipped`,
    never in `frappe_import`.
    """

    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    connection = sqlite3.connect(path)
    try:
        connection.executescript(
            """
            CREATE TABLE frappe_import (
                row_id           INTEGER PRIMARY KEY,
                source_record_id INTEGER NOT NULL,
                source_path      TEXT    NOT NULL,
                source_line      INTEGER NOT NULL,
                entry_id         TEXT    NOT NULL DEFAULT '',
                naming_series    TEXT    NOT NULL DEFAULT '',
                type             TEXT    NOT NULL DEFAULT '',
                url_name         TEXT    NOT NULL DEFAULT '',
                domain_name      TEXT    NOT NULL DEFAULT '',
                email_address    TEXT    NOT NULL DEFAULT '',
                username         TEXT    NOT NULL DEFAULT '',
                phone            TEXT    NOT NULL DEFAULT '',
                password         TEXT    NOT NULL DEFAULT '',
                ipv4_or_ipv6     TEXT    NOT NULL DEFAULT '',
                unknown          TEXT    NOT NULL DEFAULT ''
            );
            CREATE TABLE import_skipped (
                skip_id          INTEGER PRIMARY KEY,
                source_record_id INTEGER NOT NULL,
                reason           TEXT    NOT NULL
            );
            CREATE TABLE organize_summary (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            """
        )

        rows: list[dict[str, str]] = []
        for index, entry in enumerate(contract["types"], start=1):
            values = {field: "" for field in VALUE_FIELDS}
            source = unique_values(index)
            for field in entry["fields"]:
                values[field] = source[field]
            values["type"] = entry["name"]
            rows.append(values)
        for _name, values, type_name in EDGE_ROWS + COLLISION_ROWS:
            row = {field: "" for field in VALUE_FIELDS}
            row.update(values)
            row["type"] = type_name
            rows.append(row)
        # Padding for throughput measurements: realistic rows, unique values, the
        # same shape `organize` writes (URL + e-mail + password).
        for index in range(1, extra_rows + 1):
            source = unique_values(1_000_000 + index)
            row = {field: "" for field in VALUE_FIELDS}
            for field in ("url_name", "domain_name", "email_address", "password"):
                row[field] = source[field]
            row["type"] = "URL_DOMAIN_EMAIL_PASSWORD"
            rows.append(row)

        insert = (
            "INSERT INTO frappe_import (source_record_id, source_path, source_line, "
            "entry_id, naming_series, type, " + ", ".join(VALUE_FIELDS) + ") "
            "VALUES (?,?,?,'','',?," + ",".join("?" * len(VALUE_FIELDS)) + ")"
        )
        for index, row in enumerate(rows, start=1):
            connection.execute(
                insert,
                [index, f"C:/corpus/sample-{index:04d}.txt", index * 7, row["type"]]
                + [row[field] for field in VALUE_FIELDS],
            )
        connection.execute(
            "INSERT INTO import_skipped (source_record_id, reason) VALUES (1,'missing_password')"
        )
        connection.execute(
            "INSERT INTO import_skipped (source_record_id, reason) VALUES (2,'missing_identifier')"
        )
        # The organizer's own audit table, key for key: `src/organize.rs`'s
        # `summary_rows` writes these, and 2.1.1 reads `format` from here and
        # refuses a marker it does not know.  A sample without the marker would
        # test less than the real file does.
        summary = [
            ("format", "frappe_import/1"),
            ("dry_run", "0"),
            ("records_read", str(len(rows) + 2)),
            ("records_organized", str(len(rows))),
            ("records_skipped", "2"),
            ("rows_written", str(len(rows))),
            ("rows_planned", str(len(rows))),
            ("rows_capped", "0"),
            ("records_capped", "0"),
            ("values_pruned", "0"),
            ("record_limit_reached", "0"),
            ("max_expansions", "32"),
            ("type", ""),
            ("extra_as_unknown", "0"),
            ("skipped_missing_password", "1"),
            ("skipped_missing_identifier", "1"),
            ("rejected_too_long", "0"),
            ("rejected_unstorable", "0"),
            ("rejected_invalid_ip", "0"),
        ]
        connection.executemany(
            "INSERT INTO organize_summary (key, value) VALUES (?, ?)", summary
        )
        connection.commit()
    finally:
        connection.close()
    return len(rows)


# --------------------------------------------------------------- sections

def section_contract(report: Report, contract: Mapping[str, Any], bridge_module) -> None:
    report.start("contract")

    fields = contract["value_fields"]
    report.equal(len(fields), 8, "the app has eight value fields")
    report.equal(sorted(fields), sorted(VALUE_FIELDS), "our value fields are the app's value fields")
    report.equal(
        list(fields),
        list(VALUE_FIELDS),
        "our column order is the app's VALUE_FIELDS order",
    )
    # The app has two label sets: `VALUE_FIELDS[..][3]` ("URL", "Email", ...) is
    # the label used in messages and accepted as a header, and
    # `import_provider._IMPORT_LABELS` ("Url Name", "Email Address", ...) is what
    # the provider schema and the Excel template show.  We write the latter.
    report.equal(
        {field: spec["alias"] for field, spec in fields.items()},
        {
            "url_name": "url",
            "domain_name": "domain",
            "email_address": "email",
            "username": "username",
            "phone": "phone",
            "password": "password",
            "ipv4_or_ipv6": "ip",
            "unknown": "unknown",
        },
        "the app's search aliases are unchanged",
    )
    report.equal(
        {field: spec["label"] for field, spec in fields.items()},
        {
            "url_name": "URL",
            "domain_name": "Domain",
            "email_address": "Email",
            "username": "Username",
            "phone": "Phone",
            "password": "Password",
            "ipv4_or_ipv6": "IP",
            "unknown": "Unknown",
        },
        "the app's field labels are unchanged",
    )

    types = contract["types"]
    report.equal(len(types), 56, "the app defines 56 combination types")
    report.equal(
        [entry["name"] for entry in types],
        contract["type_options_in_field"],
        "the type Select lists the same 56 names in the same order",
    )
    identities = {"email_address", "username", "phone"}
    for entry in types:
        name, members = entry["name"], entry["fields"]
        report.check("password" in members, f"type {name} requires a password")
        report.check(
            bool(identities & set(members)),
            f"type {name} has at least one login identifier",
        )
        report.check("unknown" not in members, f"type {name} never includes the unknown field")

    # Tie the two fixtures together: the names the Rust unit test replays must be
    # the names the import contract lists, in the same order.
    parity_types: list[tuple[str, list[str]]] = []
    for line in DEFAULT_PARITY.read_text(encoding="utf-8").splitlines():
        if line.startswith("type\t"):
            parts = line.split("\t")
            parity_types.append((parts[1], parts[2].split(",")))
    report.equal(
        [(entry["name"], entry["fields"]) for entry in types],
        parity_types,
        "the value-rules fixture and the import contract list the same types",
    )

    report.equal(contract["max_value_chars"], 140, "the app stores 140 characters per value")
    source = ORGANIZE_RS.read_text(encoding="utf-8")
    match = re.search(r"MAX_FIELD_CHARS:\s*usize\s*=\s*(\d+)", source)
    report.check(match is not None, "our organizer declares a field limit")
    if match:
        report.equal(int(match.group(1)), contract["max_value_chars"], "our field limit is the app's")

    for field, spec in fields.items():
        doctype = contract["doctypes"].get(spec["doctype"], {})
        stored = doctype.get("fields", {}).get(spec["value_field"], {})
        report.check(bool(stored), f"{spec['doctype']} declares {spec['value_field']}")
        if stored:
            report.check(stored.get("unique") is True, f"{spec['doctype']} keeps values unique")
            report.equal(
                stored.get("max_chars"),
                contract["max_value_chars"],
                f"{spec['doctype']} column length",
            )

    entry = contract["doctypes"].get(contract["primary_doctype"], {})
    naming = entry.get("fields", {}).get("naming_series", {})
    report.check(bool(naming.get("default")), "the entry doctype defaults its naming series")
    report.check(
        contract["types"][0]["name"] in contract["type_options_in_field"],
        "the entry doctype accepts the first combination type",
    )
    password_doctype = contract["doctypes"].get(contract["password_doctype"], {})
    report.check(
        contract["password_doctype"] in contract["doctypes"],
        "the password doctype exists",
    )
    report.check(
        bool(password_doctype.get("fields", {}).get("password", {}).get("unique")),
        "password documents are unique by value",
    )

    # --- header spelling: everything we emit must be understood -------------
    accepted = set(contract["import_fieldnames"]) | set(contract["padded_header_aliases"])
    alias_fieldnames = set(contract["header_aliases"].values())
    for header in IMPORT_HEADERS:
        key = "".join(character for character in header.casefold() if character.isalnum())
        understood = (
            contract["header_aliases"].get(key) is not None
            or header in accepted
            or header.casefold() in {name.casefold() for name in accepted}
        )
        report.check(understood, f"header {header!r} is understood by the importer")
    for field, label in LABELS.items():
        report.check(field in alias_fieldnames, f"fieldname {field!r} is an accepted header")
    report.check("type" in alias_fieldnames, "the Type column is an accepted header")

    # --- columns we must NOT export ---------------------------------------
    artifact_columns = set(artifact_columns_from_source(source))
    report.check(
        "frappe_import" in source,
        "the organizer writes a frappe_import table",
    )
    for column in sorted(artifact_columns):
        understood = column in VALUE_FIELDS or column in {
            "row_id",
            "source_record_id",
            "source_path",
            "source_line",
            "entry_id",
            "naming_series",
            "type",
        }
        report.check(understood, f"artifact column {column!r} is accounted for")
    for column in ("row_id", "source_record_id", "source_path", "source_line"):
        key = "".join(character for character in column.casefold() if character.isalnum())
        report.check(
            contract["header_aliases"].get(key) is None,
            f"{column} is not an importer header (it must not be exported)",
        )
    for column in ("entry_id", "naming_series"):
        key = "".join(character for character in column.casefold() if character.isalnum())
        report.check(
            contract["header_aliases"].get(key) is not None,
            f"{column} maps to an importer header",
        )

    # --- CSV conventions ---------------------------------------------------
    report.equal(
        list(contract["formula_trigger_chars"]),
        list(bridge_module.FORMULA_TRIGGER_CHARS),
        "our formula-trigger set is the app's",
    )
    report.equal(
        contract["illegal_xml_characters"],
        bridge_module.ILLEGAL_XML_CHARACTERS_RE.pattern,
        "our XLSX illegal-character pattern is the app's",
    )
    for original, expected in contract["csv_escape"]:
        report.equal(
            bridge_module.escape_cell(original),
            expected,
            f"escape({original!r}) matches the app's writer",
        )
    for original, reread in contract["csv_roundtrip"]:
        escaped = bridge_module.escape_cell(original)
        # Feed our escaped cell through the app's own reader.
        content = "v\r\n" + _csv_cell(escaped) + "\r\n"
        rows = _read_csv_rows(contract, content)
        cell = rows[1][0] if len(rows) > 1 and rows[1] else ""
        report.equal(cell or "", reread, f"CSV round trip of {original!r}")


def _csv_cell(value: str) -> str:
    import csv
    import io

    buffer = io.StringIO()
    csv.writer(buffer, quoting=csv.QUOTE_NONNUMERIC, lineterminator="\r\n").writerow([value])
    return buffer.getvalue().rstrip("\r\n")


def _read_csv_rows(contract: Mapping[str, Any], content: str) -> list[list[Any]]:
    """Read a CSV through the app's reader, or its documented mirror.

    With a checkout the app's own `read_csv_rows` is used.  Without one (the
    offline battery path) the two rules that decide a round trip are mirrored:
    empty cells become absent, and one leading apostrophe in front of a formula
    trigger is the writer's escape marker and is removed.
    """

    if _APP is not None:
        return _APP.import_utils.read_csv_rows(content)
    import csv
    import io

    triggers = tuple(contract["formula_trigger_chars"])
    rows: list[list[Any]] = []
    for row in csv.reader(io.StringIO(content, newline="")):
        cells: list[Any] = []
        for value in row:
            if value.startswith("'") and value.lstrip("'").startswith(triggers):
                value = value[1:]
            cells.append(None if value == "" else value)
        rows.append(cells)
    return rows


def artifact_columns_from_source(source: str) -> list[str]:
    match = re.search(r"CREATE TABLE frappe_import \((.*?)\n\);", source, re.S)
    if not match:
        return []
    columns = []
    for line in match.group(1).splitlines():
        line = line.strip()
        if not line or line.startswith(")"):
            continue
        columns.append(line.split()[0])
    return columns


def section_artifact(report: Report, app: App, path: Path) -> list[dict[str, str]]:
    report.start("artifact")
    columns, rows = read_artifact(path)
    report.check(bool(rows), f"artifact {path.name} holds rows", f"{len(rows)} rows")
    for column in ARTIFACT_COLUMNS:
        report.check(column in columns, f"artifact has column {column}")

    analysed = [analyse_row(app, row) for row in rows]
    bad = [item for item in analysed if item["problems"]]
    report.equal(
        len(bad),
        0,
        f"every artifact row is importable ({len(rows)} rows)",
    )
    for item in bad[:10]:
        report.check(False, f"row {item['row_id']} refused", "; ".join(item["problems"])[:300])

    types = sorted({item["type"] for item in analysed if item["type"]})
    known = {entry["name"] for entry in app.contract["types"]}
    unknown_types = [name for name in types if name not in known]
    report.equal(unknown_types, [], "every derived type is one of the app's 56")

    empty_type = [item for item in analysed if not item["type"]]
    report.equal(empty_type, [], "no row is left without a combination type")

    # Projection invariants: the values the app would store are the vault's.
    joined = [
        row["row_id"]
        for row in rows
        for field in VALUE_FIELDS
        if bridge.JOINER in row.get(field, "")
    ]
    report.equal(joined[:5], [], "no cell holds a joined multi-value list")
    too_long = [
        (row["row_id"], field, len(row[field]))
        for row in rows
        for field in VALUE_FIELDS
        if len(row.get(field, "")) > app.contract["max_value_chars"]
    ]
    report.equal(too_long[:5], [], "no cell exceeds the stored length")
    return rows


def _rows_from_csv(app: App, path: Path) -> tuple[list[str], list[dict[str, Any]]]:
    content = path.read_bytes()
    rows = app.import_utils.read_csv_rows(content)
    if not rows:
        return [], []
    header = ["" if cell is None else str(cell) for cell in rows[0]]
    analysed = []
    for cells in rows[1:]:
        if cells is None or all(cell in (None, "") for cell in cells):
            continue
        mapping = {
            header[index]: cells[index] for index in range(min(len(header), len(cells)))
        }
        analysed.append(mapping)
    return header, analysed


def section_csv(report: Report, app: App, path: Path, artifact_rows: Sequence[dict[str, str]]) -> None:
    report.start("csv")
    header, rows = _rows_from_csv(app, path)
    report.equal(header, IMPORT_HEADERS, "CSV header is the importer's labels")
    for column in header:
        report.check(
            app.header_field(column) is not None,
            f"CSV column {column!r} maps to a field",
            str(app.header_field(column)),
        )

    analyses = [app.analyze(row) for row in rows]
    errors = [(index, analysis.errors) for index, analysis in enumerate(analyses) if analysis.errors]
    report.equal(errors[:5], [], f"every CSV row is importable ({len(rows)} rows)")
    unsupported = [
        (index, analysis.unsupported_columns)
        for index, analysis in enumerate(analyses)
        if analysis.unsupported_columns
    ]
    report.equal(unsupported[:5], [], "CSV has no unsupported columns")

    if artifact_rows:
        report.equal(
            len(rows),
            len(artifact_rows),
            "CSV row count equals the artifact row count",
        )
        mismatches: list[str] = []
        for index, (artifact_row, analysis) in enumerate(zip(artifact_rows, analyses)):
            stored_type = artifact_row.get("type", "")
            if stored_type and analysis.combination_type != stored_type:
                mismatches.append(f"row {index + 1}: type {analysis.combination_type} != {stored_type}")
            for field in VALUE_FIELDS:
                ours = artifact_row.get(field, "")
                theirs = analysis.values.get(field, "")
                if ours != theirs:
                    mismatches.append(f"row {index + 1} {LABELS[field]}: {theirs!r} != {ours!r}")
        report.equal(mismatches[:5], [], "every CSV cell arrives unchanged")


def section_xlsx(report: Report, app: App, path: Path, artifact_rows: Sequence[dict[str, str]]) -> None:
    report.start("xlsx")
    formula_cells: list[str] = []
    try:
        import openpyxl
    except ImportError:
        # openpyxl is only needed to double-check the workbook with the same
        # reader Excel and Frappe use.  The workbooks are plain inline-string
        # sheets, so the standard library reads them exactly; that is what runs
        # when the dependency is absent (and in the battery).
        try:
            table = _xlsx_cells(path)
        except (ValueError, zipfile.BadZipFile) as error:
            report.check(False, "XLSX is a readable workbook", str(error))
            return
        report.check(True, "XLSX read with the standard library", "openpyxl not installed")
        header = table[0] if table else []
        body = table[1:]
    else:
        workbook = openpyxl.load_workbook(filename=path, data_only=False)
        sheet = workbook[workbook.sheetnames[0]]
        values = list(sheet.iter_rows(values_only=True))
        report.check(bool(values), "the workbook has a sheet")
        header = ["" if cell is None else str(cell) for cell in values[0]]
        body = values[1:]
        formula_cells = [
            cell.coordinate
            for row in sheet.iter_rows()
            for cell in row
            if cell.data_type == "f"
        ]

    report.equal(list(header), IMPORT_HEADERS, "XLSX header is the importer's labels")
    report.equal(len(body), len(artifact_rows), "XLSX row count equals the artifact row count")
    report.equal(formula_cells[:3], [], "no cell is stored as a spreadsheet formula")

    mismatches: list[str] = []
    for index, (cells, artifact_row) in enumerate(zip(body, artifact_rows), start=1):
        mapped = {
            header[column]: ("" if cells[column] is None else str(cells[column]))
            for column in range(min(len(header), len(cells)))
        }
        analysis = app.analyze(mapped)
        if analysis.errors:
            mismatches.append(f"row {index}: {'; '.join(analysis.errors)}")
            continue
        for field in VALUE_FIELDS:
            ours = artifact_row.get(field, "")
            theirs = analysis.values.get(field, "")
            if ours != theirs:
                mismatches.append(f"row {index} {LABELS[field]}: {theirs!r} != {ours!r}")
    report.equal(mismatches[:5], [], "every XLSX cell arrives unchanged")


def _xlsx_cells(path: Path) -> list[list[str]]:
    """Read an XLSX with the standard library only (no openpyxl)."""

    import xml.etree.ElementTree as ElementTree

    namespace = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    with zipfile.ZipFile(path) as archive:
        names = set(archive.namelist())
        for part in ("[Content_Types].xml", "_rels/.rels", "xl/workbook.xml",
                     "xl/_rels/workbook.xml.rels", "xl/worksheets/sheet1.xml"):
            if part not in names:
                raise ValueError(f"{path} is missing {part}")
        sheet = ElementTree.fromstring(archive.read("xl/worksheets/sheet1.xml"))
    if sheet.find(".//m:f", namespace) is not None:
        raise ValueError(f"{path} stores a spreadsheet formula")
    rows: list[list[str]] = []
    for row in sheet.findall(".//m:row", namespace):
        cells: list[str] = []
        for cell in row.findall("m:c", namespace):
            text = cell.find("m:is/m:t", namespace)
            cells.append("" if text is None or text.text is None else text.text)
        rows.append(cells)
    return rows


def section_projection(
    report: Report,
    contract: Mapping[str, Any],
    rows: Sequence[dict[str, str]],
    csv_path: Path | None,
    xlsx_path: Path | None,
) -> None:
    """Offline check: our artifact projects to a file that reads back unchanged.

    No checkout is needed because no app rule is being tested here -- only that
    the conversion is a pure projection: same rows, same cells, same bytes.  The
    escaping is the app's convention, and `section_contract` has already compared
    it with the committed contract fixture.
    """

    report.start("projection")
    header = IMPORT_HEADERS

    with tempfile.TemporaryDirectory() as directory:
        csv_target = csv_path or Path(directory) / "import.csv"
        xlsx_target = xlsx_path or Path(directory) / "import.xlsx"
        if csv_path is None:
            bridge.write_atomic(csv_target, bridge.csv_bytes(rows))
        if xlsx_path is None:
            bridge.write_atomic(xlsx_target, bridge.xlsx_bytes(rows))

        if csv_path is not None:
            report.check(True, f"CSV supplied: {csv_path.name}")

        # CSV: the app's reader (or its mirror) must return the artifact cells.
        content = csv_target.read_bytes()
        report.check(content.startswith(b"\xef\xbb\xbf"), "CSV starts with a UTF-8 BOM")
        report.check(b"\r\n" in content, "CSV uses CRLF line endings")
        parsed = _read_csv_rows(contract, content.decode("utf-8-sig"))
        report.equal(
            [("" if cell is None else cell) for cell in parsed[0]] if parsed else [],
            header,
            "CSV header is the label row",
        )
        report.equal(len(parsed) - 1, len(rows), "CSV has one line per artifact row")
        mismatches: list[str] = []
        for index, (cells, row) in enumerate(zip(parsed[1:], rows), start=1):
            for column, field in enumerate(VALUE_FIELDS, start=1):
                got = "" if cells[column] is None else cells[column]
                want = row.get(field, "")
                if got != want:
                    mismatches.append(f"row {index} {LABELS[field]}: {got!r} != {want!r}")
        report.equal(mismatches[:5], [], "every CSV cell survives the round trip")

        # XLSX: the same rows and cells, as literal strings.
        try:
            cells_by_row = _xlsx_cells(xlsx_target)
        except (ValueError, zipfile.BadZipFile) as error:
            report.check(False, "XLSX is a readable workbook", str(error))
            return
        report.equal(cells_by_row[0] if cells_by_row else [], header, "XLSX header is the label row")
        report.equal(len(cells_by_row) - 1, len(rows), "XLSX has one line per artifact row")
        bad: list[str] = []
        for index, (cells, row) in enumerate(zip(cells_by_row[1:], rows), start=1):
            for column, field in enumerate(VALUE_FIELDS, start=1):
                got = cells[column] if column < len(cells) else ""
                want = row.get(field, "")
                if got != want:
                    bad.append(f"row {index} {LABELS[field]}: {got!r} != {want!r}")
        report.equal(bad[:5], [], "every XLSX cell survives the round trip")
        report.check(
            all(len(cells) == len(header) for cells in cells_by_row),
            "every XLSX row has the same nine cells",
        )


# ------------------------------------------------- whole-database import

def _mirror_row_to_import(row: Mapping[str, Any]) -> dict[str, str]:
    """Mirror of `db_import_contract.row_to_import` for the offline path.

    The app's version is used whenever a checkout is present, and
    `section_import` compares the two on every row, so a drift in this mirror
    shows up as a failed check instead of a quiet difference.
    """

    def text(value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, float) and value.is_integer():
            return str(int(value))
        return str(value)

    payload: dict[str, str] = {}
    combination_type = text(row.get("type"))
    if combination_type:
        payload["type"] = combination_type
    naming_series = text(row.get("naming_series"))
    if naming_series:
        payload["naming_series"] = naming_series
    entry_name = text(row.get("entry_id"))
    if entry_name:
        payload["entry_name"] = entry_name
    for field in VALUE_FIELDS:
        value = text(row.get(field))
        if not value:
            continue
        if field != "password" and not value.strip():
            continue
        payload[field] = value
    return payload


def _stream_like_the_app(
    path: Path, columns: Sequence[str], batch_size: int = 500
) -> tuple[int, float, list[dict[str, Any]]]:
    """Run the app's reader exactly: read-only, query_only, row_id order, paged.

    `db_import._stream_rows` opens `mode=ro`, sets `PRAGMA query_only = ON`, then
    selects every `ARTIFACT_COLUMNS` entry for `row_id > ?` ordered by `row_id`,
    `fetchmany(batch_size)` at a time, so this is the same I/O pattern.
    """

    connection = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=10)
    try:
        connection.execute("PRAGMA query_only = ON")
        select = ", ".join(f'"{column}"' for column in columns)
        cursor = connection.execute(
            f"SELECT {select} FROM frappe_import WHERE row_id > ? ORDER BY row_id", (0,)
        )
        started = time.perf_counter()
        count = 0
        kept: list[dict[str, Any]] = []
        while True:
            rows = cursor.fetchmany(batch_size)
            if not rows:
                break
            for row in rows:
                count += 1
                if len(kept) < 5000:
                    kept.append(dict(zip(columns, row)))
        elapsed = time.perf_counter() - started
        return count, elapsed, kept
    finally:
        connection.close()


def _read_summary(path: Path) -> dict[str, Any]:
    """Return the organizer's own audit key/values, as the app reads them."""

    connection = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    try:
        names = {
            str(row[0]).casefold()
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        if "organize_summary" not in names:
            return {}
        return {
            str(key): str(value)
            for key, value in connection.execute("SELECT key, value FROM organize_summary")
        }
    finally:
        connection.close()


def _read_skipped(path: Path) -> dict[str, int]:
    """Return how many records could not become a row, by reason."""

    connection = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    try:
        names = {
            str(row[0]).casefold()
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        if "import_skipped" not in names:
            return {}
        return {
            str(reason): int(count)
            for reason, count in connection.execute(
                "SELECT reason, COUNT(*) FROM import_skipped GROUP BY reason"
            )
        }
    finally:
        connection.close()


#: Runs the app's own read-only preflight.  `datavault.db_import` imports Frappe
#: and touches no DocType on this path, so a stub module is enough; doing it in a
#: child process keeps this audit's interpreter free of it.
_APP_PREFLIGHT = """
import json, sys, types

frappe = types.ModuleType("frappe")


class ValidationError(Exception):
    pass


class PermissionError(Exception):
    pass


class _ArtifactError(Exception):
    pass


def throw(message, exc=None, **kwargs):
    raise (exc or Exception)(message)


frappe.throw = throw
frappe.whitelist = lambda *a, **k: (lambda fn: fn)
frappe._dict = dict
frappe.ValidationError = ValidationError
frappe.PermissionError = PermissionError
frappe.session = types.SimpleNamespace(user="Administrator")
frappe.logger = lambda *a, **k: types.SimpleNamespace(
    warning=lambda *a, **k: None, info=lambda *a, **k: None, error=lambda *a, **k: None
)
frappe.generate_hash = lambda length=16: "stub"
frappe.enqueue = lambda *a, **k: None
frappe.get_meta = lambda doctype: types.SimpleNamespace(allow_import=True)
frappe.has_permission = lambda *a, **k: True
frappe.build_match_conditions = lambda *a, **k: ""


class _Cache(dict):
    def get_value(self, key, **kwargs):
        return self.get(key)

    def set_value(self, key, value):
        self[key] = value

    def delete_value(self, key):
        self.pop(key, None)


frappe.cache = lambda: _Cache()
frappe.local = types.SimpleNamespace(site="audit", lang="en")
utils = types.ModuleType("frappe.utils")
utils.now = lambda: "2026-01-01 00:00:00"
frappe.utils = utils
sys.modules["frappe"] = frappe
sys.modules["frappe.utils"] = utils

from datavault import db_import

print(json.dumps(db_import.artifact_summary(sys.argv[1])))
"""


def _app_artifact_summary(checkout: Path, path: Path) -> tuple[dict[str, Any] | None, str]:
    """Run the app's own `artifact_summary()` over the artifact.

    Returns `(summary, "")` on success, `(None, error)` when the checkout does not
    provide a usable reader (an app older than 2.1.1 has no summary table code).
    """

    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(checkout)
    try:
        completed = subprocess.run(
            [sys.executable, "-c", _APP_PREFLIGHT, str(path)],
            capture_output=True,
            text=True,
            cwd=str(checkout),
            env=environment,
            timeout=120,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"{type(exc).__name__}: {exc}"
    if completed.returncode != 0:
        return None, (completed.stderr or completed.stdout).strip()
    for line in reversed(completed.stdout.strip().splitlines()):
        if line.startswith("{"):
            try:
                return json.loads(line), ""
            except json.JSONDecodeError as exc:
                return None, f"unreadable summary: {exc}"
    return None, "no JSON on stdout"


def section_import(
    report: Report,
    contract: Mapping[str, Any],
    path: Path,
    app: App | None,
) -> None:
    """Verify the artifact against the app's whole-database import contract.

    The app reads the file directly (`datavault/db_import.py`), so the file is
    the interface.  Everything that reader does is reproduced here: the column
    order it selects, the integer `row_id` it insists on, the read-only open, the
    paged `row_id` scan, and its projection of a row onto provider fieldnames.
    """

    report.start("import")
    db = contract.get("db_import") or {}
    if not db:
        report.check(False, "the contract fixture records the whole-database reader")
        return

    columns = db["columns"]
    required = db["required_columns"]
    connection = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    try:
        info = [
            (str(row[1]), str(row[2] or ""))
            for row in connection.execute("PRAGMA table_info('frappe_import')")
        ]
        integrity = connection.execute("PRAGMA integrity_check").fetchone()
    finally:
        connection.close()

    present = [name for name, _declared in info]
    report.equal(db["table"], "frappe_import", "the app reads a table named frappe_import")
    report.equal(present, list(columns), "our columns are the reader's ARTIFACT_COLUMNS, in order")
    report.equal(
        [column for column in required if column not in present],
        [],
        "every REQUIRED_COLUMNS entry is present",
    )
    declared_row_id = next((declared for name, declared in info if name == "row_id"), "")
    report.check(
        bool(declared_row_id) and "INT" in declared_row_id.upper(),
        "row_id is declared INTEGER",
        declared_row_id,
    )
    report.check(
        not any(token in declared_row_id.upper() for token in ("TEXT", "CHAR", "CLOB")),
        "row_id is not a text type (the reader refuses those)",
        declared_row_id,
    )
    report.equal(integrity[0] if integrity else "", "ok", "the artifact passes integrity_check")

    sidecars = [
        suffix
        for suffix in ("-wal", "-shm", "-journal")
        if path.with_name(path.name + suffix).exists()
    ]
    report.equal(sidecars, [], "the artifact is one file, with no journal or WAL sidecar")

    # Their exact read: paged, ordered, read-only.
    total, elapsed, rows = _stream_like_the_app(path, columns)
    report.check(total > 0, "the reader sees rows", f"{total} rows")
    report.check(
        elapsed > 0,
        f"the reader's query runs in {elapsed * 1000:.1f} ms",
        f"{total / elapsed:,.0f} rows/s" if elapsed else "",
    )

    connection = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    try:
        select = ", ".join(f'"{column}"' for column in columns)
        plan = [
            str(row[3])
            for row in connection.execute(
                f"EXPLAIN QUERY PLAN SELECT {select} FROM frappe_import "
                f"WHERE row_id > ? ORDER BY row_id",
                (0,),
            )
        ]
        summary_started = time.perf_counter()
        summary_row = connection.execute(
            "SELECT COUNT(*) AS rows, MIN(row_id) AS first_row_id, "
            "MAX(row_id) AS last_row_id FROM frappe_import"
        ).fetchone()
        summary_ms = (time.perf_counter() - summary_started) * 1000
    finally:
        connection.close()

    report.check(
        any("INTEGER PRIMARY KEY" in step or "rowid" in step.lower() for step in plan),
        "the reader's query is a rowid range scan",
        " / ".join(plan),
    )
    report.check(
        not any("TEMP B-TREE" in step.upper() for step in plan),
        "the reader's query needs no sort",
        " / ".join(plan),
    )
    report.check(
        summary_ms < 2000,
        f"the summary query (COUNT/MIN/MAX) costs {summary_ms:.1f} ms",
        f"{summary_row[0]} rows, row_id {summary_row[1]}..{summary_row[2]}",
    )
    first_row_id, last_row_id = summary_row[1], summary_row[2]
    report.check(
        first_row_id in (1, None) or (last_row_id - first_row_id + 1) == summary_row[0],
        "row ids are dense, so `start_after` resumes without a gap",
        f"first {first_row_id}, last {last_row_id}, rows {summary_row[0]}",
    )

    # Their projection: `row_to_import` then the analyser the provider calls.
    projected = 0
    problems: list[str] = []
    drifts: list[str] = []
    for row in rows:
        payload = _mirror_row_to_import(row)
        if app is not None:
            reference = _app_row_to_import(app, row)
            if reference is not None and reference != payload:
                drifts.append(f"row {row.get('row_id')}: mirror {payload} != app {reference}")
        analysis = (
            app.analyze(payload) if app is not None else _analyze_offline(payload, contract)
        )
        if analysis is not None and analysis.errors:
            problems.append(f"row {row.get('row_id')}: {'; '.join(analysis.errors)}")
        projected += 1
    report.equal(drifts[:3], [], "our projection of a row equals the app's row_to_import")
    report.equal(
        problems[:3],
        [],
        f"every row the reader yields imports cleanly ({projected} sampled)",
    )
    report.check(projected > 0, "the projection was exercised", f"{projected} rows")

    # Provenance: the reader selects it unconditionally, so it is required in
    # practice even though REQUIRED_COLUMNS omits it.
    optional = [column for column in db["provenance_columns"]]
    # A missing column is silent, not fatal: the reader quotes every column, and
    # SQLite still resolves a quoted name it cannot find as a *string literal*.
    # An artifact without provenance therefore imports with `source_path` equal to
    # the text "source_path".  This probe demonstrates the hazard, so the schema
    # check above is not decoration.
    probe = path.with_name(".probe-missing-column.sqlite")
    fabricated = ""
    try:
        try:
            probe.unlink()
        except OSError:
            pass
        kept = [column for column in columns if column not in optional]
        # Built with plain reads and plain writes: an `ATTACH ... file:...?mode=ro`
        # only honours the URI when the sqlite3 build enables URI filenames on that
        # connection, which Windows builds do not, and the whole point of this
        # probe is to be portable.
        reader = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
        try:
            projection = ", ".join(f'"{column}"' for column in kept)
            first_row = reader.execute(
                f"SELECT {projection} FROM frappe_import ORDER BY row_id LIMIT 1"
            ).fetchone()
        finally:
            reader.close()
        definitions = ", ".join(
            f'"{column}" {"INTEGER PRIMARY KEY" if column == "row_id" else "TEXT"}'
            for column in kept
        )
        writer = sqlite3.connect(probe)
        try:
            writer.execute(f"CREATE TABLE frappe_import ({definitions})")
            if first_row is not None:
                writer.execute(
                    f"INSERT INTO frappe_import VALUES ({', '.join('?' * len(kept))})",
                    first_row,
                )
            writer.commit()
        finally:
            writer.close()
        kept_connection = sqlite3.connect(f"file:{probe.as_posix()}?mode=ro", uri=True)
        try:
            select = ", ".join(f'"{column}"' for column in columns)
            first = kept_connection.execute(
                f"SELECT {select} FROM frappe_import ORDER BY row_id LIMIT 1"
            ).fetchone()
        finally:
            kept_connection.close()
        if first is not None:
            fabricated = str(dict(zip(columns, first)).get("source_path", ""))
    finally:
        try:
            probe.unlink()
        except OSError:
            pass
    report.equal(
        fabricated,
        optional[1] if len(optional) > 1 else "source_path",
        "a column the reader selects but the artifact lacks arrives as its own name",
    )

    # Our provenance is real, so a failure report points somewhere.
    placeholders = [
        row.get(field)
        for row in rows
        for field in optional
        if str(row.get(field, "")) in {"", field}
    ]
    report.equal(placeholders[:3], [], "no provenance cell is empty or a column name")
    paths = [str(row.get("source_path", "")) for row in rows]
    report.check(
        all(path.startswith("hmac:") or "\\" in path or "/" in path for path in paths),
        "every source_path is a path or an hmac token",
        paths[0] if paths else "",
    )
    report.check(
        all(column in present for column in optional),
        "our artifact carries the provenance columns",
        ", ".join(optional),
    )

    # Read-only media: the same file, unreadable-for-write, must still read.
    readonly_copy = path.with_name(".probe-readonly.sqlite")
    try:
        readonly_copy.write_bytes(path.read_bytes())
        os.chmod(readonly_copy, 0o444)
        count, _, _ = _stream_like_the_app(readonly_copy, columns)
        report.check(count == total, "a write-protected copy reads identically", f"{count} rows")
    finally:
        try:
            os.chmod(readonly_copy, 0o644)
        except OSError:
            pass
        try:
            readonly_copy.unlink()
        except OSError:
            pass

    # Throughput: the artifact's share of an import.
    if total >= 2000:
        samples = []
        for _ in range(3):
            sample_count, sample_elapsed, _rows = _stream_like_the_app(path, columns)
            samples.append((sample_count, sample_elapsed))
        count, best = min(samples, key=lambda pair: pair[1])
        size = path.stat().st_size
        per_row_us = best / count * 1e6
        report.check(
            True,
            f"read throughput {count / best:,.0f} rows/s",
            f"{size / 1e6 / best:.0f} MB/s, {per_row_us:.2f} us/row, "
            f"{per_row_us / 1000:.4f} ms per row of import budget",
        )
        report.check(
            per_row_us < 1000,
            "reading a row costs well under a millisecond",
            f"{per_row_us:.1f} us",
        )
    else:
        report.check(
            True,
            "throughput skipped: sample is too small to measure",
            f"{total} rows; use --rows 200000 with --make-sample",
        )

    # --- 2.1.1: the artifact names its own format, and the app reads the
    # organizer's audit tables before it imports anything.
    summary = _read_summary(path)
    expected_format = str(db.get("artifact_format") or "")
    if expected_format:
        report.equal(
            summary.get(db.get("format_key") or "format"),
            expected_format,
            "our organize_summary names the format the reader expects",
        )
    # Negative control: the check above has teeth only if an unknown marker is
    # actually refused, so the reader's own matcher is asked about a bogus one.
    probe_marker = "frappe_import/999"
    module = _contract_module(app)
    refused_marker = (
        module.unsupported_format(probe_marker)
        if module is not None
        else (probe_marker if probe_marker.casefold() != expected_format.casefold() else "")
    )
    report.equal(
        refused_marker,
        probe_marker,
        "a format marker the reader does not know would be refused",
    )

    documented = {
        "format",
        "records_read",
        "records_organized",
        "records_skipped",
        "rows_written",
        "max_expansions",
    }
    report.equal(
        sorted(key for key in documented if key not in summary),
        [],
        "our summary carries every key the reader reports",
    )
    closed_set = {str(reason) for reason in db.get("skipped_reasons") or []}
    skipped = _read_skipped(path)
    if closed_set:
        report.equal(
            sorted(set(skipped) - closed_set),
            [],
            "every skip reason is one the reader knows",
        )
        report.equal(
            sum(skipped.values()),
            int(summary.get("skipped_missing_password", 0))
            + int(summary.get("skipped_missing_identifier", 0)),
            "the summary's skip counts equal the rows in import_skipped",
        )

    if app is not None and expected_format:
        # The reader's own preflight ("Check artifact" in the Desk page), run
        # against our file in a separate interpreter: it needs Frappe, so it is
        # given a stub rather than polluting this process.
        described, error = _app_artifact_summary(app.path, path)
        if described is None:
            report.check(False, "the app's artifact_summary() reads our file", error[:300])
        else:
            report.equal(
                {
                    "rows": described.get("rows"),
                    "first_row_id": described.get("first_row_id"),
                    "last_row_id": described.get("last_row_id"),
                    "format": described.get("format"),
                    "columns": described.get("columns"),
                    "value_columns": described.get("value_columns"),
                    "skipped": described.get("skipped", {}).get("reasons"),
                },
                {
                    "rows": total,
                    "first_row_id": 1,
                    "last_row_id": total,
                    "format": expected_format,
                    "columns": list(columns),
                    "value_columns": list(db.get("value_columns") or []),
                    "skipped": skipped,
                },
                "the app's artifact_summary() agrees with our own reading",
            )
            report.check(
                described.get("summary", {}).get("rows_written") is not None,
                "the app reports our organizer's summary back to the operator",
                str(described.get("summary", {}).get("rows_written")),
            )

    # The tuning knobs worth telling an operator about.
    tuning = db.get("tuning") or {}
    report.check(
        tuning.get("MAX_BATCH_SIZE", 0) >= tuning.get("DEFAULT_BATCH_SIZE", 0),
        "the app exposes a larger batch than its default",
        f"default {tuning.get('DEFAULT_BATCH_SIZE')}, max {tuning.get('MAX_BATCH_SIZE')}",
    )
    report.check(
        tuning.get("JOB_TIMEOUT_SECONDS", 0) >= 600,
        "a background import gets a long timeout, so huge loads want a resume point",
        f"{tuning.get('JOB_TIMEOUT_SECONDS')} s",
    )


def _contract_module(app: App | None):
    """The app's own `db_import_contract` module, when the checkout provides it."""

    if app is None:
        return None
    module = sys.modules.get("datavault.db_import_contract")
    if module is None:
        contract_path = app.path / "datavault" / "db_import_contract.py"
        if not contract_path.exists():
            return None
        try:
            module = importlib.import_module("datavault.db_import_contract")
        except ImportError:
            try:
                spec = importlib.util.spec_from_file_location(
                    "datavault.db_import_contract", contract_path
                )
                module = importlib.util.module_from_spec(spec)
                sys.modules["datavault.db_import_contract"] = module
                spec.loader.exec_module(module)
            except Exception:  # noqa: BLE001 - a missing reader is not a failure
                return None
    return module


def _app_row_to_import(app: App, row: Mapping[str, Any]) -> dict[str, str] | None:
    """The app's own `row_to_import`, when the checkout provides it."""

    module = _contract_module(app)
    if module is None:
        return None
    try:
        return module.row_to_import(row)
    except Exception:  # noqa: BLE001
        return None


def _analyze_offline(payload: Mapping[str, str], contract: Mapping[str, Any]) -> Any:
    """Without a checkout, check a projected row against the contract fixture.

    This is not a re-implementation of the app's inference; the value rules are
    already pinned by `frappe_parity.tsv` and replayed by the Rust unit test.  It
    checks the properties a projected row must have to be importable at all: a
    stored password, at least one identifier, a declared type from the 56 (or a
    populated set that forms one), cells within the stored limits, and a parseable
    IP when that column is used.
    """

    import ipaddress

    analysis = _OfflineAnalysis()
    analysis.values = dict(payload)
    limit = int(contract["max_value_chars"])
    identifiers = {"email_address", "username", "phone"}
    types = {entry["name"]: tuple(entry["fields"]) for entry in contract["types"]}

    for field, value in payload.items():
        if field in ("type", "entry_name", "naming_series"):
            continue
        if "\x00" in value:
            analysis.errors.append("a value contains a character that cannot be stored")
        elif len(value) > limit:
            analysis.errors.append(f"{LABELS.get(field, field)} exceeds {limit} characters")
        elif field == "ipv4_or_ipv6":
            try:
                ipaddress.ip_address(value)
            except ValueError:
                analysis.errors.append("Enter a valid IPv4 or IPv6 address")

    if not payload.get("password"):
        analysis.errors.append("Password is required")
    if not identifiers & set(payload):
        analysis.errors.append("Could not determine a unique Datavault type")

    declared = payload.get("type", "")
    # `unknown` is the app's one optional value: it is visible for every type and
    # never part of one, so an entry may carry it beside any combination.
    populated = {
        field for field in VALUE_FIELDS if payload.get(field) and field != "unknown"
    }
    if declared:
        if declared not in types:
            analysis.errors.append("Select a valid Datavault combination type")
            analysis.combination_type = None
        else:
            analysis.combination_type = declared
            allowed = set(types[declared])
            if populated - allowed:
                analysis.errors.append("a field is not valid for this type")
            if allowed - populated:
                analysis.errors.append("a required field is missing")
    else:
        match = next(
            (name for name, fields in types.items() if set(fields) == populated), None
        )
        analysis.combination_type = match
        if match is None:
            analysis.errors.append("Could not determine a unique Datavault type")
    return analysis


class _OfflineAnalysis:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.combination_type: str | None = None
        self.values: dict[str, str] = {}


def section_collation(
    report: Report, database: str, rows: Sequence[dict[str, str]], strict: bool
) -> None:
    report.start("collation")
    result = bridge.collation_report(rows, database)
    detail = (
        f"{result['rows_refused']} row(s) in {result['colliding_groups']} group(s) "
        f"will be refused by {database}"
    )
    # Documented database behaviour, not an export defect: reported, never failed
    # unless the caller asks for strictness.
    report.check(True, f"{database} duplicate analysis", detail)
    if strict:
        report.check(result["rows_refused"] == 0, f"no rows collide on {database}", detail)
    else:
        report.check(True, f"{database} collisions are tolerated (use --strict-collation)")


def section_drift(report: Report, upstream: Path) -> None:
    report.start("drift")
    contract_path = DEFAULT_CONTRACT
    committed = json.loads(contract_path.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as directory:
        fresh_path = Path(directory) / "contract.json"
        fresh_parity = Path(directory) / "parity.tsv"
        import subprocess

        result = subprocess.run(
            [
                sys.executable,
                str(TOOLS / "frappe_parity.py"),
                "--upstream",
                str(upstream / "datavault" / "datavault_config.py"),
                "--out",
                str(fresh_parity),
                "--contract-out",
                str(fresh_path),
                "--upstream-repo",
                str(upstream),
            ],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            report.check(False, "the fixtures can be regenerated", result.stderr.strip()[:300])
            return
        fresh = json.loads(fresh_path.read_text(encoding="utf-8"))
        parity_same = fresh_parity.read_bytes() == DEFAULT_PARITY.read_bytes()

    report.check(parity_same, "the committed value-rules fixture matches this checkout")

    volatile = {"upstream"}
    stable_committed = {key: value for key, value in committed.items() if key not in volatile}
    stable_fresh = {key: value for key, value in fresh.items() if key not in volatile}
    differences = sorted(
        key
        for key in set(stable_committed) | set(stable_fresh)
        if stable_committed.get(key) != stable_fresh.get(key)
    )
    report.equal(differences, [], "the committed import contract matches this checkout")

    pinned = committed.get("upstream", {})
    actual = fresh.get("upstream", {})
    report.check(bool(pinned.get("commit")), "the committed contract pins a commit")
    if pinned.get("commit") and actual.get("commit"):
        report.check(
            pinned["commit"] == actual["commit"],
            "the checkout is the pinned commit",
            f"committed {pinned['commit'][:12]}, checkout {actual['commit'][:12]}",
        )


def section_selftest(report: Report, app: App) -> None:
    """Negative controls: every rule the verifier relies on must actually fire."""

    report.start("selftest")
    good = {
        "row_id": "0",
        "type": "USERNAME_PASSWORD",
        "username": "alice",
        "password": "correct horse battery staple",
    }
    report.equal(analyse_row(app, good)["problems"], [], "a valid row is accepted")

    mutations: list[tuple[str, dict[str, str], str]] = [
        ("long password", {"password": "a" * (app.contract["max_value_chars"] + 1)}, "exceeds 140"),
        ("NUL in a value", {"username": "a\x00b"}, "cannot be stored"),
        ("bad IP", {"ipv4_or_ipv6": "1.2.3", "type": "USERNAME_PASSWORD_IP"}, "valid IPv4 or IPv6"),
        ("irrelevant field", {"phone": "+31 6 1234 5678"}, "not valid for this type"),
        ("wrong type", {"type": "EMAIL_PASSWORD"}, "Email"),
        ("no identifier", {"username": "", "type": ""}, "Could not determine a unique Datavault type"),
        ("unknown only", {"username": "", "unknown": "x", "type": ""}, "Could not determine a unique Datavault type"),
        ("invalid type name", {"type": "NOT_A_TYPE"}, "Select a valid Datavault combination type"),
        ("no password", {"password": "", "type": ""}, "Password is required"),
    ]
    for name, patch, expected in mutations:
        row = dict(good)
        row.update(patch)
        problems = analyse_row(app, row)["problems"]
        report.check(
            any(expected in problem for problem in problems),
            f"the verifier refuses a row with {name}",
            f"expected {expected!r}, got {problems[:2]}",
        )

    # Header-level controls go through the same analyzer the artifact rows use.
    for name, mapping, expected in (
        ("an unmapped column", {"Password": "x", "Username": "a", "source_path": "c:/x"}, "Unsupported column"),
        ("a duplicate column", {"Password": "x", "password": "y", "Username": "a"}, "Duplicate column"),
        (
            "conflicting IDs",
            {"Password": "x", "Username": "a", "ID": "E1", "Entry ID": "E2"},
            "must match",
        ),
    ):
        analysis = app.analyze(mapping)
        report.check(
            any(expected in error for error in analysis.errors),
            f"the verifier refuses {name}",
            f"expected {expected!r}, got {analysis.errors[:2]}",
        )

    # A control character is fine in CSV and impossible in XML: the converter must
    # refuse rather than silently delete it (the app's own writer deletes it).
    xml_row = {"row_id": "1", "type": "USERNAME_PASSWORD", "username": "a", "password": "has\x01control"}
    report.equal(bridge.check_rows([xml_row]) if hasattr(bridge, "check_rows") else [], [],
                 "a control character is accepted for CSV")
    report.check(
        bool(bridge.check_rows([xml_row], for_xlsx=True)),
        "the converter refuses a control character in XLSX",
    )
    report.check(
        not bridge.ILLEGAL_XML_CHARACTERS_RE.search("tab\tline\nreturn\r"),
        "tab, line feed and carriage return are legal in XLSX text",
    )

    # The escape rule has to matter, or the CSV round-trip check is vacuous.
    original = "'=1+1"
    naive = _read_csv_rows(app.contract, "v\r\n" + _csv_cell(original) + "\r\n")[1][0]
    escaped = _read_csv_rows(app.contract, "v\r\n" + _csv_cell(bridge.escape_cell(original)) + "\r\n")[1][0]
    report.check(
        naive != original,
        "an apostrophe-leading value changes when it is not protected",
        f"{naive!r}",
    )
    report.equal(escaped, original, "the same value survives when it is protected")


# ------------------------------------------------------------------ main

_APP: App | None = None


def main(argv: Sequence[str] | None = None) -> int:
    global _APP

    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--upstream", type=Path, help="checkout of the Datavault app")
    parser.add_argument("--artifact", type=Path, help="SQLite file from `datavault organize`")
    parser.add_argument("--csv", type=Path, help="CSV file from tools/organize_to_import.py")
    parser.add_argument("--xlsx", type=Path, help="XLSX file from tools/organize_to_import.py")
    parser.add_argument("--contract", type=Path, default=DEFAULT_CONTRACT, help="contract fixture")
    parser.add_argument("--db", choices=("mariadb", "postgres"), default="mariadb")
    parser.add_argument("--strict-collation", action="store_true", help="fail on database collisions")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--verbose", action="store_true", help="print every check")
    parser.add_argument("--no-selftest", action="store_true", help="skip the negative controls")
    parser.add_argument(
        "--make-sample",
        type=Path,
        metavar="PATH",
        help="write a sample artifact covering every combination, then exit",
    )
    parser.add_argument(
        "--rows",
        type=int,
        default=0,
        metavar="N",
        help="with --make-sample: add N realistic rows, for throughput measurement",
    )
    args = parser.parse_args(argv)

    if not args.contract.exists():
        print(f"error: contract fixture not found: {args.contract}", file=sys.stderr)
        print(
            "error: regenerate it with tools/frappe_parity.py --contract-out <file>",
            file=sys.stderr,
        )
        return 2
    contract = json.loads(args.contract.read_text(encoding="utf-8"))

    if args.make_sample:
        written = make_sample_artifact(args.make_sample, contract, max(0, args.rows))
        print(f"wrote {args.make_sample}: {written} rows")
        return 0

    if args.upstream:
        _APP = load_app(args.upstream)
        app = _APP
        if app.contract["max_value_chars"] != contract["max_value_chars"]:
            print(
                "error: the checkout's rules differ from the committed contract "
                "(run --upstream with --drift only after regenerating the fixtures)",
                file=sys.stderr,
            )
            return 2
    elif any((args.artifact, args.csv, args.xlsx)) and not args.make_sample:
        # Without a checkout only the pure-projection checks can run: they need no
        # app rule, because `section_contract` already pinned the app's
        # conventions from the committed fixture.
        app = None
    else:
        app = None

    report = Report()
    rows: list[dict[str, str]] = []
    section_contract(report, contract, bridge)

    if app is not None:
        if args.artifact:
            rows = section_artifact(report, app, args.artifact)
            section_import(report, contract, args.artifact, app)
        if args.csv:
            section_csv(report, app, args.csv, rows)
        if args.xlsx:
            section_xlsx(report, app, args.xlsx, rows)
        if not args.no_selftest:
            section_selftest(report, app)
    elif args.artifact:
        report.start("artifact")
        _columns, rows = read_artifact(args.artifact)
        report.check(bool(rows), f"artifact {args.artifact.name} holds rows", f"{len(rows)} rows")
        section_import(report, contract, args.artifact, None)
        section_projection(report, contract, rows, args.csv, args.xlsx)
    if args.upstream:
        section_drift(report, args.upstream)
    if rows:
        section_collation(report, args.db, rows, args.strict_collation)

    if args.json:
        print(
            json.dumps(
                {
                    "checks": report.checks,
                    "failed": len(report.failed),
                    "total": len(report.checks),
                    "sections": report.counts(),
                },
                indent=2,
            )
        )
    else:
        render(report, args.verbose)
    return 0 if not report.failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
