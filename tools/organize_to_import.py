#!/usr/bin/env python3
"""Turn a `datavault organize` artifact into the file the app actually imports.

`datavault organize --output import.sqlite` produces a SQLite staging database.
The Frappe "Datavault" app never reads SQLite: it refuses SQLite sites at
installation (`docs/DATABASES.md`: "Other databases, such as SQLite, are refused
during installation") and its only bulk entry point is **Data Import**, which
accepts `.csv`, `.xls` and `.xlsx`.  This script is the last mile between the two:
it projects `frappe_import` into a spreadsheet with

* the eight value columns under the labels the importer maps
  (`Url Name`, `Domain Name`, `Email Address`, `Username`, `Phone`, `Password`,
  `Ipv4 OR Ipv6`, `Unknown`) plus `Type`;
* no other column -- a populated column the importer cannot map is a row error
  ("Unsupported column"), and an unmapped column with data would be dropped;
* cell text exactly as the artifact holds it, including password whitespace;
* Frappe's CSV formula conventions, so a password that starts with `=`, `+`,
  `-`, `@`, tab or carriage return survives both Excel and the importer's own
  reader: such a cell is prefixed with an apostrophe, and a value that already
  starts with a quote-then-trigger is written with one more apostrophe, which is
  exactly what `protect_csv_marker`/`read_csv_rows` in the app do;
* an XLSX sheet whose text cells are written as literal strings, never formulas,
  with carriage returns escaped as `&#13;` so an XML round trip cannot turn
  `\r=1+1` into `\n=1+1`.

Everything here is a projection: no value is rewritten, trimmed, folded, joined
or dropped.  A row that the artifact holds but this script cannot express is
reported and the run fails, rather than silently shrinking the import.

Usage (Windows PowerShell):

    python .\\tools\\organize_to_import.py --artifact .\\import.sqlite --csv .\\import.csv
    python .\\tools\\organize_to_import.py --artifact .\\import.sqlite --xlsx .\\import.xlsx
    python .\\tools\\organize_to_import.py --artifact .\\import.sqlite --csv .\\import.csv `
        --check .\\tools\\verify_frappe_compat.py

Then: Frappe Desk -> Datavault Entry -> Import Excel (or Data Import) -> upload the
file -> Insert New Records.  Read `docs/FRAPPE_COMPATIBILITY.md` first: it lists the
two documented cases where the *database* refuses a row (MariaDB case/accent/
trailing-space collisions), which no export can avoid.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import sqlite3
import sys
import unicodedata
import zipfile
from pathlib import Path
from typing import Iterable, Sequence

# The eight value fields, in the app's `VALUE_FIELDS` order, with the labels its
# importer maps (import_provider._IMPORT_LABELS).  `Type` comes first, as in the
# app's own Excel export.
VALUE_FIELDS: tuple[tuple[str, str], ...] = (
    ("url_name", "Url Name"),
    ("domain_name", "Domain Name"),
    ("email_address", "Email Address"),
    ("username", "Username"),
    ("phone", "Phone"),
    ("password", "Password"),
    ("ipv4_or_ipv6", "Ipv4 OR Ipv6"),
    ("unknown", "Unknown"),
)

# Columns of the artifact this script reads.  Anything else is carried in the
# artifact but cannot be projected: the importer treats an unknown populated
# column as an error, so it must not be written.
READ_COLUMNS = ("row_id", "type") + tuple(field for field, _ in VALUE_FIELDS)

# `datavault/datavault_config.py` caps a stored value at 140 characters and
# `export_utils.FORMULA_TRIGGER_CHARS` decides which cells need the apostrophe;
# both are pinned in tests/fixtures/frappe_import_contract.json.
MAX_VALUE_CHARS = 140
FORMULA_TRIGGER_CHARS = ("=", "+", "-", "@", "\t", "\r")

# Frappe/openpyxl refuse these in XML; the app's own XLSX writer removes them.
ILLEGAL_XML_CHARACTERS_RE = re.compile(
    r"[\000-\010]|[\013-\014]|[\016-\037]|\uFEFF|\uFFFE|\uFFFF|[\uD800-\uDFFF]"
)

SHEET_NAME = "Datavault"
ARTIFACT_TABLE = "frappe_import"

# An artifact cell must never hold a joined list: `datavault organize` explodes
# multi-value fields into rows instead (its contract), and the importer would
# store a joined string as one credential value.
JOINER = " | "


class ContractError(Exception):
    """A row in the artifact cannot be expressed as an import row."""


def escape_cell(value: str) -> str:
    """Apply the app's CSV conventions to one cell.

    Mirrors `export_utils.protect_csv_marker` followed by
    `export_utils.escape_formula_injection`, in that order:

    * `'=x`      -> `''=x`  (otherwise the reader strips the quote and returns `=x`)
    * `=x`, `+x`, `-x`, `@x`, `\\tx`, `\\rx` -> `'` + value
    """

    if value.startswith("'") and value.lstrip("'").startswith(FORMULA_TRIGGER_CHARS):
        value = "'" + value
    if value.startswith(FORMULA_TRIGGER_CHARS):
        value = "'" + value
    return value


def fold_for_collation(value: str, *, accents: bool) -> str:
    """Approximate the value key a database collation compares.

    MariaDB's default `utf8mb4_unicode_ci` ignores case, accents and trailing
    spaces.  PostgreSQL compares text exactly; the app itself folds case for
    domains, email addresses and IP addresses only.
    """

    folded = value.rstrip(" ")
    if accents:
        folded = "".join(
            character
            for character in unicodedata.normalize("NFD", folded)
            if not unicodedata.combining(character)
        )
    return folded.casefold()


def read_artifact(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    """Read `frappe_import` read-only, refusing anything unexpected."""

    if not path.exists():
        raise ContractError(f"artifact not found: {path}")
    uri = f"file:{path.as_posix()}?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    try:
        tables = {
            name
            for (name,) in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        if ARTIFACT_TABLE not in tables:
            raise ContractError(
                f"{path} has no {ARTIFACT_TABLE} table "
                f"(found: {', '.join(sorted(tables)) or 'nothing'})"
            )
        columns = [row[1] for row in connection.execute(f"PRAGMA table_info({ARTIFACT_TABLE})")]
        missing = [column for column in READ_COLUMNS if column not in columns]
        if missing:
            raise ContractError(
                f"{ARTIFACT_TABLE} is missing column(s) {', '.join(missing)} "
                f"(has: {', '.join(columns)})"
            )
        order = ", ".join(f'"{column}"' for column in READ_COLUMNS)
        cursor = connection.execute(f"SELECT {order} FROM {ARTIFACT_TABLE} ORDER BY row_id")
        rows = [
            {column: ("" if value is None else str(value)) for column, value in zip(READ_COLUMNS, record)}
            for record in cursor
        ]
        return columns, rows
    finally:
        connection.close()


def check_rows(
    rows: Iterable[dict[str, str]], *, for_xlsx: bool = False
) -> list[dict[str, str]]:
    """Refuse rows this script would have to alter to project.

    `for_xlsx` adds the one limit the spreadsheet format has and CSV does not:
    XML 1.0 cannot carry C0 control characters other than tab, line feed and
    carriage return.  The app's own XLSX writer deletes them, which would change
    a password; this script refuses instead and points at CSV, which keeps every
    byte.
    """

    problems: list[dict[str, str]] = []
    for row in rows:
        for field, label in VALUE_FIELDS:
            cell = row.get(field, "")
            reason = ""
            if for_xlsx and ILLEGAL_XML_CHARACTERS_RE.search(cell):
                reason = "control character XML cannot carry (write CSV instead)"
            elif "\x00" in cell:
                reason = "NUL character (the app refuses it)"
            elif any("\ud800" <= character <= "\udfff" for character in cell):
                reason = "lone surrogate (the app refuses it)"
            elif len(cell) > MAX_VALUE_CHARS:
                reason = f"{len(cell)} characters (the app stores {MAX_VALUE_CHARS})"
            elif JOINER in cell:
                reason = "joined multi-value cell (organize explodes instead)"
            if reason:
                problems.append(
                    {
                        "row_id": row.get("row_id", ""),
                        "field": label,
                        "reason": reason,
                    }
                )
    return problems


def csv_bytes(rows: Sequence[dict[str, str]]) -> bytes:
    """Serialize the import file with Frappe-compatible quoting and escaping."""

    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_NONNUMERIC, lineterminator="\r\n")
    writer.writerow(["Type"] + [label for _, label in VALUE_FIELDS])
    for row in rows:
        writer.writerow([escape_cell(row.get("type", ""))]
                        + [escape_cell(row.get(field, "")) for field, _ in VALUE_FIELDS])
    # utf-8-sig: Excel needs the BOM to read it as UTF-8, and the app's reader
    # tries "utf-8-sig" first, so both sides agree.
    return buffer.getvalue().encode("utf-8-sig")


def _xml_text(value: str) -> str:
    value = ILLEGAL_XML_CHARACTERS_RE.sub("", value)
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        # A literal CR would be normalised to LF by an XML parser.
        .replace("\r", "&#13;")
    )


def _col_letter(index: int) -> str:
    letters = ""
    index += 1
    while index:
        index, remainder = divmod(index - 1, 26)
        letters = chr(65 + remainder) + letters
    return letters


def xlsx_bytes(rows: Sequence[dict[str, str]]) -> bytes:
    """Write a minimal XLSX whose text cells are literal strings, not formulas."""

    header = ["Type"] + [label for _, label in VALUE_FIELDS]
    body = [header]
    for row in rows:
        body.append([row.get("type", "")] + [row.get(field, "") for field, _ in VALUE_FIELDS])

    sheet = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
        f"<dimension ref=\"A1:{_col_letter(len(header) - 1)}{len(body)}\"/>",
        "<sheetData>",
    ]
    for row_number, cells in enumerate(body, start=1):
        sheet.append(f'<row r="{row_number}">')
        for column, cell in enumerate(cells):
            reference = f"{_col_letter(column)}{row_number}"
            # inlineStr keeps every cell a literal string: a leading "=" can
            # never be interpreted as a formula, so no escaping is needed here.
            sheet.append(
                f'<c r="{reference}" t="inlineStr"><is><t xml:space="preserve">'
                f"{_xml_text(cell)}</t></is></c>"
            )
        sheet.append("</row>")
    sheet.append("</sheetData></worksheet>")

    workbook = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<sheets><sheet name="{SHEET_NAME}" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    workbook_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/></Relationships>'
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/></Relationships>'
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", content_types)
        archive.writestr("_rels/.rels", root_rels)
        archive.writestr("xl/workbook.xml", workbook)
        archive.writestr("xl/_rels/workbook.xml.rels", workbook_rels)
        archive.writestr("xl/worksheets/sheet1.xml", "\n".join(sheet))
    return buffer.getvalue()


def collation_report(rows: Sequence[dict[str, str]], database: str) -> dict[str, object]:
    """Count rows the target database will refuse as duplicates.

    The app stores every value once, in a unique column.  MariaDB compares those
    columns case-, accent- and trailing-space-insensitively; PostgreSQL compares
    them exactly, and the app folds case for domains, email addresses and IP
    addresses only.  This is a property of the database, not of the export, so it
    is reported rather than repaired: removing a row would drop data.
    """

    if database not in ("mariadb", "postgres"):
        raise ContractError(f"unknown database {database!r} (mariadb or postgres)")
    accents = database == "mariadb"
    app_case_insensitive = {"domain_name", "email_address", "ipv4_or_ipv6"}
    groups: dict[tuple[str, str], list[str]] = {}
    for row in rows:
        for field, _label in VALUE_FIELDS:
            cell = row.get(field, "")
            if not cell:
                continue
            case_insensitive = accents or field in app_case_insensitive
            key = (field, fold_for_collation(cell, accents=accents) if case_insensitive else cell)
            groups.setdefault(key, []).append(row.get("row_id", ""))
    collisions = {
        f"{field}:{key}": row_ids
        for (field, key), row_ids in groups.items()
        if len(row_ids) > 1
    }
    refused = sum(len(ids) - 1 for ids in collisions.values())
    return {
        "database": database,
        "colliding_groups": len(collisions),
        "rows_refused": refused,
        "examples": [
            {"value": key, "rows": ids[:5]} for key, ids in list(collisions.items())[:10]
        ],
    }


def write_atomic(path: Path, payload: bytes) -> None:
    """Write through a staging file so a failure never leaves half a file."""

    path.parent.mkdir(parents=True, exist_ok=True)
    staging = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with open(staging, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(staging, path)
    except BaseException:
        try:
            staging.unlink()
        except OSError:
            pass
        raise


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Project a datavault organize artifact into a Datavault app import file.",
        epilog=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--artifact", required=True, type=Path, help="SQLite file written by `datavault organize`")
    parser.add_argument("--csv", type=Path, help="write the Data Import CSV here")
    parser.add_argument("--xlsx", type=Path, help="write the Data Import XLSX here")
    parser.add_argument(
        "--db",
        choices=("mariadb", "postgres", "none"),
        default="mariadb",
        help="target database for the duplicate-collision report (default: mariadb)",
    )
    parser.add_argument("--json", action="store_true", help="print the summary as JSON")
    parser.add_argument("--quiet", action="store_true", help="suppress the summary")
    args = parser.parse_args(argv)

    if not args.csv and not args.xlsx and args.db == "none":
        parser.error("give --csv and/or --xlsx (or a --db for the report only)")

    try:
        _columns, rows = read_artifact(args.artifact)
    except (ContractError, sqlite3.Error) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    problems = check_rows(rows) + (check_rows(rows, for_xlsx=True) if args.xlsx else [])
    if problems:
        for problem in problems[:20]:
            print(
                f"error: row {problem['row_id']} {problem['field']}: {problem['reason']}",
                file=sys.stderr,
            )
        if len(problems) > 20:
            print(f"error: ... and {len(problems) - 20} more", file=sys.stderr)
        print(
            "error: refusing to write a file that would have to change values",
            file=sys.stderr,
        )
        return 1

    summary: dict[str, object] = {"artifact": str(args.artifact), "rows": len(rows)}
    if args.csv:
        payload = csv_bytes(rows)
        write_atomic(args.csv, payload)
        summary["csv"] = {"path": str(args.csv), "bytes": len(payload)}
    if args.xlsx:
        payload = xlsx_bytes(rows)
        write_atomic(args.xlsx, payload)
        summary["xlsx"] = {"path": str(args.xlsx), "bytes": len(payload)}
    if args.db != "none":
        summary["collation"] = collation_report(rows, args.db)

    if not args.quiet:
        if args.json:
            print(json.dumps(summary, indent=2))
        else:
            print(f"rows      : {len(rows)}")
            for key in ("csv", "xlsx"):
                if key in summary:
                    entry = summary[key]
                    print(f"{key:<10}: {entry['path']} ({entry['bytes']} bytes)")
            collation = summary.get("collation")
            if collation:
                print(
                    f"{collation['database']:<10}: {collation['rows_refused']} row(s) in "
                    f"{collation['colliding_groups']} group(s) will be refused as duplicates"
                    " (documented database behaviour, not an export defect)"
                )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
