#!/usr/bin/env python3
"""Generate the Frappe parity fixtures from the upstream app's own rules.

`datavault organize` must normalise, deduplicate and type values exactly as the
Frappe "Datavault" app does, because the artifact is imported by that app.  The
app's own source is the source of truth, so this script *executes* it and records
what it answers.  Two fixtures come out:

* `tests/fixtures/frappe_parity.tsv` -- value rules and the 56 combination
  types, replayed by a Rust unit test (`frappe_value_rules_match_the_upstream_app`
  in `src/organize.rs`).
* `tests/fixtures/frappe_import_contract.json` -- the *import surface*: the eight
  value fields and their doctypes, the labels and header spellings the importer
  accepts, the CSV formula conventions, the stored-value limits, and the pinned
  upstream commit.  `tools/verify_frappe_compat.py` and the battery check our
  artifacts against it without needing a checkout.

Usage:

    git clone --depth 1 https://github.com/josuecano22222-rgb/Datavault /tmp/frappe_dv
    python3 tools/frappe_parity.py --upstream /tmp/frappe_dv/datavault/datavault_config.py \
        --out tests/fixtures/frappe_parity.tsv \
        --contract-out tests/fixtures/frappe_import_contract.json

The fixtures are plain text on purpose: hex-encoded values keep them stable
across platforms and make invisible whitespace differences reviewable.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import subprocess
import sys
import types
from pathlib import Path

FIELDS = (
    "url_name",
    "domain_name",
    "email_address",
    "username",
    "phone",
    "password",
    "ipv4_or_ipv6",
    "unknown",
)

# Values exercised for every field: trimming, length, storage and case rules.
GENERAL_VALUES = [
    "",
    " ",
    "   ",
    "\t\r\n",
    " x ",
    "\x1cabc\x1f",
    "\x1c",
    "\x85xyz\x85",
    "\u00a0nb\u00a0",
    "\u000bvertical\u000c",
    "a b",
    "ünïcode@example.com",
    "İSTANBUL",
    "ß",
    "ẞ",
    "ΣΑΣ",
    "ΔΣ",
    "😀",
    "😀😀-emoji",
    "a" * 139,
    "a" * 140,
    "a" * 141,
    "😀" * 140,
    "😀" * 141,
    "a\x00b",
    "a\x00",
    "\x00",
    "tab\there",
    "line\nbreak",
    'quote"and\'apostrophe',
    "backslash\\",
    "\u200bzero-width",
    "\u2028line-separator",
    " spaced value ",
    "trailing ",
    " leading",
    "Pad_Pass",
    "aa | bb",
    "[REDACTED]",
    "***",
    "-",
    "0",
]

# Field-specific values: IP syntax is the one rule that differs per field.
IP_VALUES = [
    "127.0.0.1",
    "255.255.255.255",
    "0.0.0.0",
    "256.1.1.1",
    "1.2.3",
    "1.2.3.4.5",
    "01.2.3.4",
    "1.2.3.04",
    "::1",
    "::",
    "2001:db8::1",
    "2001:DB8::1",
    "fe80::1%eth0",
    "fe80::1%25eth0",
    "::ffff:1.2.3.4",
    "::ffff:0102:0304",
    "1:2:3:4:5:6:7:8",
    "1:2:3:4:5:6:7:8:9",
    " 10.0.0.1 ",
    "10.0.0.1/24",
    "0x7f000001",
    "2130706433",
    "1.2.3.4%eth0",
    "::1%",
    "fe80::1%eth%0",
    "\u0661\u0662\u0667.0.0.1",
    "127\u30020\u30020\u30021",
    "::1 ",
    "::1\x00",
    "1.2.3.4\t\n",
]

# Extra domain/email/phone shapes worth pinning.
FIELD_VALUES = {
    "domain_name": ["Example.COM", "EXAMPLE.COM", "ex\u0430mple.com", ".", "..", "a.b.c.d"],
    "email_address": [
        "Alice@Example.COM",
        "alice+tag@example.com",
        "a@b",
        "@example.com",
        "alice@",
        "üser@exämple.com",
    ],
    "username": ["Admin", "ADMIN", "  admin  ", "ad min", "\\Windows\\User"],
    "phone": ["+31 6 1234 5678", "+31612345678", "0031612345678", "(020) 123 4567", "123"],
    "password": ["  spaced  ", " ", "\t", "Aa1!@#$%^&*()", "ß"],
    "url_name": [
        "https://example.com/login",
        "HTTPS://Example.COM",
        "example.com",
        "//example.com/x",
        "https://example.com/a?b=c#d",
    ],
    "unknown": ["whatever", " SUNKEN ", "a=b"],
}

ERROR_TOKENS = (
    ("exceeds 140 characters", "too_long"),
    ("cannot be stored", "unstorable"),
    ("valid IPv4 or IPv6", "invalid_ip"),
    ("must be a scalar value", "not_scalar"),
    ("Unknown Datavault field", "unknown_field"),
)


def load_upstream(path: Path) -> types.ModuleType:
    """Execute the app's config module with the Frappe translation stub."""

    pkg = types.ModuleType("datavault")
    pkg.__path__ = [str(path.parent)]
    translation = types.ModuleType("datavault.translation")
    translation._ = lambda text: text
    sys.modules["datavault"] = pkg
    sys.modules["datavault.translation"] = translation

    spec = importlib.util.spec_from_file_location("datavault.datavault_config", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["datavault.datavault_config"] = module
    spec.loader.exec_module(module)
    return module


def classify_error(error: BaseException) -> str:
    message = str(error)
    for needle, token in ERROR_TOKENS:
        if needle in message:
            return token
    return "other:" + message.replace("\t", " ").replace("\n", " ")


def hexed(text: str) -> str:
    return text.encode("utf-8", "surrogatepass").hex()


# --------------------------------------------------------------- contract

# Samples that pin the CSV conventions.  Every one of them is a value that a
# password cell can legitimately hold, and each exercises a different rule:
# a leading formula trigger, an apostrophe the reader would mistake for its own
# escape marker, embedded newlines and carriage returns, quotes, and padding.
CSV_SAMPLES = [
    "plain",
    "",
    "=1+1",
    "+1+1",
    "-1+1",
    "@SUM(A1)",
    "\t=1+1",
    "\r=1+1",
    "'=1+1",
    "''=1+1",
    "'plain",
    "a,b",
    'say "hi"',
    "line\nbreak",
    "carriage\rreturn",
    "crlf\r\nbreak",
    "  padded  ",
    "trailing\t",
    "ünïcode",
    "😀",
    "a" * 140,
]


def _import_edge(path: Path, package: str):
    """Import a Frappe-independent module from the checkout."""

    return importlib.import_module(f"datavault.{path.stem}")


def _literal_assignments(path: Path) -> dict[str, object]:
    """Read module-level literal constants without executing the module.

    `import_provider.py` imports Frappe, so its label and alias tables cannot be
    imported here; they are plain literals, and parsing them is exact.
    """

    import ast

    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: dict[str, object] = {}
    for node in tree.body:
        if isinstance(node, ast.AnnAssign):
            target, value = node.target, node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        else:
            continue
        if not isinstance(target, ast.Name) or value is None:
            continue
        try:
            found[target.id] = ast.literal_eval(value)
        except (ValueError, SyntaxError):
            # `JOB_TIMEOUT_SECONDS = 2 * 60 * 60` is constant arithmetic, not a
            # literal; evaluating numbers only keeps this exact and safe.
            constant = _constant_number(value)
            if constant is not None:
                found[target.id] = constant
            continue
    return found


def _constant_number(node) -> int | float | None:
    """Evaluate constant arithmetic on numbers, or return None."""

    import ast
    import operator

    operations = {
        ast.Add: operator.add,
        ast.Sub: operator.sub,
        ast.Mult: operator.mul,
        ast.Div: operator.truediv,
        ast.FloorDiv: operator.floordiv,
        ast.Mod: operator.mod,
        ast.Pow: operator.pow,
    }
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        inner = _constant_number(node.operand)
        if inner is None:
            return None
        return inner if isinstance(node.op, ast.UAdd) else -inner
    if isinstance(node, ast.BinOp) and type(node.op) in operations:
        left = _constant_number(node.left)
        right = _constant_number(node.right)
        if left is None or right is None:
            return None
        try:
            return operations[type(node.op)](left, right)
        except ZeroDivisionError:
            return None
    return None


def _repo_metadata(repo: Path | None) -> dict[str, object]:
    meta: dict[str, object] = {}
    if repo is None:
        return meta
    changelog = repo / "CHANGELOG.md"
    if changelog.exists():
        match = re.search(r"^##\s+(\S+)", changelog.read_text(encoding="utf-8"), re.MULTILINE)
        if match:
            meta["version"] = match.group(1)
    try:
        meta["commit"] = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        meta["commit_date"] = subprocess.run(
            ["git", "-C", str(repo), "log", "-1", "--date=short", "--format=%ad"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        meta["commit_subject"] = subprocess.run(
            ["git", "-C", str(repo), "log", "-1", "--format=%s"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        pass
    return meta


def _doctype_metadata(repo: Path | None) -> dict[str, object]:
    """Field limits, uniqueness and naming for the doctypes the import creates."""

    if repo is None:
        return {}
    out: dict[str, object] = {}
    doctype_root = repo / "datavault" / "datavault" / "doctype"
    for app_doctype in ("datavault_entry", "url_datavault", "domain_datavault",
                        "email_datavault", "username_datavault", "phone_datavault",
                        "password_datavault", "ip_datavault", "unknown_datavault"):
        path = doctype_root / app_doctype / f"{app_doctype}.json"
        if not path.exists():
            continue
        doc = json.loads(path.read_text(encoding="utf-8"))
        fields = {}
        for field in doc.get("fields", []):
            if field.get("fieldtype") in ("Section Break", "Column Break", "Tab Break"):
                continue
            fields[field["fieldname"]] = {
                "fieldtype": field.get("fieldtype"),
                "label": field.get("label"),
                "reqd": bool(field.get("reqd")),
                "unique": bool(field.get("unique")),
                "default": field.get("default"),
                "options": field.get("options"),
                # Frappe stores a `Data` field in 140 characters.
                "max_chars": 140 if field.get("fieldtype") == "Data" else None,
            }
        out[doc["name"]] = {
            "autoname": doc.get("autoname"),
            "naming_rule": doc.get("naming_rule"),
            "fields": fields,
        }
    return out


def _max_value_chars(cfg) -> int:
    """Derive the stored-value limit from behaviour instead of a literal."""

    low = 1
    for candidate in (140, 139, 141):
        try:
            cfg.normalize_value("username", "a" * candidate)
        except BaseException:  # noqa: BLE001 - the rejection message is translation-dependent
            return candidate - 1
    # Fall back to a bisection if the boundary ever moves.
    high = 1000
    while low < high:
        middle = (low + high + 1) // 2
        try:
            cfg.normalize_value("username", "a" * middle)
            low = middle
        except BaseException:  # noqa: BLE001
            high = middle - 1
    return low


def _db_import_contract(config_dir: Path, import_utils) -> dict[str, object]:
    """Capture the whole-database import path (`datavault/db_import*.py`).

    `db_import_contract.py` is deliberately Frappe-free, so it is executed:
    the table name, the columns the reader selects, the columns it requires and
    the projection onto provider fieldnames all come from the app itself.
    `db_import.py` imports Frappe, so its tuning constants are read from the
    source instead of executed.
    """

    contract_path = config_dir / "db_import_contract.py"
    if not contract_path.exists():
        return {}
    module = _import_edge(contract_path, "datavault")
    literals = _literal_assignments(config_dir / "db_import.py")
    tuning = {
        key: value
        for key, value in literals.items()
        if isinstance(value, (int, float)) and not isinstance(value, bool)
    }
    return {
        "module": "datavault/db_import_contract.py",
        "table": module.ARTIFACT_TABLE,
        "columns": list(module.ARTIFACT_COLUMNS),
        "value_columns": list(module.ARTIFACT_VALUE_COLUMNS),
        "required_columns": list(module.REQUIRED_COLUMNS),
        "provenance_columns": list(module.PROVENANCE_COLUMNS),
        "entry_id_column": module.ENTRY_ID_COLUMN,
        "entry_id_fieldname": module.ENTRY_ID_FIELDNAME,
        # 2.1.1: the artifact names its own format in the organizer's summary
        # table, and the app refuses a marker it does not know.  It also reads
        # the organizer's audit tables when they are present.
        "summary_table": getattr(module, "SUMMARY_TABLE", ""),
        "format_key": getattr(module, "FORMAT_KEY", ""),
        "artifact_format": getattr(module, "ARTIFACT_FORMAT", ""),
        "skipped_table": getattr(module, "SKIPPED_TABLE", ""),
        "skipped_reasons": list(getattr(module, "SKIPPED_REASONS", ())),
        "tuning": tuning,
        # `_IMPORT_TYPES` maps aliases to these three labels; the labels
        # themselves are literals, the mapping is not.
        "import_type_labels": {
            name: literals[name]
            for name in ("INSERT", "UPDATE", "UPSERT")
            if name in literals
        },
    }


def build_contract(upstream: Path, repo: Path | None) -> dict[str, object]:
    """Assemble the import contract from the app's own code and DocType JSON."""

    cfg = sys.modules["datavault.datavault_config"]
    import_utils = _import_edge(upstream.parent / "import_utils.py", "datavault")
    export_utils = _import_edge(upstream.parent / "export_utils.py", "datavault")

    provider_literals = _literal_assignments(upstream.parent / "import_provider.py")
    labels = provider_literals.get("_IMPORT_LABELS", {})
    padded_aliases = provider_literals.get("_IMPORT_HEADER_ALIASES", {})

    # `_IMPORT_FIELDNAMES` is `{*VALUE_FIELDS, "type", "naming_series",
    # "entry_name", "name", *_IMPORT_HEADER_ALIASES}` in the provider; rebuild it
    # without importing Frappe.
    provider_fieldnames = sorted(
        set(cfg.VALUE_FIELDS)
        | {"type", "naming_series", "entry_name", "name"}
        | set(padded_aliases)
    )

    csv_escape = []
    csv_roundtrip = []
    for sample in CSV_SAMPLES:
        escaped = export_utils.escape_formula_injection(sample)
        escaped = "" if escaped is None else escaped
        csv_escape.append([sample, escaped])
        # Write one cell through the app's own writer and read it back with the
        # app's own reader: the pair is what "compatible" means for a CSV cell.
        content = export_utils.csv_content([{"v": sample}], ["v"], {"v": "v"})
        rows = import_utils.read_csv_rows(content)
        cell = rows[1][0] if len(rows) > 1 and rows[1] else None
        csv_roundtrip.append([sample, "" if cell is None else cell])

    doctypes = _doctype_metadata(repo)
    db_import = _db_import_contract(upstream.parent, import_utils)

    return {
        "generated_by": "tools/frappe_parity.py",
        "note": (
            "Derived from the named upstream checkout by executing its own "
            "datavault_config.py, import_utils.py and export_utils.py and by "
            "reading its DocType JSON. Do not edit by hand."
        ),
        "upstream": {**_repo_metadata(repo), "config": str(upstream), "app": "datavault"},
        "primary_doctype": cfg.PRIMARY_DOCTYPE,
        "password_doctype": cfg.PASSWORD_DOCTYPE,
        "value_fields": {
            field: {
                "doctype": spec[0],
                "value_field": spec[1],
                "alias": spec[2],
                "label": spec[3],
            }
            for field, spec in cfg.VALUE_FIELDS.items()
        },
        "optional_fields": sorted(cfg.OPTIONAL_FIELDS),
        "case_insensitive_fields": sorted(cfg.CASE_INSENSITIVE_VALUES),
        "types": [{"name": name, "fields": list(fields)} for name, fields in cfg.TYPE_FIELDS.items()],
        "type_options_in_field": [
            option.strip()
            for option in (
                doctypes.get(cfg.PRIMARY_DOCTYPE, {}).get("fields", {}).get("type", {}).get("options")
                or ""
            ).split("\n")
            if option.strip()
        ],
        "max_value_chars": _max_value_chars(cfg),
        "import_labels": labels,
        "import_fieldnames": provider_fieldnames,
        "padded_header_aliases": padded_aliases,
        "header_aliases": dict(import_utils._HEADER_ALIASES),
        "ignored_headers": sorted(import_utils._IGNORED_HEADERS),
        "formula_trigger_chars": list(export_utils.FORMULA_TRIGGER_CHARS),
        "illegal_xml_characters": export_utils.ILLEGAL_CHARACTERS_RE.pattern,
        "literal_sheet_name": export_utils.LITERAL_SHEET_NAME,
        "csv_escape": csv_escape,
        "csv_roundtrip": csv_roundtrip,
        "doctypes": doctypes,
        "databases": ["mariadb", "postgres"],
        "db_import": db_import,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True, type=Path, help="path to datavault_config.py")
    parser.add_argument("--out", required=True, type=Path, help="fixture file to write")
    parser.add_argument(
        "--contract-out",
        type=Path,
        help="write the import contract JSON (the app's schema, labels and CSV rules)",
    )
    parser.add_argument(
        "--upstream-repo",
        type=Path,
        help="checkout root, for the pinned commit, version and DocType JSON "
        "(default: two directories above --upstream)",
    )
    args = parser.parse_args()

    cfg = load_upstream(args.upstream)
    lines: list[str] = []
    lines.append("# Frappe Datavault value parity fixture.")
    lines.append("# Generated by tools/frappe_parity.py from the app's datavault_config.py.")
    lines.append("# Do not edit by hand: regenerate when the app's rules change.")
    lines.append("#")

    # --- the 56 combination types, in upstream order -----------------------
    for name, fields in cfg.TYPE_FIELDS.items():
        lines.append("type\t%s\t%s" % (name, ",".join(fields)))
    assert len(cfg.TYPE_FIELDS) == 56, len(cfg.TYPE_FIELDS)
    assert tuple(cfg.TYPE_FIELDS) == cfg.TYPE_OPTIONS

    # --- normalisation, key and case rule per (field, value) ---------------
    for field in FIELDS:
        values = list(GENERAL_VALUES) + list(FIELD_VALUES.get(field, ()))
        if field == "ipv4_or_ipv6":
            values += IP_VALUES
        seen: set[str] = set()
        for value in values:
            if value in seen:
                continue
            seen.add(value)
            try:
                normalised = cfg.normalize_value(field, value)
                status, norm_hex = "ok", normalised.encode("utf-8").hex()
                key_hex = cfg.lookup_value_key(field, value).encode("utf-8").hex()
            except BaseException as error:  # noqa: BLE001 - upstream raises ValueError subclasses
                status, norm_hex, key_hex = classify_error(error), "", ""
            lines.append(
                "value\t%s\t%s\t%s\t%s\t%s"
                % (field, hexed(value), status, norm_hex, key_hex)
            )

    # --- unknown field name is rejected ------------------------------------
    try:
        cfg.normalize_value("not_a_field", "x")
        status = "accepted"
    except BaseException as error:  # noqa: BLE001
        status = classify_error(error)
    lines.append("reject\tnot_a_field\t%s" % status)

    # --- type derivation: present fields -> combination type ---------------
    single: list[tuple[str, ...]] = []
    for name, fields in cfg.TYPE_FIELDS.items():
        visible = tuple(field for field in cfg.VALUE_FIELDS if field in fields)
        single.append(visible)
    cases: list[tuple[str, ...]] = [()]
    cases += single
    cases.append(("password",))
    cases.append(("email_address", "username", "password"))
    cases.append(("email_address", "password", "username", "phone"))
    cases.append(tuple(f for f in cfg.VALUE_FIELDS if f not in cfg.OPTIONAL_FIELDS))
    for fields in cases:
        present = tuple(sorted(fields))
        match = next(
            (name for name, allowed in cfg.TYPE_FIELDS.items() if set(allowed) == set(fields)),
            None,
        )
        lines.append("derive\t%s\t%s" % (",".join(present), match or "-"))

    # --- visibility: which fields a type allows, plus the optional ones ----
    for name in cfg.TYPE_FIELDS:
        visible = cfg.get_visible_fields(name)
        assert set(cfg.OPTIONAL_FIELDS) <= set(visible), name
        irrelevant = cfg.get_irrelevant_fields(name)
        lines.append("visible\t%s\t%s" % (name, ",".join(visible)))
        lines.append("irrelevant\t%s\t%s" % (name, ",".join(irrelevant)))
        assert set(visible).isdisjoint(irrelevant), name

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(
        "wrote %s: %d types, %d value rows"
        % (args.out, len(cfg.TYPE_FIELDS), sum(1 for line in lines if line.startswith("value\t")))
    )

    if args.contract_out:
        repo = args.upstream_repo or args.upstream.parent.parent
        contract = build_contract(args.upstream, repo)
        args.contract_out.parent.mkdir(parents=True, exist_ok=True)
        args.contract_out.write_text(
            json.dumps(contract, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(
            "wrote %s: %d headers, %d csv samples, %d doctypes"
            % (
                args.contract_out,
                len(contract["header_aliases"]),
                len(contract["csv_roundtrip"]),
                len(contract["doctypes"]),
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
