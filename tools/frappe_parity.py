#!/usr/bin/env python3
"""Generate the Frappe value-parity fixture from the upstream app's rules.

`datavault organize` must normalise, deduplicate and type values exactly as the
Frappe "Datavault" app does, because the artifact is imported by that app.  The
app's own `datavault_config.py` is the source of truth, so this script *executes*
that module and records what its functions answer for a matrix of edge cases.
The result is a dependency-free TSV fixture that a Rust unit test replays
(`frappe_value_rules_match_the_upstream_app` in `src/organize.rs`).

Usage:

    git clone --depth 1 https://github.com/josuecano22222-rgb/Datavault /tmp/frappe_dv
    python3 tools/frappe_parity.py --upstream /tmp/frappe_dv/datavault/datavault_config.py \
        --out tests/fixtures/frappe_parity.tsv

The fixture is plain text on purpose: hex-encoded values keep the file stable
across platforms and make invisible whitespace differences reviewable.
"""

from __future__ import annotations

import argparse
import importlib.util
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True, type=Path, help="path to datavault_config.py")
    parser.add_argument("--out", required=True, type=Path, help="fixture file to write")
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
