#!/usr/bin/env python3
"""Build the committed public-suffix snapshot used by `datavault extract`.

The Public Suffix List (https://publicsuffix.org) is the maintained authority for
"which labels may a site register", which is exactly what the registrable-domain
column needs.  The upstream file is large, mixes comments with rules, and keeps
some rules in Unicode form; matching therefore converts it once into the compact
A-label form the extractor compares against.

Usage:

    curl -sL https://codeload.github.com/publicsuffix/list/tar.gz/refs/heads/main \
        | tar xz --wildcards '*/public_suffix_list.dat' -O > /tmp/public_suffix_list.dat
    python3 tools/build_psl.py --input /tmp/public_suffix_list.dat \
        --commit fb7b2f6c14cfb03225337305b59adbc9a0fadc1e --date 2026-12-23 \
        --out data/public_suffix_list.dat

The output keeps the upstream licence notice (MPL 2.0), records the upstream
commit, and contains only rules: one per line, A-label (punycode) form, sorted,
with `!` for exceptions and `*.` for wildcards -- the upstream syntax, so the
Rust side implements the standard matching algorithm unchanged.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

LICENCE = """\
// Datavault public-suffix snapshot -- DERIVED FILE, do not edit by hand.
// Original: The Public Suffix List, https://publicsuffix.org/list/public_suffix_list.dat
// Licence: Mozilla Public License, v. 2.0. https://mozilla.org/MPL/2.0/
// Upstream commit: {commit} ({date})
// Upstream SHA-256: {digest}
// Modified by tools/build_psl.py {tool_version}: comments and blank lines
// removed, every rule converted to its A-label (punycode) form, rules sorted,
// duplicates dropped. Syntax kept identical to upstream ('!' exception,
// '*.' wildcard).
//
// counts: {normal} normal, {wildcard} wildcard, {exception} exception
"""

TOOL_VERSION = "1"


def to_ascii_rule(rule: str) -> str:
    """Convert one PSL rule to its A-label form, preserving markers."""

    marker = ""
    body = rule
    if body.startswith("!"):
        marker, body = "!", body[1:]
    elif body.startswith("*."):
        marker, body = "*.", body[2:]
    labels = []
    for label in body.split("."):
        if not label:
            raise ValueError("empty label in %r" % rule)
        if all(ord(char) < 128 for char in label):
            labels.append(label.lower())
            continue
        try:
            import idna

            labels.append(idna.encode(label, uts46=True).decode("ascii"))
        except ImportError:  # pragma: no cover - stdlib fallback
            labels.append("xn--" + label.lower().encode("punycode").decode("ascii"))
    return marker + ".".join(labels)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--date", required=True)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()

    raw = args.input.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()

    rules: list[str] = []
    for line in raw.decode("utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        # Upstream rules never contain whitespace; anything else is malformed.
        if any(char.isspace() for char in line):
            raise SystemExit("unexpected whitespace in rule: %r" % line)
        rules.append(to_ascii_rule(line))

    # A wildcard/exception rule and its parent may both exist; keep them all.
    unique = sorted(set(rules))
    normal = sum(1 for rule in unique if rule[0] not in "!*")
    wildcard = sum(1 for rule in unique if rule.startswith("*."))
    exception = sum(1 for rule in unique if rule.startswith("!"))

    for rule in unique:
        if not all(ord(char) < 128 for char in rule):
            raise SystemExit("non-ASCII rule survived conversion: %r" % rule)

    header = LICENCE.format(
        commit=args.commit,
        date=args.date,
        digest=digest,
        tool_version=TOOL_VERSION,
        normal=normal,
        wildcard=wildcard,
        exception=exception,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(header + "\n".join(unique) + "\n", encoding="utf-8")
    print(
        "wrote %s: %d rules (%d normal, %d wildcard, %d exception) from %d upstream rules"
        % (args.out, len(unique), normal, wildcard, exception, len(rules))
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
