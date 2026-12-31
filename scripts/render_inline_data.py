#!/usr/bin/env python3
"""Carry the three small JSON files the page needs inside the page itself.

app.js fetched measurement.json, checks-index.json and sample-verify.json before
it could render the measured panel - three round trips on the critical path for
4,385 bytes in total, 3.6% of the page. Inlining them trades those round trips for
bytes, which is the right trade only because the bytes are tiny; a large file
would go the other way.

The blocks are JSON, so they must be escaped on the way in: a `</script>` anywhere
inside a JSON string - and a policy or a trace in a sample can contain one -
closes the block early and the rest of the data lands as markup. `<`, `>`, `&`,
U+2028 and U+2029 are written as \\u escapes, and --check refuses a block that
carries a literal `</` for any reason.

    python3 scripts/render_inline_data.py            # rewrite the blocks
    python3 scripts/render_inline_data.py --check    # fail if they have drifted

check_all.py picks this up automatically because it knows a --check mode.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # repo root
import atomic_io  # every write goes through the temp-then-replace helper

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
START = "<!-- inline-data:start -->"
END = "<!-- inline-data:end -->"
BLOCK = re.compile(r'<script type="application/json" id="([^"]+)">(.*?)</script>', re.S)
FILES = [
    ("inline-measurement", os.path.join("results", "measurement.json")),
    ("inline-checks-index", os.path.join("results", "checks-index.json")),
    ("inline-sample-verify", os.path.join("results", "sample-verify.json")),
]


def payload(path: str) -> str:
    """The file's JSON as one escaped line that cannot close the block it sits in."""
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        data = json.load(fh)
    text = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
    for char, escape in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"),
                         ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        text = text.replace(char, escape)
    return text


def render() -> str:
    parts = [START]
    for block_id, path in FILES:
        parts.append('<script type="application/json" id="%s">%s</script>' % (block_id, payload(path)))
    parts.append(END)
    return "\n      ".join(parts)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--page", default=PAGE)
    ap.add_argument("--check", action="store_true",
                    help="exit 1 when the blocks in the page are not what the files say")
    args = ap.parse_args(argv)

    with open(args.page, encoding="utf-8") as fh:
        text = fh.read()
    start, end = text.find(START), text.find(END)
    if start < 0 or end < 0:
        print("PROBLEM %s has no inline-data block" % os.path.basename(args.page))
        return 1
    if not args.check:
        # writing is not a verdict on what was there: the old blocks may be absent, stale or broken,
        # and replacing them is the point
        with atomic_io.writing(args.page) as fh:
            fh.write(text[:start] + render() + text[end + len(END):])
        print("wrote %d inline block(s) into %s" % (len(FILES), os.path.basename(args.page)))
        return 0

    have = text[start + len(START):end]
    want = render()[len(START):-len(END)]

    problems = []
    found = dict(BLOCK.findall(have))
    for block_id, path in FILES:
        if block_id not in found:
            problems.append("no block with id %s" % block_id)
            continue
        carried = found[block_id]
        if "</" in carried:
            problems.append("block %s carries a literal `</`, which closes it early and turns the "
                            "rest of the data into markup" % block_id)
        elif carried != payload(path):
            problems.append("block %s is not what %s says; run python3 scripts/render_inline_data.py"
                            % (block_id, path))
    if not problems and have.strip() != want.strip():
        problems.append("the blocks in %s are not what results/ says; run "
                        "python3 scripts/render_inline_data.py" % os.path.basename(args.page))
    if problems:
        for problem in problems:
            print("PROBLEM " + problem)
        return 1
    print("the page carries all three inline blocks, escaped, and they match results/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
