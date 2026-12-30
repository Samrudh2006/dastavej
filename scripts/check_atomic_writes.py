#!/usr/bin/env python3
"""A generated page is either the old one or the new one, and it is complete.

A plain `open(path, "w")` truncates on open and fills as the script runs. A run killed in between
leaves a prefix: a 60%-written index.html still draws its header and has lost its footer, its script
tag and its closing tag, which renders, looks like a page and ships. beaconhunter measured the class
on 2026-12-30 - five of five interrupted plain writes left a prefix, five of five temp-then-replace
writes were intact - and a sweep found 45 in-place writers across thirteen repositories.

This guard holds three things:

1. The helper works. A write that raises inside `atomic_io.writing()` leaves the target's old bytes
   in place, and a completed one replaces them. Run here against a temporary directory, so the claim
   is measured rather than read off the module.
2. Every writer of a tracked file goes through it. The writers are enumerated below with the path
   each writes; each must import atomic_io and must not open a file for writing any other way.
3. What it produced is complete. Each tracked page ends with its closing tag and a newline and is
   above a size floor, and each JSON a page reads parses and still carries the keys it is read for.
   The floor is what makes this usable: a 43 KB page that lost its tail fails, a genuinely small one
   passes.

    python3 scripts/check_atomic_writes.py
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)  # atomic_io.py lives at the root and ships with the package
import atomic_io  # noqa: E402  - the helper under test (repo root is on the path above)

# (script, the tracked path it writes). A new writer goes here, which is the point: the list is the
# inventory of things that can leave a half-written file behind.
WRITERS = [
    ("scripts/render_figures.py", "results/figures.json"),
    ("scripts/render_readme_measured.py", "README.md"),
    ("scripts/render_sample.py", "index.html"),
    ("scripts/stamp_assets.py", "index.html"),
    ("scripts/render_guard_facts.py", "GUARDS.md"),
    ("scripts/case_chart.py", "docs/img/dastavej-case-chart.json"),
    ("measure.py", "results/measurement.json"),
    ("dastavej.py", "a case's own files and the report it exports"),
]

# (page, closing tag, size floor). The floor is roughly half the size today: a page that lost its
# tail cannot reach it, and a page that is legitimately small can be lowered deliberately.
PAGES = [
    ("index.html", "</html>", 20000),
    ("README.md", None, 20000),
    ("GUARDS.md", None, 9000),
]

# (json file, keys a reader depends on). A truncated JSON fails to parse; an emptied one loses keys.
JSON_DOCS = [
    ("results/figures.json", ["figures", "tool"]),
    ("results/measurement.json", ["checks", "tool"]),
    ("docs/img/dastavej-case-chart.json", ["rows", "total_bytes"]),
    ("docs/img/captures.json", ["figures", "images"]),
]

# a write is a bare open() in a write mode, or a write_text/write_bytes that is not the helper's
WRITE_CALL = re.compile(r"open\([^)]*,\s*[\"\'](?:w|wb|a|ab)[\"\']"
                          r"|(?<!atomic_io)(?<!_atomic_io\(\))\.write_text\("
                          r"|(?<!atomic_io)(?<!_atomic_io\(\))\.write_bytes\(")


def check_helper(bad: list[str]) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        target = os.path.join(tmp, "page.html")
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("the old page\n")
        try:
            with atomic_io.writing(target) as fh:
                fh.write("the new page that never finishes")
                raise RuntimeError("killed mid-write")
        except RuntimeError:
            pass
        with open(target, encoding="utf-8") as fh:
            after = fh.read()
        if after != "the old page\n":
            bad.append("an interrupted write left %r in the target, not the old bytes" % after[:40])
        atomic_io.write_text(target, "the new page\n")
        with open(target, encoding="utf-8") as fh:
            after = fh.read()
        if after != "the new page\n":
            bad.append("a completed write did not replace the target: %r" % after[:40])
        leftovers = [n for n in os.listdir(tmp) if n != "page.html"]
        if leftovers:
            bad.append("the helper left temporary files behind: %s" % leftovers)
        # mkstemp creates 0600 and os.replace keeps the temporary file's mode, so without an explicit
        # chmod every file written here narrows to owner-only. A new file has to land with what open()
        # would have given it, and an existing one keeps its own mode.
        import stat as _stat
        mask = os.umask(0)
        os.umask(mask)
        want_new = 0o666 & ~mask
        fresh = os.path.join(tmp, "fresh.txt")
        atomic_io.write_text(fresh, "new\n")
        got_new = _stat.S_IMODE(os.stat(fresh).st_mode)
        if got_new != want_new:
            bad.append("a new file landed as %o, not %o - a shared case folder would break"
                       % (got_new, want_new))
        os.chmod(target, 0o640)
        atomic_io.write_text(target, "again\n")
        got_kept = _stat.S_IMODE(os.stat(target).st_mode)
        if got_kept != 0o640:
            bad.append("rewriting a 0640 file left it as %o" % got_kept)
        if not bad:
            print("ok   a new file lands %o and a rewrite keeps the mode it had" % want_new)
        if not bad:
            print("ok   an interrupted write leaves the old bytes and a completed one replaces them")


def check_writers(bad: list[str]) -> None:
    for script, target in WRITERS:
        path = os.path.join(ROOT, script)
        if not os.path.exists(path):
            bad.append("%s writes %s and does not exist" % (script, target))
            continue
        with io.open(path, encoding="utf-8") as fh:
            body = fh.read()
        if "import atomic_io" not in body:
            bad.append("%s writes %s without atomic_io" % (script, target))
            continue
        offenders = [ln.strip() for ln in body.splitlines()
                     if WRITE_CALL.search(ln) and "atomic-ok:" not in ln]
        if offenders:
            bad.append("%s opens a file for writing outside atomic_io: %s" % (script, offenders[0][:80]))
    if not bad:
        print("ok   all %d writers of tracked files go through atomic_io" % len(WRITERS))


def check_complete(bad: list[str]) -> None:
    for page, closing, floor in PAGES:
        path = os.path.join(ROOT, page)
        if not os.path.exists(path):
            bad.append("%s is missing" % page)
            continue
        with io.open(path, encoding="utf-8") as fh:
            body = fh.read()
        size = len(body.encode("utf-8"))
        if size < floor:
            bad.append("%s is %d bytes, under its %d floor - a truncated write looks like this" % (page, size, floor))
        if not body.endswith("\n"):
            bad.append("%s does not end with a newline" % page)
        if closing and not body.rstrip().endswith(closing):
            bad.append("%s does not end with %s" % (page, closing))
    for doc, keys in JSON_DOCS:
        path = os.path.join(ROOT, doc)
        if not os.path.exists(path):
            bad.append("%s is missing" % doc)
            continue
        try:
            with io.open(path, encoding="utf-8") as fh:
                parsed = json.load(fh)
        except ValueError as exc:
            bad.append("%s is not valid JSON: %s" % (doc, exc))
            continue
        missing = [k for k in keys if not isinstance(parsed, dict) or k not in parsed]
        if missing:
            bad.append("%s no longer carries %s" % (doc, missing))
    if not bad:
        print("ok   %d pages and %d JSON documents are complete and carry what is read from them"
              % (len(PAGES), len(JSON_DOCS)))


def main() -> int:
    bad: list[str] = []
    check_helper(bad)
    check_writers(bad)
    check_complete(bad)
    for line in bad:
        print("PROBLEM " + line, file=sys.stderr)
    if bad:
        print("%d problem(s): a page or a document can be left half-written" % len(bad), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
