#!/usr/bin/env python3
"""The case the page offers for download has to verify, and print what the page says.

A worked example is the cheapest way to show what a tool is for, and the easiest
thing in a repository to let rot: a fixture changes, the page keeps quoting the old
root, and the reader's first command prints something that does not match the
sentence they just read. So the zip is opened here, extracted, verified by the
tool, and the numbers the page promises are read back out of index.html and
compared with what the tool actually printed.

    python3 scripts/check_fixture_download.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ZIP = os.path.join(ROOT, "docs", "downloads", "web-case.zip")
PAGE = os.path.join(ROOT, "index.html")
REQUIRED = {"case.json", "manifest.jsonl", "seal.json"}


def main() -> int:
    if not os.path.exists(ZIP):
        print("no docs/downloads/web-case.zip: the page offers a download that is not there")
        return 1
    with open(PAGE, encoding="utf-8") as fh:
        page = fh.read()
    if "docs/downloads/web-case.zip" not in page:
        print("index.html no longer links the fixture: nothing to check it against")
        return 1

    problems = []
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(ZIP) as z:
            names = set(z.namelist())
            z.extractall(tmp)
        missing = REQUIRED - names
        if missing:
            problems.append("the zip has no %s" % ", ".join(sorted(missing)))
        if not [n for n in names if n.startswith("artefacts/")]:
            problems.append("the zip has no artefacts")

        result = subprocess.run([sys.executable, os.path.join(ROOT, "dastavej.py"),
                                 "verify", tmp, "--json"], capture_output=True, text=True)
        if result.returncode != 0:
            print("the tool refuses the case the page offers: " + (result.stderr or result.stdout)[-400:])
            return 1
        body = json.loads(result.stdout)

    if body["verdict"] != "intact" or body["counts"]["findings"]:
        problems.append("the downloaded case reports %s with %s finding(s)"
                        % (body["verdict"], body["counts"]["findings"]))

    # the numbers the page promises, read from the page itself
    root_short = body["seal_root"][:16]
    hash_short = body["report_sha256"][:16]
    if root_short not in page:
        problems.append("the page does not print the root the case actually has (%s...)" % root_short)
    if hash_short not in page:
        problems.append("the page does not print the report hash the case actually has (%s...)" % hash_short)
    if "verdict: intact" not in page:
        problems.append("the page does not tell the reader to expect verdict: intact")

    for problem in problems:
        print("PROBLEM " + problem)
    print("the offered case verifies: %d artefacts, root %s..., report %s..., and the page prints both"
          % (body["artefacts"], root_short, hash_short))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
