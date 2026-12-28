#!/usr/bin/env python3
"""`report --format json` is a bundle, and the README has to describe the one it writes.

The README called it "the verify result as JSON". It is not: it is `case`, `manifest`, `seal`,
the verify result under `verify`, and `witness` when the case has one. A reader who expected
`verify --json` and got a bundle would not be wrong to think the tool had changed under them.

So this runs the export on a committed case, checks the top-level keys are exactly the five the
README names, that `witness` is null for a case without one,, checks the `verify` block carries the same `report_sha256` as `verify --json`, and
checks the README names every key it writes.

    python3 scripts/check_report_json.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(ROOT, "dastavej.py")
CASE = os.path.join(ROOT, "bench", "web-case")
EXPECTED = {"case", "manifest", "seal", "verify", "witness"}


def read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def main() -> int:
    problems = []
    keys = set()
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "report.json")
        subprocess.run([sys.executable, CLI, "report", "--format", "json", "--out", out, CASE],
                       check=True, capture_output=True)
        bundle = json.loads(read(out))
        keys = set(bundle)
        if keys != EXPECTED:
            problems.append("the json export writes %s, the README describes %s"
                            % (sorted(keys), sorted(EXPECTED)))
        report = json.loads(subprocess.run([sys.executable, CLI, "verify", CASE, "--json"],
                                           check=True, capture_output=True, text=True).stdout)
        if bundle.get("witness") is not None:
            problems.append("bench/web-case has no witness, but the bundle carries one: %r" % (bundle.get("witness"),))
        inner = bundle.get("verify") or {}
        if inner.get("report_sha256") != report["report_sha256"]:
            problems.append("the bundle's verify block is not the verify report: %s vs %s"
                            % (str(inner.get("report_sha256"))[:16], report["report_sha256"][:16]))

    readme = read(os.path.join(ROOT, "README.md"))
    # the row that describes the export, not the whole README: `verify` and the rest appear all
    # over the file, so a search of the whole thing passes even when the row stops naming a key
    row = next((line for line in readme.splitlines() if line.startswith("| `report` |")), "")
    if not row:
        problems.append("the README has no `report` row in its file table")
    for key in sorted(EXPECTED | {"witness"}):
        if "`%s`" % key not in row:
            problems.append("the README's report row does not name `%s`, which the json export carries" % key)

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        return 1
    print("report --format json writes %s, the verify block matches verify --json, and the README names each key"
          % ", ".join(sorted(keys)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
