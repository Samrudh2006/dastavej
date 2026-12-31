#!/usr/bin/env python3
"""A test that never runs is a test that cannot fail, and a suite that counts it as success lies.

CI went red on a stale version assertion that only runs when the console script is installed. A
developer's checkout has no console script, so `tests/test_cli.py` skipped its three tests and the
suite printed "OK (skipped=3)": green locally, red in CI, and the difference was a skip that
nobody counted. check_all ran the suite and read its exit code, and an exit code cannot tell
"passed" from "did not run".

So this guard reads two counts and refuses either: the skip count, and the number of test functions
in the directory against the number the runner reports running. The second is here because the first
was not enough. On 2026-12-31 this guard ran the suite through unittest while CI runs it through
pytest, and the two collect different sets: unittest ran 94 of the 109 test functions in tests/, so
fifteen pytest-style functions - `test_chain.py` and `test_demo_codes.py` take `tmp_path` - had never
run under this guard, and it was green over all fifteen. A guard whose runner is not CI's runner is
a guard over a smaller suite than the one that ships.

    python3 scripts/check_no_skips.py
    DASTAVEJ_CLI=/path/to/dastavej python3 scripts/check_no_skips.py   # what CI has by default
    python3 scripts/check_no_skips.py --tests path/to/dir             # one directory

It runs the suite the way CI does - pytest when it is importable, unittest otherwise - and refuses a
run that collected fewer test functions than the directory holds, because the runner that cannot see
a test and the test that skips are the same hole seen from two ends.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIPS = re.compile(r"skipped=(\d+)")
FUNC = re.compile(r"^\s*def (test_\w+)\s*\(", re.M)
COUNT = re.compile(r"(\d+) (passed|failed|error|errors|skipped|xfailed)")


def _tree_hashes() -> dict:
    """sha1 of every tracked file, or of the tree when git cannot answer."""
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True)
    if listed.returncode == 0 and listed.stdout:
        paths = [q.decode("utf-8", "surrogateescape") for q in listed.stdout.split(b"\0") if q]
    else:
        paths = []
        for base, dirs, files in os.walk(ROOT):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".pytest_cache")]
            for name in files:
                paths.append(os.path.relpath(os.path.join(base, name), ROOT))
    out = {}
    for path in paths:
        try:
            with open(os.path.join(ROOT, path), "rb") as fh:
                out[path] = hashlib.sha1(fh.read()).hexdigest()
        except OSError:
            out[path] = "unreadable"
    return out


def _test_functions(tests_dir: str) -> int:
    """How many test functions the directory holds, counted by name per file.

    Two `def` lines with one name in one file are one test (the later definition wins), so the count
    is distinct (file, name) pairs rather than `def` lines. This is the claim; the runner is the
    truth, and the guard's job is to notice when they disagree.
    """
    names = set()
    for path in sorted(glob.glob(os.path.join(tests_dir, "test_*.py"))):
        with open(path, encoding="utf-8") as fh:
            for m in FUNC.finditer(fh.read()):
                names.add((path, m.group(1)))
    return len(names)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tests", default=os.path.join(ROOT, "tests"),
                    help="the test directory (default: tests/)")
    args = ap.parse_args(argv)
    expected = _test_functions(args.tests)
    before = _tree_hashes()
    has_pytest = subprocess.run([sys.executable, "-m", "pytest", "--version"],
                                capture_output=True, text=True).returncode == 0
    if has_pytest:
        proc = subprocess.run([sys.executable, "-m", "pytest", "-q", args.tests],
                              cwd=ROOT, capture_output=True, text=True)
        runner = "pytest"
    else:
        proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", args.tests, "-q"],
                              cwd=ROOT, capture_output=True, text=True)
        runner = "unittest"
    output = proc.stdout + proc.stderr
    if proc.returncode == 5:
        print("PROBLEM %s collected no tests in %s, so this guard would pass on nothing"
              % (runner, args.tests))
        return 1
    if proc.returncode != 0:
        print("PROBLEM the suite failed, so this guard has nothing to say about skips")
        print(output.strip().splitlines()[-1] if output.strip() else "(no output)")
        return 1
    counts = {word: int(n) for n, word in COUNT.findall(output)}
    if has_pytest:
        skipped = counts.get("skipped", 0)
        ran = sum(counts.get(w, 0) for w in ("passed", "failed", "skipped", "xfailed", "error", "errors"))
    else:
        m = SKIPS.search(output)
        skipped = int(m.group(1)) if m else 0
        m = re.search(r"Ran (\d+) tests?", output)
        ran = int(m.group(1)) if m else 0
    if skipped:
        print("PROBLEM %d test(s) skipped: a skipped test cannot fail, so what it covers is "
              "unguarded. Install the package (`pip install .`) or point DASTAVEJ_CLI at the "
              "installed script, then run again" % skipped)
        for line in output.splitlines():
            if "skipped" in line:
                print("  " + line.strip())
        return 1
    if ran < expected:
        print("PROBLEM %s ran %d of the %d test functions in %s: %d never ran, and a test that "
              "never runs cannot fail. Run the suite the way CI does (`python -m pytest -q %s`) "
              "and give this guard the runner that sees all of them"
              % (runner, ran, expected, os.path.basename(args.tests.rstrip("/")) or args.tests,
                 expected - ran, args.tests))
        return 1
    # a test that edits a tracked file and writes it back in text mode does not restore it on
    # Windows: open(..., "w") writes CRLF there. With `* -text` the bytes are the bytes, and the next
    # guard to read the file reports a fault the suite caused. The suite runs here anyway, so the
    # tree is hashed on both sides of it. The count comes first and the paths last, so a harness that
    # keeps only the last line keeps the path rather than the size of the problem.
    after = _tree_hashes()
    changed = sorted(q for q in before if before[q] != after.get(q))
    added = sorted(set(after) - set(before))
    if changed or added:
        print("PROBLEM the suite changed %d tracked file(s) and did not put them back"
              % (len(changed) + len(added)))
        for path in changed + added:
            print("  - %s" % path)
        return 1
    print("the suite ran %d of %d test functions under %s, with no skips, and left the tree as it "
          "found it (%d tracked files)" % (ran, expected, runner, len(before)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
