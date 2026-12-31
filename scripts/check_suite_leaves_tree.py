#!/usr/bin/env python3
"""A test that edits the tree it runs in has to put it back byte-exactly, or the next run
checks a tree the last one wrote.

This is the same class as a gate that writes what it checks, one level down. A case that
edits a tracked file to prove something - the README a guard reads, a results file a page
quotes - and writes it back in text mode does not restore it on Windows: `open(..., "w")`
turns every LF into a CRLF there. Under `* text=auto eol=lf` git normalised that away at
`hash-object` time and nothing noticed; with `* -text` the bytes are the bytes, and the
next guard to read the file reports a fault the suite caused.

So: hash every tracked file, run the suite the way CI does, hash again, and refuse any
difference. The count is printed before the paths, and the paths last, so a harness that
keeps only the last line keeps the path rather than the size of the problem.

    python3 scripts/check_suite_leaves_tree.py
    python3 scripts/check_suite_leaves_tree.py --tests tests

A file the suite changed is not necessarily a fault in the suite: it is a fault in the
case that changed it, and this guard cannot tell which one, so it names the path and
leaves the finding to the reader.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "node_modules"}


def tracked() -> list:
    """Tracked paths from git when there is a repository, the tree otherwise."""
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True)
    if out.returncode == 0 and out.stdout:
        return [p.decode("utf-8", "surrogateescape") for p in out.stdout.split(b"\0") if p]
    found = []
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            found.append(os.path.relpath(os.path.join(base, name), ROOT))
    return sorted(found)


def hashes(paths: list) -> dict:
    out = {}
    for path in paths:
        full = os.path.join(ROOT, path)
        try:
            with open(full, "rb") as fh:
                out[path] = hashlib.sha1(fh.read()).hexdigest()
        except OSError:
            out[path] = "unreadable"
    return out


def run_suite(tests: str) -> tuple:
    pytest = [sys.executable, "-m", "pytest", "-q", tests]
    run = subprocess.run(pytest, cwd=ROOT, capture_output=True, text=True)
    if run.returncode == 0:
        return 0, run.stdout.strip().splitlines()[-1] if run.stdout.strip() else "pytest ok"
    if "No module named pytest" in (run.stderr or "") or "No module named pytest" in (run.stdout or ""):
        run = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", tests],
                             cwd=ROOT, capture_output=True, text=True)
        if run.returncode == 0:
            return 0, "unittest ok"
        return run.returncode, (run.stderr or run.stdout).strip().splitlines()[-1]
    return run.returncode, (run.stdout or run.stderr).strip().splitlines()[-1]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tests", default="tests")
    args = ap.parse_args(argv)

    paths = tracked()
    if not paths:
        print("no tracked files: this guard would pass on nothing")
        return 3
    before = hashes(paths)
    rc, summary = run_suite(args.tests)
    after = hashes(paths)

    changed = sorted(p for p in before if before[p] != after.get(p))
    added = sorted(set(after) - set(before))

    if rc != 0:
        print("PROBLEM the suite exited %d, so what it left in the tree cannot be attributed: %s"
              % (rc, summary))
        return 1
    if changed or added:
        print("PROBLEM the suite changed %d tracked file(s) and did not put them back"
              % (len(changed) + len(added)))
        if changed:
            print("PROBLEM changed: %d file(s)" % len(changed))
        for path in changed + added:
            print("  - %s" % path)
        return 1
    print("%d tracked files identical after the suite (%s)" % (len(paths), summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
