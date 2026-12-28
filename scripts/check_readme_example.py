#!/usr/bin/env python3
"""The worked example and the page-versus-CLI table have to be runs you can repeat.

The README showed "a real run, on two files" with files nobody has, a seal root from a case
sealed at some other minute, and two DSV-001 lines where the tool now prints one: a reader who
followed it got different words and concluded the tool was broken. FACTS.md had the same problem
in its table - four report hashes from before the report body changed, so the page and the CLI
were shown agreeing on numbers neither of them printed any more.

This runs the README block exactly as written, over the two files in bench/corpus, and requires
the block to carry the verdict lines, the finding line and the two artefact hashes the tool
prints. It also recomputes the four FACTS table hashes. The seal root and report sha256 are not
compared: the manifest records when each file was added, so those differ run to run, and the
README says so.

    python3 scripts/check_readme_example.py
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(name: str) -> str:
    with open(os.path.join(ROOT, name), encoding="utf-8") as fh:
        return fh.read()


def cli(args, cwd):
    return subprocess.run([sys.executable, os.path.join(ROOT, "dastavej.py")] + args,
                          capture_output=True, text=True, cwd=cwd)


def main() -> int:
    problems = []
    readme = read("README.md")

    start = readme.find("A real run, on two files")
    if start < 0:
        print("PROBLEM README.md has no worked example to check")
        return 1
    block_end = readme.find("```", readme.find("```console", start) + 10)
    block = readme[start:block_end]
    for wanted in ("dastavej add case bench/corpus/hosts bench/corpus/GPL-3",
                   "printf 'x' >> case/artefacts/0001_hosts"):
        if wanted not in block:
            problems.append("the README block no longer shows %r, so this guard is checking a "
                            "different example than the one printed" % wanted)

    folder = tempfile.mkdtemp(prefix="dastavej-readme-")
    try:
        made = cli(["init", "case", "--case-id", "2026-014", "--examiner", "Samrudh Dwivedula"], folder)
        if made.returncode != 0:
            print("PROBLEM init in the example failed: %s" % made.stderr.strip()[:200])
            return 1
        added = cli(["add", "case", os.path.join(ROOT, "bench/corpus/hosts"),
                     os.path.join(ROOT, "bench/corpus/GPL-3")], folder)
        if added.returncode != 0:
            print("PROBLEM add in the example failed: %s" % added.stderr.strip()[:200])
            return 1
        recorded = re.search(r'"sha256": "([0-9a-f]{16})', added.stdout)
        if not recorded:
            print("PROBLEM add printed no hash for the first artefact")
            return 1
        sealed = cli(["seal", "case"], folder)
        if sealed.returncode != 0:
            print("PROBLEM seal in the example failed: %s" % sealed.stderr.strip()[:200])
            return 1
        intact = cli(["verify", "case"], folder)
        for line in ("verdict: intact  artefacts 2  findings 0",):
            if line not in intact.stdout:
                problems.append("the tool no longer prints %r, and the README says it does" % line)
        if intact.returncode != 0:
            problems.append("the example's first verify exited %d" % intact.returncode)

        with open(os.path.join(folder, "case", "artefacts", "0001_hosts"), "a", encoding="utf-8") as fh:
            fh.write("x")
        tampered = cli(["verify", "case", "--fail-on", "high"], folder)
        if tampered.returncode != 1:
            problems.append("verify --fail-on high exited %d on a changed artefact, the README says 1"
                            % tampered.returncode)
        detail = [line.strip() for line in tampered.stdout.splitlines() if "now hashes to" in line]
        if len(detail) != 1:
            problems.append("the tool printed %d 'now hashes to' lines, the README shows one"
                            % len(detail))
        else:
            if detail[0] not in block:
                problems.append("the README's finding line is not the one the tool prints:\n  tool: %s"
                                % detail[0])
        new_hash = re.search(r"now hashes to ([0-9a-f]{16})", tampered.stdout)
        if new_hash and new_hash.group(1) not in block:
            problems.append("the README does not carry the tampered hash %s" % new_hash.group(1))
        if recorded.group(1) not in block:
            problems.append("the README does not carry the intake hash %s" % recorded.group(1))
        if "verdict: altered  artefacts 2  findings 1" not in block:
            problems.append("the README does not show the single finding the tool reports after the change")
    finally:
        shutil.rmtree(folder, ignore_errors=True)

    facts = read("FACTS.md")
    rows = {
        "| `bench/web-case`, no key |": (["verify", os.path.join(ROOT, "bench/web-case"), "--json"], None),
        "| `bench/web-case-witnessed`, no key |": (["verify", os.path.join(ROOT, "bench/web-case-witnessed"), "--json"], None),
    }
    for prefix, (argv, _) in rows.items():
        done = subprocess.run([sys.executable, os.path.join(ROOT, "dastavej.py")] + argv,
                              capture_output=True, text=True)
        digest = re.search(r'"report_sha256": "([0-9a-f]{16})', done.stdout)
        line = [l for l in facts.splitlines() if l.startswith(prefix)]
        if not line:
            problems.append("FACTS.md has no row for %s" % prefix)
            continue
        if not digest:
            problems.append("could not read a report_sha256 for %s" % prefix)
            continue
        if digest.group(1) not in line[0]:
            problems.append("FACTS.md's row for %s does not carry %s, which the tool prints now"
                            % (prefix, digest.group(1)))
        shown = re.findall(r"`([0-9a-f]{16})…`", line[0])
        if len(shown) == 2 and shown[0] != shown[1]:
            problems.append("FACTS.md's row for %s shows two different hashes for one case" % prefix)

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        return 1
    print("the README example runs as written and carries the tool's hashes, and the FACTS table "
          "carries the report_sha256 the tool prints for those cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
