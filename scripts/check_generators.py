#!/usr/bin/env python3
"""Every generated artefact has to be one its own check would reject if broken.

The guards in this repository each read a committed file that a generator wrote:
results/measurement.json, the sample report, the checks table, the MISP export,
the page's figures and asset tokens, the README's counts. A guard that passes is
worth nothing until something has shown it can fail - and a guard that quietly
stops reading the file it was written for keeps passing on a stale export, which
is how a hand-edited results file survives a green run.

So: copy each artefact, break one number in the copy, run the check that owns it
against the copy, and require a non-zero exit. The unmodified copy has to pass
first, or the check is failing for some other reason and proves nothing.

Nothing tracked is touched: the copies live in a temporary directory, which is
why this can run on every push.

    python3 scripts/check_generators.py
    python3 scripts/check_generators.py --list   # what it covers
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PYTHON = sys.executable


def run(check: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([PYTHON, os.path.join(ROOT, "scripts", check)] + list(args),
                          cwd=ROOT, capture_output=True, text=True)


def break_json_number(path: str) -> str:
    """Change the first integer in a JSON document by one."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()

    def bump(match):
        return match.group(1) + str(int(match.group(2)) + 1)

    new, count = re.subn(r'("(?:[a-z_]+)":\s*)(\d+)', bump, text, count=1)
    if not count:
        raise SystemExit("%s has no number to break: this guard would prove nothing" % path)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(new)
    return "changed the first count"


def break_text(pattern: str, replacement: str):
    """Replace one exact string in a text artefact."""
    def apply(path: str) -> str:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        if pattern not in text:
            raise SystemExit("%s no longer contains %r: this guard would prove nothing"
                             % (os.path.basename(path), pattern))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.replace(pattern, replacement, 1))
        return "replaced %r" % pattern
    return apply


def break_severity(path: str) -> str:
    """Change one finding's severity in the checks table."""
    with open(path, encoding="utf-8") as fh:
        rows = json.load(fh)
    if not rows:
        raise SystemExit("the checks table is empty: nothing to break")
    before = rows[0].get("severity")
    rows[0]["severity"] = "low" if before != "low" else "critical"
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(rows, fh, indent=2)
        fh.write("\n")
    return "changed %s severity from %s" % (rows[0].get("id"), before)


def break_misp_hash(path: str) -> str:
    """Change one artefact hash in the MISP export."""
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    for attribute in doc.get("Event", {}).get("Attribute", []):
        if attribute.get("type") == "sha256":
            value = attribute["value"]
            attribute["value"] = ("0" if value[0] != "0" else "1") + value[1:]
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(doc, fh, indent=2)
                fh.write("\n")
            return "changed one sha256 attribute"
    raise SystemExit("the MISP export has no sha256 attribute to break")


def break_badge():
    """Change the tests badge's number, whatever it currently says.

    This used to hold the literal "badge/tests-92-". The badge's number moves every time a
    test is added, and then this guard failed with "this guard would prove nothing" until
    someone edited the literal by hand - three times in one night. It reads the number it
    finds and changes it, so the guard keeps proving the check can fail without a hand edit.
    """
    def apply(path: str) -> str:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        found = re.search(r"badge/tests-(\d+)-", text)
        if not found:
            raise SystemExit("the README has no tests badge to break")
        number = int(found.group(1))
        other = number + 1 if number != 41 else number + 2
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.replace("badge/tests-%d-" % number, "badge/tests-%d-" % other, 1))
        return "changed the tests badge from %d to %d" % (number, other)
    return apply


def break_footer_count():
    """Change the footer's count of checks, whatever that count is.

    This was `break_text("10 checks", "11 checks")`. The tool gained an eleventh check, the page
    said eleven, and the needle matched nothing - so the self-test failed with "this guard would
    prove nothing", which is the right thing for it to say and the wrong reason to be red. A
    hardcoded figure in the breaker is the same stale-literal trap the version test fell into.
    """
    def apply(path: str) -> str:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        found = re.search(r"<span>(\d+) checks, (\d+) tamper scenarios</span>", text)
        if not found:
            raise SystemExit("%s has no footer count of checks to break" % os.path.basename(path))
        number = int(found.group(1))
        other = number + 1
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text.replace(found.group(0), "<span>%d checks, %s tamper scenarios</span>"
                                  % (other, found.group(2)), 1))
        return "changed the footer's check count from %d to %d" % (number, other)
    return apply


# (artefact, the check that owns it, the check's flag for a path, how to break it)
CASES = [
    ("results/measurement.json", "check_measurement.py", "--committed", break_json_number),
    ("results/sample-verify.json", "check_measurement.py", "--sample", break_json_number),
    ("results/checks-index.json", "check_measurement.py", "--checks", break_severity),
    ("results/misp-event.json", "check_measurement.py", "--misp", break_misp_hash),
    ("index.html", "check_page_figures.py", "--page", break_footer_count()),
    ("index.html", "check_asset_versions.py", "--page", break_text("?v=", "?v=00000000")),
    ("README.md", "check_readme_claims.py", "--readme", break_badge()),
]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--list", action="store_true", help="print the cases and exit")
    # --only narrows the run to one artefact, and an artefact that is not in the
    # table is how the "checked nothing" rule is proven rather than assumed
    ap.add_argument("--only", default=None, help="only the cases for this artefact")
    args = ap.parse_args(argv)
    if args.list:
        for artefact, check, flag, _ in CASES:
            print("%-28s %-26s %s" % (artefact, check, flag))
        return 0

    if not CASES:
        print("no cases: this guard would pass on nothing")
        return 1
    cases = [c for c in CASES if args.only is None or c[0] == args.only]
    if args.only is not None and not cases:
        print("no case for %r: this run would check nothing" % args.only)
        return 1
    problems = []
    checked = 0
    with tempfile.TemporaryDirectory() as tmp:
        # four of the seven cases are artefacts one measure.py run writes, and each of those cases ran
        # measure.py again: four runs, 107 seconds of subprocess wait on 2026-12-31, which is longer
        # than a gate batch can hold. One run answers all four; each check reads its own output.
        fresh = os.path.join(tmp, "fresh")
        os.makedirs(fresh)
        measured = subprocess.run(
            [PYTHON, os.path.join(ROOT, "measure.py"),
             "--out", os.path.join(fresh, "measurement.json"),
             "--misp-out", os.path.join(fresh, "misp-event.json"),
             "--sample-out", os.path.join(fresh, "sample-verify.json"),
             "--checks-out", os.path.join(fresh, "checks-index.json")],
            cwd=ROOT, capture_output=True, text=True)
        measured_ok = measured.returncode == 0
        if not measured_ok:
            # one failure, said once: the four artefacts it writes cannot be compared, and reporting
            # that four times as "the check rejects the committed file itself" describes the
            # measurement's failure as four broken artefacts
            problems.append("measure.py failed, so the four artefacts it writes cannot be checked: "
                            + (measured.stderr or measured.stdout).strip()[-300:])
        for number, (artefact, check, flag, breaker) in enumerate(cases, start=1):
            if not measured_ok and check == "check_measurement.py":
                continue
            source = os.path.join(ROOT, artefact)
            if not os.path.exists(source):
                problems.append("%s does not exist, so nothing checks it" % artefact)
                continue
            copy = os.path.join(tmp, "case%d-%s" % (number, os.path.basename(artefact)))
            shutil.copy2(source, copy)
            # 1. the unmodified copy has to pass, or a failure below proves nothing
            extra = ("--fresh", fresh) if check == "check_measurement.py" else ()
            clean = run(check, flag, copy, *extra)
            if clean.returncode != 0:
                last = (clean.stdout or clean.stderr).strip().splitlines()[-1:]
                problems.append("%s: the check rejects the committed file itself: %s" % (artefact, last))
                continue
            # 2. broken, it has to fail
            what = breaker(copy)
            broken = run(check, flag, copy, *extra)
            if broken.returncode == 0:
                problems.append("%s: %s and %s still passed - the check is not reading this file"
                                % (artefact, what, check))
            else:
                checked += 1

    for problem in problems:
        print("PROBLEM " + problem)
    print("%d of %d generated artefacts: the owning check rejects a broken copy"
          % (checked, len(cases)))
    if checked == 0:
        print("not one artefact was proven rejectable: this run checked nothing")
        return 1
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
