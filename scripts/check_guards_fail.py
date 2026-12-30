#!/usr/bin/env python3
"""Every guard has been made to fail, on a copy, by the fault it exists to catch.

A guard that runs and passes has never executed the code that prints its problem and exits non-zero,
so nothing has shown it can fail at all. The fleet measured this on 2026-12-30 across fifteen
repositories: dastavej had no guard that failed to run and nineteen whose failure branch had never
been taken. A guard in that state is a sentence, not a check.

So each case here takes a throwaway copy of the tree, plants one fault in one file, and requires the
guard to reject it - and requires the same guard to pass on the copy before the fault is planted, or
it is failing for some other reason and proves nothing. The mutation is asserted to have changed the
file's bytes, because a replacement that matched nothing would leave a guard passing and read as a
pass here.

The copies are hardlinked, so a copy costs a directory walk rather than 13 MB, and the mutation writes
a new file rather than editing through the link - otherwise planting a fault in the copy would plant
it in this checkout.

    python3 scripts/check_guards_fail.py
    python3 scripts/check_guards_fail.py --list     # the cases and the guards they cover

The ratchet is the count of guards with a case. It is printed on every run and held in
`scripts/check_all.json`, so adding a guard without a case is a visible number rather than a gap
nobody sees.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(ROOT, "scripts", "check_all.json")

# check_version_literals is a tripwire: it fails when a test spells a version that is not the one
# dastavej.py carries. Its subject is the literals in tests/, and today there are none, which is the
# state it wants - so the fault is a stale literal being ADDED, not VERSION being changed. The first
# case here changed VERSION and the guard accepted it, correctly: nothing referred to it.
#
# (guard, file, old text, new text, what the case is). The old text has to appear exactly once: a
# replacement that matches nothing would leave the guard passing and read as a pass.
CASES = [
    ("check_asset_versions.py", "index.html", "style.css?v=", "style.css?v=deadbeef",
     "an asset token that is not the file's hash"),
    ("check_atomic_writes.py", "scripts/render_figures.py",
     "import atomic_io  # every write goes through the temp-then-replace helper",
     "# the helper import, removed",
     "a writer that does not import the atomic helper"),
    ("check_duplicate_ids.py", "index.html", "<body>", '<body><div id="case-root"></div>',
     "a second element carrying an id a script writes to"),
    ("check_css_balance.py", "style.css", "#case-chain .src {", "#case-chain .src {\n}",
     "a brace that closes a rule before its declarations"),
    ("check_guard_count.py", "scripts/check_all.json", '"guard_floor": 44', '"guard_floor": 99',
     "a floor that disagrees with the guards the runner counts"),
    ("check_doc_flags.py", "GUARDS.md", "# Guards", "# Guards\n\nA reader can type `git status --porcelain`.",
     "a flag named in the docs that no script accepts"),
    ("check_staged.py", "results/figures.json", '"tool": "dastavej"', '"tool": "dastavej2"',
     "a tracked file changed and not staged", {"git": True}),
    # the stat-cache trap cannot be reproduced on a copy: git's index records the inode, and a copied
    # file has a new one, so git re-hashes and calls the file modified - the one state this guard
    # deliberately leaves alone. --all makes it hash modified files too, which is the fault it can be
    # shown to reject here; the trap itself is proved in the checkout by the guard's own docstring.
    ("check_worktree_matches_index.py", "results/figures.json", '"tool": "dastavej"', '"tool": "Dastavej"',
     "a modified file, with --all", {"git": True, "args": ["--all"]}),
    ("check_tab_check_count.py", "demo.js", '"DSV-001": "Artefact content changed since intake"',
     '"DSV-001": "Something changed"',
     "a check the tab titles differently from the tool"),
    ("check_atomic_writes.py", "index.html", "</html>", "",
     "a page with no closing tag"),
    ("check_page_links.py", "index.html", "<body>", '<body><a href="missing-page.html">gone</a>',
     "a link to a page that is not in the tree"),
    ("check_web_case.py", "bench/web-case/artefacts/0001_notes.txt", "10:02", "10:03",
     "a bench artefact whose bytes are not what its manifest records"),
    ("check_version_literals.py", "tests/test_signature.py", "import unittest",
     'import unittest\n\n# written when the tool was dastavej 9.9.9',
     "a test that spells a version the tool does not carry"),
    ("check_stacked_tables.py", "index.html",
     '<td data-label="what it is">one Python file, standard library only, no install and no GUI</td>',
     '<td>one Python file, standard library only, no install and no GUI</td>',
     "a stacked table cell with no label"),
    ("check_sample_buttons.py", "docs/downloads/phish-case.zip", "", "",
     "a sample button pointing at a download that is not there", {"delete": True}),
    ("check_no_agent_credit.py", "README.md", "Those two are supported by construction",
     "Those two are supported by construction. Written with Claude.",
     "an agent credited in the repository's own prose"),
    # the guard reads the "How each of these is checked" table inside the Limits section, and every
    # backticked name in the evidence column has to exist. Two earlier anchors were prose and a
    # Measured-table cell, and the guard accepted both - aim at where it reads, not where its name says.
    ("check_limits_backed.py", "README.md", "test_a_tar_member_that_is_a_link_is_refused",
     "test_a_tar_member_that_is_a_link_is_refused_x",
     "a limit whose evidence names a test that is not in the suite"),
    ("check_readme_claims.py", "README.md", "tests: 109", "tests: 199",
     "a test count in the README that the suite does not support"),
]

PY = os.environ.get("DASTAVEJ_PYTHON") or sys.executable


def _copy_tree(dst: str, with_git: bool = False, src: str | None = None) -> None:
    """A real copy of the tracked tree, without .git.

    Hardlinks would be cheaper and were the first attempt, but this filesystem refuses them
    (EPERM on the first file), so the copy is real - 13 MB per case, deleted as soon as the case
    ends. A case whose guard reads git history needs .git and is not in this list yet: a depth-1 or
    history-less copy makes those guards fail for the wrong reason, which is the caveat the fleet
    measurement carries.
    """
    ignored = ["__pycache__", "*.pyc", ".pytest_cache"] + ([] if with_git else [".git"])
    shutil.copytree(src or ROOT, dst, ignore=shutil.ignore_patterns(*ignored))


def _sha(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _run(guard: str, where: str, args=()) -> subprocess.CompletedProcess:
    return subprocess.run([PY, os.path.join(where, "scripts", guard), *args], cwd=where,
                          capture_output=True, text=True, timeout=300)


BASE = {"dir": None, "git": None, "tmp": None}


def one(case) -> tuple[bool, str]:
    guard, rel, old, new, what = case[:5]
    opts = case[5] if len(case) > 5 else {}
    # a real copy in the system temp directory: hardlinks are refused by this filesystem, and the
    # checkout's own filesystem refused a copy of one bench directory with EIO, so the copy lives in
    # /tmp and is removed whatever happens
    tmp = tempfile.mkdtemp(prefix="dastavej-guards-")
    try:
        copy = os.path.join(tmp, "tree")
        # reading this checkout is the slow half (a network-backed volume): it is read once into BASE
        # and each case copies from there, so fifteen cases cost one slow read instead of fifteen
        # the base has no .git: carrying it into all fifteen copies meant fifteen copies of ten
        # thousand small object files, which is slower than the two slow reads it saved. A case that
        # needs history gets a second base, made once on first use and reused after that.
        _copy_tree(copy, src=BASE["dir"])
        if opts.get("git"):
            # copying this repository's .git costs ten thousand small files and dominated the run.
            # A guard that reads the index only needs an index that agrees with the tree, so the case
            # makes its own: init, add, commit. It is the same state for check_staged, and it is cheap.
            for cmd in (["git", "init", "-q"],
                        ["git", "add", "-A"],
                        ["git", "-c", "user.name=case", "-c", "user.email=case@example.invalid",
                         "commit", "-qm", "the tree this case copies"]):
                done = subprocess.run(cmd, cwd=copy, capture_output=True, text=True)
                if done.returncode != 0:
                    return False, "%s: the case could not build a repository to plant its fault in: %s" % (
                        guard, (done.stderr or "").strip()[:120])
        extra = tuple(opts.get("args", ()))
        clean = _run(guard, copy, extra)
        if clean.returncode != 0:
            return False, ("%s fails on a clean copy before any fault is planted: %s"
                           % (guard, (clean.stderr or clean.stdout).strip().splitlines()[:1]))
        target = os.path.join(copy, rel)
        before = _sha(target)
        if opts.get("delete"):
            os.unlink(target)
            if os.path.exists(target):
                return False, "%s: the case could not delete %s" % (guard, rel)
            dirty = _run(guard, copy, tuple(opts.get("args", ())))
            if dirty.returncode == 0:
                return False, "%s accepted %s" % (guard, what)
            first = (dirty.stderr or dirty.stdout).strip().splitlines()
            return True, "%s rejects %s: %s" % (guard, what, first[0][:90] if first else "")
        stat_before = os.stat(target) if opts.get("keep_mtime") else None
        with open(target, encoding="utf-8") as fh:
            body = fh.read()
        if body.count(old) != 1:
            return False, "%s: the case's text appears %d times in %s, so it cannot be planted once" % (
                guard, body.count(old), rel)
        # write a NEW file: the copy is hardlinked, and editing through the link would plant the
        # fault in this checkout
        os.unlink(target)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(body.replace(old, new, 1))
        if stat_before is not None:
            # the stat cache decides "unmodified" from size and mtime, so a fault of the same length
            # has to put the mtime back or git reads it as a plain edit and the guard skips it
            os.utime(target, ns=(stat_before.st_atime_ns, stat_before.st_mtime_ns))
        if _sha(target) == before:
            return False, "%s: the mutation did not change %s" % (guard, rel)
        dirty = _run(guard, copy, extra)
        if dirty.returncode == 0:
            return False, "%s accepted %s" % (guard, what)
        first = (dirty.stderr or dirty.stdout).strip().splitlines()
        return True, "%s rejects %s: %s" % (guard, what, first[0][:90] if first else "")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--only", default="", help="run only the cases whose guard name contains this")
    args = ap.parse_args()
    if args.list:
        for guard, rel, _old, _new, what in CASES:
            print("%-28s %-28s %s" % (guard, rel, what))
        return 0
    bad = 0
    covered = set()
    base_tmp = tempfile.mkdtemp(prefix="dastavej-base-")
    BASE["tmp"] = base_tmp
    BASE["dir"] = os.path.join(base_tmp, "tree")
    _copy_tree(BASE["dir"])
    for case in CASES:
        if args.only and args.only not in case[0]:
            continue
        ok, line = one(case)
        covered.add(case[0])
        if not ok:
            bad += 1
        print(("ok   " if ok else "FAIL ") + line)
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            floor = int(json.load(fh).get("guards_fail_floor", 0))
    except (OSError, ValueError):
        floor = 0
    shutil.rmtree(base_tmp, ignore_errors=True)
    print("%d guard(s) have a case that proves they can fail; the floor is %d" % (len(covered), floor))
    if len(covered) < floor:
        bad += 1
        print("GUARDS FAIL: %d guard(s) with a case, the floor is %d" % (len(covered), floor), file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
