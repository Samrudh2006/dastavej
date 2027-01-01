#!/usr/bin/env python3
"""Which build is a reader looking at? One unauthenticated request answers it.

GitHub Pages serves the branch, so the files a reader gets are the files in a commit - and
nothing on the page said which one. A reader who wants to know what they are looking at had
to fetch the page, hash it, and guess. `scripts/served_build.py` answers that question for
this lane, but it reads the checkout and the network together, which a reader cannot do and
a CI job should not need.

So the site carries `build.json` at its root, and the page prints one line from it. The
record names:

  commit     the full 40-hex sha of the commit whose tree the served files match
  generated  UTC ISO-8601, when the record was written
  files      each served path, and the sha256 of the bytes served

The one thing a record cannot do is name the commit that contains it: a file cannot carry
its own commit's hash. It names the commit whose files it describes, and `--check` proves
that by comparing every listed hash with that commit's blobs - so the record for a landing
is written after the landing, and the next commit carries it. `note` in the file says so to
the reader.

    python3 scripts/build_record.py --write     # write build.json for HEAD
    python3 scripts/build_record.py --check     # every listed file matches the commit it names

The page's half is `tools/build_reader_check.js`: a writer and a reader that disagree on a
key name render "undefined" while every hash on disk still matches, so the reader is checked
by rendering the page, not by comparing keys.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)
import atomic_io  # noqa: E402  (every write to a tracked file goes through it)
import quiet_git  # noqa: E402  (git reads a pack mid-repack without it)

OUT = os.path.join(ROOT, "build.json")

# Every file the site serves that a reader could be looking at: the page, its three scripts,
# the stylesheet, the files it renders from, the two cases it offers and the two drawings it
# shows. A file that is not served does not belong here; a served file that is missing here
# is a file the record cannot vouch for.
SERVED = [
    "index.html",
    "style.css",
    "app.js",
    "demo.js",
    "hero.js",
    "mech.js",
    "results/measurement.json",
    "results/checks-index.json",
    "results/sample-verify.json",
    "results/figures.json",
    "docs/downloads/web-case.zip",
    "docs/downloads/phish-case.zip",
    "docs/img/dastavej-case-chart.png",
    "docs/img/dastavej-workbench-1440.png",
]


def git(*args: str) -> str:
    done = subprocess.run(["git", "-C", ROOT] + list(args), capture_output=True, text=True,
                          env=quiet_git.env())
    if done.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (" ".join(args), done.stderr.strip()))
    return done.stdout.strip()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def record(commit: str) -> dict:
    files = {}
    for path in SERVED:
        full = os.path.join(ROOT, path)
        if os.path.exists(full):
            files[path] = sha256_file(full)
    return {
        "commit": commit,
        "short": commit[:7],
        "tree": git("rev-parse", commit + "^{tree}"),
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "files": files,
        "note": ("The files listed here match commit %s byte for byte. A file cannot name the "
                 "commit that contains it, and the page's build line is filled from this record "
                 "at load, so those two are the only things outside the named commit."
                 % commit[:7]),
    }


def write(commit: str = "") -> int:
    commit = commit or git("rev-parse", "HEAD")
    doc = record(commit)
    atomic_io.write_text(OUT, json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print("build.json: %s, %d file(s) hashed, generated %s"
          % (doc["short"], len(doc["files"]), doc["generated"]))
    return 0


def check(hashes_only: bool = False) -> int:
    """The record must describe the tree it names.

    The order matters: a hash that does not match the bytes on disk is a fault whatever git
    says, so it is reported before anything asks whether the named commit is in this clone. A
    record whose commit is missing from the clone and whose hashes are right is a cannot-decide,
    never a pass.
    """
    if not os.path.exists(OUT):
        print("CANNOT DECIDE there is no build.json, so nothing names the build being served")
        return 3
    with open(OUT, encoding="utf-8") as fh:
        try:
            doc = json.load(fh)
        except ValueError as exc:
            print("PROBLEM build.json is not JSON: %s" % exc)
            return 1
    commit = str(doc.get("commit", ""))
    if not (len(commit) == 40 and all(c in "0123456789abcdef" for c in commit)):
        print("PROBLEM build.json names %r, which is not a full 40-hex commit" % commit)
        return 1
    problems = []
    if not str(doc.get("generated", "")).endswith("Z") or "T" not in str(doc.get("generated", "")):
        problems.append("build.json says it was generated %r, which is not a UTC ISO-8601 stamp"
                        % doc.get("generated"))
    files = doc.get("files")
    if not isinstance(files, dict) or not files:
        print("PROBLEM build.json lists no files, so it names a build without saying which files "
              "it is describing")
        return 1

    listed = set(files)
    served = set(SERVED)
    for path in sorted(served - listed):
        problems.append("%s is served and build.json does not list it" % path)
    for path in sorted(listed - served):
        problems.append("%s is listed and is not a served file" % path)

    # A file this landing is changing is not what the record can speak for yet: it is dirty
    # against HEAD, and the record for a landing is written after the push, because a file cannot
    # name the commit that contains it. Anything else that differs from the record - from its
    # hashes or from the commit it names - is a record that has gone stale.
    try:
        dirty = set(git("diff", "--name-only", "HEAD").splitlines())
        dirty |= set(git("diff", "--name-only", "--cached", "HEAD").splitlines())
        in_repo = True
    except RuntimeError:
        dirty, in_repo = set(), False

    excused = []
    for path in sorted(listed & served):
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            problems.append("%s is listed and is not on disk" % path)
            continue
        if sha256_file(full) != files[path]:
            if path in dirty:
                excused.append(path)
                continue
            problems.append("%s does not match the sha256 build.json gives for it" % path)
    if problems:
        for problem in problems:
            print("PROBLEM " + problem)
        print("%d problem(s): build.json does not describe the tree it names" % len(problems))
        return 1

    if hashes_only:
        print("build.json names %s: %d file(s) match its hashes (the commit's blobs were not compared)"
              % (doc.get("short", commit[:7]), len(files) - len(excused)))
        return 0
    if not in_repo:
        print("CANNOT DECIDE this is not a git clone, so the blobs the record names cannot be "
              "compared with the files on disk")
        return 3
    try:
        git("cat-file", "-e", commit + "^{commit}")
    except RuntimeError:
        print("CANNOT DECIDE commit %s is not in this clone, so the blobs it names cannot be "
              "compared" % commit[:7])
        return 3

    # A record naming a commit this history does not carry could name one whose blobs happen to
    # match while describing a different build: the label has to be true of this tree's own past.
    try:
        ancestor = subprocess.run(["git", "-C", ROOT, "merge-base", "--is-ancestor", commit, "HEAD"],
                                  capture_output=True, text=True, env=quiet_git.env())
    except OSError as exc:
        print("CANNOT DECIDE git could not be run to check that %s is in this history: %s"
              % (commit[:7], exc))
        return 3
    if ancestor.returncode != 0:
        print("PROBLEM build.json names %s, which is not a commit in this history: a record must "
              "describe a build this tree was" % commit[:7])
        return 1

    for path in sorted(listed & served):
        if path in dirty:
            # this landing is changing the file, so the record for it is written after the push
            if path not in excused:
                excused.append(path)
            continue
        try:
            blob = git("rev-parse", "%s:%s" % (commit, path))
        except RuntimeError:
            problems.append("%s is listed and is not in commit %s" % (path, commit[:7]))
            continue
        on_disk = subprocess.run(["git", "-C", ROOT, "hash-object", "--", path],
                                 capture_output=True, text=True, env=quiet_git.env())
        if on_disk.returncode != 0:
            problems.append("%s could not be hashed: %s" % (path, on_disk.stderr.strip()))
            continue
        if blob != on_disk.stdout.strip():
            problems.append("%s is not the file commit %s carries, and this landing is not changing "
                            "it: the record is stale, so run scripts/build_record.py --write after "
                            "the push" % (path, commit[:7]))

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        print("%d problem(s): build.json does not describe the tree it names" % len(problems))
        return 1
    print("build.json names %s: %d file(s) match its hashes and that commit's blobs%s"
          % (doc.get("short", commit[:7]), len(files) - len(excused),
             "" if not excused else ", and %d excused as this landing's own changes (%s) - the "
             "record for a landing is written after the push" % (len(excused), ", ".join(excused))))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="write build.json for HEAD")
    parser.add_argument("--check", action="store_true", help="check build.json against its commit")
    parser.add_argument("--commit", default="", help="the commit to record (default: HEAD)")
    parser.add_argument("--hashes-only", action="store_true",
                        help="check the hashes and the file set only: for a copy with no history to "
                             "compare against, never for this gate")
    args = parser.parse_args(argv)
    if args.check and args.write:
        print("REFUSED: --write and --check do different things; ask for one", file=sys.stderr)
        return 2
    if args.check:
        return check(hashes_only=args.hashes_only)
    return write(args.commit)


if __name__ == "__main__":
    sys.exit(main())
