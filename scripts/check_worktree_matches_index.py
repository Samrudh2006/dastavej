#!/usr/bin/env python3
"""A file git calls clean, whose content is not what the index holds, is a trap.

Git decides whether a file needs hashing from its stat cache: same size, same
ctime, same mtime as the index entry, and it answers "unmodified" without reading
the file. That is usually right and occasionally not - a sandbox restore, a copy
that preserves timestamps, an editor that writes in place - and the failure is
silent in the worst place: `git add -A` skips the file, the commit message says
what the change was, and the pushed commit does not contain it. The working tree
looks correct, so nothing local can see the omission.

So: hash every tracked file the way git would, compare it with the blob the index
holds, and fail when a file git calls unmodified differs. Files git already calls
modified are left alone - those are uncommitted work in progress, which is normal
and not this guard's business.

Line endings are normalised to LF on both sides before hashing. A Windows checkout
with core.autocrlf writes CRLF for a blob that holds LF, git correctly calls the
file clean, and a byte comparison would call it an edit - every file in the
repository, on the platform where this guard would otherwise be useless. The cost
is stated rather than hidden: a change to line endings alone is not caught by this
guard. A change to content is.

    python3 scripts/check_worktree_matches_index.py
    python3 scripts/check_worktree_matches_index.py --all   # include modified files

To prove the guard can fail, do not rely on editing a file and restoring its mtime:
git re-hashes an entry whose mtime is at or after the index's own timestamp, so the
edit is usually reported as modified and the guard is right to skip it. The
reproduction that needs no cooperation from the filesystem is

    git update-index --assume-unchanged <path>   # then edit the file
    python3 scripts/check_worktree_matches_index.py    # exits 1, naming the path
    git update-index --no-assume-unchanged <path>      # and put the file back

which is also the shape of the fault this exists for: git told to treat a path as
unchanged, and content that is not.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from textbytes import content  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def normalise(data: bytes) -> bytes:
    """CRLF to LF for text, raw for binary: a Windows checkout is not an edit.

    The normalisation is only sound for text. Applied to a binary it can make a
    changed file hash the same as its blob, which is a pass over a real fault.
    """
    return content(data)


def git(*args: str) -> bytes:
    return subprocess.run(["git"] + list(args), cwd=ROOT, capture_output=True).stdout


def blob_hash(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def index_entries() -> list:
    """(path, blob sha) for every staged file, from `ls-files -s -z`."""
    entries = []
    for record in git("ls-files", "-s", "-z").split(b"\0"):
        if not record:
            continue
        meta, _, raw_path = record.partition(b"\t")
        parts = meta.split()
        if len(parts) < 2:
            continue
        entries.append((raw_path.decode("utf-8", "surrogateescape"), parts[1].decode()))
    return entries


def git_says_modified(path: str) -> bool:
    out = git("status", "--porcelain", "-z", "--", path)
    return bool(out.strip(b"\0").strip())


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--all", action="store_true",
                    help="fail on any difference from the index, not only the ones git calls clean")
    args = ap.parse_args(argv)

    if not os.path.isdir(os.path.join(ROOT, ".git")):
        # cannot decide, not found a fault: exit 3 so a caller can tell the two apart without
        # reading the message. check_all reports 3 as undecided.
        print("CANNOT DECIDE not a git repository: nothing to compare")
        return 3

    entries = index_entries()
    if not entries:
        print("no tracked files: this guard would pass on nothing")
        return 1

    problems = []
    hashed = 0
    for path, staged in entries:
        full = os.path.join(ROOT, path)
        if not os.path.isfile(full):
            # a deleted or non-regular tracked path: git status reports it, and this
            # guard is about files whose content silently differs
            continue
        try:
            with open(full, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            problems.append("%s cannot be read: %s" % (path, exc))
            continue
        hashed += 1
        if blob_hash(data) == staged:
            continue
        # not identical as bytes: the difference may be line endings, which git
        # considers irrelevant. Compare the normalised forms before calling it a lie.
        blob = git("show", ":" + path)
        if blob and blob_hash(normalise(data)) == blob_hash(normalise(blob)):
            continue
        if args.all or not git_says_modified(path):
            problems.append("%s differs from the blob in the index, and git calls it unmodified"
                            % path)

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        print("%d of %d tracked files differ from the index without git noticing: a commit "
              "of this tree would not carry what is on disk" % (len(problems), hashed))
        return 1
    print("%d tracked files hashed, every file git calls unmodified is the blob it staged" % hashed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
