#!/usr/bin/env python3
"""A page that cannot say which build it is asks a reader to trust it blind.

This lane's pages argue that their numbers are checkable, and until 1 January 2027 dastavej
served no build record at all: a reader could see the page and had no way to say which commit
the bytes came from, and `scripts/served_build.py` answered that question only for someone
holding the checkout and the network at once.

`scripts/build_record.py` writes `build.json` - the commit, the UTC stamp, and the sha256 of
every served file - and this runs its `--check` inside the landing gate, so a record that no
longer describes the tree it names cannot land. The rule the check enforces:

  * every listed file is served, and every served file is listed;
  * every listed hash matches the bytes on disk;
  * every listed file is the file the named commit carries, unless this landing is changing
    it - a record for a landing is written after the push, because a file cannot name the
    commit that contains it.

A record that is missing or names a commit this clone does not hold is a cannot-decide: the
gate refuses it rather than treating "I could not check" as a pass.

    python3 scripts/check_build_record.py
"""

from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import build_record  # noqa: E402  (the check is the generator's own, not a second copy)


def main(argv=None) -> int:
    # --hashes-only exists for the guards-fail harness, whose copy of the tree has no history for
    # the record to name; this gate never passes it, so the commit comparison runs on every landing.
    import argparse

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--hashes-only", action="store_true")
    args = parser.parse_args(argv)
    code = build_record.check(hashes_only=args.hashes_only)
    if code == 3:
        print("CANNOT DECIDE the build record could not be checked, so this landing has no answer "
              "to 'which build is this'")
        return 3
    return code


if __name__ == "__main__":
    sys.exit(main())
