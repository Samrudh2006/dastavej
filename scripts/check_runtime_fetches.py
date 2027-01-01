#!/usr/bin/env python3
"""A fetch nobody verifies is a control that can be 404 on the served site.

On 1 January 2027 gumpu's Use now fetched a path under `data/index/_techniques.json`: committed,
present, hashed in the build record, and 404 on the served site, because GitHub Pages runs Jekyll
and Jekyll excludes every path beginning with an underscore. Every check that read the tree
passed. The page was broken for as long as the control had existed.

`scripts/check_served_files.py` fetches every runtime path from the deployed site, which is the
only check that can see a hosting rule. This is the half that runs in the gate: the page must not
fetch a path that file does not name, because a fetch added tomorrow would otherwise be checked
by nobody until somebody remembered to add it.

    python3 scripts/check_runtime_fetches.py
"""

from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check_served_files as served  # noqa: E402  (one list, not a second copy of it)


def main() -> int:
    fetched = served.fetched()
    if not fetched:
        print("CANNOT DECIDE the page's scripts fetch nothing this check can read, so it is not "
              "looking at the page it was written for")
        return 3
    unverified = [path for path in fetched if path not in served.SERVED]
    for path in unverified:
        print("PROBLEM the page fetches %s and scripts/check_served_files.py does not verify it: add "
              "it to that file's list, or the first anybody hears of a hosting rule is a reader "
              "with a blank control" % path)
    if unverified:
        print("%d problem(s): a runtime fetch nobody checks against the deployed site" % len(unverified))
        return 1
    print("the page fetches %d path(s) and scripts/check_served_files.py verifies all of them "
          "against the deployed site: %s" % (len(fetched), ", ".join(fetched)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
