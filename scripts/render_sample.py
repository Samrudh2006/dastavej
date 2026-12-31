#!/usr/bin/env python3
"""Write the sample report into index.html so the section is not blank without JavaScript.

The "What a tampered case reports" section used to hold an empty div that
app.js filled from results/sample-verify.json in the browser. Without
JavaScript the section was a heading and a paragraph, and the noscript block
hid it rather than show it empty: a reader with a slow connection or a script
blocker saw a thin band with nothing in it. The findings are static facts, so
they belong in the markup.

    python3 scripts/render_sample.py            # rewrite the block
    python3 scripts/render_sample.py --check    # fail if it has drifted

check_all.py picks this up automatically because it knows a --check mode.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # repo root
import atomic_io  # every write goes through the temp-then-replace helper

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
SAMPLE = os.path.join(ROOT, "results", "sample-verify.json")
START = "<!-- sample:start -->"
END = "<!-- sample:end -->"


def esc(value) -> str:
    return html.escape(str(value), quote=True)


def render() -> str:
    with open(SAMPLE, encoding="utf-8") as fh:
        report = json.load(fh)
    parts = [START]
    for finding in report["findings"]:
        parts.append(
            '<div class="finding %s" style="margin:10px 0">'
            '<div class="head"><span class="id">%s</span><span class="title">%s</span>'
            '<span class="sev">%s</span></div>'
            '<div class="detail">%s: %s</div></div>'
            % (esc(finding["severity"]), esc(finding["check"]), esc(finding["title"]),
               esc(finding["severity"]), esc(finding.get("artefact") or "-"),
               esc(finding["detail"]))
        )
    parts.append(
        '<p class="sub">verdict: <strong>%s</strong> &middot; %s %s &middot; report sha256 '
        '<code>%s&hellip;</code></p>'
        % (esc(report["verdict"]), esc(report["counts"]["findings"]),
           "finding" if report["counts"]["findings"] == 1 else "findings",
           esc(report["report_sha256"][:32]))
    )
    parts.append(END)
    return "\n      ".join(parts)


def splice(page: str, block: str) -> str:
    if START not in page or END not in page:
        raise SystemExit("FAIL index.html has no %s / %s markers" % (START, END))
    head, rest = page.split(START, 1)
    _, tail = rest.split(END, 1)
    return head + block + tail


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--page", default=PAGE)
    args = parser.parse_args(argv)
    with open(args.page, encoding="utf-8") as fh:
        page = fh.read()
    wanted = splice(page, render())
    if args.check:
        if page != wanted:
            print("FAIL index.html sample block differs from results/sample-verify.json; "
                  "run python3 scripts/render_sample.py", file=sys.stderr)
            return 1
        print("ok   sample report block matches results/sample-verify.json")
        return 0
    with atomic_io.writing(args.page) as fh:
        fh.write(wanted)
    print("wrote the sample block into %s" % os.path.relpath(args.page, ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
