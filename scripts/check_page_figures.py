#!/usr/bin/env python3
"""Every figure written into the page has to be the figure its source says.

The page renders most of its numbers from results/measurement.json in the
browser, so those cannot drift. The ones typed into the markup can: the intake
line in the mechanisms bar, the footer's count of checks and scenarios, the MISP
attribute count, the size in megabytes. A landing page is the first place a stale
number shows, and nothing here was reading them.

    python3 scripts/check_page_figures.py
    python3 scripts/check_page_figures.py --page /tmp/broken.html   # what the self-test does

Each pattern is required to match: a guard that finds nothing to check would pass
on a page that had lost the line entirely.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import dastavej  # noqa: E402

PAGE = os.path.join(ROOT, "index.html")
RESULTS = os.path.join(ROOT, "results", "measurement.json")
HEADER_SVG = os.path.join(ROOT, "docs", "img", "dastavej-header.svg")
CAPTURES = os.path.join(ROOT, "docs", "img", "captures.json")
CHART = os.path.join(ROOT, "docs", "img", "dastavej-case-chart.json")


def size(path: str) -> str:
    """A download's size as the page writes it now: exact bytes, thousands separated.

    It used to write one decimal of a thousand bytes - "1.4 KB" of a 1,367-byte file - and
    the guard held it to that convention. A reader who runs ls -l sees 1367, and "KB" read as
    1024 bytes makes 1.4 wrong by the unit's own definition, so the page states the byte count
    and this reads it back the same way.
    """
    return "{:,}".format(os.path.getsize(os.path.join(ROOT, path)))


def mb(n: int) -> str:
    """The page writes MB as one decimal of a million bytes, so 1,270,643 -> 1.3."""
    return "%.1f" % (n / 1_000_000)


WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
         "ten", "eleven", "twelve"]


def spoken(n: int) -> str:
    """The count as a heading writes it: 8 -> "Eight". A number this small is spelled, not given."""
    if 0 <= n < len(WORDS):
        return WORDS[n].capitalize()
    return str(n)


def checks(html: str, measurement: dict) -> list:
    """(pattern, what it claims, what the source says) - every one required to match."""
    intake = measurement["intake"]
    tamper = measurement["tampering"]
    interop = measurement["interop"]
    mechanisms = len(re.findall(r'<li(?![^>]*class="beat")', html.split('<ol class="mech">')[-1].split("</ol>")[0])) \
        if '<ol class="mech">' in html else 0

    return [
        (r'<span class="wide">(\d+) artefacts, ([\d,]+) bytes</span>',
         "the mechanisms bar's intake line",
         [str(intake["artefacts"]), "{:,}".format(intake["bytes"])]),
        (r'<span class="narrow">(\d+) artefacts</span>',
         "the mechanisms bar's phone line",
         [str(intake["artefacts"])]),
        (r'<span>(\d+) checks, (\d+) tamper scenarios</span>',
         "the footer's count of checks and scenarios",
         [str(len(dastavej.FINDINGS)), str(tamper["scenarios"])]),
        (r'<div class="proof">(\d+) of (\d+) &middot;',
         "the mechanisms row that counts the tamper scenarios",
         [str(tamper["detected"]), str(tamper["scenarios"])]),
        (r'<div class="proof">(\d+) attributes &middot; misp_parsed (\w+)</div>',
         "the MISP row",
         [str(interop["misp_attributes"]), str(interop["misp_parsed"]).lower()]),
        (r'the ([\d.]+) MB case verified in <span id="mech-verify-ms">',
         "the size in the six-of-six row",
         [mb(intake["bytes"])]),
        (r'stage <b id="hud-stage">1</b> / (\d+)',
         "the stage counter's total",
         [str(mechanisms)]),
        # the heading spells the same number in words, and nothing read it: it said "Eight
        # mechanisms" over a bar of eight items, which is exactly the shape that goes stale when
        # a ninth mechanism is added - the page's own count is the source, as it is for checks
        (r'<h2>([A-Za-z]+) mechanisms, each doing one thing</h2>',
         "the mechanisms heading's count in words",
         [spoken(mechanisms)]),
        # "one of the seven things this page does with a case, counting the buttons" - the number a
        # reader checks by counting, so it is read from the tagged buttons on load and held here
        (r'<b id="case-op-count">([A-Za-z]+)</b>',
         "the count of things the page does with a case, in words",
         [spoken(len(re.findall(r"data-case-op", html))).lower()]),
        # the two downloads the page offers, in exact bytes: the page said 1.4 KB of one
        # (decimal, of 1,367 bytes) and 5.0 KB of the other (binary, of 5,158), two units under
        # one label, and neither matched the number ls -l prints
        (r"\(([\d,]+) bytes, sealed in this page's own tab",
         "the example case's download size",
         [size("docs/downloads/web-case.zip")]),
        (r"\(([\d,]+) bytes\)\. It is one message from",
         "the phishing case's download size",
         [size("docs/downloads/phish-case.zip")]),
    ]


def svg_text(svg: str) -> list:
    """The SVG's visible text, in document order, so a label can be paired with its figure."""
    return [t.strip() for t in re.findall(r">([^<>]+)<", svg) if t.strip()]


def svg_figures(svg: str, measurement: dict) -> list:
    """The banner's four figures sit immediately before their labels; hold each to its source.

    The banner said "9 TAMPER CHECKS, EACH DETECTED / DSV-001 TO DSV-009" - nine is the
    artefact count, there are six scenarios, and they reach DSV-010. Nothing read it.
    """
    tokens = svg_text(svg)
    tamper = measurement["tampering"]
    intake = measurement["intake"]
    interop = measurement["interop"]
    pairs = [
        ("TAMPER SCENARIOS, EACH CAUGHT", [str(tamper["scenarios"])],
         "the banner's tamper-scenario count"),
        ("BYTES SEALED, 9 FILES", ["{:,}".format(intake["bytes"])],
         "the banner's sealed-byte count"),
        ("MISP ATTRIBUTES PER EVENT", [str(interop["misp_attributes"])],
         "the banner's MISP attribute count"),
    ]
    problems = []
    for label, expected, what in pairs:
        if label not in tokens:
            problems.append("%s lost its label %r, so this check would pass on nothing" % (what, label))
            continue
        i = tokens.index(label)
        found = [tokens[i - 1]] if i else []
        if found != expected:
            problems.append("%s says %s, the source says %s"
                            % (what, " and ".join(found) or "nothing", " and ".join(expected)))
    # the file count is written into a label, so read it there
    files = re.search(r"BYTES SEALED, (\d+) FILES", svg)
    if not files:
        problems.append("the banner no longer states the file count")
    elif files.group(1) != str(intake["artefacts"]):
        problems.append("the banner says %s files, the source says %s"
                        % (files.group(1), intake["artefacts"]))
    # the exact wording that was wrong, so it cannot come back quietly
    for stale in ("DSV-001 TO DSV-009", "9 TAMPER CHECKS"):
        if stale in svg:
            problems.append("the banner carries the retired claim %r again" % stale)
    return problems


def capture_figures(captures: dict, measurement: dict, readme: str) -> list:
    """A screenshot cannot be read back, so it declares the figures it was shot at.

    If results/measurement.json moves and nobody re-shoots, this goes red: that is the
    only thing that would have caught the README showing an older build's numbers.
    """
    tamper = measurement["tampering"]
    intake = measurement["intake"]
    interop = measurement["interop"]
    want = {
        "checks": len(dastavej.FINDINGS),
        "tamper_scenarios": tamper["scenarios"],
        "artefacts": intake["artefacts"],
        "bytes": intake["bytes"],
        "misp_attributes": interop["misp_attributes"],
    }
    problems = []
    got = captures.get("figures", {})
    for key, expected in want.items():
        if key not in got:
            problems.append("docs/img/captures.json does not record %s, so the screenshots are unchecked" % key)
        elif got[key] != expected:
            problems.append("docs/img/captures.json was shot at %s = %s, the source says %s"
                            % (key, got[key], expected))
    for rel in captures.get("images", []):
        if not os.path.exists(os.path.join(ROOT, rel)):
            problems.append("%s is listed as captured but is not in the tree" % rel)
        elif os.path.basename(rel) not in readme:
            problems.append("%s is captured but the README no longer shows it" % rel)
    if not captures.get("images"):
        problems.append("docs/img/captures.json lists no screenshots")
    return problems


def chart_figures(chart: dict, measurement: dict, readme: str) -> list:
    """The README's bar chart declares the rows it was drawn at; hold them to the corpus.

    The chart is drawn by scripts/case_chart.py. If the corpus or the measurement moves
    and nobody redraws it, the picture is a figure nothing measures.
    """
    intake = measurement["intake"]
    problems = []
    if chart.get("total_bytes") != intake["bytes"]:
        problems.append("the case chart was drawn at %s bytes, the measurement says %s"
                        % (chart.get("total_bytes"), intake["bytes"]))
    if chart.get("files") != intake["artefacts"]:
        problems.append("the case chart was drawn at %s files, the measurement says %s"
                        % (chart.get("files"), intake["artefacts"]))
    rows = chart.get("rows", [])
    named = sorted(r.get("name") for r in rows)
    if named != sorted(intake["files"]):
        problems.append("the case chart draws %s, the measurement intakes %s"
                        % (named, sorted(intake["files"])))
    for row in rows:
        path = os.path.join(ROOT, "bench", "corpus", str(row.get("name")))
        if not os.path.exists(path):
            problems.append("the case chart draws %s, which is not in bench/corpus" % row.get("name"))
        elif row.get("bytes") != os.path.getsize(path):
            problems.append("the case chart draws %s at %s bytes, the file is %s"
                            % (row.get("name"), row.get("bytes"), os.path.getsize(path)))
    if "dastavej-case-chart.png" not in readme:
        problems.append("the README no longer shows the case chart")
    return problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--page", default=PAGE, help="the page to read (default: index.html)")
    ap.add_argument("--results", default=RESULTS, help="the measurement to check it against")
    ap.add_argument("--svg", default=HEADER_SVG, help="the README banner to read (default: docs/img/dastavej-header.svg)")
    ap.add_argument("--captures", default=CAPTURES, help="the screenshot manifest (default: docs/img/captures.json)")
    ap.add_argument("--chart", default=CHART, help="the case chart's declared figures (default: docs/img/dastavej-case-chart.json)")
    args = ap.parse_args(argv)

    if not os.path.exists(args.page):
        print("no page at %s" % args.page)
        return 1
    with open(args.page, encoding="utf-8") as fh:
        html = fh.read()
    with open(args.results, encoding="utf-8") as fh:
        measurement = json.load(fh)

    problems = []
    checked = 0
    for pattern, what, expected in checks(html, measurement):
        match = re.search(pattern, html)
        if not match:
            problems.append("%s is not on the page any more, so this check would pass on nothing" % what)
            continue
        found = [g for g in match.groups() if g is not None]
        checked += 1
        if found != expected:
            problems.append("%s says %s, the source says %s"
                            % (what, " and ".join(found), " and ".join(expected)))

    # the timing chip is rendered from the JSON, so it must not carry a typed number, and the
    # docs must quote the recorded run rather than a figure from an older one
    chip = re.search(r'<span id="mech-verify-ms">([^<]*)</span>', html)
    if not chip:
        problems.append("the timing chip is gone from the six-of-six row")
    elif re.search(r"\d", chip.group(1)):
        problems.append("the timing chip carries a typed number (%r) instead of being rendered from "
                        "results/measurement.json" % chip.group(1))
    else:
        checked += 1

    # the page renders this with Math.round, so the guard rounds the same way: Python's round()
    # is half-to-even and gave 14 where the page printed 15 for the same run
    # the tab's own limits, read from demo.js rather than trusted in prose
    with open(os.path.join(ROOT, "demo.js"), encoding="utf-8") as fh:
        demo = fh.read()
    max_files = re.search(r"var MAX_FILES = (\d+);", demo)
    max_total = re.search(r"var MAX_TOTAL = (\d+) \* 1024 \* 1024;", demo)
    if not max_files or not max_total:
        problems.append("demo.js no longer states MAX_FILES and MAX_TOTAL, so the page's limits cannot be held to them")
    else:
        # the sentence now names the section the cap belongs to: the check section takes more
        # (a 201-artefact case verifies there), so a bare "the tab takes up to" was wrong
        stated = re.search(r"the tab takes up to (\d+) files and (\d+) MB at a time", html, re.I)
        if not stated:
            problems.append("the page does not state the tab's file and size limits")
        elif [stated.group(1), stated.group(2)] != [max_files.group(1), max_total.group(1)]:
            problems.append("the page says %s files and %s MB, demo.js caps at %s and %s"
                            % (stated.group(1), stated.group(2), max_files.group(1), max_total.group(1)))
        else:
            checked += 1

    recorded_ms = int(math.floor(measurement["clean"]["seconds"] * 1000 + 0.5))
    docs = [
        # the Measured table is generated from results/figures.json now, so the rows carry the
        # value in their own column rather than in bold inside a method cell
        ("README.md", r"\| Checks in the finding table \| (\d+) \|", "the README's check count",
         [str(len(dastavej.FINDINGS))]),
        ("README.md", r"\| Re-verify of the sealed case \| (\d+) \|", "the README's re-verify timing",
         [str(recorded_ms)]),
        ("FACTS.md", r"took \*\*[\d.]+ s\*\* \((\d+) ms\)", "FACTS's re-verify timing", [str(recorded_ms)]),
    ]
    for name, pattern, what, expected in docs:
        path = os.path.join(ROOT, name)
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        match = re.search(pattern, text)
        if not match:
            problems.append("%s is not in %s any more, so this check would pass on nothing" % (what, name))
            continue
        checked += 1
        if [match.group(1)] != expected:
            problems.append("%s says %s, the recorded run says %s" % (what, match.group(1), expected[0]))

    # the README's banner and its screenshots carry figures too
    readme_text = ""
    readme_path = os.path.join(ROOT, "README.md")
    if os.path.exists(readme_path):
        with open(readme_path, encoding="utf-8") as fh:
            readme_text = fh.read()
    if not os.path.exists(args.svg):
        problems.append("no banner at %s" % args.svg)
    else:
        with open(args.svg, encoding="utf-8") as fh:
            svg = fh.read()
        before = len(problems)
        problems.extend(svg_figures(svg, measurement))
        checked += 4 if len(problems) == before else 0
    if not os.path.exists(args.captures):
        problems.append("no screenshot manifest at %s" % args.captures)
    else:
        with open(args.captures, encoding="utf-8") as fh:
            captures = json.load(fh)
        before = len(problems)
        problems.extend(capture_figures(captures, measurement, readme_text))
        checked += 5 if len(problems) == before else 0

    if not os.path.exists(args.chart):
        problems.append("no case chart figures at %s" % args.chart)
    else:
        with open(args.chart, encoding="utf-8") as fh:
            chart = json.load(fh)
        before = len(problems)
        problems.extend(chart_figures(chart, measurement, readme_text))
        checked += 4 if len(problems) == before else 0

    for p in problems:
        print("PROBLEM " + p)
    print("%d figures read from the page, the banner, the screenshots and the docs, "
          "%d disagree with results/measurement.json" % (checked, len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
