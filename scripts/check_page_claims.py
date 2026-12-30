#!/usr/bin/env python3
"""Every sentence the page uses to say what it cannot do names what holds it.

The page's copy is where its claims live, and two of them went false in one day: it said the tab
cannot make a witness record two commits after the tab learned how, and its list of what the page
does with a case did not mention the case JSON export that had just landed. Neither is a number, so
no guard read them, and both were found by a person reading the page.

This is the same shape as the limits mapping, applied to assertions instead of numbers: every
sentence in the page's prose that makes a negative claim - cannot, does not, will not, never - is
either held by a named test, guard, page script or in-tab function, or is listed as incidental with
the reason it is not a claim about this page. A sentence with neither is a claim nobody holds. A
holder that has disappeared is a claim whose evidence is gone. Both fail.

The second half is the count: the page says "one of the eight things this page does with a case,
counting the buttons", the number is read from the buttons tagged `data-case-op`, and each of those
buttons' labels has to appear in the sentence that lists them - a count that agrees with its buttons
while the list beside it does not is exactly the fault this file exists for.

    python3 scripts/check_page_claims.py
"""
from __future__ import annotations

import argparse
import html as htmllib
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
DEMO = os.path.join(ROOT, "demo.js")
TESTS = os.path.join(ROOT, "tests")
HARNESS = os.path.join(ROOT, "scripts", "check_tab_report.mjs")

NEGATIVE = ("cannot", "does not", "do not", "will not", "never")

# (phrase that identifies the sentence, holder) - the holder is a test function, a file under
# scripts/, or a function in demo.js. One row per negative sentence on the page, in page order.
CLAIMS = [
    ("a plain sha256sum list cannot do that",
     ["test_a_rewritten_manifest_line_is_caught"]),
    ("a chain cannot",
     ["test_a_rewritten_manifest_line_is_caught"]),
    ("the folder is listed and compared against the manifest, so an added file cannot ride along",
     ["test_an_unrecorded_file_is_caught"]),
    ("each scenario runs in its own copy of the sealed case, so one tamper cannot hide behind another",
     ["scripts/check_page_figures.py"]),
    ("you do not need a case of your own",
     ["scripts/check_sample_buttons.py"]),
    ("the one thing an unsigned seal cannot: someone rewriting the whole case",
     ["test_rewriting_the_seal_root_breaks_the_signature"]),
    ("the number is read from the tagged buttons on load, so adding one cannot leave the sentence behind",
     ["scripts/check_page_figures.py"]),
    ("the one claim the seal cannot make for itself",
     ["test_the_witness_signs_the_root_and_not_the_manifest"]),
    ("that is the link a rewritten manifest cannot keep",
     ["test_a_rewritten_manifest_line_is_caught"]),
    ("the example cannot go stale",
     ["scripts/check_fixture_download.py"]),
    ("what this does not do: dastavej proves the file you hold is the file that was sealed",
     ["scripts/check_limits_backed.py"]),
    ("which hashes a file a megabyte at a time and never holds the whole thing",
     ["scripts/check_big_case.mjs"]),
    ("it catches an accidental change and an edit that does not rewrite the whole case",
     ["test_verify_catches_a_changed_artefact"]),
    ("it does not stop someone who rewrites every artefact, the manifest and the seal together",
     ["test_rewriting_the_seal_root_breaks_the_signature"]),
    ("it hashes files, it does not read inside them",
     ["scripts/check_limits_backed.py"]),
]

# Sentences that carry one of those words and are not a claim about this page. Each says why, so
# the next person can argue with the reason rather than guess at it.
INCIDENTAL = [
    ("the same nine artefacts, in bytes, largest first",
     "the measured table, printed from results/measurement.json rather than asserted here"),
    ("they do things this cannot and never will",
     "a claim about other tools, which this repository cannot test"),
]


def prose(html: str) -> list:
    """The page's sentences from <p>, <dd> and <li>, tags stripped, script/style dropped."""
    body = re.sub(r"<(script|style|noscript)[^>]*>.*?</\1>", " ", html, flags=re.S | re.I)
    out = []
    for tag, inner in re.findall(r"<(p|dd|li)[^>]*>(.*?)</\1>", body, re.S | re.I):
        text = htmllib.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", inner))).strip()
        out.extend(s.strip() for s in re.split(r"(?<=[.!?])\s+", text) if s.strip())
    return out


def holders() -> tuple:
    suite = ""
    for name in sorted(os.listdir(TESTS)):
        if name.endswith(".py"):
            with open(os.path.join(TESTS, name), encoding="utf-8") as fh:
                suite += fh.read()
    with open(DEMO, encoding="utf-8") as fh:
        demo = fh.read()
    with open(HARNESS, encoding="utf-8") as fh:
        harness = fh.read()
    return suite, demo, harness


def exists(holder: str, suite: str, demo: str, harness: str) -> bool:
    if holder.startswith("test_"):
        return ("def %s(" % holder) in suite
    if holder.endswith((".py", ".mjs")):
        return os.path.exists(os.path.join(ROOT, holder))
    return ("function %s(" % holder) in demo or holder in harness


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--page", default=PAGE)
    args = ap.parse_args(argv)
    with open(args.page, encoding="utf-8") as fh:
        page = fh.read()
    sentences = prose(page)
    lowered = [s.lower() for s in sentences]
    suite, demo, harness = holders()
    problems = []

    covered = set()
    for phrase, evidence in CLAIMS:
        hit = [i for i, s in enumerate(lowered) if phrase.lower() in s]
        if not hit:
            problems.append("the claim %r is not on the page any more, so this row is stale"
                            % phrase[:60])
            continue
        covered.update(hit)
        for holder in evidence:
            if not exists(holder, suite, demo, harness):
                problems.append("the claim %r names %s, which no longer exists"
                                % (phrase[:60], holder))
    for phrase, reason in INCIDENTAL:
        hit = [i for i, s in enumerate(lowered) if phrase.lower() in s]
        if not hit:
            problems.append("the incidental sentence %r is not on the page any more" % phrase[:60])
            continue
        covered.update(hit)
        if not reason.strip():
            problems.append("the incidental sentence %r carries no reason" % phrase[:60])

    # A guard that extracts text has to prove it extracted something. The first version of this
    # file read only <p> and <dd>, so every claim in a <li> was invisible and it reported green over
    # the page's own "What this does not do" section. A sentence known to be on the page is required
    # here, and the count has to be sane, so a selector that stops matching turns this red instead
    # of turning it off.
    canary = "it hashes files, it does not read inside them"
    if not any(canary in s for s in lowered):
        problems.append("the known sentence %r was not found among the %d sentences read: the "
                        "extraction is broken, so this guard is passing on nothing"
                        % (canary, len(sentences)))
    if len(sentences) < 20:
        problems.append("only %d sentences were read from the page, which is fewer than this page "
                        "has: the extraction is broken" % len(sentences))

    uncovered = [sentences[i] for i, s in enumerate(lowered)
                 if any(n in s for n in NEGATIVE) and i not in covered]
    for sentence in uncovered:
        problems.append("a negative claim nobody holds: %r" % sentence[:110])

    # the count and the list beside it: every tagged button's label has to be in the sentence that
    # says how many there are, or the number and the list disagree and only the number is checked
    labels = re.findall(r'data-case-op="([^"]+)"', page)
    listed = re.search(r"one of the <b id=\"case-op-count\">[A-Za-z]+</b> things this page does with a"
                       r" case.*?</p>", page, re.S)
    if not labels:
        problems.append("no button carries data-case-op, so the count is measuring nothing")
    bare = len(re.findall(r"data-case-op(?![=\w-])", page))
    if bare:
        problems.append("%d button(s) are counted but do not name themselves: a bare data-case-op "
                        "is counted by the page and invisible to the list check" % bare)
    elif not listed:
        problems.append("the sentence that counts the page's case actions is not on the page")
    else:
        text = htmllib.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", listed.group(0)))).lower()
        for label in labels:
            if label.lower() not in text:
                problems.append("the %r button is counted but not listed in the sentence that "
                                "counts the page's case actions" % label)

    for problem in problems:
        print("PROBLEM " + problem, file=sys.stderr)
    if problems:
        return 1
    print("claims: %d held, %d incidental with a reason, %d buttons listed and counted"
          % (len(CLAIMS), len(INCIDENTAL), len(labels)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
