"""The browser demo has to report the same finding codes as the tool.

demo.js is a second implementation of verify(), written for the page. It is the
one place where a code can drift from dastavej.FINDINGS without any Python test
noticing, so this reads the demo's source and holds it to the table the CLI
uses: every code it can print exists, and a changed artefact is DSV-001 rather
than whichever number was nearest when the demo was written.
"""

from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import dastavej  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "demo.js")


def demo_source() -> str:
    with open(DEMO, encoding="utf-8") as fh:
        return fh.read()


def test_every_code_the_demo_prints_exists_in_the_tool():
    codes = set(re.findall(r"DSV-\d{3}", demo_source()))
    assert codes, "demo.js prints no finding codes at all"
    unknown = codes - set(dastavej.FINDINGS)
    assert not unknown, "demo.js prints codes the tool does not define: %s" % sorted(unknown)


def test_a_changed_artefact_is_the_content_changed_code():
    """The hash mismatch has to be DSV-001, whatever the sentence around it says.

    This used to look for one phrase ("artefact hash differs"). The page now
    prints the tool's own wording, so the phrase went and the test failed while
    the mapping was still right. It reads the branch instead: the comparison
    against the recorded hash, and the code it adds.
    """
    lines = demo_source().splitlines()
    branch = [i for i, ln in enumerate(lines) if "digest !== rec.sha256" in ln]
    assert branch, "demo.js no longer compares an artefact against its recorded hash"
    window = " ".join(lines[branch[0]:branch[0] + 6])
    assert "DSV-001" in window, window
    assert "DSV-002" not in window, "a changed artefact is reported as a missing one"
    assert dastavej.FINDINGS["DSV-001"]["title"].startswith("Artefact content changed")


def test_a_missing_artefact_code_is_not_reused_for_a_changed_one():
    changed = " ".join(ln for ln in demo_source().splitlines() if "digest !== rec.sha256" in ln)
    assert "DSV-002" not in changed
    assert dastavej.FINDINGS["DSV-002"]["title"].startswith("Artefact missing")
