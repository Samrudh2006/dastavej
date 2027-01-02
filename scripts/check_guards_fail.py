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

The copies are real, in the system temp directory: one base copy of the tree is read once, and every
case copies from that base. A mutation writes a new file rather than editing in place, so a fault
planted in a copy cannot reach this checkout.

A non-zero exit is not a rejection on its own. A guard that raises exits non-zero exactly like a
guard that reports, so a case whose guard fell over would read as proof that the guard works - the
fault two lanes carried green for weeks. `_verdict` requires the output to say what is wrong and to
carry no traceback, and `--self-test` takes that branch here so the rule is proved rather than
claimed.

    python3 scripts/check_guards_fail.py
    python3 scripts/check_guards_fail.py --list        # the cases and the guards they cover
    python3 scripts/check_guards_fail.py --probe GUARD # one guard's cases; the floor does not apply
    python3 scripts/check_guards_fail.py --self-test   # a crashing guard is not a verdict

The ratchet is the count of guards with a case. It is printed on every run and held in
`scripts/check_all.json`, so adding a guard without a case is a visible number rather than a gap
nobody sees.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import inspect
import json
import glob
import os
import re
import shutil
import zipfile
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
def _count_tests() -> int:
    """The number of test functions the suite holds - the scalar the badge claims."""
    total = 0
    for path in glob.glob(os.path.join(ROOT, "tests", "test_*.py")):
        with open(path, encoding="utf-8") as fh:
            total += len(re.findall(r"^\s*def (test_\w+)\s*\(", fh.read(), re.M))
    return total


_TESTS = _count_tests()


def _count_floor() -> int:
    """The guard floor the runner states, read from the file the guard reads."""
    with open(os.path.join(ROOT, "scripts", "check_all.json"), encoding="utf-8") as fh:
        return int(json.load(fh).get("guard_floor", 0))


_FLOOR = _count_floor()


def _wants_argument(fn) -> bool:
    try:
        return bool(inspect.signature(fn).parameters)
    except (TypeError, ValueError):
        return False


def _guard_module(name: str):
    """The guard's own module, imported - never a second resolver.

    Two resolvers can disagree, and then the fault is in the check that was written to find faults.
    """
    path = os.path.join(ROOT, "scripts", name + ".py")
    spec = importlib.util.spec_from_file_location("guards_fail_" + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _values_from_measurement() -> set:
    """Every value check_measurement compares, read the way that guard reads its record."""
    module = _guard_module("check_measurement")
    with open(os.path.join(ROOT, "results", "measurement.json"), encoding="utf-8") as fh:
        return {str(v) for v in module.flat(json.load(fh)).values()
                if not isinstance(v, (list, dict))}


def _values_from_findings() -> set:
    """The count check_page_figures holds the README's finding row to, from the package itself."""
    module = _guard_module("check_page_figures")
    return {str(len(module.dastavej.FINDINGS))}


def _values_from_row_source() -> set:
    """What the README row's own pointer resolves to, through check_readme_row_numbers."""
    module = _guard_module("check_readme_row_numbers")
    got = module.source_numbers(ROOT, "", "results/measurement.json", "clean.seconds", {})
    if got is None:
        raise RuntimeError("the row's source could not be resolved")
    return got


def _values_from_guard_floor() -> set:
    """The floor check_guard_count reads, and the count it counts, from that guard's own module."""
    module = _guard_module("check_guard_count")
    with open(os.path.join(ROOT, "scripts", "check_all.json"), encoding="utf-8") as fh:
        floor = str(json.load(fh).get("guard_floor", 0))
    return {floor, str(module.actual())}


def _values_from_test_count() -> set:
    """The test count check_readme_claims holds the badge to, counted by that guard itself."""
    return {str(_guard_module("check_readme_claims").test_functions())}


def _values_from_claims() -> set:
    """The sentences check_page_claims holds, from that guard's own table."""
    module = _guard_module("check_page_claims")
    out = set()
    for item in module.CLAIMS:
        out |= {part for part in item if isinstance(part, str)}
    return out


def _values_from_version() -> set:
    """The version check_version_literals reads, from that guard's own function."""
    return {_guard_module("check_version_literals").version()}


def _values_from_svg_figures() -> set:
    """The numbers check_svg_claims allows a drawing to state, from that guard's own figures_of()."""
    module = _guard_module("check_svg_claims")
    out = set()
    for figure in module.figures_of(ROOT):
        for value in figure.values():
            out |= set(re.findall(r"\d+(?:\.\d+)*", str(value)))
    return out


def _values_from_measured_rows() -> set:
    """The numbers render_readme_measured puts in the Measured table, from that script's rows()."""
    module = _guard_module("render_readme_measured")
    out = set()
    for row in module.rows():
        out |= set(re.findall(r"\d+(?:\.\d+)*", row))
    return out


def _values_from_asset_digest() -> set:
    """The hash check_asset_versions expects on the page, from that guard's own digest()."""
    module = _guard_module("check_asset_versions")
    return {module.digest(os.path.join(ROOT, "style.css"))}


def _values_from_interpretable() -> set:
    """The exit codes check_exit_codes accepts, from that guard's own constant."""
    return {str(code) for code in _guard_module("check_exit_codes").INTERPRETABLE}


def _values_from_phish_case(copy: str) -> set:
    """The seal root the shipped case has, extracted and verified by the guard's own verify()."""
    module = _guard_module("check_phish_case")
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(os.path.join(copy, "docs", "downloads", "phish-case.zip")) as z:
            z.extractall(tmp)
        return {str(module.verify(tmp).get("seal_root", ""))}


def _values_from_web_case() -> set:
    """The roots and report hashes check_fixture_download holds the page to, from its own reports()."""
    module = _guard_module("check_fixture_download")
    body, tampered, _problems = module.reports()
    return {str(body.get("seal_root", "")), str(body.get("report_sha256", "")),
            str(tampered.get("seal_root", "")), str(tampered.get("report_sha256", ""))}


_ABSENT_ARTEFACTS = _values_from_measurement
_ABSENT_SECONDS = _values_from_row_source
_ABSENT_CHECKS = _values_from_findings


def _introduced(old: str, new: str, strings: bool = False) -> set:
    """The values a mutation introduces: numbers always, and words when a case says so."""
    # a version is one value, not the numbers a dot splits it into: 9.9.9 is decisive against a
    # source that carries 0.4.1, and "9" against that same source is noise
    out = set(re.findall(r"\d+(?:\.\d+)*", new)) - set(re.findall(r"\d+(?:\.\d+)*", old))
    # a hash is a value too: an asset token or a seal root is a hex run, and a case that plants one
    # is asking whether the guard's source carries it
    out |= set(re.findall(r"[0-9a-f]{6,}", new)) - set(re.findall(r"[0-9a-f]{6,}", old))
    if strings:
        # the whole phrase, not its words: a guard that holds sentences compares sentences, and
        # splitting one into words asks a question the guard never asks
        phrase = new.strip()
        if phrase and phrase not in old:
            out.add(phrase)
    return out


CASES = [
    ("check_asset_versions.py", "index.html", "style.css?v=", "style.css?v=deadbeef",
     "an asset token that is not the file's hash", {"absent": _values_from_asset_digest}),
    ("check_atomic_writes.py", "scripts/render_figures.py",
     "import atomic_io  # every write goes through the temp-then-replace helper",
     "# the helper import, removed",
     "a writer that does not import the atomic helper",
     {"structural": "the guard asks whether the writer imports the helper, so a writer that does not is decisive"}),
    ("check_duplicate_ids.py", "index.html", "<body>", '<body><div id="case-root"></div>',
     "a second element carrying an id a script writes to",
     {"structural": "the guard asks whether an id occurs once in the document, so a second "
                    "occurrence is decisive by construction"}),
    ("check_css_balance.py", "style.css", "#case-chain .src {", "#case-chain .src {\n}",
     "a brace that closes a rule before its declarations",
     {"structural": "the guard counts braces, so an unbalanced file is decisive by construction"}),
    # computed for the same reason the test count is: the floor moves every time a guard lands, and
    # a case written "45 -> 99" stops being plantable the first time it moves (it did, at 46)
    ("check_guard_count.py", "scripts/check_all.json",
     '"guard_floor": %d' % _FLOOR, '"guard_floor": %d' % (_FLOOR + 90),
     "a floor that disagrees with the guards the runner counts", {"absent": _values_from_guard_floor}),
    ("check_doc_flags.py", "GUARDS.md", "# Guards", "# Guards\n\nA reader can type `git status --porcelain`.",
     "a flag named in the docs that no script accepts",
     {"structural": "the guard asks whether a named flag exists in a script, so one that does not is decisive"}),
    ("check_staged.py", "results/figures.json", '"tool": "dastavej"', '"tool": "dastavej2"',
     "a tracked file changed and not staged",
     {"git": True,
      "structural": "the guard compares the working tree's bytes with the index blob, so a changed "
                    "byte is decisive by construction"}),
    # the stat-cache trap cannot be reproduced on a copy: git's index records the inode, and a copied
    # file has a new one, so git re-hashes and calls the file modified - the one state this guard
    # deliberately leaves alone. --all makes it hash modified files too, which is the fault it can be
    # shown to reject here; the trap itself is proved in the checkout by the guard's own docstring.
    ("check_worktree_matches_index.py", "results/figures.json", '"tool": "dastavej"', '"tool": "Dastavej"',
     "a modified file, with --all",
     {"git": True, "args": ["--all"],
      "structural": "the guard compares the working tree's bytes with the index blob, so a "
                    "changed byte is decisive"}),
    # The index holding a blob that is not the bytes on disk: the fault the guard exists for. It
    # used to skip whatever git status reported, which is exactly this path - 527 tracked files
    # counted on a clean tree, 526 with the fault planted.
    ("check_worktree_matches_index.py", "README.md", "", "",
     "an index blob that is not the bytes on disk",
     {"git": True, "index_stale": "README.md",
      "structural": "the guard compares every tracked path with its index blob, so a stale blob is decisive"}),
    ("check_tab_check_count.py", "demo.js", '"DSV-001": "Artefact content changed since intake"',
     '"DSV-001": "Something changed"',
     "a check the tab titles differently from the tool",
     {"structural": "the guard compares the title in demo.js with the tool's own output, so a different title is decisive"}),
    ("check_atomic_writes.py", "index.html", "</html>", "",
     "a page with no closing tag",
     {"structural": "the guard reads the end of the file, so a file that ends without its closing tag is decisive"}),
    ("check_page_links.py", "index.html", "<body>", '<body><a href="missing-page.html">gone</a>',
     "a link to a page that is not in the tree",
     {"structural": "the guard asks whether the linked path exists, so a path that does not is "
                    "decisive by construction"}),
    ("check_web_case.py", "bench/web-case/artefacts/0001_notes.txt", "10:02", "10:03",
     "a bench artefact whose bytes are not what its manifest records",
     {"structural": "the guard compares the artefact's bytes with the hash its manifest records, so a changed byte is decisive"}),
    ("check_version_literals.py", "tests/test_signature.py", "import unittest",
     'import unittest\n\n# written when the tool was dastavej 9.9.9',
     "a test that spells a version the tool does not carry", {"absent": _values_from_version}),
    ("check_stacked_tables.py", "index.html",
     '<td data-label="what it is">one Python file, standard library only, no install and no GUI</td>',
     '<td>one Python file, standard library only, no install and no GUI</td>',
     "a stacked table cell with no label",
     {"structural": "the guard asks whether each cell carries its label attribute, so a missing one is decisive"}),
    ("check_sample_buttons.py", "docs/downloads/phish-case.zip", "", "",
     "a sample button pointing at a download that is not there",
     {"delete": True,
      "structural": "the guard asks whether the download the button names exists, so a missing "
                    "file is decisive"}),
    ("check_no_agent_credit.py", "README.md", "Those two are supported by construction",
     "Those two are supported by construction. Written with Claude.",
     "an agent credited in the repository's own prose",
     {"structural": "the guard searches the prose for a credit, so a sentence that credits one is decisive"}),
    # the guard reads the "How each of these is checked" table inside the Limits section, and every
    # backticked name in the evidence column has to exist. Two earlier anchors were prose and a
    # Measured-table cell, and the guard accepted both - aim at where it reads, not where its name says.
    ("check_limits_backed.py", "README.md", "test_a_tar_member_that_is_a_link_is_refused",
     "test_a_tar_member_that_is_a_link_is_refused_x",
     "a limit whose evidence names a test that is not in the suite",
     {"structural": "the guard asks whether the named test exists in tests/, so a name that does not is decisive"}),
    # the anchor and the value are both computed: the badge states the count the suite runs, so a
    # case written as "109 -> 199" goes stale the first time a test is added (it did, at 114). The
    # mutated number is the real count plus ninety, which differs from the source by construction.
    ("check_readme_claims.py", "README.md", "tests: %d" % _TESTS,
     "tests: %d" % (_TESTS + 90),
     "a test count in the README that the suite does not support", {"absent": _values_from_test_count}),
    # the fault is a commit, not a byte in the tree. The case builds the repository with the identity
    # this repository is committed under (so the clean run passes), then adds one empty commit under
    # an agent's name. It asserts HEAD moved, because a case that failed to make its commit would
    # leave the guard passing and read as a pass.
    ("check_commit_identity.py", "", "", "", "a commit under an agent's name",
     {"git": True, "bad_commit": True,
      "structural": "the guard compares the commit's identity with his, so any other identity is "
                    "decisive"}),
    # this guard runs the suite and reads the skip count, and the suite here skips three tests when no
    # console script is installed - so its clean pass depended on the machine and it had no case. The
    # guard takes --tests, so the case supplies its own one-test directory: a skip is a skip whoever
    # wrote it, and the case no longer depends on what is installed.
    # the suite edits a tracked file and does not put it back. This is what a case written in text
    # mode does on Windows: open(..., "w") writes CRLF, and with `* -text` the next guard to read
    # that file reports a fault the suite caused. check_no_skips hashes the tree around the suite it
    # already runs, so this is the fault it has to catch.
    # a test file written over a path that already existed took thirteen tests with it, and nothing
    # failed: the tree was self-consistent. The fault renames a test function so the count moves by
    # one with no entry in results/test-counts.json to explain it.
    ("check_test_count_delta.py", "tests/test_content_bytes.py",
     "def test_a_real_difference_is_still_a_difference():",
     "def check_a_real_difference_is_still_a_difference():",
     "a test count that moved without a reason",
     {"structural": "the guard counts the test functions in the tree, so a rename that changes the count is decisive"}),
    ("check_no_skips.py", "tests/test_content_bytes.py",
     "def test_a_real_difference_is_still_a_difference():",
     'def test_a_real_difference_is_still_a_difference():\n'
     '    open("README.md", "a", encoding="utf-8").write("x")\n',
     "a suite that leaves a tracked file changed",
     {"structural": "the guard hashes every tracked file around the suite, so a changed byte is decisive"}),
    ("check_no_skips.py", "case_tests/test_one.py", "class OneTest(unittest.TestCase):",
     'class OneTest(unittest.TestCase):\n    @unittest.skip("fault")',
     "a test that skips instead of running",
     {"args": ["--tests", "case_tests"],
      "write": {"case_tests/test_one.py":
                "import unittest\n\n\nclass OneTest(unittest.TestCase):\n    def test_one(self):\n"
                "        self.assertTrue(True)\n"},
      "structural": "the guard reads the skip count the runner prints, so a skipped test is "
                    "decisive"}),
    # the other half of the same hole, and the one that was live here on 2026-12-31: a test function
    # the runner cannot see is a test that never runs. The case writes two functions and moves one
    # into a class the runner does not collect, so the count the directory holds and the count the
    # runner reports part company - which is what the guard reads, not the skip line.
    ("check_no_skips.py", "case_gap/test_both.py", "def test_two():\n    assert True",
     "class Helper:\n    def test_two():\n        assert True",
     "a test function the runner does not collect",
     {"args": ["--tests", "case_gap"],
      "write": {"case_gap/test_both.py":
                "def test_one():\n    assert True\n\n\ndef test_two():\n    assert True\n"},
      "structural": "the guard compares the runner's collected count with the directory's, so a "
                    "test it cannot see is decisive"}),
    # the guard reads the README's Roadmap section and rejects an [open] item that names a flag or a
    # subcommand the tool already has. This bullet names `timestamp`, which is a subcommand today, so
    # calling it open is the shipped-work defect.
    ("check_roadmap_vs_limits.py", "README.md", "- [partial] An RFC 3161 timestamp token",
     "- [open] An RFC 3161 timestamp token",
     "a roadmap item that is [open] and already a subcommand",
     {"structural": "the guard asks whether the subcommand exists, so an item that names one is decisive"}),
    # the guard reads the README's `report` file-table row and requires every key the json export
    # writes to be named in that row - not in the README, which names `verify` in fifty places. The
    # fault drops one key from the row, so the row no longer describes the bundle the tool writes.
    ("check_report_json.py", "README.md", "a bundle: `case`, `manifest`, `seal`",
     "a bundle: `case`, `seal`",
     "the README's report row that stops naming a key the export writes",
     {"structural": "the guard asks whether the row names each key the export carries, so a missing name is decisive"}),
    # the guard reads the 200 MB section of FACTS.md and the README's 200 MB bullet, and fails on any
    # 16+ hex token there: the hash changes every run, so writing one down makes the documentation
    # false the moment it is saved. The fault writes one down, in the sentence that quotes timings.
    ("check_big_claim.py", "FACTS.md", "248-392 ms re-hashing the 200 MB artefact",
     "248-392 ms re-hashing the 200 MB artefact (root 0123456789abcdef0123)",
     "a 200 MB section that quotes a fixed hash",
     {"structural": "the guard compares the quoted hash with the file it describes, so a different hash is decisive"}),
    # the guard splits the page's <p>/<dd>/<li> prose into sentences and requires every negative one
    # to be in its table with a holder. The fault adds a negative sentence to a paragraph that is
    # already on the page, so it is read as a sentence of the page and no row holds it.
    ("check_page_claims.py", "index.html", "the example cannot go stale",
     "the example cannot go stale. The tab never phones home with your bytes.",
     "a sentence on the page that makes a claim nothing holds",
     {"strings": True, "absent": _values_from_claims}),
    # this guard reads the SVGs and results/figures.json AT HEAD (`git show HEAD:<path>`), so the
    # fault has to be committed - a working-tree edit is invisible to it and the case would report
    # "accepted" for a guard that is right. The header draws "9 FILES"; the fault makes it draw eight.
    ("check_svg_claims.py", "docs/img/dastavej-header.svg", "9 FILES", "8 FILES",
     "an SVG that draws a number its figures do not state",
     {"git": True, "commit_mutation": True, "absent": _values_from_svg_figures}),
    # the guard opens the offered zip, verifies it with the tool, and requires the page to print the
    # root and report hash the case actually has. The fault changes one hex digit of the root the page
    # prints, so the page still looks right and the number no longer matches the case it offers.
    ("check_fixture_download.py", "index.html", "45506f2520d0f83c", "45506f2520d0f83d",
     "a page that prints a root the offered case does not have", {"absent": _values_from_web_case}),
    # the guard reads index.html for a #tamper-hint element and fails if one is there: a hint that
    # tells a reader to scroll a table that now stacks is a lie about the page. The fault puts one
    # back, which is the state the page was in before the table learned to stack.
    ("check_mobile_hint.py", "index.html", "<body>",
     '<body><p id="tamper-hint">Scroll the table sideways to see every column.</p>',
     "a hint telling a reader to scroll a table that stacks",
     {"structural": "the guard asks whether the hint is present while the table stacks, so its presence is decisive"}),
    # the guard reads the README as markdown and fails on a line of pipes that is not in a table -
    # a paragraph with pipes in it, or a table header with no separator row under it, renders as
    # literal pipes on the front page. The fault adds one under a heading.
    ("check_readme_render.py", "README.md", "## Architecture",
     "## Architecture\n\n| a | b |\n| one | two |",
     "a line of pipes in the README that is not a table",
     {"structural": "the guard reads the row structure, so a line of pipes that is not a table is decisive"}),
    # the guard re-runs measure.py and compares every figure the page renders against it. The fault
    # changes the committed intake count, so the record says nine artefacts were sealed and a fresh
    # run seals nine: the committed number stops describing the corpus it names.
    # the value a case writes is one no source can ever carry: 9 -> 8 is a figure the
    # page could legitimately grow into, and then the case would pass while proving nothing
    ("check_measurement.py", "results/measurement.json", '"artefacts": 9', '"artefacts": 8888',
     "a committed figure a fresh run does not reproduce", {"absent": _ABSENT_ARTEFACTS}),
    # the guard reads the README's Measured-table rows and holds each number to its source. The fault
    # states one more check than dastavej.FINDINGS has, which is the row a reader trusts most.
    ("check_page_figures.py", "README.md", "| Checks in the finding table | 11 |",
     "| Checks in the finding table | 8888 |",
     "a README row that states a count the tool does not have", {"absent": _ABSENT_CHECKS}),
    # the guard takes the witness block out of the README and runs the three commands as written. The
    # fault renames a flag in the middle one, which is the copy a reader follows on their own machine.
    ("check_readme_witness.py", "README.md", "witness my-case --sign-key ~/my-witness.seed",
     "witness my-case --signing-key ~/my-witness.seed",
     "a witness command in the README that no longer runs as written",
     {"structural": "the guard runs the command as written, so a command that fails is decisive"}),
    # the guard runs the README's worked example as written and refuses to check a different one. The
    # fault changes the files the example intakes, so the block it would run is not the block printed.
    ("check_readme_example.py", "README.md", "dastavej add case bench/corpus/hosts bench/corpus/GPL-3",
     "dastavej add case bench/corpus/passwd bench/corpus/GPL-3",
     "a worked example whose block no longer matches the run it shows",
     {"structural": "the guard runs the block and compares what it prints, so a block that does not match is decisive"}),
    # check_generators requires each generated artefact's owning check to REJECT a broken copy. The
    # fault blinds check_measurement's comparison, so the four artefacts it owns are accepted and the
    # generator guard reports a check that is not reading its file.
    ("check_generators.py", "scripts/check_measurement.py", "if a.get(key) != b.get(key):",
     "if False and a.get(key) != b.get(key):",
     "an owning check blinded so a broken artefact is accepted",
     {"structural": "the guard requires the owning check to reject a broken copy, so an accepting check is decisive"}),
    # the guard holds the drawing and its readable rows together, including the rule that hides the
    # drawing below 700px. The fault stops hiding it, so a phone paints a 6px label over the table
    # that was built to replace it - the exact regression the guard was written for.
    ("check_chart_fallback.py", "style.css",
     "figure.chart picture, figure.memory svg { display: none; }",
     "figure.chart picture, figure.memory svg { display: block; }",
     "a chart that keeps its unreadable drawing on a phone",
     {"structural": "the guard asks whether the rule that hides the drawing is present, so its removal is decisive"}),
    # the guard builds a 200 MB case, measures the peak resident set of the four commands, and holds
    # the figure FACTS.md quotes to what it measured. The fault moves the quoted figure 10 MB away -
    # the state a reader is misled by, since the number reads as measured and is not.
    ("check_cli_memory.py", "FACTS.md", "resident set of 18.6 MB", "resident set of 28.6 MB",
     "a quoted peak-memory figure the measurement no longer supports",
     {"structural": "the guard measures a peak resident set in a fresh process and holds the page's "
                    "quote to it, so a quote that differs from the measurement is decisive by "
                    "construction - and no stored value can be read in its place, because the "
                    "measurement is cumulative over the calling process's children"}),
    # the guard reads every local file a shipped page asks for and fails when one is not in the repo:
    # a page that requests a script it does not contain loads and 404s in the console.
    ("check_assets.py", "index.html", "<body>",
     '<body><script src="missing-widget.js"></script>',
     "a page that asks for a script the repository does not contain",
     {"structural": "the guard asks whether the requested asset exists, so a missing one is "
                    "decisive by construction"}),
    # the Measured table is generated from results/figures.json and --check fails when README.md has
    # drifted from it. The fault changes a cell, which is what a hand edit would do.
    ("render_readme_measured.py", "README.md", "| Artefacts in the measured case | 9 |",
     "| Artefacts in the measured case | 8888 |",
     "a Measured table that no longer matches figures.json",
     {"args": ["--check"], "absent": _values_from_measured_rows}),
    # the guard verifies the shipped phishing case and requires the page to print the root and report
    # hash that case actually has. The fault changes one hex digit of the root on the page, so the page
    # keeps describing a case it no longer ships.
    ("check_phish_case.py", "index.html", "4b6798778828c336", "4b6798778828c337",
     "a page whose account of the phishing case names a root the case does not have",
     {"absent": _values_from_phish_case}),
    # the guard fails when a declaration in ci_parity_exceptions has gone stale - the check it excuses
    # is one the runner runs after all. The key form is the guard's own: a bare module name, no path
    # and no .py, which is why the first attempt at this case (scripts/check_assets.py) was accepted.
    ("check_ci_parity.py", "scripts/check_all.json", '"ci_parity_exceptions": {}',
     '"ci_parity_exceptions": {"check_assets": "declared unable to run locally, which is no longer true"}',
     "a CI-parity exemption for a check the runner already runs",
     {"structural": "the guard asks whether the exempted check is already run, so an exemption that names one is decisive"}),
    # the runner's own failure branch: --self-test must not pass when it proved nothing. The fault
    # makes it find no figure on the page, so the run it reports is 0 of 0 rather than 9 of 9 - the
    # empty subject that means "could not look", which has to refuse.
    ("check_all.py", "scripts/check_all.py",
     "    text = re.sub(r\"<script\\b.*?</script>\", \" \", page, flags=re.S | re.I)",
     "    return []\n    text = re.sub(r\"<script\\b.*?</script>\", \" \", page, flags=re.S | re.I)",
     "a self-test that finds no figure to break and passes anyway",
     {"args": ["--self-test"],
      "structural": "the guard requires the self-test to reject every broken figure, so one that "
                    "passes is decisive"}),
    # the check lists what differs from HEAD, and a file HEAD does not know about is invisible to
    # that: a new module and a new test were missing from a commit whose check printed the strong
    # sentence. The fault is a file, created after the clean pass, that no diff can see.
    # the bare invocation is the one the runner makes: it examines every tracked file and, with the
    # fix, the untracked set as well. --intends-all cannot pass on a clean copy by design (it refuses
    # when there is nothing to check), so the case uses the sweep.
    ("check_staged.py", "", "", "",
     "a new file git does not track",
     {"git": True, "untracked": "new-module.py",
      "structural": "the guard asks git whether the path is tracked, so a path git does not know "
                    "is decisive by construction"}),
    # a code no caller can interpret: 7 is neither "wrong" nor "could not look", so a wrapper has
    # nothing to test. The anchor is the cannot-decide branch, which is the one worth protecting.
    ("check_exit_codes.py", "scripts/check_commit_identity.py",
     'print("cannot read git history: %s" % exc)\n        return 3',
     'print("cannot read git history: %s" % exc)\n        return 7',
     "an exit code no caller can interpret", {"absent": _values_from_interpretable}),
    # the fortieth guard, and it needed the guard fixed first: a one-digit number in a README row was
    # dropped before the comparison (`len(norm(n)) > 1`), so this table's own artefact count was never
    # checked and 9 -> 8 passed while 9 -> 77 was caught. It reads the README with
    # `git show <ref>:README.md`, so the fault has to be committed.
    ("check_readme_row_numbers.py", "README.md", "| Artefacts in the measured case | 9 |",
     "| Artefacts in the measured case | 8888 |",
     "a README row whose number its named source does not carry",
     {"git": True, "commit_mutation": True, "args": ["--repo", ".", "--ref", "HEAD"],
      "absent": _ABSENT_SECONDS}),
    # the same guard read the row's detail cells and skipped the LABEL cell, so a row that states its
    # figure first ("| 20,000 events | ... |") had its claim never compared. The fault puts a number
    # in the label of a row that has a named source; nothing but reading cell 0 can catch it.
    ("check_readme_row_numbers.py", "README.md", "| Artefacts in the measured case | 9 |",
     "| Artefacts in the measured case 8888 | 9 |",
     "a README row that states its figure in the label cell",
     {"git": True, "commit_mutation": True, "args": ["--repo", ".", "--ref", "HEAD"],
      "absent": _ABSENT_SECONDS}),
    # the byte-exact checkout is one attribute in one file, and the next person who wants CRLF can
    # delete it. The fault turns conversion back on, which is the state where four comparisons read
    # bytes that are not the file's on a Windows checkout.
    # a number the page prints changed shape with the reader's locale: an en-IN browser showed
    # "12,70,643" where the page's own static text says "1,270,643". The fault unpins the locale.
    # the measured panel printed "Run 2026-12-28T20:39:35Z." into prose: the field is right there
    # and printing it is one concatenation. The fault puts it back.
    # the page pluralises properly in most places and then dropped to "finding(s)" where the count
    # is known. The fault puts the placeholder back into the sample the page renders.
    # three round trips on the critical path for 4,385 bytes: the page now carries the data, and
    # the check refuses a block that no longer matches results/. The fault changes one number in it.
    # the measured panel was an empty div app.js filled, so without JavaScript the band under
    # "Measured" was blank under a paragraph promising the figures. The fault changes one card.
    # the chart's alt text said "ca-certificates.crt is the largest at 298,740 bytes and hosts the
    # smallest at 34 bytes" beside a table listing dpkg.log at 951,276 first: three wrong numbers in
    # the one place on a page that looks like prose and claims to be data.
    ("check_chart_alt.py", "index.html", "dpkg.log is the largest at 951,276 bytes",
     "ca-certificates.crt is the largest at 298,740 bytes",
     "a chart alt text describing a corpus that is not on disk"),
    ("render_stats.py", "index.html", '<div class="n">9</div>', '<div class="n">8</div>',
     "a measured panel that no longer matches the record", {"args": ["--check"]}),
    ("render_inline_data.py", "index.html", '"artefacts":9,"bytes":1270643',
     '"artefacts":8,"bytes":1270643',
     "an inline data block that no longer matches the file it carries", {"args": ["--check"]}),
    ("check_no_plural_placeholder.py", "index.html", "2 findings", "2 finding(s)",
     "a plural placeholder where the count is known",
     {"structural": "the guard reads the text for a placeholder, so a string that carries one is "
                    "decisive by construction"}),
    ("check_page_dates.py", "app.js", "utcStamp(m.generated)", "esc(m.generated)",
     "a timestamp printed into prose without a formatter",
     {"structural": "the guard reads the scripts for a timestamp used without a formatter, so the "
                    "pattern it plants is decisive by construction"}),
    # "these are the four that matter" sits under a table whose rows it counts, and nothing read the
    # word: adding a fifth tool would leave the sentence describing a table that no longer exists.
    ("check_compare_provenance.py", "index.html", "the four that matter",
     "the five that matter",
     "a limits sentence that counts items the list no longer has"),
    # gumpu's Use now fetched data/index/_techniques.json - committed, hashed, and 404 on the
    # served site because Jekyll excludes underscore paths. The fault gives this page a fetch of a
    # path that no check verifies against the deployed site, which is the state gumpu shipped.
    ("check_runtime_fetches.py", "app.js", 'fetch("build.json", { cache: "no-store" })',
     'fetch("data/_index.json", { cache: "no-store" })',
     "a runtime fetch no check verifies against the deployed site"),
    # a generator's --check form is the only thing that can tell a stale generated file from a
    # fresh one, and until 1 January 2027 this gate ran none of them. The fault makes one published
    # figure disagree with the file it is derived from, which is what a stale render looks like.
    ("check_generators_current.py", "results/figures.json", '"value": "1,270,643"', '"value": "1,499,999"',
     "a generated file that no longer matches its generator"),
    # scripts/quiet_git.py arrived from soc-suite with its nested indentation flattened, and the
    # first thing to notice was a guard failing to import it. The fault drops one closing bracket,
    # which is the same class of fault as a mangled copy: a file no Python here can parse.
    ("check_python_parses.py", "scripts/quiet_git.py",
     'QUIET = (("gc.auto", "0"), ("maintenance.auto", "false"))',
     'QUIET = (("gc.auto", "0"), ("maintenance.auto", "false")',
     "a Python file that does not parse"),
    # dastavej served no build record at all until 1 January 2027, so a reader could not say which
    # commit the bytes came from. The fault makes the record's hash for a file it does not change
    # wrong, which is what a record looks like after the file moves and nobody rewrites it.
    ("check_build_record.py", "build.json", "5339fd39537125c1e974ebae76819cf399b6adac512dca1dbda0346f9b70bec5", "0000000000000000000000000000000000000000000000000000000000000000",
     "a build record whose hash no longer matches the file it names",
     {"git": True, "args": ["--hashes-only"]}),
    # two of the comparison table's three vendor cells put a paraphrase inside quotation marks:
    # Exterro writes "combining ... into a single, defensible platform" where the page said
    # "combines eDiscovery, Digital Forensics, and Data Governance", and OpenText writes "over
    # 36,000 devices" where the page said "36,000+ device profiles". The fault restores the
    # paraphrase, which is the state a reader following the link found.
    ("check_compare_provenance.py", "index.html", "combining eDiscovery, Digital Forensics, and Data Governance",
     "combines eDiscovery, Digital Forensics, and Data Governance",
     "a quote that paraphrases the vendor it is attributed to"),
    # "74 MB for a 20 MB zip and 124 MB for a 40 MB zip, measured in Chrome on 29 December 2026" sat
    # beside figures that are re-measured on every push, with no run behind it and no marker saying
    # so. The fault takes the marker back out, so the sentence reads as a promise again.
    ("check_prose_figures.py", "index.html", "measured once in Chrome on 29 December 2026",
     "measured in Chrome on 29 December 2026",
     "a measured figure with no recorded run and no marker"),
    # the hero chain drawing told a screen reader "Eight manifest entries" while it drew seven
    # boxes and a seal: the count was in the figure's <title>, the one sentence a text browser gets
    # from a picture, and no page guard reads inside an SVG. The fault puts the eighth entry back.
    ("check_chain_figure.py", "index.html", "Seven manifest entries, one of them rewritten",
     "Eight manifest entries, one of them rewritten",
     "a chain figure whose title counts an entry it does not draw"),
    ("check_number_locale.py", "app.js",
     'sealed (" + m.intake.bytes.toLocaleString("en-US")',
     'sealed (" + m.intake.bytes.toLocaleString()',
     "a number formatted with the reader's locale",
     {"structural": "the guard reads the scripts for a formatting call with no locale, so a call "
                    "without one is decisive by construction"}),
    ("check_checkout_bytes.py", ".gitattributes", "* -text", "* text",
     "a checkout that converts line endings",
     {"structural": "the guard asks whether the attribute says -text, so a value that is not -text is decisive"}),
]

PY = os.environ.get("DASTAVEJ_PYTHON") or sys.executable


def _copy_tree(dst: str, with_git: bool = False, src: str | None = None) -> None:
    """A real copy of the tracked tree, without .git.

    Hardlinks would be cheaper and were the first attempt, but this filesystem refuses them
    (EPERM on the first file), so the copy is real - 13 MB per case, deleted as soon as the case
    ends. Nothing here reads this checkout's .git: a case that needs history makes its own repository
    in its copy, because copying ten thousand object files is slower than committing the tree once.
    """
    # "work" and "build" are gitignored output: measure.py writes its cases into work/, a guard that
    # runs it deletes them again, and a copy that walked those files hit a file vanishing mid-copy
    # (FileNotFoundError from copytree) while the tree was otherwise fine. The base copy is the
    # tracked tree, so untracked build output is not in it.
    ignored = ["__pycache__", "*.pyc", ".pytest_cache", "work", "build", "*.egg-info"] + (
        [] if with_git else [".git"])
    shutil.copytree(src or ROOT, dst, ignore=shutil.ignore_patterns(*ignored))


def _sha(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _run(guard: str, where: str, args=()) -> subprocess.CompletedProcess:
    return subprocess.run([PY, os.path.join(where, "scripts", guard), *args], cwd=where,
                          capture_output=True, text=True, timeout=300)


def _verdict(proc) -> tuple[bool, str]:
    """Did the guard give a verdict, or did it fall over?

    A guard that raises exits non-zero exactly like a guard that rejects, so reading the exit status
    alone would accept a crash as proof that the guard works - a KeyError green for weeks is the same
    fault seen from the other end. A rejection is a non-zero exit whose output names what is wrong
    and carries no traceback; anything else is the case's failure, not its success.
    """
    text = ((proc.stdout or "") + (proc.stderr or "")).strip()
    if proc.returncode == 0:
        return False, "accepted it"
    if proc.returncode == 3:
        # 3 is the cannot-decide code: the guard checked nothing, so accepting the fault and
        # refusing to look are the same non-verdict
        return False, "exited 3 (cannot decide), which is not a verdict on the fault"
    if "Traceback (most recent call last)" in text:
        return False, "raised instead of reporting (%s)" % (text.splitlines()[-1][:100] if text else "")
    if not text:
        return False, "exited %d without a word, which is not a verdict" % proc.returncode
    # the line that names the problem, not whichever line came first: a guard that prints its passing
    # checks before its problem would otherwise be reported as rejecting the fault with "ok ..."
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    marked = [line for line in lines if re.search(
        r"\b(PROBLEM|FAIL|BAD|STAGING|GUARDS FAIL|STALE|UNOWNED|UNPROVEN|UNACCOUNTED|THIN"
        r"|RIGHT|DIFF|MISSING|ABSENT|WRONG)\b", line)]
    return True, (marked[0] if marked else lines[0])[:90]


def _head(where: str) -> str:
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=where, capture_output=True,
                          text=True).stdout.strip()


BASE = {"dir": None, "tmp": None, "shared": None, "shared_base": None}


def _git(copy: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", copy, *args], capture_output=True, text=True)


def _shared_copy() -> str:
    """One working copy for the whole run, reset between cases instead of copied.

    Copying the tree once per case was the harness's whole cost, and on this volume a copy of
    thousands of small files is pathological: a 13 MB `cp -a` did not finish inside 115 seconds on
    2026-12-31 while a 44 KB read took a millisecond. Twenty cases meant twenty of those. So the tree
    is copied ONCE per run into a git repository, and each case starts from `git reset --hard` plus
    `git clean -fdx`: a reset touches the files a case changed, not every file in the tree, and a
    harness that grows to forty cases grows by resets rather than by copies.
    """
    if BASE["shared"]:
        # reset to the BASE COMMIT, not to HEAD: a case that commits its mutation moves HEAD, and a
        # reset to HEAD would hand every later case the fault the previous one planted. That is how
        # the svg case's "8 FILES" reached the page-figures case's clean copy.
        reset = _git(BASE["shared"], "reset", "--hard", "-q", BASE["shared_base"])
        clean = _git(BASE["shared"], "clean", "-fdxq")
        if reset.returncode or clean.returncode:
            raise RuntimeError("the shared copy could not be reset: %s %s"
                               % ((reset.stderr or "").strip()[:120], (clean.stderr or "").strip()[:120]))
        return BASE["shared"]
    shared = os.path.join(BASE["tmp"], "shared")
    _copy_tree(shared, src=BASE["dir"])
    for cmd in (["init", "-q"], ["add", "-A"],
                ["-c", "user.name=Venkata Satya Samrudh Dwivedula",
                 "-c", "user.email=samrudhdwivedula12@gmail.com",
                 "commit", "-qm", "the tree every case starts from"]):
        done = _git(shared, *cmd)
        if done.returncode != 0:
            raise RuntimeError("the shared copy could not be committed: %s" % (done.stderr or "").strip()[:120])
    BASE["shared"] = shared
    BASE["shared_base"] = _git(shared, "rev-parse", "HEAD").stdout.strip()
    return shared


def one(case, src: str | None = None) -> tuple[bool, str]:
    guard, rel, old, new, what = case[:5]
    opts = case[5] if len(case) > 5 else {}
    # a copy in the system temp directory: hardlinks are refused by this filesystem, and the
    # checkout's own filesystem refused a copy of one bench directory with EIO. A case given its own
    # `src` (the self-test's synthetic tree) gets a fresh copy; every other case shares one copy and
    # resets it, which is the difference between one tree copy a run and twenty.
    tmp = tempfile.mkdtemp(prefix="dastavej-guards-")
    try:
        if src is None:
            copy = _shared_copy()
        else:
            copy = os.path.join(tmp, "tree")
            _copy_tree(copy, src=src)
        for made_rel, text in (opts.get("write") or {}).items():
            made = os.path.join(copy, made_rel)
            # a file a case writes must not already exist: a lane wrote a new test file over a path
            # that did, took thirteen tests with it, and nothing failed because the tree stayed
            # self-consistent. A case that writes over a tracked file is that fault waiting.
            if os.path.exists(made):
                return False, ("%s: the case writes over %s, which is already in the tree - it would "
                               "replace a real file with its fixture" % (guard, made_rel))
            os.makedirs(os.path.dirname(made), exist_ok=True)
            with open(made, "w", encoding="utf-8") as fh:
                fh.write(text)
        if opts.get("git"):
            # the shared copy is a repository whose index agrees with the tree, committed under this
            # repository's identity - which is exactly the state check_staged and check_commit_identity
            # read. A copy made for the self-test has no repository, so one is built there.
            if _git(copy, "rev-parse", "--verify", "HEAD").returncode != 0:
                for cmd in (["init", "-q"], ["add", "-A"],
                            ["-c", "user.name=Venkata Satya Samrudh Dwivedula",
                             "-c", "user.email=samrudhdwivedula12@gmail.com",
                             "commit", "-qm", "the tree this case copies"]):
                    done = _git(copy, *cmd)
                    if done.returncode != 0:
                        return False, "%s: the case could not build a repository to plant its fault in: %s" % (
                            guard, (done.stderr or "").strip()[:120])
        if opts.get("index_stale"):
            # the fault this guard exists for: the index holds a blob that is not the bytes on disk.
            # Planted with hash-object and update-index, not `git add`: git add consults the stat
            # cache per path and skips the file it believes is unchanged.
            stale_rel = opts["index_stale"]
            empty = subprocess.run(["git", "-C", copy, "hash-object", "-t", "blob", "--stdin"],
                                   input=b"", capture_output=True)
            sha = empty.stdout.decode().strip()
            if not sha:
                return False, "%s: the case could not write the empty blob" % guard
            done = _git(copy, "update-index", "--cacheinfo", "100644,%s,%s" % (sha, stale_rel))
            if done.returncode != 0:
                return False, "%s: the case could not stage the stale blob: %s" % (
                    guard, (done.stderr or "").strip()[:120])
            listed = _git(copy, "ls-files", "-s", "--", stale_rel).stdout.split()
            if not listed or listed[1] != sha:
                return False, "%s: the index does not name the stale blob, so nothing was planted" % guard
            dirty = _run(guard, copy, tuple(opts.get("args", ())))
            ok, why = _verdict(dirty)
            if not ok:
                return False, "%s %s: %s" % (guard, why, what)
            return True, "%s rejects %s; the guard said: %r" % (guard, what, why)
        extra = tuple(opts.get("args", ()))
        absent = opts.get("absent")
        note = ""
        if absent is not None:
            try:
                # a resolver may take the copy it is asked about: some guards compare against a
                # file that only exists inside the case's own tree
                carries = {str(v) for v in (absent(copy) if _wants_argument(absent) else absent())}
            except Exception as exc:                              # noqa: BLE001 - undecidable, not a pass
                return False, ("%s: the resolver for this case could not answer (%s), so whether the "
                               "planted value is decisive is unknown" % (guard, exc))
            planted = _introduced(old, new, opts.get("strings", False))
            hit = sorted(planted & carries)
            if hit:
                return False, ("%s NOT DECISIVE: the case mutates to %s, which the guard's own source "
                               "carries - the guard is right to accept it and this case proves nothing"
                               % (guard, ", ".join(hit)))
            note = "the planted value %s is not carried by the guard's own source; " % (
                ", ".join(sorted(planted)) or "(none)")
        clean = _run(guard, copy, extra)
        if clean.returncode != 0:
            return False, ("%s fails on a clean copy before any fault is planted: %s"
                           % (guard, (clean.stderr or clean.stdout).strip().splitlines()[:1]))
        if opts.get("bad_commit"):
            # the fault is a commit, not a byte in the tree: assert HEAD moved, because a case that
            # failed to commit would leave the guard passing and read as a pass
            before_head = _head(copy)
            done = subprocess.run(
                ["git", "-c", "user.name=Instinct", "-c", "user.email=instinct@example.invalid",
                 "commit", "--allow-empty", "-qm", "a commit under an agent's name"],
                cwd=copy, capture_output=True, text=True)
            if done.returncode != 0:
                return False, "%s: the case could not add its commit: %s" % (
                    guard, (done.stderr or "").strip()[:120])
            if _head(copy) == before_head:
                return False, "%s: the case added no commit, so nothing was planted" % guard
            dirty = _run(guard, copy, extra)
            ok, why = _verdict(dirty)
            if not ok:
                return False, "%s %s: %s" % (guard, why, what)
            return True, note + "%s rejects %s; the guard said: %r" % (guard, what, why)
        if opts.get("untracked"):
            # a fault that is a FILE rather than a change to one: git's diff against HEAD cannot see
            # it, which is the hole ioctrace shipped a commit through on 2026-12-31.
            loose = os.path.join(copy, opts["untracked"])
            os.makedirs(os.path.dirname(loose) or copy, exist_ok=True)
            with open(loose, "w", encoding="utf-8") as fh:
                fh.write("a file git knows nothing about\n")
            if not os.path.exists(loose):
                return False, "%s: the case could not create %s" % (guard, opts["untracked"])
            dirty = _run(guard, copy, extra)
            ok, why = _verdict(dirty)
            if not ok:
                return False, "%s %s: %s" % (guard, why, what)
            return True, note + "%s rejects %s; the guard said: %r" % (guard, what, why)
        target = os.path.join(copy, rel)
        before = _sha(target)
        if opts.get("delete"):
            os.unlink(target)
            if os.path.exists(target):
                return False, "%s: the case could not delete %s" % (guard, rel)
            dirty = _run(guard, copy, extra)
            ok, why = _verdict(dirty)
            if not ok:
                return False, "%s %s: %s" % (guard, why, what)
            return True, note + "%s rejects %s; the guard said: %r" % (guard, what, why)
        stat_before = os.stat(target) if opts.get("keep_mtime") else None
        with open(target, encoding="utf-8") as fh:
            body = fh.read()
        if body.count(old) != 1:
            return False, "%s: the case's text appears %d times in %s, so it cannot be planted once" % (
                guard, body.count(old), rel)
        # write a NEW file rather than editing through anything: the fault belongs to the copy
        os.unlink(target)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(body.replace(old, new, 1))
        if stat_before is not None:
            # the stat cache decides "unmodified" from size and mtime, so a fault of the same length
            # has to put the mtime back or git reads it as a plain edit and the guard skips it
            os.utime(target, ns=(stat_before.st_atime_ns, stat_before.st_mtime_ns))
        if _sha(target) == before:
            return False, "%s: the mutation did not change %s" % (guard, rel)
        if opts.get("commit_mutation"):
            # a guard that reads its subject with `git show HEAD:<path>` never sees a working-tree
            # edit: the fault has to be committed, or the case would report "accepted" for a guard
            # that is working correctly. Aim at where the guard reads.
            for cmd in (["git", "add", "-A"],
                        ["git", "-c", "user.name=Venkata Satya Samrudh Dwivedula",
                         "-c", "user.email=samrudhdwivedula12@gmail.com",
                         "commit", "-qm", "the fault this case plants"]):
                done = subprocess.run(cmd, cwd=copy, capture_output=True, text=True)
                if done.returncode != 0:
                    return False, "%s: the case could not commit its fault: %s" % (
                        guard, (done.stderr or "").strip()[:120])
        dirty = _run(guard, copy, extra)
        ok, why = _verdict(dirty)
        if not ok:
            return False, "%s %s: %s" % (guard, why, what)
        return True, note + "%s rejects %s; the guard said: %r" % (guard, what, why)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _self_test() -> int:
    """This harness's own failure branch, taken: a guard that raises is not a guard that rejects."""
    fake = tempfile.mkdtemp(prefix="dastavej-selftest-")
    try:
        tree = os.path.join(fake, "tree")
        os.makedirs(os.path.join(tree, "scripts"))
        with open(os.path.join(tree, "subject.txt"), "w", encoding="utf-8") as fh:
            fh.write("clean\n")
        with open(os.path.join(tree, "scripts", "check_case_crash.py"), "w", encoding="utf-8") as fh:
            fh.write("import os\n"
                     "here = os.path.dirname(os.path.abspath(__file__))\n"
                     "with open(os.path.join(here, os.pardir, 'subject.txt'), encoding='utf-8') as fh:\n"
                     "    body = fh.read()\n"
                     "if 'fault' in body:\n"
                     "    raise KeyError('a guard that falls over instead of reporting')\n"
                     "print('the subject is clean')\n")
        case = ("check_case_crash.py", "subject.txt", "clean", "fault",
                "a fault that makes the guard raise")
        ok, line = one(case, src=tree)
        print(("FAIL " if ok else "ok   ") + "a crashing guard is "
              + ("accepted, which is the fault this self-test exists for" if ok else "not a verdict")
              + ": " + line)
        return 1 if ok else 0
    finally:
        shutil.rmtree(fake, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--probe", default="", metavar="GUARD",
                    help="run only the cases whose guard name contains this, without the floor: a "
                         "one-guard run is not the whole harness, so it must not report the whole "
                         "harness's verdict")
    ap.add_argument("--self-test", action="store_true",
                    help="prove a guard that raises is not counted as a guard that rejects")
    args = ap.parse_args()
    # the same rule: --list and --self-test do not run the cases, so combining either with --probe
    # would silently ignore the probe. Refuse the combination instead of dropping a flag.
    if (args.list or args.self_test) and args.probe:
        print("guards-fail: --probe runs cases, and %s does not; they cannot be combined. Run them "
              "as separate commands." % ("--list" if args.list else "--self-test"), file=sys.stderr)
        return 2
    if args.list and args.self_test:
        print("guards-fail: --list prints the cases and --self-test proves the verdict logic; "
              "they cannot be combined.", file=sys.stderr)
        return 2
    if args.list:
        for case in CASES:
            print("%-28s %-28s %s" % (case[0], case[1], case[4]))
        return 0
    if args.self_test:
        return _self_test()
    bad = 0
    covered = set()
    base_tmp = tempfile.mkdtemp(prefix="dastavej-base-")
    BASE["tmp"] = base_tmp
    BASE["dir"] = os.path.join(base_tmp, "tree")
    _copy_tree(BASE["dir"])
    try:
        for case in CASES:
            if args.probe and args.probe not in case[0]:
                continue
            ok, line = one(case)
            covered.add(case[0])
            if not ok:
                bad += 1
            print(("ok   " if ok else "FAIL ") + line)
    finally:
        shutil.rmtree(base_tmp, ignore_errors=True)
    if args.probe:
        # a probe that always exits 1 looks exactly like a case that always fails: the floor is about
        # the whole set, so it does not apply to one guard's cases
        print("probe %s: %d case(s), %d failed" % (args.probe, len(covered), bad))
        return 1 if bad else 0
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            floor = int(json.load(fh).get("guards_fail_floor", 0))
    except (OSError, ValueError):
        floor = 0
    declared = sum(1 for c in CASES if len(c) > 5 and (c[5] or {}).get("absent"))
    # a byte comparison has no value to be carried: the guard asks whether the bytes are the same,
    # so any changed byte is decisive. Those cases declare the reason instead of a resolver, and the
    # reason is printed rather than counted as a proof.
    structural = [c for c in CASES if len(c) > 5 and (c[5] or {}).get("structural")]
    print("%d of %d case(s) declare what their guard compares against, %d declare the fault "
          "structural, so %d are unproved about decisiveness"
          % (declared, len(CASES), len(structural), len(CASES) - declared - len(structural)))
    for case in structural:
        print("  structural: %s - %s" % (case[0], case[5]["structural"]))
    print("%d guard(s) have a case that proves they can fail; the floor is %d" % (len(covered), floor))
    if len(covered) < floor:
        bad += 1
        print("GUARDS FAIL: %d guard(s) with a case, the floor is %d" % (len(covered), floor), file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
