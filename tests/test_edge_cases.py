"""Edge cases the happy path does not reach: a run that added nothing, an empty
key file, and one finding per fact.

Each of these was a real behaviour of the tool, found by trying it rather than by
reading it: `add` exited 0 after copying no files at all, a zero-byte key file
sealed a case with a signature computed over an empty key, and an artefact whose
hash and size both changed produced two DSV-001 findings for one fact.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import dastavej  # noqa: E402


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="dastavej-edge-")
        self.case = os.path.join(self.tmp, "case")
        self.file = os.path.join(self.tmp, "notes.txt")
        with open(self.file, "wb") as fh:
            fh.write(b"one line of an exhibit\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = dastavej.main(argv)
        return code, out.getvalue(), err.getvalue()

    def build(self):
        self.run_cli(["init", self.case, "--case-id", "E-1"])
        code, _, err = self.run_cli(["add", self.case, self.file])
        self.assertEqual(code, 0, err)
        code, _, err = self.run_cli(["seal", self.case])
        self.assertEqual(code, 0, err)


class TestAdd(Case):
    def test_add_with_no_real_file_is_a_usage_error(self):
        self.run_cli(["init", self.case, "--case-id", "E-1"])
        code, out, err = self.run_cli(["add", self.case, os.path.join(self.tmp, "not-here.txt")])
        self.assertEqual(code, 2, "a run that copied nothing reported success")
        self.assertIn("nothing was added", err)
        self.assertFalse(os.path.exists(os.path.join(self.case, "manifest.jsonl")))

    def test_adding_to_a_sealed_case_says_the_seal_no_longer_covers_it(self):
        self.build()
        code, _, err = self.run_cli(["add", self.case, self.file])
        self.assertEqual(code, 0, err)
        self.assertIn("run seal again", err)


class TestKey(Case):
    def test_an_empty_key_file_does_not_seal(self):
        self.run_cli(["init", self.case, "--case-id", "E-1"])
        self.run_cli(["add", self.case, self.file])
        empty = os.path.join(self.tmp, "empty.key")
        open(empty, "wb").close()
        code, _, err = self.run_cli(["seal", self.case, "--key", empty])
        self.assertEqual(code, 2, "a zero-byte key sealed a case")
        self.assertIn("empty key signs nothing", err)
        self.assertFalse(os.path.exists(os.path.join(self.case, "seal.json")))

    def test_an_empty_key_file_does_not_verify(self):
        self.build()
        empty = os.path.join(self.tmp, "empty.key")
        open(empty, "wb").close()
        code, _, err = self.run_cli(["verify", self.case, "--key", empty])
        self.assertEqual(code, 2)
        self.assertIn("empty key signs nothing", err)


class TestFindings(Case):
    def test_a_changed_hash_and_size_is_one_finding(self):
        self.build()
        target = os.path.join(self.case, "artefacts", "0001_notes.txt")
        with open(target, "ab") as fh:
            fh.write(b"and a line that was not there at intake\n")
        report = dastavej.verify(self.case)
        content = [f for f in report["findings"] if f["check"] == "DSV-001"]
        self.assertEqual(len(content), 1, "one changed artefact produced %d findings" % len(content))
        self.assertIn("also", content[0]["detail"], "the size change is not mentioned in the finding")

    def test_a_manifest_size_edit_alone_is_a_finding(self):
        self.build()
        path = os.path.join(self.case, "manifest.jsonl")
        with open(path, encoding="utf-8") as fh:
            entries = [json.loads(line) for line in fh if line.strip()]
        entries[0]["size"] = entries[0]["size"] + 1
        entries[0]["entry_hash"] = dastavej.entry_hash(entries[0])
        with open(path, "w", encoding="utf-8") as fh:
            for entry in entries:
                fh.write(dastavej.canonical(entry) + "\n")
        report = dastavej.verify(self.case)
        codes = {f["check"] for f in report["findings"]}
        self.assertIn("DSV-001", codes, "an edited size was not reported as a content finding")
        self.assertEqual(report["verdict"], "altered")


if __name__ == "__main__":
    unittest.main()
