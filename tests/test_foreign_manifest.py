"""init does not build a case on top of a file it did not write.

A folder can already hold a file called manifest.jsonl - a plain list, a note, anything. init
used to create case.json and artefacts/ around it and print {"created": true}; every later
command then refused the folder with "manifest.jsonl line 1 is not JSON". The success was
about the wrong object: the folder was not a case, and init had made it look like one.
init now refuses before it writes anything, names the file, and leaves the folder as found.
"""

from __future__ import annotations

import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout, redirect_stderr

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import dastavej  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402


class ForeignManifest(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = dastavej.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_a_file_named_manifest_is_refused_by_name(self):
        folder = mkcase(prefix="dastavej-foreign-")
        with open(os.path.join(folder, "manifest.jsonl"), "w", encoding="utf-8") as fh:
            fh.write("a note, not a chain\n")
        code, out, err = self.run_cli(["init", folder])
        self.assertEqual(code, 2)
        self.assertIn("is not a manifest dastavej wrote", err)
        self.assertIn("manifest.jsonl", err)
        self.assertEqual(out.strip(), "", "init printed a success for a folder it refused")

    def test_a_refused_init_writes_nothing(self):
        folder = mkcase(prefix="dastavej-foreign-")
        foreign = os.path.join(folder, "manifest.jsonl")
        with open(foreign, "w", encoding="utf-8") as fh:
            fh.write("a\n")
        code, _, _ = self.run_cli(["init", folder])
        self.assertEqual(code, 2)
        self.assertEqual(sorted(os.listdir(folder)), ["manifest.jsonl"],
                         "init left something behind in a folder it refused")
        with open(foreign, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "a\n", "init changed the file it refused")

    def test_an_empty_manifest_is_still_a_chain(self):
        folder = mkcase(prefix="dastavej-empty-")
        open(os.path.join(folder, "manifest.jsonl"), "w", encoding="utf-8").close()
        code, out, err = self.run_cli(["init", folder])
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["created"])
        with open(os.path.join(folder, "a.txt"), "w", encoding="utf-8") as fh:
            fh.write("hello\n")
        self.assertEqual(self.run_cli(["add", folder, os.path.join(folder, "a.txt")])[0], 0)
        self.assertEqual(self.run_cli(["seal", folder])[0], 0)
        code, out, _ = self.run_cli(["verify", folder, "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["verdict"], "intact")

    def test_a_folder_that_is_already_a_case_is_refused(self):
        folder = mkcase(prefix="dastavej-again-")
        self.assertEqual(self.run_cli(["init", folder])[0], 0)
        code, out, err = self.run_cli(["init", folder])
        self.assertEqual(code, 2)
        self.assertIn("case.json already exists", err)
        self.assertEqual(out.strip(), "")


if __name__ == "__main__":
    unittest.main()
