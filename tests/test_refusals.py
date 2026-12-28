"""A wrong path or a wrong --out is a sentence, not a traceback.

Two ways to hand the tool a path it cannot use, both found by walking the CLI: init on a path
that is a file (makedirs under it raises NotADirectoryError) and report --out into a folder
that is not there (open raises FileNotFoundError). Both exited 1 with a Python stack trace,
which is the tool telling the reader about its own internals instead of about their path.
"""

from __future__ import annotations

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import dastavej  # noqa: E402


class Refusals(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = dastavej.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_init_on_a_file_refuses_by_name(self):
        folder = tempfile.mkdtemp(prefix="dastavej-file-")
        path = os.path.join(folder, "a-note.txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("x\n")
        code, out, err = self.run_cli(["init", path])
        self.assertEqual(code, 2)
        self.assertIn("is a file, not a folder", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(out.strip(), "")
        with open(path, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "x\n", "init changed the file it refused")

    def test_report_out_into_a_missing_folder_refuses_by_name(self):
        case = tempfile.mkdtemp(prefix="dastavej-report-")
        self.assertEqual(self.run_cli(["init", case])[0], 0)
        artefact = os.path.join(case, "a.txt")
        with open(artefact, "w", encoding="utf-8") as fh:
            fh.write("hello\n")
        self.assertEqual(self.run_cli(["add", case, artefact])[0], 0)
        self.assertEqual(self.run_cli(["seal", case])[0], 0)
        for fmt in ("json", "misp"):
            target = os.path.join(case, "no-such-folder", "report." + fmt)
            code, out, err = self.run_cli(["report", case, "--format", fmt, "--out", target])
            self.assertEqual(code, 2, fmt)
            self.assertIn("cannot write", err, fmt)
            self.assertIn(target, err, fmt)
            self.assertNotIn("Traceback", err, fmt)
            self.assertEqual(out.strip(), "", fmt)

    def test_report_still_writes_the_file_it_can(self):
        case = tempfile.mkdtemp(prefix="dastavej-report-ok-")
        self.assertEqual(self.run_cli(["init", case])[0], 0)
        artefact = os.path.join(case, "a.txt")
        with open(artefact, "w", encoding="utf-8") as fh:
            fh.write("hello\n")
        self.assertEqual(self.run_cli(["add", case, artefact])[0], 0)
        self.assertEqual(self.run_cli(["seal", case])[0], 0)
        for fmt in ("json", "misp"):
            target = os.path.join(case, "report." + fmt)
            code, out, err = self.run_cli(["report", case, "--format", fmt, "--out", target])
            self.assertEqual(code, 0, err)
            self.assertTrue(os.path.getsize(target) > 0, fmt)


if __name__ == "__main__":
    unittest.main()
