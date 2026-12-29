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

    def test_a_case_json_that_is_a_list_refuses_by_name(self):
        """A list where the case metadata belongs used to reach .get() and print a traceback.

        The page already refused this folder in one sentence ("case.json is not a JSON object"),
        so the same folder was a clean refusal in the tab and a crash on the command line.
        """
        case = tempfile.mkdtemp(prefix="dastavej-casejson-")
        self.assertEqual(self.run_cli(["init", case])[0], 0)
        artefact = os.path.join(case, "a.txt")
        with open(artefact, "w", encoding="utf-8") as fh:
            fh.write("hello\n")
        self.assertEqual(self.run_cli(["add", case, artefact])[0], 0)
        self.assertEqual(self.run_cli(["seal", case])[0], 0)
        with open(os.path.join(case, "case.json"), "w", encoding="utf-8") as fh:
            fh.write("[1, 2, 3]\n")
        code, out, err = self.run_cli(["verify", case])
        self.assertEqual(code, 2)
        self.assertIn("case.json is not a JSON object", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(out.strip(), "")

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

    def test_verify_refuses_a_seal_that_is_a_directory(self):
        case = tempfile.mkdtemp(prefix="dastavej-dirseal-")
        os.makedirs(os.path.join(case, "artefacts"))
        os.makedirs(os.path.join(case, "seal.json"))
        with open(os.path.join(case, "case.json"), "w", encoding="utf-8") as fh:
            fh.write('{"case_id": "d"}\n')
        code, out, err = self.run_cli(["verify", case])
        self.assertEqual(code, 2)
        self.assertIn("seal.json could not be read", err)
        self.assertNotIn("Traceback", err)

    def test_verify_refuses_a_manifest_that_is_a_directory(self):
        case = tempfile.mkdtemp(prefix="dastavej-dirmanifest-")
        os.makedirs(os.path.join(case, "manifest.jsonl"))
        with open(os.path.join(case, "case.json"), "w", encoding="utf-8") as fh:
            fh.write('{"case_id": "d"}\n')
        code, out, err = self.run_cli(["verify", case])
        self.assertEqual(code, 2)
        self.assertIn("manifest.jsonl could not be read", err)
        self.assertNotIn("Traceback", err)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root reads a file with no permissions")
    def test_verify_refuses_an_artefact_it_cannot_read(self):
        case = tempfile.mkdtemp(prefix="dastavej-perm-")
        self.assertEqual(self.run_cli(["init", case])[0], 0)
        artefact = os.path.join(case, "a.txt")
        with open(artefact, "w", encoding="utf-8") as fh:
            fh.write("hello\n")
        self.assertEqual(self.run_cli(["add", case, artefact])[0], 0)
        self.assertEqual(self.run_cli(["seal", case])[0], 0)
        packed = [os.path.join(case, "artefacts", f) for f in os.listdir(os.path.join(case, "artefacts"))]
        for path in packed:
            os.chmod(path, 0)
        try:
            code, out, err = self.run_cli(["verify", case])
        finally:
            for path in packed:
                os.chmod(path, 0o644)
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)
        self.assertIn("Permission denied", err)
        self.assertNotIn("Traceback", err)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root reads a file with no permissions")
    def test_add_refuses_a_source_it_cannot_copy(self):
        case = tempfile.mkdtemp(prefix="dastavej-copy-")
        self.assertEqual(self.run_cli(["init", case])[0], 0)
        source = os.path.join(case, "a.txt")
        with open(source, "w", encoding="utf-8") as fh:
            fh.write("hello\n")
        os.chmod(source, 0)
        try:
            code, out, err = self.run_cli(["add", case, source])
        finally:
            os.chmod(source, 0o644)
        self.assertEqual(code, 2)
        self.assertIn("cannot copy", err)
        self.assertIn("could not copy", err, "the summary has to say a file it could not copy, not that no file was given")
        self.assertNotIn("Traceback", err)
        self.assertEqual(os.listdir(os.path.join(case, "artefacts")), [], "a failed copy left an artefact behind")
        manifest = os.path.join(case, "manifest.jsonl")
        if os.path.exists(manifest):
            with open(manifest, encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "", "a failed copy wrote a manifest entry")

    def test_verify_report_into_a_missing_folder_refuses_by_name(self):
        target = os.path.join(tempfile.mkdtemp(prefix="dastavej-vr-"), "no-such-folder", "r.json")
        code, out, err = self.run_cli(["verify", os.path.join(HERE, "..", "bench", "web-case"),
                                       "--report", target])
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err)
        self.assertIn(target, err)
        self.assertNotIn("Traceback", err)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root writes into a folder with no permissions")
    def test_witness_on_a_read_only_case_refuses_by_name(self):
        case = tempfile.mkdtemp(prefix="dastavej-rowitness-")
        self.assertEqual(self.run_cli(["init", case])[0], 0)
        artefact = os.path.join(case, "a.txt")
        with open(artefact, "w", encoding="utf-8") as fh:
            fh.write("hello\n")
        self.assertEqual(self.run_cli(["add", case, artefact])[0], 0)
        self.assertEqual(self.run_cli(["seal", case])[0], 0)
        seed = os.path.join(HERE, "..", "bench", "web-case-witnessed.seed")
        os.chmod(case, 0o555)
        try:
            code, out, err = self.run_cli(["witness", case, "--sign-key", seed, "--name", "t"])
        finally:
            os.chmod(case, 0o755)
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err)
        self.assertIn("witness.json", err)
        self.assertNotIn("Traceback", err)
        self.assertFalse(os.path.exists(os.path.join(case, "witness.json")))

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root writes into a folder with no permissions")
    def test_init_into_a_read_only_parent_refuses_by_name(self):
        parent = tempfile.mkdtemp(prefix="dastavej-roparent-")
        os.chmod(parent, 0o555)
        try:
            code, out, err = self.run_cli(["init", os.path.join(parent, "case")])
        finally:
            os.chmod(parent, 0o755)
        self.assertEqual(code, 2)
        self.assertIn("cannot make", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(os.listdir(parent), [], "a refused init left something in the parent")

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root writes into a folder with no permissions")
    def test_keygen_into_a_read_only_folder_refuses_by_name(self):
        folder = tempfile.mkdtemp(prefix="dastavej-rogen-")
        os.chmod(folder, 0o555)
        try:
            code, out, err = self.run_cli(["keygen", os.path.join(folder, "examiner.key")])
        finally:
            os.chmod(folder, 0o755)
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err)
        self.assertIn("examiner.key", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(os.listdir(folder), [], "a refused keygen left a half-written pair")


if __name__ == "__main__":
    unittest.main()
