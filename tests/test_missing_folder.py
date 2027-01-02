"""A path that is not a case folder is not an unsealed case.

`verify /tmp/typo` used to answer "DSV-008 Case is unsealed - no seal.json in the case",
exit 0, verdict altered. Every clause of that is true of a folder that does not exist and
none of it is what happened: the reader mistyped a path, and the tool told them their case
had lost its seal. For a tool whose whole subject is which sentence about a folder can be
trusted, that is the wrong sentence about the wrong folder.
"""

from __future__ import annotations

import io
import os
import sys
import unittest
from contextlib import redirect_stdout, redirect_stderr

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import dastavej  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402


class MissingFolder(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = dastavej.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_a_path_that_does_not_exist_is_refused_by_name(self):
        missing = os.path.join(mkcase(prefix="dastavej-missing-"), "not-here")
        code, out, err = self.run_cli(["verify", missing])
        self.assertEqual(code, 2, "verify of a missing folder should refuse, not report a verdict")
        self.assertIn(missing, err, "the message should name the path the reader gave")
        self.assertNotIn("DSV-008", out, "a missing folder is not an unsealed case")
        self.assertNotIn("verdict", out, "no verdict should be printed for a folder that is not there")

    def test_every_command_that_needs_a_case_names_a_missing_one(self):
        """seal said "nothing to seal" and witness said "seal the case first" about a path
        that does not exist: both are true of a folder that is not there, and neither is what
        the reader needs to hear."""
        missing = os.path.join(mkcase(prefix="dastavej-missing-"), "not-here")
        exhibit = os.path.join(os.path.dirname(missing), "exhibit.txt")
        with open(exhibit, "w", encoding="utf-8") as fh:
            fh.write("an exhibit\n")
        seed = os.path.join(os.path.dirname(missing), "witness.seed")
        self.run_cli(["keygen", seed])
        cases = [
            ["seal", missing],
            ["add", missing, exhibit],
            ["witness", missing, "--sign-key", seed, "--name", "X"],
            ["report", "--format", "misp", "--out", os.path.join(os.path.dirname(missing), "e.json"), missing],
        ]
        for argv in cases:
            code, out, err = self.run_cli(argv)
            self.assertEqual(code, 2, "%s should refuse a missing folder, got %d: %s" % (argv[0], code, out))
            self.assertIn(missing, err, "%s should name the path the reader gave: %s" % (argv[0], err))
        self.assertFalse(os.path.exists(missing), "no command may create the folder it could not find")

    def test_an_empty_folder_is_still_an_unsealed_case(self):
        empty = mkcase(prefix="dastavej-empty-")
        code, out, _ = self.run_cli(["verify", empty])
        self.assertEqual(code, 0)
        self.assertIn("DSV-008", out, "a folder that exists with no seal is the unsealed case")


if __name__ == "__main__":
    unittest.main()
