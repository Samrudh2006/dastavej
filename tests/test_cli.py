"""The console script has to work, not only the module.

`pip install .` puts a `dastavej` command on PATH. This test builds a real case
with that command and verifies it, so a packaging mistake fails a test instead
of a demo. DASTAVEJ_CLI overrides the command path; without either it skips.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
def _find(name):
    """The command next to this interpreter first, then PATH: a venv's own script
    is the one just installed, and a test should not depend on PATH order."""
    beside = os.path.join(os.path.dirname(sys.executable), name)
    if os.path.exists(beside):
        return beside
    return shutil.which(name)

CMD = os.environ.get("DASTAVEJ_CLI") or _find("dastavej")


def run(args, **kw):
    argv = ([CMD] if not CMD.endswith(".py") else [sys.executable, CMD]) + list(args)
    return subprocess.run(argv, capture_output=True, text=True, **kw)


class TestConsoleScript(unittest.TestCase):
    def setUp(self):
        if not CMD:
            self.skipTest("dastavej is not installed; run `pip install .` first")
        self.tmp = mkcase(prefix="dastavej-cli-")
        self.case = os.path.join(self.tmp, "case")
        self.artefact = os.path.join(self.tmp, "disk.img")
        with open(self.artefact, "wb") as fh:
            fh.write(b"not a real image, just bytes to hash\n" * 40)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_version(self):
        """The console script reports the version this tree carries, not a literal.

        This asserted the version string "1.1.0" and the tool moved on. The test only runs when
        the console script is installed, which is CI and not a developer's checkout, so the skip
        hid it: the chain was fine and the test was stale. Reading VERSION from the tool means a
        bump cannot leave a literal behind, and a console script built from another tree still
        fails. scripts/check_version_literals.py holds the rule for every test file.
        """
        import dastavej
        p = run(["--version"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.strip(), "dastavej " + dastavej.VERSION)

    def test_init_add_seal_verify(self):
        for args in (["init", self.case, "--case-id", "T-1", "--examiner", "Samrudh"],
                     ["add", self.case, self.artefact],
                     ["seal", self.case]):
            p = run(args)
            self.assertEqual(p.returncode, 0, f"{args}: {p.stdout}{p.stderr}")
        p = run(["verify", self.case, "--json"])
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        report = json.loads(p.stdout)
        self.assertEqual(report["verdict"], "intact")
        self.assertEqual(report["findings"], [])

    def test_verify_catches_a_changed_artefact(self):
        for args in (["init", self.case, "--case-id", "T-2"], ["add", self.case, self.artefact],
                     ["seal", self.case]):
            self.assertEqual(run(args).returncode, 0)
        # The intake copy is renamed with its sequence number, so find the one
        # file the case actually holds rather than assuming its name.
        folder = os.path.join(self.case, "artefacts")
        held = [os.path.join(folder, f) for f in sorted(os.listdir(folder))]
        self.assertEqual(len(held), 1, held)
        target = held[0]
        with open(target, "ab") as fh:
            fh.write(b"tamper\n")
        # Without --fail-on, verify reports and exits 0; --fail-on is what makes
        # the exit code a gate. Both halves are asserted so neither can drift.
        p = run(["verify", self.case, "--json"])
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        report = json.loads(p.stdout)
        self.assertEqual(report["verdict"], "altered")
        self.assertTrue(any(f["check"] == "DSV-001" for f in report["findings"]), report)
        p = run(["verify", self.case, "--json", "--fail-on", "critical"])
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
