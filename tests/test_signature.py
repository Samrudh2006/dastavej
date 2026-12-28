"""A keyed seal: what the signature proves, and what it does not."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import dastavej  # noqa: E402


class SignatureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.case = os.path.join(self.tmp.name, "case")
        self.key = os.path.join(self.tmp.name, "examiner.key")
        with open(self.key, "wb") as fh:
            fh.write(b"k" * 32)
        self.other = os.path.join(self.tmp.name, "other.key")
        with open(self.other, "wb") as fh:
            fh.write(b"x" * 32)
        self.artefact = os.path.join(self.tmp.name, "a.txt")
        with open(self.artefact, "w", encoding="utf-8") as fh:
            fh.write("hello evidence\n")
        self.cli("init", self.case, "--case-id", "T1", "--examiner", "Samrudh")
        self.cli("add", self.case, self.artefact)

    def tearDown(self):
        self.tmp.cleanup()

    def cli(self, *args):
        result = subprocess.run(
            [sys.executable, os.path.join(ROOT, "dastavej.py")] + list(args),
            capture_output=True, text=True, cwd=ROOT,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def key_bytes(self, path):
        with open(path, "rb") as fh:
            return fh.read()

    def test_a_signed_seal_verifies(self):
        self.cli("seal", self.case, "--key", self.key)
        body = dastavej.verify(self.case, self.key_bytes(self.key))
        self.assertEqual(body["verdict"], "intact")
        self.assertEqual(body["seal_signature"], "verified")

    def test_the_wrong_key_is_a_finding(self):
        self.cli("seal", self.case, "--key", self.key)
        body = dastavej.verify(self.case, self.key_bytes(self.other))
        self.assertEqual([f["check"] for f in body["findings"]], ["DSV-009"])
        self.assertEqual(body["seal_signature"], "unverified")

    def test_an_unsigned_seal_is_a_finding_when_a_key_is_supplied(self):
        self.cli("seal", self.case)
        body = dastavej.verify(self.case, self.key_bytes(self.key))
        self.assertEqual([f["check"] for f in body["findings"]], ["DSV-009"])
        self.assertEqual(body["seal_signature"], "missing")

    def test_rewriting_the_seal_root_breaks_the_signature(self):
        self.cli("seal", self.case, "--key", self.key)
        seal_path = os.path.join(self.case, "seal.json")
        with open(seal_path, encoding="utf-8") as fh:
            seal = json.load(fh)
        seal["root"] = "0" * 64
        with open(seal_path, "w", encoding="utf-8") as fh:
            json.dump(seal, fh)
        body = dastavej.verify(self.case, self.key_bytes(self.key))
        self.assertEqual(body["verdict"], "altered")
        self.assertIn("DSV-009", {f["check"] for f in body["findings"]})

    def test_without_a_key_the_signature_is_reported_unverified(self):
        self.cli("seal", self.case, "--key", self.key)
        body = dastavej.verify(self.case)
        self.assertEqual(body["verdict"], "intact")
        self.assertEqual(body["seal_signature"], "unverified")

    def test_a_key_file_written_with_echo_is_named_as_the_likely_cause(self):
        """The finding is true, but the reader needs to know it may be their key file."""
        self.cli("seal", self.case, "--key", self.key)
        echoed = os.path.join(self.tmp.name, "echoed.key")
        with open(self.key, "rb") as fh:
            passphrase = fh.read()
        with open(echoed, "wb") as fh:
            fh.write(passphrase + b"\n")          # what `echo pass > key` writes
        done = subprocess.run(
            [sys.executable, os.path.join(ROOT, "dastavej.py"), "verify", self.case, "--key", echoed],
            capture_output=True, text=True, cwd=ROOT,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("seal signature: unverified", done.stdout)
        self.assertIn("the key file ends with a newline", done.stderr)
        self.assertIn("printf", done.stderr)

    def test_an_exact_key_gets_no_newline_hint(self):
        self.cli("seal", self.case, "--key", self.key)
        done = subprocess.run(
            [sys.executable, os.path.join(ROOT, "dastavej.py"), "verify", self.case, "--key", self.key],
            capture_output=True, text=True, cwd=ROOT,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("seal signature: verified", done.stdout)
        self.assertNotIn("ends with a newline", done.stderr)


if __name__ == "__main__":
    unittest.main()
