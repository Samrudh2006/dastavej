"""Ed25519 has to match the RFC, not merely round-trip.

A signature scheme that signs and verifies with itself can still be wrong in ways
that matter: a different hash, a different encoding, a point check that lets a
small-order key through. The only way to know it is the algorithm rather than an
algorithm is to reproduce the published vectors, so these are section 7.1 of RFC
8032, committed at bench/ed25519-vectors.json as the RFC printed them.

The vectors were fetched from the RFC text, not typed from memory, and the
message of TEST 1024 spans a page break in that text: a parser that stopped at
the footer would have tested 192 of its 1023 bytes and passed.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import unittest
from contextlib import redirect_stdout, redirect_stderr

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import dastavej  # noqa: E402
import dastavej_ed25519 as ed  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

VECTORS = os.path.join(ROOT, "bench", "ed25519-vectors.json")


def vectors():
    with open(VECTORS, encoding="utf-8") as fh:
        return json.load(fh)["vectors"]


class TestRfcVectors(unittest.TestCase):
    def test_the_vectors_are_all_there(self):
        found = vectors()
        self.assertGreaterEqual(len(found), 4, "the RFC has four short vectors; fewer means a broken file")
        self.assertEqual([len(bytes.fromhex(v["message"])) for v in found], [0, 1, 2, 1023])

    def test_every_vector_signs_and_verifies(self):
        for v in vectors():
            seed = bytes.fromhex(v["secret"])
            public = bytes.fromhex(v["public"])
            message = bytes.fromhex(v["message"])
            signature = bytes.fromhex(v["signature"])
            with self.subTest(test=v["name"]):
                self.assertEqual(ed.public_key(seed).hex(), v["public"], "public key differs")
                self.assertEqual(ed.sign(message, seed).hex(), v["signature"], "signature differs")
                self.assertTrue(ed.verify(signature, message, public), "the RFC signature does not verify")

    def test_a_changed_message_is_rejected(self):
        for v in vectors():
            public = bytes.fromhex(v["public"])
            message = bytes.fromhex(v["message"]) + b"!"
            signature = bytes.fromhex(v["signature"])
            with self.subTest(test=v["name"]):
                self.assertFalse(ed.verify(signature, message, public))

    def test_a_small_order_public_key_is_rejected(self):
        """The identity and the other small-order points must not verify anything."""
        for bad in (bytes(32), (1).to_bytes(32, "little"), (0xEC).to_bytes(32, "little") + bytes(31)):
            with self.subTest(point=bad.hex()[:8]):
                self.assertFalse(ed.verify(bytes(64), b"message", bad))

    def test_a_signature_with_s_above_l_is_rejected(self):
        seed = bytes(range(32))
        public = ed.public_key(seed)
        signature = bytearray(ed.sign(b"message", seed))
        signature[32:] = (ed.L + 1).to_bytes(32, "little")
        self.assertFalse(ed.verify(bytes(signature), b"message", public))


class TestSealSignature(unittest.TestCase):
    """The seal can be signed with a key only the examiner holds, and checked by anyone."""

    def setUp(self):
        self.tmp = mkcase(prefix="dastavej-ed-")
        self.case = os.path.join(self.tmp, "case")
        self.file = os.path.join(self.tmp, "notes.txt")
        with open(self.file, "wb") as fh:
            fh.write(b"one exhibit\n")
        self.seed = os.path.join(self.tmp, "seed.key")
        self.public = self.seed + ".pub"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, argv):
        out, err = [], []
        import io
        o, e = io.StringIO(), io.StringIO()
        with redirect_stdout(o), redirect_stderr(e):
            code = dastavej.main(argv)
        return code, o.getvalue(), e.getvalue()

    def build(self, seal_args):
        self.run_cli(["init", self.case, "--case-id", "ED-1"])
        self.run_cli(["add", self.case, self.file])
        return self.run_cli(["seal", self.case] + seal_args)

    def keygen(self):
        code, out, err = self.run_cli(["keygen", self.seed])
        self.assertEqual(code, 0, err)
        return json.loads(out)["public_key"]

    def test_keygen_writes_a_seed_and_a_public_key(self):
        public = self.keygen()
        self.assertEqual(os.path.getsize(self.seed), 32)
        with open(self.public, "rb") as fh:
            self.assertEqual(fh.read().hex(), public)
        self.assertEqual(oct(os.stat(self.seed).st_mode & 0o777), "0o600", "the seed is readable by others")

    def test_a_seal_signed_with_a_seed_verifies_with_the_public_key(self):
        self.keygen()
        code, out, err = self.build(["--sign-key", self.seed])
        self.assertEqual(code, 0, err)
        code, out, err = self.run_cli(["verify", self.case, "--public-key", self.public])
        self.assertEqual(code, 0, err)
        self.assertIn("seal signature: verified", out)

    def test_the_public_key_can_be_pasted_as_hex(self):
        """--public-key documents 64 hex characters, and the seal prints the key that way."""
        public = self.keygen()
        self.build(["--sign-key", self.seed])
        code, out, err = self.run_cli(["verify", self.case, "--public-key", public])
        self.assertEqual(code, 0, err)
        self.assertIn("seal signature: verified", out)

    def test_anyone_with_the_public_key_can_check_it(self):
        """No seed needed to verify: that is the whole point of the scheme."""
        self.keygen()
        self.build(["--sign-key", self.seed])
        moved = os.path.join(self.tmp, "elsewhere")
        shutil.copytree(self.case, moved)
        os.remove(self.seed)
        code, out, err = self.run_cli(["verify", moved, "--public-key", self.public])
        self.assertEqual(code, 0, err)
        self.assertIn("seal signature: verified", out)

    def test_a_wrong_public_key_is_a_finding(self):
        self.keygen()
        self.build(["--sign-key", self.seed])
        other = os.path.join(self.tmp, "other.pub")
        with open(other, "wb") as fh:
            fh.write(ed.public_key(b"1" * 32))
        code, out, err = self.run_cli(["verify", self.case, "--public-key", other])
        self.assertIn("DSV-009", out)
        self.assertIn("signed by a different key", out)

    def test_a_rewritten_seal_breaks_the_signature(self):
        self.keygen()
        self.build(["--sign-key", self.seed])
        seal_path = os.path.join(self.case, "seal.json")
        with open(seal_path, encoding="utf-8") as fh:
            seal = json.load(fh)
        seal["count"] = seal["count"] + 1
        with open(seal_path, "w", encoding="utf-8") as fh:
            json.dump(seal, fh, indent=2)
        code, out, err = self.run_cli(["verify", self.case, "--public-key", self.public])
        self.assertIn("DSV-009", out)

    def test_a_seal_carries_one_signature(self):
        self.keygen()
        code, out, err = self.build(["--sign-key", self.seed, "--key", self.seed])
        self.assertEqual(code, 2)
        self.assertIn("not both", err)

    def test_an_hmac_seal_is_not_reported_as_ed25519(self):
        self.keygen()
        self.build(["--key", self.seed])
        code, out, err = self.run_cli(["verify", self.case, "--public-key", self.public])
        self.assertIn("DSV-009", out)
        self.assertIn("not ed25519", out)

    def test_a_seed_of_the_wrong_length_is_refused(self):
        bad = os.path.join(self.tmp, "short.key")
        with open(bad, "wb") as fh:
            fh.write(b"too short")
        self.run_cli(["init", self.case, "--case-id", "ED-1"])
        self.run_cli(["add", self.case, self.file])
        code, out, err = self.run_cli(["seal", self.case, "--sign-key", bad])
        self.assertEqual(code, 2)
        self.assertIn("a seed is 32", err)


if __name__ == "__main__":
    unittest.main()
