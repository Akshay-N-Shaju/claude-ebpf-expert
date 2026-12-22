# SPDX-License-Identifier: MIT
"""Tests for scripts/explain_verifier_log.py."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "skills", "ebpf-architect", "scripts"))
import explain_verifier_log as ev  # noqa: E402


class Explain(unittest.TestCase):
    def test_null_check_log(self):
        with open(os.path.join(HERE, "fixtures", "logs", "null_check.log")) as fh:
            hits, stats = ev.explain(fh.read())
        self.assertEqual(len(hits), 1)
        self.assertIn("NULL check", hits[0][2])
        self.assertIn("prog.bpf.c:43", hits[0][4])
        self.assertIsNotNone(stats)

    def test_known_messages(self):
        cases = {
            "R2 invalid access to packet, off=12 size=2, R2(id=0,off=12,r=0)": "data_end",
            "Unreleased reference id=3 alloc_insn=7": "release",
            "cannot call GPL-restricted function from non-GPL compatible program": "license",
            "BPF program is too large. Processed 1000001 insn": "complexity",
            "combined stack size of 2 calls is 576. Too large": "512",
            "invalid indirect read from stack R2 off -16+0 size 16": "Zero",
        }
        for msg, word in cases.items():
            with self.subTest(msg=msg):
                hits, _ = ev.explain(msg)
                self.assertTrue(hits, msg)
                self.assertIn(word.lower(), (hits[0][2] + hits[0][3]).lower())


if __name__ == "__main__":
    unittest.main()
