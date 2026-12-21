# SPDX-License-Identifier: MIT
"""Regression tests for scripts/ebpf_lint.py. Run: python3 -m unittest discover tests"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "skills", "ebpf-architect", "scripts"))
import ebpf_lint  # noqa: E402

FIX = os.path.join(HERE, "fixtures")


def rules(path):
    return {f.rule for f in ebpf_lint.lint_file(os.path.join(FIX, path)) if f.level != "info"}


class GoodFixtures(unittest.TestCase):
    def test_clean(self):
        for name in ("execsnoop.bpf.c", "xdp_drop.bpf.c", "main.rs"):
            with self.subTest(name=name):
                self.assertEqual(rules(os.path.join("good", name)), set())


class BadC(unittest.TestCase):
    expected = {"LIC002", "LIC003", "INC001", "MAP002", "MAP003", "MAP004", "MAP005", "MAP006",
                "MEM001", "MEM002", "MEM003", "MEM004", "NUL001", "LOOP001", "LOOP002",
                "CORE001", "DBG001", "RB001", "PKT001", "SEC002"}

    def test_all_rules_fire(self):
        self.assertEqual(self.expected - rules("bad/broken.bpf.c"), set())


class BadRust(unittest.TestCase):
    expected = {"RS001", "RS002", "RS003", "RS004", "LIC003", "LIC005", "MAP002", "MAP003",
                "PKT001", "MEM001", "MEM002", "MEM003", "LOOP001", "LOOP002", "RB001"}

    def test_all_rules_fire(self):
        self.assertEqual(self.expected - rules("bad/main.rs"), set())


class Suppression(unittest.TestCase):
    def test_ignore_comment(self):
        src = ('// SPDX-License-Identifier: GPL-2.0\n'
               'SEC("tp/x/y") int f(void *c) {\n'
               '  int i, n = 3;\n'
               '  for (i = 0; i < n; i++) {} // ebpf-lint: ignore[LOOP002]\n'
               '  return 0; }\n'
               'char L[] SEC("license") = "GPL";\n')
        found = {f.rule for f in ebpf_lint.CLinter("x.bpf.c", src).run()}
        self.assertNotIn("LOOP002", found)


if __name__ == "__main__":
    unittest.main()
