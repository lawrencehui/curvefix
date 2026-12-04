"""Layer 1: golden fixtures.

Each tests/fixtures/<case>/ holds before/ (input tree), after/ (expected tree
after `fix --write`) and expected.txt (exact set of `rule_id path:line`
findings). For every case we check: the findings match exactly, the fixed tree
matches after/ byte for byte, and a second fix run changes nothing.
"""
import filecmp
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(ROOT, "skills", "curvefix", "scripts", "curvefix.py")
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
sys.path.insert(0, os.path.dirname(CLI))

from curvefix_core import (  # noqa: E402
    assert_no_group_removed, classify_group_list, fix_group_list, group_names,
)


def run(*args):
    return subprocess.run([sys.executable, CLI, *args], capture_output=True, text=True)


def tree(path):
    out = {}
    for dp, _, fns in os.walk(path):
        for fn in fns:
            full = os.path.join(dp, fn)
            with open(full, "rb") as fh:
                out[os.path.relpath(full, path)] = fh.read()
    return out


class Golden(unittest.TestCase):
    pass


def make_case(case):
    def test(self):
        base = os.path.join(FIXTURES, case)
        with tempfile.TemporaryDirectory() as tmp:
            work = os.path.join(tmp, "work")
            shutil.copytree(os.path.join(base, "before"), work)
            res = run("scan", work, "--json", "--fail-on", "none")
            self.assertEqual(res.returncode, 0, res.stderr)
            got = sorted(f"{f['rule_id']} {f['path']}:{f['line']}" for f in json.loads(res.stdout))
            with open(os.path.join(base, "expected.txt")) as fh:
                want = sorted(l.strip() for l in fh if l.strip())
            self.assertEqual(got, want, f"findings differ for {case}")

            res = run("fix", work, "--write")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(tree(work), tree(os.path.join(base, "after")), f"fixed tree differs for {case}")

            res = run("fix", work)
            self.assertEqual(res.stdout, "", f"second fix run is not a no-op for {case}:\n{res.stdout}")
    return test


for _case in sorted(os.listdir(FIXTURES)):
    if os.path.isdir(os.path.join(FIXTURES, _case)):
        setattr(Golden, f"test_{_case.replace('-', '_')}", make_case(_case))


class GroupListInvariants(unittest.TestCase):
    SAMPLES = [
        "X25519", "X25519:prime256v1", "P-256:P-384:P-521", "X25519:secp521r1:secp384r1",
        "X25519MLKEM768:X25519", "X25519:X25519MLKEM768:prime256v1", "secp384r1/X25519",
        "*X25519:?P-256", "X25519:SecP256r1MLKEM768", "x25519mlkem768:x25519",
    ]

    def test_never_removes_a_group_and_puts_hybrid_alone_first(self):
        for s in self.SAMPLES:
            out = fix_group_list(s)
            self.assertTrue(set(group_names(s)) <= set(group_names(out)), (s, out))
            self.assertEqual(classify_group_list(out), "ok", (s, out))
            self.assertEqual(fix_group_list(out), out, f"not idempotent: {s}")

    def test_default_values_untouched(self):
        for s in ("auto", "DEFAULT", "AUTO", "DEFAULT:-X448"):
            self.assertEqual(fix_group_list(s), s)

    def test_guard_fails_closed(self):
        with self.assertRaises(AssertionError):
            assert_no_group_removed("X25519:P-256", "X25519MLKEM768/X25519")


if __name__ == "__main__":
    unittest.main()
