#!/usr/bin/env python3
"""Tamper-evident action audit (AU-1): each line carries the hash of the one before; an optional key signs each line.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_audit_chain.py"""
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import audit_chain as C          # noqa: E402
import logsafe                   # noqa: E402
import remediation as R          # noqa: E402

KEY = "k" * 32


class Chain(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "audit.jsonl")
        self.old_key = os.environ.pop("SSAI_AUDIT_KEY", None)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)
        os.environ.pop("SSAI_AUDIT_KEY", None)
        if self.old_key is not None:
            os.environ["SSAI_AUDIT_KEY"] = self.old_key

    def lines(self):
        with open(self.path, encoding="utf-8") as f:
            return f.read().splitlines()

    def write(self, lines):
        with open(self.path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

    def test_every_audit_line_points_to_the_one_before(self):
        R.audit(self.path, action="block", target="203.0.113.7", ok=True)
        R.audit_before_acting(self.path, action="unblock", stage="intent", target="203.0.113.7")
        R.audit(self.path, action="unblock", target="203.0.113.7", ok=True)
        lines = self.lines()
        self.assertEqual(json.loads(lines[0])["prev"], C.GENESIS)
        for before, after in zip(lines, lines[1:]):
            self.assertEqual(json.loads(after)["prev"], C.line_hash(before))
        r = C.verify([self.path])
        self.assertTrue(r["ok"], r["problems"])
        self.assertEqual((r["lines"], r["chained"], r["unchained"]), (3, 3, 0))
        self.assertEqual(r["head"], C.line_hash(lines[-1]))

    def test_a_changed_line_is_found(self):
        for t in ("203.0.113.1", "203.0.113.2", "203.0.113.3"):
            R.audit(self.path, action="block", target=t, ok=True)
        lines = self.lines()
        lines[1] = lines[1].replace("203.0.113.2", "198.51.100.9")
        self.write(lines)
        r = C.verify([self.path])
        self.assertFalse(r["ok"])
        self.assertEqual([n for _, n, _ in r["problems"]], [3])          # the line AFTER the edited one no longer fits

    def test_a_removed_line_is_found(self):
        for t in ("203.0.113.1", "203.0.113.2", "203.0.113.3"):
            R.audit(self.path, action="block", target=t, ok=True)
        lines = self.lines()
        self.write([lines[0], lines[2]])
        self.assertFalse(C.verify([self.path])["ok"])

    def test_lines_from_before_the_chain_are_counted_not_failed(self):
        self.write([json.dumps({"action": "block", "time": "2026-11-01T00:00:00+00:00"})])
        R.audit(self.path, action="unblock", ok=True)
        r = C.verify([self.path])
        self.assertTrue(r["ok"], r["problems"])
        self.assertEqual((r["chained"], r["unchained"]), (1, 1))
        self.assertEqual(json.loads(self.lines()[1])["prev"], C.line_hash(self.lines()[0]))

    def test_a_caller_cannot_choose_its_own_prev_or_signature(self):
        R.audit(self.path, action="block", ok=True)
        R.audit(self.path, action="block", ok=True, prev="f" * 64, mac="0" * 64)
        self.assertTrue(C.verify([self.path])["ok"])

    def test_the_chain_carries_on_across_a_rotation(self):
        R.audit(self.path, action="block", ok=True, pad="x" * 400)
        R.audit(self.path, action="block", ok=True, pad="x" * 400)
        self.assertTrue(logsafe.rotate_if_big(self.path, max_bytes=100))   # what append() does once the file is big
        R.audit(self.path, action="unblock", ok=True)
        r = C.verify([self.path + ".1", self.path])
        self.assertTrue(r["ok"], r["problems"])
        alone = C.verify([self.path])                                    # the live file alone: its first line points back
        self.assertFalse(alone["ok"])
        self.assertIn("give the older files too", alone["problems"][0][2])

    def test_with_a_key_each_line_is_signed_and_a_rebuilt_chain_is_caught(self):
        os.environ["SSAI_AUDIT_KEY"] = KEY
        R.audit(self.path, action="block", target="203.0.113.7", ok=True)
        R.audit(self.path, action="unblock", target="203.0.113.7", ok=True)
        self.assertTrue(all('"mac":"' in line for line in self.lines()))
        r = C.verify([self.path])
        self.assertTrue(r["ok"], r["problems"])
        self.assertEqual(r["signed"], 2)
        # someone without the key edits line 1 and recomputes every "prev" after it: the signature gives it away
        lines = self.lines()
        first = json.loads(lines[0])
        first["target"] = "198.51.100.9"
        lines[0] = json.dumps(first, separators=(",", ":"))
        second = json.loads(lines[1])
        second["prev"] = C.line_hash(lines[0])
        lines[1] = json.dumps(second, separators=(",", ":"))
        self.write(lines)
        r = C.verify([self.path])
        self.assertFalse(r["ok"])
        self.assertTrue(any("signature" in what for _, _, what in r["problems"]))

    def test_a_short_key_is_ignored(self):
        os.environ["SSAI_AUDIT_KEY"] = "short"
        R.audit(self.path, action="block", ok=True)
        self.assertNotIn('"mac"', self.lines()[0])

    def test_writers_in_parallel_keep_one_unbroken_chain(self):
        def burst(n):
            for i in range(25):
                R.audit(self.path, action="block", writer=n, i=i, ok=True)
        threads = [threading.Thread(target=burst, args=(n,)) for n in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        r = C.verify([self.path])
        self.assertEqual(r["lines"], 100)
        # the lock is on the audit file itself: a separate lock file made by root (the agents) would lock out the dashboard
        self.assertEqual(sorted(os.listdir(self.dir)), ["audit.jsonl"])
        if os.name == "posix":                                          # the lock is fcntl: Linux hubs only
            self.assertTrue(r["ok"], r["problems"][:3])

    @unittest.skipUnless(os.name == "posix", "the lock is fcntl: Linux hubs only")
    def test_parallel_writers_across_many_rotations_keep_one_unbroken_chain(self):
        """(2026-11-28) Rotating before taking the lock let a writer still holding the old file add a line after the next
        writer had read that file's end, and verify reported a break nobody made."""
        from unittest import mock
        real = logsafe.rotate_if_big
        with mock.patch.object(logsafe, "rotate_if_big", lambda p, max_bytes=None, keep=None: real(p, 1500, 200)):
            def burst(n):
                for i in range(40):
                    R.audit(self.path, action="block", writer=n, i=i, ok=True, pad="x" * 60)
            threads = [threading.Thread(target=burst, args=(n,)) for n in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        files = sorted((f for f in os.listdir(self.dir) if f.startswith("audit.jsonl.")), key=lambda f: -int(f.rsplit(".", 1)[1]))
        self.assertGreater(len(files), 5)                                   # it really rotated, many times
        r = C.verify([os.path.join(self.dir, f) for f in files] + [self.path])
        self.assertEqual(r["lines"], 240)
        self.assertTrue(r["ok"], r["problems"][:3])

    def test_unwritable_audit_still_behaves_as_before(self):
        R.audit("/proc/no-such/dir/audit.jsonl", action="block")        # must not raise
        with self.assertRaises(R.RemediationError):
            R.audit_before_acting("/proc/no-such/dir/audit.jsonl", action="block")

    def test_the_command_line_check(self):
        R.audit(self.path, action="block", ok=True)
        self.assertEqual(C._main(["audit_chain.py", "verify", self.path]), 0)
        lines = self.lines()
        lines.append(json.dumps({"action": "forged", "prev": "1" * 64}))
        self.write(lines)
        self.assertEqual(C._main(["audit_chain.py", "verify", self.path]), 1)


if __name__ == "__main__":
    unittest.main()
