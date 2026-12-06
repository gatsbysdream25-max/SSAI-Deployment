#!/usr/bin/env python3
"""Rows rebuilt from the public threat ledger are never this hub's own proof (2026-11-29).
Run:  swarmsentinel-env/bin/python3 backend/tools/test_import_ledger.py"""
import os
import sys
import tempfile
import unittest

os.environ.setdefault('DATA_DIR', tempfile.mkdtemp())
HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(BACKEND, 'agents'), BACKEND]
import import_ledger as IL  # noqa: E402
import local_evidence as LE  # noqa: E402


class LedgerRows(unittest.TestCase):
    def test_a_feed_hit_from_the_ledger_is_not_a_local_feed_hit(self):
        row = IL.row_fields({'url': '203.0.113.9', 'type': 'intel-match', 'severity': 'high', 'detected_by': 'IntelFeedAgent'})
        self.assertEqual(row['detected_by'], 'IntelFeedAgent@ledger-import')            # the original name stays readable
        self.assertFalse(LE._is_feed(row['detected_by']))
        self.assertTrue(LE._is_ai(row['detected_by']))                                   # excluded from proof altogether

    def test_it_does_not_verify_a_finding(self):
        finding = {'id': 1, 'detected_by': 'NetworkMonitorAgent', 'times_seen': 1}
        related = [dict(IL.row_fields({'url': '203.0.113.9', 'detected_by': d}), id=i)
                   for i, d in enumerate(('threatfox', 'IntelFeedAgent', 'AuthLogAgent'), start=10)]
        self.assertEqual(LE.assess(finding, related)['status'], LE.UNVERIFIED)

    def test_odd_entries_do_not_stop_the_import(self):
        row = IL.row_fields({'times_seen': '3', 'description': 5, 'detected_by': 'a@b', 'last_seen': 12345})
        self.assertEqual(row['description'], '5')
        self.assertEqual(row['detected_by'], 'a b@ledger-import')                        # no '@' smuggled in from the entry
        self.assertEqual(IL.row_fields({})['detected_by'], 'ledger-import')
        row = IL.row_fields({'times_seen': 4, 'description': 'x', 'first_seen': 'a', 'last_seen': 'b'})
        self.assertIn('seen 4x', row['description'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
