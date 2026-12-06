#!/usr/bin/env python3
"""Agents log and count only what changed (2026-11-27). A check that runs every 2 minutes and keeps seeing the same
thing used to write a WARNING line each time (721 a day from the Pi-hole check alone) and add one to its "threats
found" count each time. Also: the Pi-hole high-block-share finding says what is being blocked instead of calling it
"malicious domain activity".
Run:  swarmsentinel-env/bin/python3 backend/tools/test_quiet_repeats.py"""
import logging
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault('DATABASE_URL', 'sqlite:///' + os.path.join(tempfile.mkdtemp(), 'unused.db'))
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(os.path.dirname(HERE), 'agents'), os.path.dirname(HERE)]
import agent_runner as AR  # noqa: E402


class Resp:
    def __init__(self, status, body=None):
        self.status_code, self._b = status, body

    def json(self):
        if isinstance(self._b, Exception):
            raise self._b
        return self._b


# The hub's real replies (routes/threats.py submit_threat / _record_repeat)
NEW = Resp(201, {'success': True, 'threat': {}})
REPEAT = Resp(200, {'success': True, 'threat': {}, 'deduped': True, 'realert': False, 'reason': 'seen recently'})
REALERT = Resp(200, {'success': True, 'threat': {}, 'deduped': True, 'realert': True, 'reason': 'interval passed'})
SUPPRESSED = Resp(200, {'success': True, 'suppressed': True, 'reason': 'resolved'})


class HubOutcome(unittest.TestCase):
    def test_each_hub_reply_is_read_correctly(self):
        self.assertEqual(AR._hub_outcome(NEW), 'new')
        self.assertEqual(AR._hub_outcome(REPEAT), 'repeat')
        self.assertEqual(AR._hub_outcome(REALERT), 'realert')
        self.assertEqual(AR._hub_outcome(SUPPRESSED), 'suppressed')

    def test_an_unreadable_reply_counts_as_new_so_nothing_is_hidden(self):
        self.assertEqual(AR._hub_outcome(Resp(200, ValueError('not json'))), 'new')
        self.assertEqual(AR._hub_outcome(Resp(200, ['odd'])), 'new')
        self.assertEqual(AR._hub_outcome(Resp(200, {})), 'new')


class Logging(unittest.TestCase):
    def submit(self, reply):
        with mock.patch.object(AR, '_post_threat', return_value=reply), \
             mock.patch.object(AR, '_is_allowlisted', return_value=False), \
             self.assertLogs('QuietTestAgent', level='DEBUG') as cm:
            out = AR.submit_threat('pihole://x', 'dns-anomaly', 'medium', 'd', 'QuietTestAgent')
        return out, cm.records

    def test_new_and_realert_are_warnings_repeats_are_debug(self):
        for reply, outcome, level in ((NEW, 'new', logging.WARNING), (REALERT, 'realert', logging.WARNING),
                                      (REPEAT, 'repeat', logging.DEBUG), (SUPPRESSED, 'suppressed', logging.DEBUG)):
            out, recs = self.submit(reply)
            self.assertEqual(out, outcome)
            self.assertEqual([r.levelno for r in recs], [level], outcome)
        self.assertIn('still active', self.submit(REALERT)[1][0].getMessage())

    def test_a_rejected_submit_is_an_error(self):
        out, recs = self.submit(Resp(400, {'error': 'x'}))      # the hub will never take this one
        self.assertEqual(out, 'failed')
        self.assertEqual(recs[0].levelno, logging.ERROR)

    def test_a_hub_server_error_keeps_the_finding_for_later(self):
        """(2026-12-06) A 5xx while the hub restarts used to drop the finding; now it waits in the outbox."""
        import outbox
        import tempfile
        box = outbox.Outbox(tempfile.mktemp(suffix='.db'))
        self.addCleanup(box.close)
        with mock.patch.object(outbox, '_BOX', box), mock.patch.object(AR, '_post_threat', return_value=Resp(500, {})), \
             mock.patch.object(AR, '_is_allowlisted', return_value=False), mock.patch.object(AR, '_warn_api'):
            self.assertEqual(AR.submit_threat('u', 't', 'low', 'd', 'QuietTestAgent'), 'queued')
        self.assertEqual(box.count(), 1)

    def test_an_unreachable_hub_queues_the_finding(self):
        import outbox
        import tempfile
        box = outbox.Outbox(tempfile.mktemp(suffix='.db'))
        self.addCleanup(box.close)
        with mock.patch.object(outbox, '_BOX', box), \
             mock.patch.object(AR, '_post_threat', side_effect=ConnectionError('down')), \
             mock.patch.object(AR, '_is_allowlisted', return_value=False), \
             mock.patch.object(AR, '_warn_api'):
            self.assertEqual(AR.submit_threat('u', 't', 'low', 'd', 'QuietTestAgent'), 'queued')
        self.assertEqual(box.count(), 1)                        # saved to disk, not a list in memory

    def test_an_allowlisted_finding_is_not_sent(self):
        with mock.patch.object(AR, '_post_threat') as post, mock.patch.object(AR, '_is_allowlisted', return_value=True):
            self.assertEqual(AR.submit_threat('u', 't', 'low', 'd', 'QuietTestAgent'), 'allowlisted')
        post.assert_not_called()


class FoundCount(unittest.TestCase):
    def agent(self):
        a = AR.BaseAgent.__new__(AR.BaseAgent)
        a._found = 0
        return a

    def test_only_new_findings_and_realerts_are_counted(self):
        a = self.agent()
        for outcome in ('new', 'repeat', 'repeat', 'suppressed', 'realert', 'allowlisted', 'queued'):
            with mock.patch.object(AR, 'submit_threat', return_value=outcome):
                self.assertEqual(a._submit(url='u'), outcome)
        self.assertEqual(a._found, 3)                    # new, realert, queued (not yet known to be a repeat)

    def test_an_older_stand_in_that_returns_nothing_still_counts(self):
        a = self.agent()
        with mock.patch.object(AR, 'submit_threat', return_value=None):
            a._submit(url='u')
        self.assertEqual(a._found, 1)


class PiHoleBlockShare(unittest.TestCase):
    """Shapes are Pi-hole v6's real /api/stats replies (checked against the lab Pi-hole on 2026-11-27)."""
    SUMMARY = {'queries': {'total': 19592, 'blocked': 12594, 'percent_blocked': 64.28}}
    DOMAINS = {'domains': [{'domain': 'telemetry.example.com', 'count': 12046}, {'domain': 'ads.example.net', 'count': 81}],
               'total_queries': 19592, 'blocked_queries': 12594}
    CLIENTS = {'clients': [{'ip': '192.168.0.77', 'name': 'livingroom-tv', 'count': 8892}],
               'total_queries': 19592, 'blocked_queries': 12594}

    def agent(self, fail_details=False):
        a = AR.PiHoleAgent.__new__(AR.PiHoleAgent)
        a.log = logging.getLogger('test-pihole')
        a.PIHOLE, a.PASSWORD = '192.168.0.56:8080', 'x'
        a._connected, a._dns_cursor, a.REPORT_DOMAINS = True, None, False
        a.submitted = []
        a._submit = lambda **kw: a.submitted.append(kw)

        def get(path):
            if path.startswith('/api/stats/summary'):
                return self.SUMMARY
            if fail_details:
                raise ConnectionError('refused')
            return self.DOMAINS if 'top_domains' in path else self.CLIENTS
        a._get = get
        return a

    def test_the_finding_names_what_is_blocked_and_not_the_device(self):
        a = self.agent()
        with mock.patch.object(AR.intel, 'STORE', []):
            a.scan()
        self.assertEqual(len(a.submitted), 1)
        d = a.submitted[0]['description']
        self.assertIn('64.3% of DNS lookups in the last 24 hours (19592 lookups)', d)
        self.assertIn('telemetry.example.com (12046), ads.example.net (81) of 12594 blocked lookups', d)
        self.assertIn('One device made 71% of the blocked lookups', d)
        self.assertNotIn('malicious', d)
        self.assertNotIn('livingroom-tv', d)              # descriptions can reach the public ledger
        self.assertNotIn('192.168.0.77', d)
        self.assertEqual(a.submitted[0]['url'], 'pihole://192.168.0.56:8080')   # same URL, so it stays one finding

    def test_the_alert_still_goes_out_when_the_details_cannot_be_read(self):
        a = self.agent(fail_details=True)
        with mock.patch.object(AR.intel, 'STORE', []):
            a.scan()
        self.assertEqual(len(a.submitted), 1)
        self.assertTrue(a.submitted[0]['description'].endswith('a normal network shows.'))

    def test_no_device_share_is_given_when_no_device_dominates(self):
        a = self.agent()
        self.CLIENTS = {'clients': [{'ip': '192.168.0.77', 'name': 'x', 'count': 3000}]}
        self.assertNotIn('One device', a._block_hint(12594))

    def test_below_the_threshold_nothing_is_reported(self):
        a = self.agent()
        self.SUMMARY = {'queries': {'total': 19592, 'blocked': 5000, 'percent_blocked': 25.5}}
        with mock.patch.object(AR.intel, 'STORE', []):
            a.scan()
        self.assertEqual(a.submitted, [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
