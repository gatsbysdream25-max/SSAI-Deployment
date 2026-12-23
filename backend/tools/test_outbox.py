#!/usr/bin/env python3
"""Unsent findings survive a reboot and are retried on a timer; the node writes a status file (install test, 2026-12-04).
Run:  swarmsentinel-env/bin/python3 backend/tools/test_outbox.py"""
import json
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(os.path.dirname(HERE), 'agents'), os.path.dirname(HERE)]
os.environ.setdefault('SSAI_PROVIDER_CHECK', '0')
_TMP = tempfile.mkdtemp()
os.environ['SSAI_OUTBOX_DB'] = os.path.join(_TMP, 'outbox.db')
os.environ['SSAI_NODE_STATUS'] = os.path.join(_TMP, 'node_status.json')
import outbox as O  # noqa: E402
import node_status as NS  # noqa: E402
import agent_runner as AR  # noqa: E402


class Resp:
    def __init__(self, code):
        self.status_code = code


class Box(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.box = O.Outbox(os.path.join(self.dir, 'outbox.db'))
        self.addCleanup(self.box.close)

    def test_survives_a_restart(self):
        self.assertTrue(self.box.add({'url': 'a', 'type': 't'}))
        self.box.close()
        again = O.Outbox(self.box.path)                       # a new process after a reboot
        self.assertEqual(again.count(), 1)
        self.assertEqual(again.peek(10)[0][1], {'url': 'a', 'type': 't'})

    def test_owner_only(self):
        self.box.add({'url': 'a'})
        self.assertEqual(stat.S_IMODE(os.stat(self.box.path).st_mode), 0o600)   # it can hold real LAN addresses

    def test_oldest_first_and_remove(self):
        for i in range(3):
            self.box.add({'n': i})
        items = self.box.peek(10)
        self.assertEqual([p['n'] for _, p, _, _ in items], [0, 1, 2])
        self.box.remove(items[0][0])
        self.assertEqual([p['n'] for _, p, _, _ in self.box.peek(10)], [1, 2])

    def test_full_drops_the_oldest_and_counts_them(self):
        with mock.patch.dict(os.environ, {'SSAI_OUTBOX_MAX': '10'}):
            for i in range(13):
                self.box.add({'n': i})
        self.assertEqual(self.box.count(), 10)
        self.assertEqual(self.box.dropped(), 3)
        self.assertEqual(self.box.peek(1)[0][1]['n'], 3)

    def test_unusable_file_falls_back_to_memory(self):
        bad = O.Outbox(os.path.join(self.dir, 'not-a-dir', 'x.db'))
        open(os.path.join(self.dir, 'not-a-dir'), 'w').close()  # a FILE where the folder should be
        self.assertFalse(bad.add({'n': 1}))
        self.assertEqual(bad.count(), 1)
        item = bad.peek(5)[0]
        self.assertEqual(item[1], {'n': 1})
        bad.remove(item[0])
        self.assertEqual(bad.count(), 0)


class Runner(unittest.TestCase):
    def setUp(self):
        self.box = O.Outbox(os.path.join(tempfile.mkdtemp(), 'outbox.db'))
        self.addCleanup(self.box.close)
        self.p = mock.patch.object(O, '_BOX', self.box)
        self.p.start()
        self.addCleanup(self.p.stop)

    def submit(self):
        AR.submit_threat('http://bad.example/x', 'url', 'high', 'seen', 'TestAgent')

    def test_unreachable_hub_saves_to_disk(self):
        with mock.patch.object(AR.SESSION, 'post', side_effect=ConnectionError('refused')):
            self.submit()
        self.assertEqual(self.box.count(), 1)

    def test_hub_restarting_is_kept_not_dropped(self):
        for code in (502, 503, 429, 401):
            with mock.patch.object(AR.SESSION, 'post', return_value=Resp(code)):
                self.submit()
        self.assertEqual(self.box.count(), 4)

    def test_bad_request_is_not_kept(self):
        with mock.patch.object(AR.SESSION, 'post', return_value=Resp(400)):
            self.submit()
        self.assertEqual(self.box.count(), 0)

    def test_timer_sends_without_a_new_finding_and_marks_them_late(self):
        with mock.patch.object(AR.SESSION, 'post', side_effect=ConnectionError('refused')):
            self.submit()
            self.submit()
        with mock.patch.object(AR.SESSION, 'post', return_value=Resp(201)) as post:
            AR._runner_tick(3, 3)                                # the 30-second loop, nothing new found
        self.assertEqual(self.box.count(), 0)
        self.assertEqual(post.call_count, 2)
        self.assertIn('sent late', post.call_args.kwargs['json']['description'])

    def test_stops_at_first_failure_and_keeps_order(self):
        for _ in range(3):
            with mock.patch.object(AR.SESSION, 'post', side_effect=ConnectionError('refused')):
                self.submit()
        answers = [Resp(201), ConnectionError('down again')]
        with mock.patch.object(AR.SESSION, 'post', side_effect=answers):
            self.assertEqual(AR._flush_retry_queue(), 1)
        self.assertEqual(self.box.count(), 2)

    def test_one_bad_finding_does_not_block_the_rest_and_is_dropped_in_the_end(self):
        with mock.patch.object(AR.SESSION, 'post', side_effect=ConnectionError('refused')):
            for _ in range(3):
                self.submit()
        first = self.box.peek(1)[0][0]

        answers = iter([Resp(500), Resp(201), Resp(201)])
        with mock.patch.object(AR.SESSION, 'post', side_effect=lambda *a, **k: next(answers)):
            self.assertEqual(AR._flush_retry_queue(), 2)
        self.assertEqual([i[0] for i in self.box.peek(5)], [first])       # skipped, not lost, the others went through
        with mock.patch.object(AR.SESSION, 'post', return_value=Resp(500)):
            for _ in range(5):
                AR._flush_retry_queue()
        self.assertEqual(self.box.count(), 0)                             # dropped: the hub took the others just before

    def test_hub_down_with_server_errors_drops_nothing(self):
        with mock.patch.object(AR.SESSION, 'post', side_effect=ConnectionError('refused')):
            for _ in range(3):
                self.submit()
        AR._LAST_ACCEPT[0] = 0.0                                          # the hub has not taken anything lately
        with mock.patch.object(AR.SESSION, 'post', return_value=Resp(502)):
            for _ in range(10):
                AR._flush_retry_queue()
        self.assertEqual(self.box.count(), 3)

    def test_refused_waiting_finding_is_dropped_not_retried_forever(self):
        with mock.patch.object(AR.SESSION, 'post', side_effect=ConnectionError('refused')):
            self.submit()
        with mock.patch.object(AR.SESSION, 'post', return_value=Resp(422)):
            AR._flush_retry_queue()
        self.assertEqual(self.box.count(), 0)

    def test_status_file(self):
        with mock.patch.object(AR.SESSION, 'post', side_effect=ConnectionError('no route to host')):
            self.submit()
            AR._runner_tick(2, 3)
        with open(os.environ['SSAI_NODE_STATUS'], encoding='utf-8') as f:
            st = json.load(f)
        self.assertEqual((st['agents_alive'], st['agents_total'], st['waiting']), (2, 3, 1))
        self.assertIn('no route to host', st['hub_error'])
        self.assertNotIn('api_key', json.dumps(st).lower())
        self.assertEqual(stat.S_IMODE(os.stat(os.environ['SSAI_NODE_STATUS']).st_mode), 0o644)

    def test_refused_credential_is_recorded_then_cleared(self):
        NS.hub_answered(401)
        self.assertIsNotNone(NS.contact()['credential_refused_at'])
        NS.hub_answered(200)
        self.assertIsNone(NS.contact()['credential_refused_at'])


class ScannerPorts(unittest.TestCase):
    """What nmap checks is exactly what the scanner can report (it checked 14 ports and reported 10)."""

    def test_checked_equals_reported(self):
        A = AR.NetworkScanAgent
        self.assertEqual({int(p) for p in A.port_list().split(',')}, A.SUSPICIOUS_PORTS)

    def test_nmap_is_given_that_list(self):
        a = AR.NetworkScanAgent()
        sent = []
        out = ('Nmap scan report for 192.168.1.20\n'
               '22/tcp   open  ssh     OpenSSH\n'
               '3389/tcp open  ms-wbt-server\n')
        with mock.patch.object(AR.subprocess, 'run', return_value=mock.Mock(stdout=out, returncode=0)) as run, \
                mock.patch.object(a, '_submit', lambda **k: sent.append(k)):
            a.scan()
        args = run.call_args.args[0]
        self.assertEqual(args[args.index('-p') + 1], AR.NetworkScanAgent.port_list())
        self.assertEqual([s['url'] for s in sent], ['192.168.1.20:3389'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
