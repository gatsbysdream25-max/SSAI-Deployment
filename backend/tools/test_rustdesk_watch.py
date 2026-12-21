#!/usr/bin/env python3
"""RustDeskAgent / rustdesk_watch.py: RustDesk sign-ins, failed attempts and lockouts become findings (2026-12-21,
remote-node fix list item 6). The reports below are shaped like the ones RustDesk's src/server/connection.rs posts.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_rustdesk_watch.py"""
import json
import logging
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from unittest import mock

os.environ.setdefault('DATABASE_URL', 'sqlite:///' + os.path.join(tempfile.mkdtemp(), 'unused.db'))
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(os.path.dirname(HERE), 'agents'), os.path.dirname(HERE)]
import rustdesk_watch as R  # noqa: E402

N = [0]


def nonce():
    N[0] += 1
    return f'n{N[0]}'


def new(conn, ip):
    return {'action': 'new', 'ip': ip, 'id': '123456789', 'uuid': 'u', 'conn_id': conn, 'session_id': 1, 'nonce': nonce()}


def signed_in(conn, peer_id='987654321', name='laptop', typ=0, primary=3, tfa=0):
    b = {'peer': [peer_id, name], 'type': typ, 'id': '123456789', 'conn_id': conn, 'nonce': nonce()}
    if primary:
        b['primary_auth'] = primary
    if tfa:
        b['two_factor'] = tfa
    return b


def close(conn):
    return {'action': 'close', 'id': '123456789', 'conn_id': conn, 'nonce': nonce()}


def alarm(typ, **info):
    return {'id': '123456789', 'typ': typ, 'info': json.dumps(info), 'conn_id': 7, 'nonce': nonce()}


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def tracker():
    c = Clock()
    return R.Tracker(R.allowed_networks({}), clock=c), c


class Tracking(unittest.TestCase):
    def test_a_good_sign_in_is_one_info_record(self):
        t, _ = tracker()
        self.assertEqual(t.handle('conn', new(1, '100.64.0.7')), [])
        out = t.handle('conn', signed_in(1, tfa=1))
        self.assertEqual([(f['threat_type'], f['severity'], f['url']) for f in out],
                         [('rustdesk-sign-in', 'info', '100.64.0.7')])
        self.assertIn('987654321', out[0]['description'])
        self.assertIn('remote control', out[0]['description'])
        self.assertIn('permanent password', out[0]['description'])
        self.assertIn('2FA code', out[0]['description'])
        self.assertEqual(t.handle('conn', close(1)), [])                 # a signed-in session ending is not a failure

    def test_a_connection_that_ends_without_signing_in_is_a_failed_attempt(self):
        t, _ = tracker()
        t.handle('conn', new(2, '192.168.1.10'))
        out = t.handle('conn', close(2))
        self.assertEqual([(f['threat_type'], f['severity']) for f in out], [('rustdesk-failed-attempt', 'low')])

    def test_three_failed_attempts_within_ten_minutes_are_medium(self):
        t, c = tracker()
        kinds = []
        for i in range(3):
            t.handle('conn', new(10 + i, '100.64.0.9'))
            kinds += [f['threat_type'] for f in t.handle('conn', close(10 + i))]
            c.t += 60
        self.assertEqual(kinds, ['rustdesk-failed-attempt', 'rustdesk-failed-attempt', 'rustdesk-failed-attempts'])

    def test_failed_attempts_spread_out_stay_low(self):
        t, c = tracker()
        kinds = []
        for i in range(3):
            t.handle('conn', new(20 + i, '100.64.0.9'))
            kinds += [f['severity'] for f in t.handle('conn', close(20 + i))]
            c.t += R.BURST_WINDOW + 1
        self.assertEqual(kinds, ['low', 'low', 'low'])

    def test_a_connection_from_outside_the_allowed_networks_is_high(self):
        t, _ = tracker()
        out = t.handle('conn', new(3, '203.0.113.5'))
        self.assertEqual([(f['threat_type'], f['severity'], f['url']) for f in out],
                         [('rustdesk-outside-range', 'high', '203.0.113.5')])

    def test_ipv4_mapped_and_ipv6_addresses(self):
        t, _ = tracker()
        self.assertEqual(t.handle('conn', new(4, '::ffff:100.64.0.7')), [])
        self.assertEqual(t.conns['4']['ip'], '100.64.0.7')
        self.assertEqual(t.handle('conn', new(5, 'fe80::1')), [])
        self.assertEqual(t.handle('conn', new(6, '2001:db8::5'))[0]['threat_type'], 'rustdesk-outside-range')

    def test_the_allowed_networks_can_be_changed(self):
        nets = R.allowed_networks({'SSAI_RUSTDESK_ALLOWED': '100.64.0.0/10, junk'})
        self.assertTrue(R.is_allowed('100.100.1.2', nets))
        self.assertFalse(R.is_allowed('192.168.1.10', nets))
        self.assertEqual(R.allowed_networks({'SSAI_RUSTDESK_ALLOWED': 'junk'}), R.allowed_networks({}))

    def test_a_retried_report_counts_once(self):
        t, _ = tracker()
        t.handle('conn', new(30, '192.168.1.10'))
        c = close(30)
        self.assertEqual(len(t.handle('conn', c)), 1)
        self.assertEqual(t.handle('conn', dict(c)), [])

    def test_alarms(self):
        t, _ = tracker()
        cases = {1: ('rustdesk-lockout', 'high'), 2: ('rustdesk-lockout', 'high'), 0: ('rustdesk-blocked', 'medium'),
                 10: ('rustdesk-blocked', 'medium'), 9: ('rustdesk-session-scope', 'high'),
                 8: ('rustdesk-terminal-login', 'medium'), 99: ('rustdesk-alarm', 'medium')}
        for typ, want in cases.items():
            out = t.handle('alarm', alarm(typ, ip='203.0.113.9', id='555', name='x'))
            self.assertEqual((out[0]['threat_type'], out[0]['severity']), want, typ)
            self.assertEqual(out[0]['url'], '203.0.113.9')
        self.assertIn('more than 6 wrong passwords', t.handle('alarm', alarm(2, ip='203.0.113.9'))[0]['description'])

    def test_a_file_transfer_is_recorded(self):
        t, _ = tracker()
        body = {'id': '1', 'peer_id': '987', 'conn_id': 40, 'type': 1, 'path': '/home/u', 'is_file': False,
                'info': json.dumps({'ip': '100.64.0.7', 'name': 'laptop', 'num': 3, 'files': [['a', 1]]}), 'nonce': nonce()}
        out = t.handle('file', body)
        self.assertEqual((out[0]['threat_type'], out[0]['severity'], out[0]['url']), ('rustdesk-file-transfer', 'info', '100.64.0.7'))
        self.assertIn('3 file(s) received by this machine', out[0]['description'])

    def test_junk_is_ignored(self):
        t, _ = tracker()
        for kind, body in (('conn', []), ('conn', {'action': 'close', 'conn_id': 99}), ('nope', {'a': 1}),
                           ('alarm', {'typ': 1, 'info': 'not json'})):
            t.handle(kind, body)                                   # no exception
        self.assertEqual(t.handle('conn', {'action': 'close', 'conn_id': 98}), [])

    def test_odd_text_in_a_report_is_made_printable(self):
        t, _ = tracker()
        t.handle('conn', new(50, '100.64.0.7'))
        out = t.handle('conn', signed_in(50, name='bad\nname\x1b[31m'))
        self.assertNotIn('\n', out[0]['description'])
        self.assertNotIn('\x1b', out[0]['description'])

    def test_old_unclosed_connections_are_forgotten(self):
        t, c = tracker()
        t.handle('conn', new(60, '100.64.0.7'))
        c.t += R.STALE + 1
        t.expire()
        self.assertEqual(t.conns, {})


class LogLines(unittest.TestCase):
    def test_opened_lines(self):
        self.assertEqual(R.parse_log_line('[2026-12-20 16:48:14.310741 -05:00] DEBUG [src/server/connection.rs:1634] '
                                          '#3 Connection opened from 203.0.113.5:51234.'), '203.0.113.5')
        self.assertEqual(R.parse_log_line('... #4 Connection opened from [::ffff:100.64.0.7]:4000.\n'), '100.64.0.7')
        self.assertEqual(R.parse_log_line('... #5 Connection opened from [2001:db8::5]:4000.'), '2001:db8::5')
        self.assertIsNone(R.parse_log_line('... #3 Connection closed: End'))

    def test_only_outside_addresses_are_findings(self):
        lines = ['#1 Connection opened from 100.64.0.7:1.', '#2 Connection opened from 203.0.113.5:2.', 'other']
        out = R.log_findings(lines, R.allowed_networks({}))
        self.assertEqual([(f['threat_type'], f['url']) for f in out], [('rustdesk-outside-range', '203.0.113.5')])


def post(base, path, body, raw=None):
    data = raw if raw is not None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, method='POST', headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


class ReceiverHTTP(unittest.TestCase):
    def setUp(self):
        self.rx = R.Receiver(R.Tracker(R.allowed_networks({})), port_=0).start()
        self.addCleanup(self.rx.close)
        host, port = self.rx.address[:2]
        self.base = f'http://{host}:{port}'

    def test_it_listens_on_loopback_only(self):
        self.assertEqual(self.rx.address[0], '127.0.0.1')

    def test_audit_reports_are_answered_with_an_empty_body_and_queued(self):
        self.assertEqual(post(self.base, '/api/audit/conn', new(1, '192.168.1.10')), (200, b''))
        self.assertEqual(post(self.base, '/api/audit/conn', close(1)), (200, b''))
        self.assertEqual(post(self.base, '/api/audit/alarm', alarm(2, ip='203.0.113.9')), (200, b''))
        kinds = [f['threat_type'] for f in self.rx.drain()]
        self.assertEqual(kinds, ['rustdesk-failed-attempt', 'rustdesk-lockout'])
        self.assertEqual(self.rx.drain(), [])

    def test_heartbeat_asks_rustdesk_for_nothing(self):
        status, body = post(self.base, '/api/heartbeat', {'id': '1', 'conns': [3]})
        self.assertEqual((status, json.loads(body)), (200, {}))
        self.assertEqual(post(self.base, '/api/sysinfo', {'os': 'x'}), (200, b''))
        self.assertEqual(post(self.base, '/api/sysinfo_ver', {}), (200, b''))

    def test_anything_else_is_refused(self):
        self.assertEqual(post(self.base, '/api/login', {})[0], 404)
        self.assertEqual(post(self.base, '/api/audit/conn', None, raw=b'{not json')[0], 400)
        self.assertEqual(post(self.base, '/api/audit/conn', None, raw=b'x' * (R.MAX_BODY + 1))[0], 413)
        with self.assertRaises(urllib.error.HTTPError):
            urllib.request.urlopen(self.base + '/api/audit/conn', timeout=5)


class Settings(unittest.TestCase):
    def test_port(self):
        self.assertEqual(R.port({}), 5098)
        self.assertEqual(R.port({'SSAI_RUSTDESK_PORT': '6000'}), 6000)
        self.assertEqual(R.port({'SSAI_RUSTDESK_PORT': 'x'}), 5098)
        self.assertEqual(R.port({'SSAI_RUSTDESK_PORT': '70000'}), 5098)


class Agent(unittest.TestCase):
    """The agent in agent_runner.py: queued findings and log lines reach the hub through _submit."""

    def setUp(self):
        import agent_runner as AR
        self.AR = AR
        self.dir = tempfile.mkdtemp()
        self.log = os.path.join(self.dir, 'RustDesk_rCURRENT.log')
        with open(self.log, 'w') as f:
            f.write('#1 Connection opened from 100.64.0.7:1.\n')
        env = mock.patch.dict(os.environ, {'SSAI_RUSTDESK_LOG': self.log, 'SSAI_RUSTDESK_PORT': '0'})
        env.start()
        self.addCleanup(env.stop)
        store = mock.patch.object(AR.state_store, 'store')
        self.store = store.start()
        self.store.return_value.get.return_value = None
        self.addCleanup(store.stop)

    def build(self):
        a = self.AR.RustDeskAgent.__new__(self.AR.RustDeskAgent)
        a.log = logging.getLogger('test-rustdesk')
        a.submitted = []
        a._submit = lambda **kw: a.submitted.append(kw)
        a._stop_evt = mock.Mock()
        a.setup()
        self.addCleanup(lambda: a.receiver and a.receiver.close())
        return a

    def test_reports_and_new_log_lines_become_findings(self):
        a = self.build()
        host, port = a.receiver.address[:2]
        base = f'http://{host}:{port}'
        post(base, '/api/audit/conn', new(1, '192.168.1.10'))
        post(base, '/api/audit/conn', close(1))
        with open(self.log, 'a') as f:
            f.write('#2 Connection opened from 203.0.113.5:2.\n')
        a.scan()
        got = [(s['threat_type'], s['severity'], s['detected_by']) for s in a.submitted]
        self.assertEqual(got, [('rustdesk-failed-attempt', 'low', 'RustDeskAgent'),
                               ('rustdesk-outside-range', 'high', 'RustDeskAgent')])    # the old line was not re-read
        a.submitted.clear()
        a.scan()
        self.assertEqual(a.submitted, [])

    def test_a_busy_port_leaves_the_log_reader_running(self):
        with mock.patch.object(self.AR.rustdesk_watch, 'Receiver', side_effect=OSError('in use')):
            a = self.build()
        self.assertIsNone(a.receiver)
        with open(self.log, 'a') as f:
            f.write('#2 Connection opened from 203.0.113.5:2.\n')
        a.scan()
        self.assertEqual([s['threat_type'] for s in a.submitted], ['rustdesk-outside-range'])

    def test_it_is_in_the_roster_and_starts_only_where_rustdesk_is(self):
        import agent_catalog as C
        self.assertIn(self.AR.RustDeskAgent, self.AR.AGENTS)
        self.assertNotIn('RustDeskAgent', C.HUB_ONLY)
        with mock.patch.object(C.shutil, 'which', return_value=None), \
                mock.patch.dict(os.environ, {'SSAI_RUSTDESK_LOG': '/nonexistent/dir/x.log'}):
            self.assertEqual(C.unmet_requirement('RustDeskAgent'), 'RustDesk is not installed here')
        with mock.patch.object(C.shutil, 'which', return_value='/usr/bin/rustdesk'):
            self.assertEqual(C.unmet_requirement('RustDeskAgent'), '')


if __name__ == '__main__':
    unittest.main(verbosity=1)
