#!/usr/bin/env python3
"""An agent that cannot do its job says so (2026-12-22): on its dashboard card, in ssai-status, and in the log.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_agent_problems.py"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
os.environ.setdefault('DATA_DIR', tempfile.mkdtemp(prefix='ssai-test-'))
sys.path[:0] = [os.path.join(os.path.dirname(HERE), 'agents'), os.path.dirname(HERE)]
import agent_runner as R  # noqa: E402
import node_status  # noqa: E402


class Fake(R.BaseAgent):
    name_id = 'FakeAgent'
    todo = ()

    def scan(self):
        step = self.todo.pop(0) if self.todo else None
        if callable(step):
            step(self)
        elif step is not None:
            raise step


def fake(*todo):
    a = Fake()
    a.todo = list(todo)
    return a


class Problems(unittest.TestCase):
    def setUp(self):
        self.beats = []
        p = mock.patch.object(R, 'heartbeat', lambda name, **k: self.beats.append(k))
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(R, 'register', lambda *a, **k: None)
        p.start()
        self.addCleanup(p.stop)

    def test_three_bad_scans_in_a_row_is_failing_and_one_good_one_clears_it(self):
        a = fake(ValueError('x'), ValueError('x'), ValueError('x'))
        with self.assertLogs('FakeAgent', 'ERROR') as log:
            a._scan_once()
            self.assertFalse(a.failing)
            self.assertIn('ValueError: x', self.beats[-1]['last_error'])      # the reason shows from the first one
            self.assertEqual(self.beats[-1]['status'], 'active')
            a._scan_once()
            a._scan_once()
        self.assertTrue(a.failing)
        self.assertEqual(self.beats[-1]['status'], 'failing')
        self.assertEqual(len(log.records), 1)                                 # not one line per scan
        self.assertIsNotNone(log.records[0].exc_info)                         # a bug comes with its traceback
        a._scan_once()
        self.assertEqual((self.beats[-1]['status'], self.beats[-1]['last_error']), ('active', ''))

    def test_a_step_that_catches_its_own_error_still_counts(self):
        a = fake(*[lambda s: s._problem('disk check', OSError('no df'))] * 3)
        with self.assertLogs('FakeAgent', 'ERROR') as log:
            for _ in range(3):
                a._scan_once()
        self.assertTrue(a.failing)
        self.assertFalse(log.records[0].exc_info)                             # an outside error needs no traceback

    def test_repeats_that_differ_only_in_an_object_address_are_one_error(self):
        a = fake()
        with self.assertLogs('FakeAgent', 'ERROR') as log:
            for n in ('0x7f01', '0x7f02'):
                a._problem('Pi-hole', OSError(f'<urllib3.connection.HTTPConnection object at {n}>: refused'))
        self.assertEqual(len(log.records), 1)

    def test_the_reason_hides_lan_addresses_and_keys(self):
        a = fake()
        with self.assertLogs('FakeAgent', 'ERROR'):
            a._problem('call', OSError('192.168.7.42 refused Authorization: Bearer sk-abcdefghijklmnopqrstuvwxyz123456'))
        self.assertNotIn('192.168.7.42', a._scan_error)
        self.assertNotIn('abcdefghijklmnopqrstuvwxyz', a._scan_error)

    def test_nothing_to_watch_is_shown_but_is_not_a_failure(self):
        a = fake(*[lambda s: s._cannot_see('auth.log does not exist')] * 4)
        with self.assertLogs('FakeAgent', 'WARNING') as log:
            for _ in range(4):
                a._scan_once()
        self.assertFalse(a.failing)
        self.assertEqual(self.beats[-1]['last_error'], 'auth.log does not exist')
        self.assertEqual(len(log.records), 1)

    def test_a_missing_auth_log_is_said_out_loud(self):
        a = R.AuthLogAgent()
        with mock.patch.object(R.os.path, 'exists', return_value=False), \
                mock.patch.object(R.system_logs, 'journal_available', return_value=False), \
                self.assertLogs('AuthLogAgent', 'WARNING'):
            a._scan_once()
        self.assertIn('NOT being watched', a._last_error)

    def test_a_failed_nmap_is_not_an_empty_network(self):
        a = R.NetworkScanAgent()
        bad = subprocess.CompletedProcess([], 1, '', 'Failed to resolve')
        with mock.patch.object(R.subprocess, 'run', return_value=bad), self.assertLogs('NetworkScanAgent', 'ERROR'):
            a._scan_once()
        self.assertIn('Failed to resolve', a._last_error)

    def test_a_failing_setup_is_retried_and_reported_instead_of_killing_the_thread(self):
        a = fake()
        tries = []
        ready = threading.Event()

        def setup():
            tries.append(1)
            if len(tries) == 1:
                raise OSError('state file locked')
        a.setup = setup
        a.SETUP_RETRY = 0
        a.scan = ready.set
        with self.assertLogs('FakeAgent', 'ERROR'):
            a.start()
            self.assertTrue(ready.wait(10))
            a.stop()
            a.join(10)
        self.assertEqual(self.beats[0]['status'], 'failing')
        self.assertIn('state file locked', self.beats[0]['last_error'])
        self.assertEqual(self.beats[-1]['status'], 'active')

    def test_a_slow_agent_reports_in_while_it_waits(self):
        a = fake()
        a.HEARTBEAT_EVERY = 0.05
        waiter = threading.Timer(1.5, a.stop)
        waiter.start()
        a._pause(3600)                                   # used to be silent for the whole interval: shown as offline
        self.assertGreater(len(self.beats), 2)

    def test_the_ai_health_heartbeat_keeps_the_failing_status(self):
        a = R.SwarmConsensusAgent()
        a.swarm = mock.Mock(get_health=lambda: {})
        a.recall = mock.Mock(stats=lambda: {'hits': 0, 'misses': 0, 'entries': 0})
        a._errors = 3
        a._report_health()
        self.assertEqual(self.beats[-1]['status'], 'failing')
        self.assertEqual(self.beats[-1]['provider_health'], {})

    def test_the_panel_says_when_the_hub_refuses_to_list_findings(self):
        a = R.SwarmConsensusAgent()
        with mock.patch.object(R, '_api_get', return_value=mock.Mock(status_code=401)):
            with self.assertRaises(RuntimeError):
                a._fetch_unjudged()


class StatusCommand(unittest.TestCase):
    def test_the_status_file_and_command_name_the_agent_and_the_reason(self):
        a, b = fake(), fake()
        a._errors, a._last_error = 3, 'disk check: OSError: no df'
        b._last_error = 'auth.log does not exist'
        found = R._failing_agents({'A': a, 'B': b, 'C': fake()})
        self.assertEqual([(p['name'], p['failing']) for p in found], [('A', True), ('B', False)])
        root = tempfile.mkdtemp()
        for d in ('deploy', 'backend/instance'):
            os.makedirs(os.path.join(root, d))
        target = os.path.join(root, 'backend/instance/node_status.json')
        self.assertTrue(node_status.write('hub', 'h', '', 3, 3, 0, 0, 'v1', target=target, agent_problems=found))
        with open(target) as f:
            self.assertEqual(len(json.load(f)['agent_problems']), 2)
        with open(os.path.join(ROOT, 'deploy', 'status.sh')) as src, open(os.path.join(root, 'deploy/status.sh'), 'w') as dst:
            dst.write(src.read())
        out = subprocess.run(['bash', os.path.join(root, 'deploy/status.sh')], capture_output=True, text=True, timeout=60)
        self.assertIn('A keeps failing: disk check: OSError: no df', out.stdout)
        self.assertIn('auth.log does not exist', out.stdout)
        self.assertEqual(out.returncode, 1)


class Hub(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ['SSAI_API_KEY'] = 'test-key-agent-problems'
        import app as appmod
        cls.appmod = appmod
        cls.c = appmod.app.test_client()

    def call(self, path, **body):
        r = self.c.post('/api/agents/' + path, json={'agentId': 'ProblemAgent', **body},
                        headers={'X-API-Key': 'test-key-agent-problems'})
        self.assertLess(r.status_code, 300, r.data)
        return r.get_json()

    def test_the_hub_stores_shows_and_clears_the_error(self):
        self.call('register')
        got = self.call('heartbeat', status='failing', last_error='disk check: no df')
        self.assertEqual((got['status'], got['last_error']), ('failing', 'disk check: no df'))
        self.assertEqual(self.call('heartbeat')['last_error'], 'disk check: no df')       # an older agent does not send it
        self.assertIsNone(self.call('heartbeat', last_error='')['last_error'])
        self.call('heartbeat', status='failing', last_error='x')
        self.assertIsNone(self.call('register')['agent']['last_error'])

    def test_a_database_from_before_gets_the_columns(self):
        from sqlalchemy import create_engine, inspect
        engine = create_engine('sqlite://', poolclass=__import__('sqlalchemy.pool', fromlist=['StaticPool']).StaticPool)
        with engine.begin() as c:
            c.exec_driver_sql('CREATE TABLE agent (id INTEGER PRIMARY KEY, name VARCHAR(100))')
        self.appmod._ensure_schema(engine)
        self.assertLessEqual({'last_error', 'provider_health', 'scans_count', 'threats_found', 'last_scan'},
                             {c['name'] for c in inspect(engine).get_columns('agent')})


if __name__ == '__main__':
    unittest.main()
