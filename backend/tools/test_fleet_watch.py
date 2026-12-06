#!/usr/bin/env python3
"""FleetWatchAgent: an enrolled machine that stops reporting raises a finding (2026-11-27, plan gap "silent-node alerts").
Run:  swarmsentinel-env/bin/python3 backend/tools/test_fleet_watch.py"""
import logging
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

os.environ.setdefault('DATABASE_URL', 'sqlite:///' + os.path.join(tempfile.mkdtemp(), 'unused.db'))
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(os.path.dirname(HERE), 'agents'), os.path.dirname(HERE)]
import agent_catalog as C  # noqa: E402
import agent_runner as AR  # noqa: E402

NOW = datetime(2026, 11, 27, 20, 0, tzinfo=timezone.utc)


def node(nid, platform='Linux', minutes_ago=90, credential='active', status='active'):
    """One entry shaped like GET /api/nodes (models.Node.to_dict)."""
    seen = None if minutes_ago is None else (NOW - timedelta(minutes=minutes_ago)).isoformat()
    return {'node_id': nid, 'platform': platform, 'last_seen': seen, 'credential': credential, 'status': status}


class Resp:
    def __init__(self, status, body):
        self.status_code, self._b = status, body

    def json(self):
        return self._b


def build():
    a = AR.FleetWatchAgent.__new__(AR.FleetWatchAgent)
    a.log = logging.getLogger('test-fleet-watch')
    a.submitted = []
    a._submit = lambda **kw: a.submitted.append(kw)
    return a


class Env(unittest.TestCase):
    def setUp(self):
        p = mock.patch.dict(os.environ, {}, clear=False)
        p.start()
        self.addCleanup(p.stop)
        for k in ('SSAI_SILENT_NODE_MINUTES', 'SSAI_SILENT_NODE_PLATFORMS'):
            os.environ.pop(k, None)


class WhoIsWatched(Env):
    def ids(self, nodes):
        return [n['node_id'] for n, _, _ in build().silent_nodes(nodes, now=NOW)]

    def test_a_quiet_linux_machine_is_reported(self):
        self.assertEqual(self.ids([node('srv1')]), ['srv1'])

    def test_a_machine_heard_from_recently_is_not(self):
        self.assertEqual(self.ids([node('srv1', minutes_ago=20)]), [])

    def test_the_hub_itself_and_revoked_or_never_seen_machines_are_not_watched(self):
        self.assertEqual(self.ids([node('pro2', credential='none'),                       # the hub's own row has no token
                                   node('old', credential='revoked', status='revoked'),
                                   node('new', minutes_ago=None)]), [])

    def test_pcs_and_browsers_are_left_alone_by_default(self):
        self.assertEqual(self.ids([node('laptop', 'windows-11'), node('chrome-extension', 'browser-chrome')]), [])

    def test_the_platform_list_can_add_windows_or_watch_everything(self):
        nodes = [node('laptop', 'windows-11'), node('chrome-extension', 'browser-chrome'), node('srv1')]
        os.environ['SSAI_SILENT_NODE_PLATFORMS'] = 'linux, windows'
        self.assertEqual(self.ids(nodes), ['laptop', 'srv1'])
        os.environ['SSAI_SILENT_NODE_PLATFORMS'] = 'all'
        self.assertEqual(self.ids(nodes), ['laptop', 'chrome-extension', 'srv1'])

    def test_the_quiet_time_can_be_changed_but_not_below_5_minutes(self):
        os.environ['SSAI_SILENT_NODE_MINUTES'] = '120'
        self.assertEqual(self.ids([node('srv1', minutes_ago=90)]), [])
        os.environ['SSAI_SILENT_NODE_MINUTES'] = '1'                              # a missed heartbeat, not silence
        self.assertEqual(self.ids([node('srv1', minutes_ago=30)]), [])
        os.environ['SSAI_SILENT_NODE_MINUTES'] = 'soon'
        self.assertEqual(self.ids([node('srv1', minutes_ago=90)]), ['srv1'])

    def test_odd_entries_are_skipped_not_fatal(self):
        bad = dict(node('srv1'), last_seen='yesterday')
        self.assertEqual(self.ids(['x', None, bad, node('srv2')]), ['srv2'])

    def test_a_time_without_a_zone_is_read_as_utc(self):
        n = dict(node('srv1'), last_seen=(NOW - timedelta(minutes=90)).replace(tzinfo=None).isoformat())
        self.assertEqual(self.ids([n]), ['srv1'])


class Findings(Env):
    def scan(self, reply):
        a = build()
        real_now = datetime.now(timezone.utc)
        nodes = [dict(node('srv1'), last_seen=(real_now - timedelta(hours=3)).isoformat())]
        with mock.patch.object(AR, '_api_get', return_value=reply if reply is not None else Resp(200, nodes)):
            a.scan()
        return a.submitted

    def test_one_finding_per_quiet_spell(self):
        out = self.scan(None)
        self.assertEqual(len(out), 1)
        f = out[0]
        self.assertEqual((f['threat_type'], f['severity'], f['detected_by']), ('node-silent', 'medium', 'FleetWatchAgent'))
        self.assertTrue(f['url'].startswith('node://srv1?quiet-since='))           # a new spell = a new URL = a new finding
        self.assertIn("Machine 'srv1' (Linux) has not reported for 3.0 hours", f['description'])

    def test_the_same_spell_gives_the_same_url_each_scan(self):
        a = build()
        nodes = [node('srv1', minutes_ago=24 * 60)]
        for _ in range(2):
            with mock.patch.object(AR, '_api_get', return_value=Resp(200, nodes)):
                a.scan()
        self.assertEqual(a.submitted[0]['url'], a.submitted[1]['url'])

    def test_a_hub_error_reports_nothing(self):
        self.assertEqual(self.scan(Resp(401, {'error': 'Unauthorized'})), [])
        self.assertEqual(self.scan(Resp(200, {'not': 'a list'})), [])


class Catalog(unittest.TestCase):
    def test_it_runs_on_the_hub_only_and_is_on_by_default(self):
        self.assertIn('FleetWatchAgent', C.HUB_ONLY)
        self.assertTrue(C.CATALOG['FleetWatchAgent']['default_on'])
        self.assertIn(AR.FleetWatchAgent, AR.AGENTS)
        self.assertEqual(set(C.CATALOG) - {a.name_id for a in AR.AGENTS}, set())


if __name__ == '__main__':
    unittest.main(verbosity=2)
