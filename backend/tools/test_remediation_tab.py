#!/usr/bin/env python3
"""The Remediation tab (2026-12-06): fixed findings are watched for a week, a fix that does not hold goes back to a person,
and one admin-only call lists everything done or asked for about threats.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_remediation_tab.py"""
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

_TMP = tempfile.mkdtemp()
os.environ['DATA_DIR'] = _TMP
os.environ['DATABASE_URL'] = f'sqlite:///{_TMP}/remediation-tab-test.db'
os.environ['SSAI_API_KEY'] = KEY = 'testkey-remediation-tab'
for name in ('SSAI_WATCH_DAYS', 'SSAI_WATCH_RETURNS', 'SSAI_REALERT_MINUTES', 'SSAI_FINGERPRINT_EXEMPT'):
    os.environ.pop(name, None)

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(BACKEND, 'agents'), BACKEND]
import watch  # noqa: E402

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)


class Fake:
    def __init__(self, status='resolved', severity='low', fixed=NOW):
        self.status, self.severity, self.fixed_at = status, severity, fixed
        self.returns_after_fix = 0
        self.timestamp = self.last_reported = None
        self.times_reported = 1
        self.ai_analyzed = True
        self.description = 'open port 3389'


class Rule(unittest.TestCase):
    def test_a_fix_is_watched_for_a_week(self):
        t = Fake()
        self.assertTrue(watch.watching(t, NOW + timedelta(days=6, hours=23)))
        self.assertFalse(watch.watching(t, NOW + timedelta(days=7)))
        with mock.patch.dict(os.environ, {'SSAI_WATCH_DAYS': '14'}):
            self.assertTrue(watch.watching(t, NOW + timedelta(days=10)))

    def test_a_resolved_finding_that_keeps_coming_back_goes_back_to_a_person(self):
        t = Fake()
        self.assertEqual(watch.came_back(t, NOW + timedelta(hours=1)), {'action': 'counted', 'returns': 1})
        self.assertEqual(watch.came_back(t, NOW + timedelta(hours=2)), {'action': 'counted', 'returns': 2})
        later = NOW + timedelta(hours=3)
        self.assertEqual(watch.came_back(t, later), {'action': 'reopened', 'returns': 3})
        self.assertEqual((t.status, t.severity, t.timestamp, t.ai_analyzed), ('active', 'high', later, False))
        self.assertIn('Came back 3 times', t.description)
        self.assertEqual(t.times_reported, 2)

    def test_reopening_never_lowers_a_severity(self):
        t = Fake(severity='critical')
        for h in range(3):
            watch.came_back(t, NOW + timedelta(hours=h + 1))
        self.assertEqual(t.severity, 'critical')

    def test_a_blocked_finding_is_counted_but_never_reopened(self):
        t = Fake(status='blocked')
        for h in range(10):
            out = watch.came_back(t, NOW + timedelta(hours=h + 1))
        self.assertEqual(out, {'action': 'counted', 'returns': 10})
        self.assertEqual(t.status, 'blocked')                         # the block is still doing its job

    def test_dismissed_and_old_fixes_are_not_watched(self):
        self.assertEqual(watch.came_back(Fake(status='dismissed'), NOW), {'action': 'none'})
        self.assertEqual(watch.came_back(Fake(), NOW + timedelta(days=8)), {'action': 'none'})
        self.assertEqual(watch.came_back(Fake(fixed=None), NOW), {'action': 'none'})

    def test_the_limit_is_configurable(self):
        t = Fake()
        with mock.patch.dict(os.environ, {'SSAI_WATCH_RETURNS': '1'}):
            self.assertEqual(watch.came_back(t, NOW + timedelta(hours=1))['action'], 'reopened')


class Api(unittest.TestCase):
    """Through the real endpoints, against a throwaway database."""

    @classmethod
    def setUpClass(cls):
        import app as appmod
        if _TMP not in appmod.app.config['SQLALCHEMY_DATABASE_URI']:
            raise RuntimeError('refusing to run against a non-test database')
        cls.app, cls.db = appmod.app, appmod.db
        cls.app.config['TESTING'] = True
        cls.c = cls.app.test_client()

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import AutoAction, NodeAction, PendingRemediation, Threat
        for model in (PendingRemediation, AutoAction, NodeAction, Threat):
            model.query.delete()
        self.db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def post(self, **kw):
        body = {'type': 'open-port', 'url': '192.168.xxx.xxx:3389', 'severity': 'medium', 'description': 'RDP open',
                'detected_by': 'test'}
        body.update(kw)
        return self.c.post('/api/threats/', json=body, headers={'X-API-Key': KEY})

    def history(self, **params):
        r = self.c.get('/api/remediation/history', query_string=params, headers={'X-API-Key': KEY})
        self.assertEqual(r.status_code, 200)
        return r.get_json()

    def test_every_path_that_fixes_a_finding_starts_the_watch(self):
        from models import Threat
        tid = self.post().get_json()['threat']['id']
        self.c.post(f'/api/threats/{tid}/resolve', headers={'X-API-Key': KEY})
        t = Threat.query.get(tid)
        self.assertIsNotNone(t.fixed_at)
        self.assertTrue(t.to_dict()['watching'])
        t2 = self.post(url='203.0.113.9', type='brute-force').get_json()['threat']['id']
        self.c.put(f'/api/threats/{t2}', json={'status': 'blocked'}, headers={'X-API-Key': KEY})
        self.assertIsNotNone(Threat.query.get(t2).fixed_at)
        t3 = self.post(url='x.example', type='phishing').get_json()['threat']['id']
        self.c.post(f'/api/threats/{t3}/dismiss', headers={'X-API-Key': KEY})
        self.assertIsNone(Threat.query.get(t3).fixed_at)            # "not a threat" is not a fix

    def test_saying_resolved_again_does_not_restart_the_watch(self):
        from models import Threat
        tid = self.post().get_json()['threat']['id']
        self.c.post(f'/api/threats/{tid}/resolve', headers={'X-API-Key': KEY})
        self.post()                                                   # came back once
        first = Threat.query.get(tid).fixed_at
        self.db.session.expire_all()
        self.c.post(f'/api/threats/{tid}/resolve', headers={'X-API-Key': KEY})     # already resolved: not a new fix
        t = Threat.query.get(tid)
        self.assertEqual((t.fixed_at, t.returns_after_fix), (first, 1))

    def test_a_fix_that_does_not_hold_is_reopened_on_the_third_return(self):
        tid = self.post().get_json()['threat']['id']
        self.c.post(f'/api/threats/{tid}/resolve', headers={'X-API-Key': KEY})
        replies = [self.post().get_json() for _ in range(3)]
        self.assertTrue(replies[0].get('suppressed'))
        self.assertTrue(replies[1].get('suppressed'))
        self.assertEqual((replies[2]['reason'], replies[2]['reopened_from']), ('came-back', 'resolved'))
        row = replies[2]['threat']
        self.assertEqual((row['status'], row['severity'], row['ai_analyzed']), ('active', 'high', False))
        import json
        import app as appmod
        with open(appmod._AUDIT_PATH) as f:
            lines = [json.loads(line) for line in f if line.strip()]
        self.assertIn(('reopen', 'watch', 3), [(e['action'], e['by'], e.get('returns_after_fix')) for e in lines])

    def test_history_lists_each_kind_of_fix(self):
        from models import AutoAction, NodeAction, PendingRemediation
        tid = self.post().get_json()['threat']['id']
        self.c.post(f'/api/threats/{tid}/resolve', headers={'X-API-Key': KEY})
        self.post()                                                   # seen once more since the fix
        now = datetime.now(timezone.utc)
        self.db.session.add_all([
            PendingRemediation(threat_id=tid, kind='ip', target='198.51.100.7', reason='3 of 3 models agree', status='pending'),
            PendingRemediation(threat_id=tid, kind='ip', target='198.51.100.8', status='approved', decided_by='admin @ 203.0.113.5',
                               decided_at=now, expires_at=now + timedelta(hours=24)),
            AutoAction(threat_id=tid, action='block-attacker-ip', kind='ip', target='198.51.100.9', dry_run=False, status='done'),
            AutoAction(threat_id=tid, action='block-bad-domain', kind='domain', target='bad.example', dry_run=True,
                       status='would-have'),
            NodeAction(node_id='pc-01', action='block-ip', args='{"ip": "198.51.100.10"}', ttl_hours=24, status='done',
                       created_by='admin'),
            NodeAction(node_id='pc-02', action='defender-scan', args='{}', status='queued', created_by='admin'),
        ])
        self.db.session.commit()
        h = self.history()
        self.assertEqual([r['target'] for r in h['needs_you']], ['198.51.100.7'])
        self.assertTrue(h['needs_you'][0]['can_approve'])
        self.assertEqual([r['machine'] for r in h['in_progress']], ['pc-02'])
        auto = {r['target']: r for r in h['automatic']}
        self.assertTrue(auto['198.51.100.9']['can_undo'])
        self.assertFalse(auto['bad.example']['can_undo'])           # practice mode changed nothing
        self.assertIn('Practice mode', auto['bad.example']['status_text'])
        decided = {r['target']: r for r in h['decisions']}
        self.assertEqual(decided['198.51.100.8']['status_text'], 'Blocked')
        self.assertTrue(decided['198.51.100.10']['can_undo'])
        self.assertEqual(len(h['watching']), 1)
        w = h['watching'][0]
        self.assertEqual((w['returns'], w['reopened']), (1, False))
        self.assertIn('seen again 1 time', w['status_text'])
        self.assertEqual(h['counts']['came_back'], 1)

    def test_reopened_findings_lead_the_watch_list(self):
        quiet = self.post(url='a:1').get_json()['threat']['id']
        noisy = self.post(url='b:2').get_json()['threat']['id']
        for tid in (quiet, noisy):
            self.c.post(f'/api/threats/{tid}/resolve', headers={'X-API-Key': KEY})
        for _ in range(3):
            self.post(url='b:2')
        h = self.history()
        self.assertEqual([w['id'] for w in h['watching']], [noisy, quiet])
        self.assertTrue(h['watching'][0]['reopened'])
        self.assertEqual(h['counts']['reopened'], 1)

    def test_the_tab_never_shows_real_lan_addresses(self):
        tid = self.post(real_url='192.168.50.44:3389').get_json()['threat']['id']
        self.c.post(f'/api/threats/{tid}/resolve', headers={'X-API-Key': KEY})
        self.assertNotIn('192.168.50.44', str(self.history()))

    def test_history_is_admin_only(self):
        self.assertEqual(self.c.get('/api/remediation/history').status_code, 401)

    def test_days_is_clamped(self):
        self.assertEqual(self.history(days=0)['days'], 1)
        self.assertEqual(self.history(days=99999)['days'], 365)
        self.assertEqual(self.history(days='x')['days'], 30)


if __name__ == '__main__':
    unittest.main(verbosity=2)
