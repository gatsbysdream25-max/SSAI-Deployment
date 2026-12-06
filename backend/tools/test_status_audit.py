#!/usr/bin/env python3
"""Every way a finding's status changes is in the action audit, with who did it (2026-11-27). A dismissed or resolved
finding is never alerted on again, so a status change is as consequential as a block: resolve and dismiss were audited,
but PUT /api/threats/<id> and reopen were not, and PUT stored any text as a status (a finding with an unknown status
drops out of every view).
Run:  swarmsentinel-env/bin/python3 backend/tools/test_status_audit.py"""
import json
import os
import sys
import tempfile
import unittest

_TMP = tempfile.mkdtemp()
os.environ['DATA_DIR'] = _TMP
os.environ['DATABASE_URL'] = f'sqlite:///{_TMP}/status-audit-test.db'
os.environ['SSAI_API_KEY'] = KEY = 'testkey-status-audit'
os.environ['SSAI_PROVIDER_CHECK'] = '0'
os.environ['SSAI_STATE_DB'] = os.path.join(_TMP, 'state.db')
os.makedirs(os.path.join(_TMP, 'threat-intel-repo', 'logs'), exist_ok=True)

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(BACKEND, 'agents'), BACKEND]
import app as appmod  # noqa: E402
from models import db, Threat  # noqa: E402

if _TMP not in appmod.app.config['SQLALCHEMY_DATABASE_URI']:
    raise RuntimeError('refusing to run against a non-test database')
appmod.app.config['TESTING'] = True
H = {'X-API-Key': KEY}


class StatusAudit(unittest.TestCase):
    def setUp(self):
        self.c = appmod.app.test_client()
        with appmod.app.app_context():
            t = Threat(url='203.0.113.9:4444', type='c2-beacon', severity='high', description='d', detected_by='t',
                       status='active')
            db.session.add(t)
            db.session.commit()
            self.id = t.id
        self.audit = appmod._AUDIT_PATH

    def lines(self):
        try:
            with open(self.audit) as f:
                rows = [json.loads(x) for x in f if x.strip()]
        except FileNotFoundError:
            return []
        return [r for r in rows if r.get('threat_id') == self.id]

    def status(self):
        with appmod.app.app_context():
            return db.session.get(Threat, self.id).status

    def test_put_with_a_new_status_is_audited(self):
        r = self.c.put(f'/api/threats/{self.id}', json={'status': 'dismissed'}, headers=H)
        self.assertEqual(r.status_code, 200)
        [line] = self.lines()
        self.assertEqual((line['action'], line['previous_status'], line['status'], line['by']),
                         ('status-change', 'active', 'dismissed', 'api-key'))       # a key is a program, not a person
        self.assertEqual(line['threat_type'], 'c2-beacon')
        self.assertIn('prev', line)                                                 # in the tamper-evident chain (AU-1)

    def test_reopen_is_audited(self):
        self.c.post(f'/api/threats/{self.id}/resolve', headers=H)
        self.c.post(f'/api/threats/{self.id}/reopen', headers=H)
        self.assertEqual([(x['action'], x['previous_status']) for x in self.lines()],
                         [('resolve', 'active'), ('reopen', 'resolved')])
        self.assertEqual(self.status(), 'active')

    def test_reopening_an_open_finding_or_saving_a_verdict_writes_nothing(self):
        self.c.post(f'/api/threats/{self.id}/reopen', headers=H)
        self.c.put(f'/api/threats/{self.id}', json={'ai_verdict': {'analysis': 'x'}}, headers=H)
        self.c.put(f'/api/threats/{self.id}', json={'status': 'active'}, headers=H)
        self.assertEqual(self.lines(), [])

    def test_an_unknown_status_is_refused_and_nothing_changes(self):
        for bad in ('closed', '', None, 7, 'x' * 5000):
            r = self.c.put(f'/api/threats/{self.id}', json={'status': bad}, headers=H)
            self.assertEqual(r.status_code, 400, repr(bad)[:30])
        self.assertEqual(self.status(), 'active')
        self.assertEqual(self.lines(), [])

    def test_a_body_that_is_not_an_object_is_refused(self):
        for body in ('"dismissed"', '[1]', 'not json'):
            r = self.c.put(f'/api/threats/{self.id}', data=body, headers=dict(H, **{'Content-Type': 'application/json'}))
            self.assertEqual(r.status_code, 400, body)

    def test_without_a_key_nothing_changes(self):
        self.assertEqual(self.c.put(f'/api/threats/{self.id}', json={'status': 'dismissed'}).status_code, 401)
        self.assertEqual(self.c.post(f'/api/threats/{self.id}/reopen').status_code, 401)
        self.assertEqual(self.status(), 'active')


if __name__ == '__main__':
    unittest.main(verbosity=2)
