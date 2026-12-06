#!/usr/bin/env python3
"""The port allowlist routes (2026-11-28): entries are added and removed by an admin, every change is audited with who made
it, the file is written all at once, and a damaged file is read as empty instead of failing every route.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_allowlist.py"""
import json
import os
import sys
import tempfile
import unittest

_TMP = tempfile.mkdtemp()
os.environ['DATA_DIR'] = _TMP
os.environ['DATABASE_URL'] = f'sqlite:///{_TMP}/allowlist-test.db'
os.environ['SSAI_API_KEY'] = ADMIN = 'allowlist-test-admin-key'

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(BACKEND, 'agents'), BACKEND]


class Allowlist(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import app as appmod
        from routes import allowlist
        if _TMP not in appmod.app.config['SQLALCHEMY_DATABASE_URI']:
            raise RuntimeError('refusing to run against a non-test database')
        cls.appmod, cls.allowlist = appmod, allowlist
        appmod.app.config['TESTING'] = True

    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(dir=_TMP), 'allowlist.json')
        self.allowlist._ALLOWLIST_PATH = self.path
        self.appmod._AUDIT_PATH = os.path.join(os.path.dirname(self.path), 'audit.jsonl')
        self.c = self.appmod.app.test_client()
        self.h = {'X-API-Key': ADMIN}

    def audit(self):
        with open(self.appmod._AUDIT_PATH, encoding='utf-8') as f:
            return [json.loads(x) for x in f if x.strip()]

    def test_add_list_remove_and_every_change_is_audited_with_who(self):
        self.assertEqual(self.c.post('/api/allowlist', json={'type': 'suspicious-port', 'port': 8008}).status_code, 401)
        r = self.c.post('/api/allowlist', json={'type': 'suspicious-port', 'port': 8008, 'note': 'the TV'}, headers=self.h)
        self.assertEqual(r.status_code, 201)
        entry = r.get_json()['id']
        self.assertTrue(self.c.post('/api/allowlist', json={'type': 'suspicious-port', 'port': 8008}, headers=self.h)
                        .get_json()['already_exists'])
        self.assertEqual([e['port'] for e in self.c.get('/api/allowlist', headers=self.h).get_json()], [8008])
        self.assertEqual(self.c.delete(f'/api/allowlist/{entry}', headers=self.h).status_code, 200)
        self.assertEqual(self.c.delete(f'/api/allowlist/{entry}', headers=self.h).status_code, 404)
        lines = [(x['action'], x['port'], x['by'].split(' @ ')[0]) for x in self.audit()]
        self.assertEqual(lines, [('allowlist-add', 8008, 'key'), ('allowlist-remove', 8008, 'key')])
        if os.name == 'posix':
            self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)

    def test_bad_ports_are_refused(self):
        for port in (None, 'x', -1, 65536, 10 ** 30, [1]):
            r = self.c.post('/api/allowlist', json={'type': 'suspicious-port', 'port': port}, headers=self.h)
            self.assertEqual(r.status_code, 400, port)

    def test_a_damaged_file_reads_as_empty_and_is_replaced_on_the_next_change(self):
        for damaged in ('{"not": "a list"}', '[1, "x", {"no_id": true}]', '[{"id": "ab", "type": "t", "port": 1'):
            with open(self.path, 'w') as f:
                f.write(damaged)
            self.assertEqual(self.c.get('/api/allowlist', headers=self.h).get_json(), [], damaged)
            self.assertEqual(self.c.delete('/api/allowlist/ab', headers=self.h).status_code, 404, damaged)
        self.assertEqual(self.c.post('/api/allowlist', json={'type': 't', 'port': 1}, headers=self.h).status_code, 201)
        with open(self.path, encoding='utf-8') as f:
            self.assertEqual([e['port'] for e in json.load(f)], [1])


if __name__ == '__main__':
    unittest.main(verbosity=2)
