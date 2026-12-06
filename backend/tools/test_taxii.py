#!/usr/bin/env python3
"""TAXII 2.1 read-only server (2026-11-27): threat-intel platforms pull the STIX indicators themselves.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_taxii.py"""
import base64
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone

_TMP = tempfile.mkdtemp()
os.environ['DATA_DIR'] = _TMP
os.environ['DATABASE_URL'] = f'sqlite:///{_TMP}/taxii-test.db'
os.environ['SSAI_API_KEY'] = 'taxii-test-admin-key'
os.environ['SSAI_PROVIDER_CHECK'] = '0'
os.environ['SSAI_STATE_DB'] = os.path.join(_TMP, 'state.db')
os.environ.pop('SSAI_EXPORT_KEY', None)
os.makedirs(os.path.join(_TMP, 'threat-intel-repo', 'logs'), exist_ok=True)
HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(BACKEND, 'agents'), BACKEND]
import app as appmod  # noqa: E402
from models import db, Threat  # noqa: E402
from routes import taxii as TX  # noqa: E402

if _TMP not in appmod.app.config['SQLALCHEMY_DATABASE_URI']:
    raise RuntimeError('refusing to run against a non-test database')
appmod.app.config['TESTING'] = True
ADMIN = {'X-API-Key': 'taxii-test-admin-key'}
KEY = 'taxii-export-key-0123456789'
ROOT = '/taxii2/ssai/'
OBJ = f'{ROOT}collections/{TX.COLLECTION_ID}/objects/'


def basic(user, password):
    return {'Authorization': 'Basic ' + base64.b64encode(f'{user}:{password}'.encode()).decode()}


class Taxii(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with appmod.app.app_context():
            db.create_all()
            rows = [('50.16.16.211', 'intel-match', 1), ('192.168.xxx.xxx:8080', 'suspicious-port', 2),
                    ('evil-cdn.example.com', 'intel-match', 3), ('/etc/shadow', 'file-modification', 4),
                    ('https://phish.example.net/login', 'phishing-email', 5), ('8.8.8.8', 'intel-match', 6),
                    ('45.33.32.156:4444', 'c2-beacon', 7)]
            for url, typ, day in rows:
                db.session.add(Threat(url=url, type=typ, severity='high', description='d', detected_by='t', status='active',
                                      timestamp=datetime(2026, 11, day, 12, 0, tzinfo=timezone.utc)))
            db.session.commit()
        cls.c = appmod.app.test_client()

    def setUp(self):
        os.environ['SSAI_EXPORT_KEY'] = KEY

    def tearDown(self):
        os.environ.pop('SSAI_EXPORT_KEY', None)

    def get(self, path, headers=None):
        r = self.c.get(path, headers=ADMIN if headers is None else headers)
        return r, (json.loads(r.get_data(as_text=True)) if r.get_data() else None)

    def test_discovery_root_and_collection_describe_one_read_only_collection(self):
        r, d = self.get('/taxii2/')
        self.assertEqual(r.headers['Content-Type'], 'application/taxii+json;version=2.1')
        self.assertEqual((d['default'], d['api_roots']), (ROOT, [ROOT]))
        _, d = self.get(ROOT)
        self.assertEqual(d['versions'], ['application/taxii+json;version=2.1'])
        _, d = self.get(ROOT + 'collections/')
        [col] = d['collections']
        self.assertEqual((col['id'], col['can_read'], col['can_write']), (TX.COLLECTION_ID, True, False))
        self.assertEqual(self.get(f'{ROOT}collections/{TX.COLLECTION_ID}/')[1]['id'], TX.COLLECTION_ID)
        self.assertEqual(self.get(f'{ROOT}collections/nope/')[0].status_code, 404)
        self.assertEqual(self.get(f'{ROOT}collections/nope/objects/')[0].status_code, 404)

    def test_only_shareable_indicators_are_served(self):
        r, d = self.get(OBJ)
        self.assertEqual(r.status_code, 200)
        self.assertFalse(d['more'])
        self.assertEqual(d['objects'][0]['type'], 'identity')
        patterns = [o['pattern'] for o in d['objects'][1:]]
        self.assertEqual(patterns, ["[ipv4-addr:value = '50.16.16.211']", "[domain-name:value = 'evil-cdn.example.com']",
                                    "[url:value = 'https://phish.example.net/login']",
                                    "[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = "
                                    "'45.33.32.156' AND network-traffic:dst_port = 4444]"])      # no masked, local or 8.8.8.8
        self.assertEqual(r.headers['X-TAXII-Date-Added-First'], '2026-11-01T12:00:00.000Z')
        self.assertEqual(r.headers['X-TAXII-Date-Added-Last'], '2026-11-07T12:00:00.000Z')

    def test_pages_follow_next_until_more_is_false(self):
        seen, cursor, pages = [], '', 0
        while True:
            _, d = self.get(OBJ + '?limit=1' + (f'&next={cursor}' if cursor else ''))
            pages += 1
            self.assertLessEqual(len(d['objects']), 1)              # the limit counts every object, the identity too
            seen += [o['id'] for o in d['objects'] if o['type'] == 'indicator']
            if not d['more']:
                self.assertNotIn('next', d)
                break
            cursor = d['next']
            self.assertLess(pages, 10)
        self.assertEqual(len(seen), 4)
        self.assertEqual(len(set(seen)), 4)                     # each indicator once
        self.assertEqual(self.get(OBJ + '?next=abc')[0].status_code, 400)

    def test_added_after_and_match_type_filter(self):
        _, d = self.get(OBJ + '?added_after=2026-11-04T00:00:00Z')
        self.assertEqual([o['pattern'].split(':')[0] for o in d['objects'] if o['type'] == 'indicator'],
                         ['[url', '[network-traffic'])
        _, d = self.get(OBJ + '?match[type]=indicator')
        self.assertEqual({o['type'] for o in d['objects']}, {'indicator'})
        _, d = self.get(OBJ + '?match[type]=identity')
        self.assertEqual(([o['type'] for o in d['objects']], d['more']), (['identity'], False))
        _, d = self.get(OBJ + '?limit=2')
        self.assertEqual([o['type'] for o in d['objects']], ['identity', 'indicator'])
        self.assertTrue(d['more'])
        self.assertEqual(self.get(OBJ + '?added_after=yesterday')[0].status_code, 400)

    def test_basic_auth_with_the_export_key_works_and_everything_else_is_refused(self):
        self.assertEqual(self.get(OBJ, basic('sentinel', KEY))[0].status_code, 200)       # the user name is not checked
        self.assertEqual(self.get(OBJ, {'X-Export-Key': KEY})[0].status_code, 200)
        for who in ({}, basic('sentinel', 'wrong'), {'X-Export-Key': 'wrong'}, {'X-API-Key': 'nope'}):
            for path in ('/taxii2/', ROOT, ROOT + 'collections/', OBJ):
                r, d = self.get(path, who)
                self.assertEqual(r.status_code, 401, f'{path} {who}')
                self.assertIn('Basic', r.headers.get('WWW-Authenticate', ''))
                self.assertEqual(d['http_status'], '401')
        os.environ['SSAI_EXPORT_KEY'] = 'short'                                       # a weak key is never accepted
        self.assertEqual(self.get(OBJ, basic('x', 'short'))[0].status_code, 401)
        os.environ.pop('SSAI_EXPORT_KEY')
        self.assertEqual(self.get(OBJ, basic('x', KEY))[0].status_code, 401)               # no key set: admin only
        self.assertEqual(self.get(OBJ)[0].status_code, 200)

    def test_the_collection_is_read_only(self):
        for method in ('post', 'put', 'delete'):
            self.assertEqual(getattr(self.c, method)(OBJ, headers=ADMIN).status_code, 405)


if __name__ == '__main__':
    unittest.main(verbosity=2)
