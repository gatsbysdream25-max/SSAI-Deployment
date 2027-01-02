#!/usr/bin/env python3
"""What the Exceptions section of Settings relies on: dismissed findings can be listed and reopened, by an admin only.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_exceptions.py"""
import os
import sys
import tempfile
import unittest

os.environ['DATABASE_URL'] = 'sqlite:///' + os.path.join(tempfile.mkdtemp(), 'test.db')
os.environ['SSAI_API_KEY'] = 'k' * 40
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as hub                                                       # noqa: E402
from models import Threat, db                                           # noqa: E402

KEY = {'X-API-Key': 'k' * 40}


class Dismissed(unittest.TestCase):
    def setUp(self):
        with hub.app.app_context():
            Threat.query.delete()
            for status in ('active', 'dismissed', 'resolved', 'dismissed'):
                db.session.add(Threat(url='tcp://203.0.113.1:1', type='suspicious-port', severity='low', status=status, description=status))
            db.session.commit()
        self.c = hub.app.test_client()

    def listed(self, query):
        return self.c.get('/api/threats/' + query, headers=KEY)

    def test_the_list_can_be_limited_to_one_status(self):
        self.assertEqual({t['status'] for t in self.listed('?status=dismissed').get_json()}, {'dismissed'})
        self.assertEqual(len(self.listed('?status=dismissed').get_json()), 2)
        self.assertEqual(len(self.listed('').get_json()), 4)

    def test_an_unknown_status_is_an_error_not_an_empty_list(self):
        self.assertEqual(self.listed('?status=gone').status_code, 400)

    def test_reopening_takes_it_off_the_list(self):
        one = self.listed('?status=dismissed').get_json()[0]['id']
        self.assertEqual(self.c.post(f'/api/threats/{one}/reopen').status_code, 401)
        self.assertEqual(self.c.post(f'/api/threats/{one}/reopen', headers=KEY).status_code, 200)
        self.assertNotIn(one, [t['id'] for t in self.listed('?status=dismissed').get_json()])

    def test_it_needs_a_reader(self):
        self.assertEqual(self.c.get('/api/threats/?status=dismissed').status_code, 401)


if __name__ == '__main__':
    unittest.main(verbosity=2)
