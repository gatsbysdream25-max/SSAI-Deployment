#!/usr/bin/env python3
"""The web app is served by threads (backend/gunicorn.conf.py, 2026-11-29): requests running at the same moment in
one process must not break each other. Eight threads mix reads and writes on a temporary database; every answer must
be an ordinary one (no 5xx, no exception), and every write must land.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_threaded_requests.py"""
import os
import sys
import tempfile
import threading
import unittest

_TMP = tempfile.mkdtemp()
os.environ['DATA_DIR'] = _TMP
os.environ['DATABASE_URL'] = f'sqlite:///{_TMP}/threaded-test.db'
os.environ['SSAI_API_KEY'] = ADMIN = 'threaded-admin-key'
os.environ['SSAI_VIEWER_KEY'] = VIEWER = 'threaded-viewer-key'
os.environ.pop('SSAI_TRUSTED_PROXIES', None)
os.environ['SSAI_UPDATE_CHECK'] = 'off'

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(BACKEND, 'agents'), BACKEND]

THREADS, ROUNDS = 8, 15
READS = ['/health', '/api/stats', '/api/summary', '/api/threats/?limit=20', '/api/threats/collective', '/api/agents/',
         '/api/dashboard_snapshot', '/api/collective', '/api/threats/recall?ip=203.0.113.7', '/api/status/']


class Threaded(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import app as appmod
        if _TMP not in appmod.app.config['SQLALCHEMY_DATABASE_URI']:
            raise RuntimeError('refusing to run against a non-test database')
        appmod.app.config['TESTING'] = True
        appmod._AUDIT_PATH = os.path.join(_TMP, 'audit.jsonl')
        appmod._RL_MAX = 10 ** 6                                   # this test is about threads, not the rate limit
        cls.appmod, cls.app = appmod, appmod.app

    def test_reads_and_writes_from_eight_threads_at_once(self):
        problems, made, start = [], [], threading.Barrier(THREADS)
        lock = threading.Lock()

        def worker(n):
            c = self.app.test_client()
            start.wait()                                          # all threads begin together
            for i in range(ROUNDS):
                try:
                    path = READS[(n + i) % len(READS)]
                    r = c.get(path, headers={'X-SSAI-Viewer': VIEWER})
                    if r.status_code >= 500:
                        problems.append(f'GET {path}: {r.status_code} {r.get_data(as_text=True)[:200]}')
                    r = c.post('/api/threats/', headers={'X-API-Key': ADMIN}, json={
                        'type': f'thread-test-{n}', 'severity': 'low', 'url': f'http://198.51.100.{n + 1}/',
                        'description': f'thread {n} round {i}', 'detected_by': 'ThreadTest'})
                    if r.status_code >= 500:
                        problems.append(f'POST: {r.status_code} {r.get_data(as_text=True)[:200]}')
                    elif r.status_code in (200, 201):
                        tid = (r.get_json() or {}).get('id')
                        with lock:
                            made.append(tid)
                        if tid and i % 3 == 0:
                            r = c.put(f'/api/threats/{tid}', headers={'X-API-Key': ADMIN}, json={'status': 'resolved'})
                            if r.status_code >= 500:
                                problems.append(f'PUT: {r.status_code} {r.get_data(as_text=True)[:200]}')
                except Exception as e:                            # noqa: BLE001 - any exception is the failure we look for
                    problems.append(f'{type(e).__name__}: {e}')

        ts = [threading.Thread(target=worker, args=(n,)) for n in range(THREADS)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(120)
        self.assertFalse(any(t.is_alive() for t in ts), 'a request thread hung')
        self.assertEqual(problems, [])
        self.assertEqual(len(made), THREADS * ROUNDS, 'every write was answered as stored')
        with self.app.app_context():
            from models import Threat
            stored = Threat.query.filter(Threat.detected_by == 'ThreadTest').count()
        self.assertGreater(stored, 0)
        self.assertLessEqual(stored, THREADS * ROUNDS)            # repeats of the same finding may be merged, never lost


if __name__ == '__main__':
    unittest.main(verbosity=2)
