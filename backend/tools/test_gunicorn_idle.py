#!/usr/bin/env python3
"""Idle connections must not stop the web app answering (2026-11-29).

Pro2's unit started gunicorn with two sync workers. Each idle connection (a browser's spare preconnect, a scanner)
held a whole worker until --timeout, so two of them froze the dashboard and API for a minute. backend/gunicorn.conf.py,
which gunicorn loads by itself from its working folder, switches to the gthread worker. This starts gunicorn exactly
the way the old unit did (-w 2 --timeout 60, working folder backend/) and checks a request still gets through while
more idle connections are held open than there are workers.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_gunicorn_idle.py"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)

try:
    import gunicorn  # noqa: F401
    HAVE_GUNICORN = os.name == 'posix'
except ImportError:
    HAVE_GUNICORN = False

APP = 'def app(environ, start_response):\n    start_response("200 OK", [("Content-Type", "text/plain")])\n    return [b"ok"]\n'


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def get(port, timeout):
    with socket.create_connection(('127.0.0.1', port), timeout=timeout) as s:
        s.sendall(b'GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n')
        data = b''
        while True:
            chunk = s.recv(4096)
            if not chunk:
                return data
            data += chunk


@unittest.skipUnless(HAVE_GUNICORN, 'needs gunicorn on Linux')
class IdleConnections(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        with open(os.path.join(self.tmp, 'idleapp.py'), 'w') as f:
            f.write(APP)
        self.empty_conf = os.path.join(self.tmp, 'empty.conf.py')
        open(self.empty_conf, 'w').close()
        self.procs, self.idle = [], []

    def tearDown(self):
        for s in self.idle:
            s.close()
        for p in self.procs:
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def start(self, *extra):
        """Start gunicorn the way Pro2's old unit did: working folder backend/, -w 2, --timeout 60."""
        port = free_port()
        cmd = [sys.executable, '-m', 'gunicorn', '-w', '2', '-b', f'127.0.0.1:{port}', '--timeout', '60',
               '--pythonpath', self.tmp, *extra, 'idleapp:app']
        p = subprocess.Popen(cmd, cwd=BACKEND, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            try:
                if b'200 OK' in get(port, 2):
                    return port
            except OSError:
                time.sleep(0.2)
        self.fail('gunicorn did not start')

    def hold_idle(self, port, n):
        for _ in range(n):
            s = socket.create_connection(('127.0.0.1', port), timeout=5)
            self.idle.append(s)                                   # connected, never sends a byte
        time.sleep(1)                                             # let the workers accept them

    def test_the_conf_file_is_picked_up_and_idle_connections_do_not_block_requests(self):
        port = self.start()                                       # no -c: gunicorn finds backend/gunicorn.conf.py itself
        self.hold_idle(port, 4)
        t = time.monotonic()
        self.assertIn(b'200 OK', get(port, 5))
        self.assertLess(time.monotonic() - t, 5)

    def test_control_the_old_sync_setup_really_hangs(self):
        """Proves the test above means something: without the conf file, the same idle connections block a request."""
        port = self.start('-c', self.empty_conf)
        self.hold_idle(port, 4)
        with self.assertRaises(socket.timeout):
            get(port, 3)


if __name__ == '__main__':
    unittest.main(verbosity=2)
