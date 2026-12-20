#!/usr/bin/env python3
"""deploy/new-node.sh prints the command for a machine on this network and, when the hub has Tailscale, one for a machine at
another location (2026-12-20: a node at another site was enrolled over Tailscale). Runs the script in a throwaway folder
against a stand-in hub API on 127.0.0.1, with a fake `ip` that plays the hub's network, so nothing real is touched.
Needs bash and python3 (Linux).
Run:  swarmsentinel-env/bin/python3 backend/tools/test_new_node.py"""
import http.server
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.dirname(os.path.dirname(HERE))
CAN_RUN = os.name == 'posix' and all(shutil.which(t) for t in ('bash', 'curl', 'python3'))
CODE = 'AAAA-BBBB-CCCC-DDDD'


class StandInHub(http.server.BaseHTTPRequestHandler):
    made = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get('Content-Length') or 0)) or b'{}')
        ok = self.path == '/api/nodes/enrollment-codes' and self.headers.get('X-API-Key') == 'admin-key-for-tests'
        self.made.append(body)
        self.send_response(200 if ok else 401)
        self.end_headers()
        self.wfile.write(json.dumps({'code': CODE, 'ttl_minutes': 60, 'node_id': body.get('node_id')} if ok else {}).encode())

    def log_message(self, *args):
        pass


def ip_lines(*pairs):
    return "\n".join(f"{n}: {iface}    inet {cidr} brd 0.0.0.0 scope global {iface}" for n, (iface, cidr) in enumerate(pairs, 2))


@unittest.skipUnless(CAN_RUN, 'needs bash, curl and python3 on Linux')
class NewNode(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        repo = os.path.join(self.tmp, 'SwarmSentinel')
        os.makedirs(os.path.join(repo, 'deploy'))
        os.makedirs(os.path.join(repo, 'backend'))
        shutil.copy(os.path.join(SOURCE, 'deploy', 'new-node.sh'), os.path.join(repo, 'deploy', 'new-node.sh'))
        shutil.copy(os.path.join(SOURCE, 'backend', 'hub_addresses.py'), os.path.join(repo, 'backend', 'hub_addresses.py'))
        self.env_file = os.path.join(repo, '.env')
        with open(self.env_file, 'w') as f:
            f.write('SSAI_ROLE=hub\nSSAI_API_KEY=admin-key-for-tests\n')
        self.script = os.path.join(repo, 'deploy', 'new-node.sh')
        self.bin = os.path.join(self.tmp, 'bin')
        os.makedirs(self.bin)
        self.fake('ufw', 'exit 0')
        StandInHub.made = []
        server = http.server.HTTPServer(('127.0.0.1', 0), StandInHub)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.port = server.server_address[1]

    def fake(self, name, body):
        path = os.path.join(self.bin, name)
        with open(path, 'w') as f:
            f.write(f'#!/bin/sh\n{body}\n')
        os.chmod(path, 0o755)

    def network(self, *pairs):
        listing = os.path.join(self.tmp, 'ip.txt')
        with open(listing, 'w') as f:
            f.write(ip_lines(*pairs) + '\n')
        self.fake('ip', f'cat "{listing}"')

    def run_it(self, *args):
        env = {k: v for k, v in os.environ.items() if 'proxy' not in k.lower()}
        env['PATH'] = self.bin + os.pathsep + env.get('PATH', '')
        return subprocess.run(['bash', self.script, '--port', str(self.port), *args], capture_output=True, text=True,
                              env=env, timeout=60)

    def test_lan_and_tailscale_get_a_command_each(self):
        self.network(('docker0', '172.17.0.1/16'), ('eth0', '192.168.1.10/24'), ('tailscale0', '100.64.0.7/32'))
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f'--hub-url http://192.168.1.10:{self.port} --enroll-code {CODE}', r.stdout)
        self.assertIn(f'--hub-url http://100.64.0.7:{self.port} --enroll-code {CODE}', r.stdout)
        self.assertIn('At another location, over Tailscale', r.stdout)
        self.assertIn(f'ufw allow in on tailscale0 to any port {self.port} proto tcp', r.stdout)
        self.assertNotIn('172.17.0.1', r.stdout)                        # a Docker bridge is never offered
        self.assertEqual(len(StandInHub.made), 1)                         # one code, shown in both commands

    def test_without_tailscale_only_the_local_command(self):
        self.network(('eth0', '192.168.1.10/24'))
        r = self.run_it('--node-id', 'web-1')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f'--hub-url http://192.168.1.10:{self.port} --enroll-code {CODE} --node-id web-1', r.stdout)
        self.assertNotIn('Tailscale', r.stdout)

    def test_tailscale_flag_prints_only_the_tailscale_command(self):
        self.network(('eth0', '192.168.1.10/24'), ('tailscale0', '100.64.0.7/32'))
        r = self.run_it('--tailscale')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f'http://100.64.0.7:{self.port}', r.stdout)
        self.assertNotIn('192.168.1.10', r.stdout)

    def test_tailscale_flag_without_tailscale_makes_no_code(self):
        self.network(('eth0', '192.168.1.10/24'))
        r = self.run_it('--tailscale')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('no Tailscale address', r.stderr)
        self.assertEqual(StandInHub.made, [])                             # no code was used up

    def test_an_explicit_url_wins(self):
        self.network(('eth0', '192.168.1.10/24'), ('tailscale0', '100.64.0.7/32'))
        r = self.run_it('--url', 'http://hub.example:5000')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('--hub-url http://hub.example:5000', r.stdout)
        self.assertNotIn('100.64.0.7', r.stdout)

    def test_a_hub_that_listens_on_itself_says_so(self):
        with open(self.env_file, 'a') as f:
            f.write('SSAI_BIND=127.0.0.1\n')
        self.network(('eth0', '192.168.1.10/24'))
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('listens on this machine only', r.stderr)
        self.assertIn('HUB-ADDRESS', r.stdout)


if __name__ == '__main__':
    unittest.main(verbosity=2)
