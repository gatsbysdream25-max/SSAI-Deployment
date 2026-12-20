#!/usr/bin/env python3
"""A node install checks that it can reach its hub BEFORE using the enrollment code, and explains why when it cannot
(install test, 2026-12-04: two VirtualBox VMs on default NAT were both 10.0.2.15, so the node's hub address was itself).
Runs deploy/install.sh with --dry-run --no-systemd in a throwaway folder against a stand-in hub on 127.0.0.2, so nothing is
installed and nothing leaves this machine. Needs bash and curl (Linux).
Run:  swarmsentinel-env/bin/python3 backend/tools/test_install_node.py"""
import http.server
import os
import pwd
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.dirname(os.path.dirname(HERE))
CAN_RUN = os.name == 'posix' and all(shutil.which(t) for t in ('bash', 'curl', 'python3'))
FAKE_HUB = '127.0.0.2'
ME = pwd.getpwuid(os.getuid()).pw_name if os.name == 'posix' else ''
# Every run names this account and turns off the menu entry: the updater runs these tests on real installs (maybe with
# sudo), and the installer must stay inside this test's temp folder.
SAFE = ['--user', ME, '--no-launcher', '--no-systemd', '--no-packages']


def free_port():
    with socket.socket() as s:
        s.bind((FAKE_HUB, 0))
        return s.getsockname()[1]


class StandIn(http.server.BaseHTTPRequestHandler):
    health_status = 200

    def do_GET(self):
        self.send_response(self.health_status if self.path == '/health' else 404)
        self.end_headers()
        self.wfile.write(b'{}')

    def log_message(self, *args):
        pass


@unittest.skipUnless(CAN_RUN, 'needs bash and curl on Linux')
class NodePreflight(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.repo = os.path.join(self.tmp, 'SwarmSentinel')
        os.makedirs(os.path.join(self.repo, 'deploy'))
        os.makedirs(os.path.join(self.repo, 'backend'))
        shutil.copy(os.path.join(SOURCE, 'deploy', 'install.sh'), os.path.join(self.repo, 'deploy', 'install.sh'))
        shutil.copytree(os.path.join(SOURCE, 'deploy', 'systemd'), os.path.join(self.repo, 'deploy', 'systemd'))
        open(os.path.join(self.repo, 'requirements.txt'), 'w').close()
        self.bin = os.path.join(self.tmp, 'bin')                       # a fake `hostname`, to play a VirtualBox VM
        os.makedirs(self.bin)

    def fake_hostname(self, addresses):
        path = os.path.join(self.bin, 'hostname')
        with open(path, 'w') as f:
            f.write(f'#!/bin/sh\n[ "$1" = -I ] && echo "{addresses}" && exit 0\necho test-vm\n')
        os.chmod(path, 0o755)

    def serve(self, status):
        handler = type('H', (StandIn,), {'health_status': status})
        server = http.server.HTTPServer((FAKE_HUB, 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f'http://{FAKE_HUB}:{server.server_address[1]}'

    def install(self, hub_url):
        env = {k: v for k, v in os.environ.items() if 'proxy' not in k.lower() and k != 'SUDO_USER'}   # straight to the stand-in hub
        env['PATH'] = self.bin + os.pathsep + env.get('PATH', '')
        return subprocess.run(['bash', os.path.join(self.repo, 'deploy', 'install.sh'), '--role', 'node', '--hub-url', hub_url,
                               '--enroll-code', 'AAAA-BBBB-CCCC-DDDD', '--dry-run', *SAFE],
                              capture_output=True, text=True, env=env, timeout=120)

    def test_reachable_hub_passes(self):
        r = self.install(self.serve(200))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('the hub answers', r.stdout)
        self.assertNotIn('did NOT finish', r.stderr)

    def test_hub_address_that_is_this_machine(self):
        r = self.install('http://127.0.0.1:5000')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('is THIS machine', r.stderr)
        self.assertIn('did NOT finish', r.stderr)

    def test_virtualbox_default_nat_is_explained(self):
        self.fake_hostname('10.0.2.15')
        r = self.install('http://10.0.2.15:5000')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('is THIS machine', r.stderr)
        self.assertIn('NAT Network', r.stderr)

    def test_unreachable_hub_says_the_code_was_not_used(self):
        r = self.install(f'http://{FAKE_HUB}:{free_port()}')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('cannot reach the hub', r.stderr)
        self.assertIn('was NOT used', r.stderr)
        self.assertIn('ssai-status', r.stderr)
        self.assertIn('did NOT finish', r.stderr)

    def test_an_enrolled_machine_can_be_repaired_while_its_hub_is_down(self):
        with open(os.path.join(self.repo, '.env'), 'w') as f:
            f.write(f'SSAI_ROLE=node\nSSAI_API_KEY=ssn_{"t" * 40}\nSSAI_NODE_ID=lab-node1\n')
        r = self.install(f'http://{FAKE_HUB}:{free_port()}')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('installing anyway', r.stderr)
        self.assertIn('refused', r.stderr)                             # the warning says why, too

    # 2026-12-20: a node at another site timed out reaching its hub over Tailscale, and the message was the same as for a
    # hub that was not running. curl's exit code tells them apart.
    def fake_curl(self, exit_code, message):
        path = os.path.join(self.bin, 'curl')
        with open(path, 'w') as f:
            f.write(f'#!/bin/sh\nprintf 000\necho "curl: ({exit_code}) {message}" >&2\nexit {exit_code}\n')
        os.chmod(path, 0o755)

    def test_refused_means_the_hub_is_not_running_or_listens_on_itself(self):
        r = self.install(f'http://{FAKE_HUB}:{free_port()}')          # nothing listens there: a real refusal
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('connection was refused', r.stderr)
        self.assertIn('127.0.0.1', r.stderr)
        self.assertNotIn('firewall is dropping', r.stderr)

    def test_timeout_points_at_a_firewall_and_names_the_windows_hub(self):
        self.fake_curl(28, 'Connection timed out after 8001 milliseconds')
        r = self.install('http://192.0.2.10:5000')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('firewall is dropping', r.stderr)
        self.assertIn('install-windows.ps1', r.stderr)
        self.assertIn('was NOT used', r.stderr)
        self.assertNotIn('Tailscale address', r.stderr)                # an ordinary LAN address gets no Tailscale hints

    def test_a_tailscale_hub_gets_the_tailscale_hints(self):
        self.fake_curl(28, 'Connection timed out after 8001 milliseconds')
        for url in ('http://100.64.0.7:5000', 'http://hub.example-tail.ts.net:5000'):
            with self.subTest(url=url):
                r = self.install(url)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn('is a Tailscale address', r.stderr)
                self.assertIn('-AllowTailscale', r.stderr)
                self.assertIn('ufw allow in on tailscale0 to any port 5000 proto tcp', r.stderr)

    def test_no_route_and_unknown_name_are_told_apart(self):
        self.fake_curl(7, 'Failed to connect to 192.0.2.10 port 5000 after 3 ms: No route to host')
        r = self.install('http://192.0.2.10:5000')
        self.assertIn('no route to 192.0.2.10', r.stderr)
        self.fake_curl(6, 'Could not resolve host: myhub')
        r = self.install('http://myhub:5000')
        self.assertIn('could not be found', r.stderr)

    def test_something_else_on_that_port(self):
        r = self.install(self.serve(404))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('not a SwarmSentinel hub', r.stderr)

    def enroll_hub(self):
        """A stand-in hub that already has a machine called test-vm (as after cloning a VM): 409 for that name."""
        asked = []

        class Hub(StandIn):
            def do_POST(self):
                import json
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])) or b'{}')
                asked.append(body.get('nodeId'))
                if not body.get('nodeId') or body.get('nodeId') == 'test-vm':
                    self.send_response(409)
                    answer = {'error': "a machine named 'test-vm' is already enrolled; pick another name (--node-id)"}
                else:
                    self.send_response(200)
                    answer = {'nodeId': body['nodeId'], 'token': 'ssn_' + 'x' * 40}
                self.end_headers()
                self.wfile.write(json.dumps(answer).encode())
        server = http.server.HTTPServer((FAKE_HUB, 0), Hub)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f'http://{FAKE_HUB}:{server.server_address[1]}', asked

    def real_install(self, hub_url, *extra):
        """Not a dry run (enrollment only happens for real), but no services, no packages and no internet."""
        self.fake_hostname('192.0.2.50')
        wheels = os.path.join(self.tmp, 'wheels')
        os.makedirs(wheels, exist_ok=True)
        env = {k: v for k, v in os.environ.items() if 'proxy' not in k.lower() and k != 'SUDO_USER'}
        env['PATH'] = self.bin + os.pathsep + env.get('PATH', '')
        return subprocess.run(['bash', os.path.join(self.repo, 'deploy', 'install.sh'), '--role', 'node', '--hub-url', hub_url,
                               '--enroll-code', 'AAAA-BBBB-CCCC-DDDD', *SAFE, '--wheelhouse', wheels,
                               *extra], capture_output=True, text=True, env=env, timeout=300)

    def test_cloned_vm_gets_a_unique_name(self):
        url, asked = self.enroll_hub()
        r = self.real_install(url)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(len(asked), 2)
        self.assertRegex(asked[1], r'^test-vm-[0-9a-f]{4}$')
        self.assertIn('already has a machine named', r.stderr)
        with open(os.path.join(self.repo, '.env')) as f:
            self.assertIn(f'SSAI_NODE_ID={asked[1]}', f.read())

    def test_a_chosen_name_is_never_changed(self):
        url, asked = self.enroll_hub()
        r = self.real_install(url, '--node-id', 'test-vm')
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(asked, ['test-vm'])
        self.assertIn('already enrolled', r.stderr)

    def test_address_without_a_host(self):
        r = self.install('http://:5000')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('no address in it', r.stderr)


@unittest.skipUnless(CAN_RUN, 'needs bash and curl on Linux')
class StatusCommand(unittest.TestCase):
    """ssai-status (deploy/status.sh) on a node, from the status file the agent runner writes."""

    def setUp(self):
        self.repo = os.path.join(tempfile.mkdtemp(), 'SwarmSentinel')
        os.makedirs(os.path.join(self.repo, 'deploy'))
        os.makedirs(os.path.join(self.repo, 'backend', 'instance'))
        shutil.copy(os.path.join(SOURCE, 'deploy', 'status.sh'), os.path.join(self.repo, 'deploy', 'status.sh'))
        self.bin = os.path.join(os.path.dirname(self.repo), 'bin')        # services "running" wherever systemd is
        os.makedirs(self.bin)
        with open(os.path.join(self.bin, 'systemctl'), 'w') as f:
            f.write('#!/bin/sh\nexit 0\n')
        os.chmod(os.path.join(self.bin, 'systemctl'), 0o755)

    def run_status(self, hub_url, waiting=0, refused=None):
        import json
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc).isoformat(timespec='seconds')
        with open(os.path.join(self.repo, '.env'), 'w') as f:
            f.write(f'SSAI_ROLE=node\nSSAI_API={hub_url}/api\nSSAI_NODE_ID=lab-node1\nSSAI_API_KEY=ssn_{"s" * 40}\n')
        with open(os.path.join(self.repo, 'backend', 'instance', 'node_status.json'), 'w') as f:
            json.dump({'role': 'node', 'node_id': 'lab-node1', 'hub': hub_url, 'agents_alive': 5, 'agents_total': 5,
                       'waiting': waiting, 'dropped': 0, 'updated_at': now, 'hub_ok_at': now, 'hub_error': None,
                       'hub_error_at': None, 'credential_refused_at': refused}, f)
        env = {k: v for k, v in os.environ.items() if 'proxy' not in k.lower()}
        env['PATH'] = self.bin + os.pathsep + env.get('PATH', '')
        return subprocess.run(['bash', os.path.join(self.repo, 'deploy', 'status.sh')], capture_output=True, text=True,
                              env=env, timeout=60)

    def test_all_good(self):
        url = NodePreflight.serve(self, 200)
        r = self.run_status(url)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('All good', r.stdout)
        self.assertIn('connected to the hub', r.stdout)
        self.assertNotIn('ssn_', r.stdout)                                  # never prints the credential

    def test_lost_hub_with_findings_waiting(self):
        r = self.run_status(f'http://{FAKE_HUB}:{free_port()}', waiting=14)
        self.assertEqual(r.returncode, 1)
        self.assertIn('cannot reach its hub', r.stdout)
        self.assertIn('14 finding(s)', r.stdout)
        self.assertIn('sudo ssai-hub set http://NEW-ADDRESS:5000', r.stdout)

    def test_refused_credential(self):
        url = NodePreflight.serve(self, 200)
        r = self.run_status(url, refused='2026-12-06T07:00:00+00:00')
        self.assertEqual(r.returncode, 1)
        self.assertIn('--re-enroll', r.stdout)


if __name__ == '__main__':
    unittest.main(verbosity=2)
