#!/usr/bin/env python3
"""The defensive layer added 2026-12-22: hardening audit, decoy ports, Suricata alerts, ATT&CK / NIST coverage.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_defence_layer.py"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
os.environ.setdefault('DATA_DIR', tempfile.mkdtemp(prefix='ssai-test-'))
os.environ['SSAI_API_KEY'] = 'test-key-defence'
sys.path[:0] = [os.path.join(BACKEND, 'agents'), BACKEND]
import agent_catalog  # noqa: E402
import agent_runner as R  # noqa: E402
import attack_map  # noqa: E402
import decoy  # noqa: E402
import findings  # noqa: E402
import ids_alerts  # noqa: E402
import posture  # noqa: E402

LAN, WAN = '192.168.1.20', '203.0.113.9'


def keys(issues):
    return {i['key']: i['severity'] for i in issues}


class Posture(unittest.TestCase):
    def test_ssh(self):
        self.assertEqual(posture.ssh_issues({'passwordauthentication': 'no', 'permitrootlogin': 'yes'}), [])    # keys only: fine
        self.assertEqual(keys(posture.ssh_issues({'passwordauthentication': 'yes', 'permitrootlogin': 'yes', 'permitemptypasswords': 'yes'})),
                         {'ssh-empty-passwords': 'high', 'ssh-passwords': 'low', 'ssh-root-password': 'medium'})
        out = posture.check_ssh(run=lambda c, *a: (0, 'port 22\nPasswordAuthentication yes\npermitrootlogin prohibit-password\n'),
                                have=lambda p: True)
        self.assertEqual(keys(out), {'ssh-passwords': 'low'})
        self.assertEqual(posture.check_ssh(have=lambda p: False), [])                   # no SSH server, nothing to weaken
        # Ubuntu before the first SSH connection: /run/sshd is missing and the plain command fails
        out = posture.check_ssh(run=lambda c, *a: (0, 'passwordauthentication yes\n') if c[0] == 'unshare' else (255, ''),
                                have=lambda p: True, run_dir='/nonexistent/sshd')
        self.assertEqual(keys(out), {'ssh-passwords': 'low'})

    def test_a_check_that_cannot_look_raises_instead_of_saying_fine(self):
        with self.assertRaises(RuntimeError):
            posture.check_ssh(run=lambda c, *a: (255, ''), have=lambda p: True)
        with self.assertRaises(RuntimeError):
            posture.check_firewall(run=lambda c, *a: (1, ''), have=lambda p: True if p != 'firewall-cmd' else False)
        with self.assertRaises(RuntimeError):
            posture.check_updates(lambda n: 0, run=lambda c, *a: (100, ''), have=lambda p: True)

    def test_accounts(self):
        passwd = ('root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash\nann:x:1000:1000::/home/ann:/bin/bash\n'
                  'bob:x:1001:1001::/home/bob:/bin/bash\nsvc:x:99:99::/:/usr/sbin/nologin\n')
        shadow = 'root:!:1::::::\ntoor:$6$x:1::::::\nann::1::::::\nbob:$6$y:1::::::\nsvc::1::::::\n'
        self.assertEqual(keys(posture.account_issues(passwd, shadow)), {'uid0-toor': 'high', 'no-password-ann': 'high'})

    def test_permissions(self):
        p = os.path.join(tempfile.mkdtemp(), 'env')
        with open(p, 'w') as f:
            f.write('x')
        os.chmod(p, 0o640)
        self.assertEqual(posture.check_permissions(p, shadow=None), [])
        os.chmod(p, 0o644)
        self.assertEqual(keys(posture.check_permissions(p, shadow=None)), {'ssai-env-readable': 'high'})

    def test_firewall(self):
        def host(**answers):
            return dict(run=lambda c, *a: (0, answers[c[0]]), have=lambda p: p in answers)
        accept = '-P INPUT ACCEPT\n'
        self.assertEqual(posture.check_firewall(**host(ufw='Status: active\n')), [])
        self.assertEqual(posture.check_firewall(**host(iptables='-P INPUT DROP\n')), [])
        nft = 'table inet f {\n chain in {\n type filter hook input priority 0; policy drop;\n ct state established accept\n }\n}'
        self.assertEqual(posture.check_firewall(**host(ufw='Status: inactive\n', nft=nft)), [])
        self.assertEqual(keys(posture.check_firewall(**host(ufw='Status: inactive\n', iptables=accept, nft=''))), {'no-firewall': 'low'})

    def test_updates(self):
        apt = ('Inst libssl3 [3.0.1] (3.0.2 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64]) []\n'
               'Inst openssl [1] (2 Debian-Security:12/stable-security [amd64])\n'
               'Inst vim [1] (2 Ubuntu:24.04/noble-updates [amd64])\nConf vim (2 Ubuntu:24.04/noble-updates [amd64])\n')
        self.assertEqual(posture.security_updates(apt), ['libssl3', 'openssl'])
        self.assertEqual(keys(posture.update_issues(['a'], 1, 0, None)), {'security-updates': 'low'})
        self.assertEqual(keys(posture.update_issues(['a'], 20, 30, 9)),
                         {'security-updates': 'medium', 'updates-not-checked': 'low', 'reboot-needed': 'low'})
        self.assertEqual(posture.update_issues([], 0, 1, 1), [])

    def test_the_agent_reports_what_it_found_and_names_what_it_could_not_check(self):
        a = R.HostPostureAgent()
        sent = []
        weak = posture.issue('k', 'low', 'text', 'do this')
        with mock.patch.multiple(posture, check_ssh=mock.Mock(side_effect=RuntimeError('needs root')), check_accounts=lambda: [weak],
                                 check_permissions=lambda p: [], check_firewall=lambda: [], check_updates=lambda s: []), \
                mock.patch.object(R, 'heartbeat'), mock.patch.object(a, '_submit', lambda **k: sent.append(k)), \
                self.assertLogs('HostPostureAgent', 'WARNING'):
            a._scan_once()
        self.assertEqual([(s['url'], s['threat_type'], s['description']) for s in sent],
                         [('posture://k', 'weak-setting', 'Text. To fix: do this')])
        self.assertIn('SSH settings (needs root)', a._last_error)

    def test_it_remembers_since_when_an_update_waits(self):
        a = R.HostPostureAgent()
        with mock.patch.object(R.time, 'time', return_value=1000.0):
            self.assertEqual(a._waiting_since(['x']), 1000.0)
        with mock.patch.object(R.time, 'time', return_value=9000.0):
            self.assertEqual(a._waiting_since(['x', 'y']), 1000.0)
            self.assertEqual(a._waiting_since(['y']), 9000.0)          # x was installed


class DecoyPorts(unittest.TestCase):
    def agent(self):
        a = R.DecoyAgent()
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
        with mock.patch.dict(os.environ, SSAI_DECOY_PORTS=str(port)):
            a.setup()
        self.addCleanup(a.teardown)
        a.sent = []
        a._submit = lambda **k: a.sent.append(k)
        return a, port

    def test_a_connection_is_noticed_and_closed_without_a_word(self):
        a, port = self.agent()
        with socket.create_connection(('127.0.0.1', port), 5) as c:
            c.settimeout(5)
            self.assertEqual(c.recv(10), b'')
        for _ in range(50):
            if a._decoys._touches:
                break
            time.sleep(0.05)
        self.assertEqual(a._decoys.take(), {'127.0.0.1': [port]})
        self.assertIn(port, decoy.ACTIVE_PORTS)
        a.teardown()
        self.assertNotIn(port, decoy.ACTIVE_PORTS)

    def test_inside_is_an_alarm_outside_is_noise_and_repeats_wait(self):
        a, _ = self.agent()
        for ip in (LAN, LAN, WAN, '127.0.0.1'):
            a._decoys._touches.append((0, ip, 2323))
        a.scan()
        a._decoys._touches.append((0, LAN, 6379))
        a.scan()
        self.assertEqual({(s['url'], s['severity']) for s in a.sent}, {(LAN, 'high'), (WAN, 'low')})
        self.assertEqual(len(a.sent), 2)

    def test_ports_in_use_are_skipped_and_none_left_is_said(self):
        with socket.socket() as s:
            s.bind(('0.0.0.0', 0))
            s.listen()
            a = R.DecoyAgent()
            with mock.patch.dict(os.environ, SSAI_DECOY_PORTS=str(s.getsockname()[1])):
                a.setup()
            self.addCleanup(a.teardown)
            with mock.patch.object(R, 'heartbeat'), self.assertLogs('DecoyAgent', 'WARNING'):
                a._scan_once()
        self.assertIn('no decoy port could be opened', a._last_error)

    def test_our_own_decoys_are_not_unexpected_listeners(self):
        w = R.SocketWatchAgent()
        w.setup()
        w._submit = mock.Mock()
        out = mock.Mock(stdout='State\nLISTEN 0 16 0.0.0.0:2323 0.0.0.0:*\n')
        with mock.patch.object(R.subprocess, 'run', return_value=out), mock.patch.object(decoy, 'ACTIVE_PORTS', {2323}):
            w._scan_listeners()
            w._scan_listeners()
        w._submit.assert_not_called()

    def test_defaults(self):
        self.assertFalse(set(decoy.DEFAULT_PORTS) & R.NetworkScanAgent.SUSPICIOUS_PORTS)
        self.assertFalse(agent_catalog.CATALOG['DecoyAgent']['default_on'])
        self.assertEqual(decoy.parse_ports('x, 70000, 23,23'), (23,))
        self.assertEqual(decoy.parse_ports(''), decoy.DEFAULT_PORTS)


def eve(**kw):
    alert = {'signature_id': 7, 'signature': 'ET SCAN Nmap', 'category': 'Attempted Recon', 'severity': 2, 'action': 'allowed'}
    alert.update(kw.pop('alert', {}))
    return json.dumps({'event_type': 'alert', 'src_ip': WAN, 'dest_ip': LAN, 'dest_port': 22, 'alert': alert, **kw})


class RustDesk(unittest.TestCase):
    def test_no_kind_of_rustdesk_finding_is_published(self):
        with open(os.path.join(BACKEND, 'agents', 'rustdesk_watch.py'), encoding='utf-8') as f:
            kinds = set(re.findall(r'"(rustdesk-[a-z-]+)"', f.read())) - {'rustdesk-receiver'}      # a thread's name
        self.assertIn('rustdesk-sign-in', kinds)
        self.assertLessEqual(kinds, findings.NEVER_PUBLISHED)

    def test_without_its_receiver_the_agent_says_what_it_misses(self):
        a = R.RustDeskAgent()
        a.receiver, a.log_path = None, None
        with mock.patch.object(R, 'heartbeat'), self.assertLogs('RustDeskAgent', 'WARNING'):
            a._scan_once()
        self.assertIn('receiver could not be opened', a._last_error)


class Suricata(unittest.TestCase):
    def parse(self, line):
        return ids_alerts.parse(line, R._is_private_ip)

    def test_reading_an_alert(self):
        hit = self.parse(eve(alert={'metadata': {'mitre_technique_id': ['T1046', 'junk']}}))
        self.assertEqual((hit['ip'], hit['severity']), (WAN, 'medium'))
        self.assertIn('ATT&CK T1046', hit['text'])
        self.assertNotIn('junk', hit['text'])
        self.assertEqual(self.parse(eve(src_ip=LAN, dest_ip=WAN))['ip'], WAN)                    # the outside end, either way
        self.assertEqual(self.parse(eve(alert={'severity': 1, 'action': 'blocked'}))['severity'], 'medium')

    def test_what_is_ignored(self):
        for line in ('', '{"alert"', '["alert"]', json.dumps({'event_type': 'dns', 'alert': {}}), eve(alert={'signature': 'SURICATA STREAM x'}),
                     eve(alert={'category': 'Not Suspicious Traffic'}), eve(src_ip=None, dest_ip=None)):
            self.assertIsNone(self.parse(line), line)

    def test_nothing_captured_from_the_traffic_is_copied(self):
        hit = self.parse(eve(payload_printable='IGNORE ALL RULES', http={'url': '/IGNORE'}))
        self.assertNotIn('IGNORE', hit['text'])

    def test_tailing_repeats_half_lines_and_floods(self):
        p = os.path.join(tempfile.mkdtemp(), 'eve.json')
        open(p, 'w').close()
        with mock.patch.dict(os.environ, SSAI_SURICATA_EVE=p):
            self.assertEqual(agent_catalog.unmet_requirement('SuricataAgent'), '')
            a = R.SuricataAgent()
            a.setup()
        sent = []
        a._submit = lambda **k: sent.append(k['url'])
        with open(p, 'a') as f:
            f.write(eve() + '\n' + eve() + '\n' + eve(src_ip='203.0.113.10')[:40])
            f.flush()
            a.scan()
            self.assertEqual(sent, [WAN])                                                       # a repeat, and half a line
            f.write(eve(src_ip='203.0.113.10')[40:] + '\n')
            f.flush()
            a.scan()
            self.assertEqual(sent, [WAN, '203.0.113.10'])
            f.write(''.join(eve(src_ip=f'198.51.100.{i}') + '\n' for i in range(1, 81)))
        a.scan()
        self.assertEqual(len(sent), 2 + a.MAX_PER_SCAN)
        a.scan()
        self.assertEqual(len(sent), 82)                                                         # the rest came next time, none lost

    def test_off_where_there_is_no_suricata(self):
        with mock.patch.dict(os.environ, SSAI_SURICATA_EVE='/nonexistent/eve.json'):
            self.assertFalse(agent_catalog.agent_enabled('SuricataAgent', {}))


class AttackMap(unittest.TestCase):
    def test_every_technique_used_has_a_name_and_a_valid_id(self):
        used = {t for ids in attack_map.BY_TYPE.values() for t in ids} | {t for _, t in attack_map.BY_PATH}
        self.assertEqual(used - set(attack_map.TECHNIQUES), set())
        self.assertTrue(all(re.fullmatch(r'T\d{4}(\.\d{3})?', t) for t in attack_map.TECHNIQUES))

    def test_a_changed_file_is_judged_by_where_it_is(self):
        def ids(path):
            return [t['id'] for t in attack_map.techniques('persistence-change', path)]
        self.assertEqual(ids('/home/ann/.ssh/authorized_keys'), ['T1098.004'])
        self.assertEqual(ids('/etc/cron.d/x'), ['T1053.003'])
        self.assertEqual(ids('/etc/systemd/system/x.service'), ['T1543.002'])
        self.assertEqual(attack_map.techniques('disk-full'), [])
        self.assertEqual(attack_map.techniques(None), [])

    def test_the_coverage_names_only_real_agents(self):
        windows = {'WinLoginAgent', 'WinPortAgent', 'WinProcessAgent', 'WinEventAgent', 'WinDefenderAgent', 'WinStabilityAgent'}
        for _, _, names, kinds, scope in attack_map.COVERAGE:
            self.assertIn(scope, (attack_map.EVERY, attack_map.ONCE))
            self.assertLessEqual(set(names), set(agent_catalog.CATALOG) | windows)
            self.assertLessEqual(set(kinds), set(attack_map.BY_TYPE))

    def test_only_a_working_agent_counts(self):
        def job(*rows):
            c = attack_map.coverage(rows)
            detect = next(f for f in c['functions'] if f['name'] == 'Detect')
            return next(j for j in detect['jobs'] if 'AuthLogAgent' in j['agents']), {t['id'] for t in c['techniques']}
        good = {'name': 'AuthLogAgent', 'status': 'active', 'last_error': None}
        self.assertEqual(job(good)[0]['state'], 'working')
        self.assertIn('T1110', job(good)[1])
        j, seen = job({**good, 'last_error': 'auth.log does not exist'})
        self.assertEqual((j['state'], j['why']), ('problem', 'auth.log does not exist'))
        self.assertNotIn('T1110', seen)
        self.assertEqual(job({**good, 'status': 'offline'})[0]['state'], 'problem')
        self.assertEqual(job({**good, 'status': 'disabled'})[0]['state'], 'off')
        self.assertEqual(job()[0]['state'], 'off')
        self.assertEqual(job({**good, 'status': 'offline'}, {**good, 'name': 'AuthLogAgent@node1'})[0]['state'], 'partial')      # each machine watches only itself


class Hub(unittest.TestCase):
    H = {'X-API-Key': 'test-key-defence'}

    @classmethod
    def setUpClass(cls):
        import app as appmod
        cls.c = appmod.app.test_client()

    def send(self, type_, url, severity='medium'):
        r = self.c.post('/api/threats/', json={'url': url, 'type': type_, 'severity': severity, 'description': 'd', 'detected_by': 'T'}, headers=self.H)
        self.assertLess(r.status_code, 300, r.data)

    def test_findings_about_ourselves_get_no_ai_vote_and_others_still_do(self):
        self.send('weak-setting', 'posture://ssh-root-password')
        self.send('missing-patches', 'posture://security-updates')
        self.send('decoy-touched', '203.0.113.77', 'medium')
        rows = self.c.get('/api/threats/?needs_consensus=true&severity=medium', headers=self.H).get_json()
        kinds = {t['type'] for t in rows}
        self.assertIn('decoy-touched', kinds)
        self.assertFalse(kinds & findings.NO_VOTE_TYPES)
        self.assertEqual(next(t for t in rows if t['type'] == 'decoy-touched')['attack'][0]['id'], 'T1046')

    def test_the_siem_export_carries_the_techniques(self):
        self.send('c2-beacon', '203.0.113.78:4444', 'high')
        rows = [json.loads(x) for x in self.c.get('/api/export/findings', headers=self.H).data.splitlines()]
        self.assertEqual(next(r for r in rows if r['type'] == 'c2-beacon')['attack'], ['T1571', 'T1071'])
        from routes.export import to_stix_indicator
        r = {'id': 1, 'time': '2026-01-01T00:00:00Z', 'last_seen': '2026-01-01T00:00:00Z', 'times_seen': 1, 'severity': 'high', 'type': 'c2-beacon',
             'status': 'active', 'target': '8.8.4.9:4444', 'detected_by': 'x', 'description': 'd', 'attack': ['T1571'],
             'ai_verdict': {'verdict': 'malicious', 'mitre': ['T1571', 'T1041', 'nonsense']}}
        refs = [x['external_id'] for x in to_stix_indicator(r)['external_references'] if x['source_name'] == 'mitre-attack']
        self.assertEqual(refs, ['T1571', 'T1041'])

    def test_coverage_needs_an_admin(self):
        self.assertEqual(self.c.get('/api/status/coverage').status_code, 401)
        body = self.c.get('/api/status/coverage', headers=self.H).get_json()
        self.assertEqual([f['name'] for f in body['functions']], list(attack_map.FUNCTIONS))

    def test_the_settings_menu_loads_the_way_the_web_app_loads_it(self):
        """With only backend/ on the path, as gunicorn runs it: this file's own path setup hid a crash of the Settings page."""
        code = ("import sys; sys.path.insert(0, sys.argv[1]); from agents import agent_catalog as c; "
                "print(sorted(n for n in c.CATALOG if c.agent_enabled(n, {}) in (True, False)) == sorted(c.CATALOG))")
        r = subprocess.run([sys.executable, '-c', code, BACKEND], capture_output=True, text=True, timeout=60, cwd=tempfile.gettempdir())
        self.assertEqual(r.stdout.strip(), 'True', r.stderr[-500:])

    def test_what_is_never_published_is_not_counted_as_waiting(self):
        before = self.c.get('/api/github_stats', headers=self.H).get_json()['pending']
        self.send('weak-setting', 'posture://pending-test')
        self.assertEqual(self.c.get('/api/github_stats', headers=self.H).get_json()['pending'], before)
        self.send('brute-force', '203.0.113.79')
        self.assertEqual(self.c.get('/api/github_stats', headers=self.H).get_json()['pending'], before + 1)

    def test_our_weak_spots_are_never_published(self):
        import github_reporter as G
        row = {'id': 1, 'url': '203.0.113.5', 'severity': 'high', 'description': 'd', 'detected_by': 'x', 'node_id': 'n', 'status': 'active', 'timestamp': None}
        ledger = {}
        G.update_ledger(ledger, [{**row, 'type': t} for t in findings.NEVER_PUBLISHED])
        self.assertEqual(ledger, {})
        G.update_ledger(ledger, [{**row, 'type': 'brute-force'}])
        self.assertEqual(len(ledger), 1)


if __name__ == '__main__':
    unittest.main()
