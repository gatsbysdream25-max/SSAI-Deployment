#!/usr/bin/env python3
"""Logins and system messages on a machine without auth.log/syslog (agents/system_logs.py, 2026-12-23). A small stand-in for
journalctl is put first on PATH, so no test reads this machine's journal.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_system_logs.py"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime
from unittest import mock

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix='ssai-syslogs-')
os.environ.update(DATA_DIR=TMP, SSAI_API_KEY='test-key-not-real', SSAI_ROLE='hub')
sys.path[:0] = [BACKEND, os.path.join(BACKEND, 'agents')]
import agent_runner as R  # noqa: E402
import live_checks  # noqa: E402
import system_logs as L  # noqa: E402

LC = live_checks._sibling('system_logs')      # the copy the direct checks load (the web app's name for the same file)

FAKE = r'''#!%s
import json, os, sys
a = sys.argv[1:]; d = os.environ['FAKE_JOURNAL']
with open(d + '/calls', 'a') as f: f.write(' '.join(a) + '\n')
if os.path.exists(d + '/hint'):
    sys.stderr.write(open(d + '/hint').read())
rows = [json.loads(x) for x in open(d + '/entries')]
fac = [x.split('=')[1] for x in a if x.startswith('SYSLOG_FACILITY=')]
if fac: rows = [r for r in rows if r.get('SYSLOG_FACILITY') in fac]
for x in a:
    if x.startswith('--after-cursor='):
        c = x.split('=', 1)[1]
        if not c.startswith('c'):
            sys.stderr.write('Failed to seek to cursor: Invalid argument'); sys.exit(1)
        rows = [r for r in rows if int(r['__CURSOR'][1:]) > int(c[1:])]
    if x.startswith('--since=@'):
        rows = [r for r in rows if int(r['__REALTIME_TIMESTAMP']) >= float(x[9:]) * 1e6]
if '-n' in a: rows = rows[-int(a[a.index('-n') + 1]):]
if not rows: print('-- No entries --')
for r in rows: print(json.dumps(r))
''' % sys.executable


class Journal(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(dir=TMP)
        self.n = 0
        open(self.p('entries'), 'w').close()
        with open(self.p('journalctl'), 'w') as f:
            f.write(FAKE)
        os.chmod(self.p('journalctl'), 0o755)
        L._stale.clear()
        LC._stale.clear()
        files = {'auth': (self.p('auth.log'),), 'system': (self.p('syslog'),)}
        self.sent = []
        for patch in (mock.patch.dict(os.environ, PATH=self.dir + os.pathsep + os.environ['PATH'], FAKE_JOURNAL=self.dir),
                      mock.patch.object(L, 'FILES', files), mock.patch.object(LC, 'FILES', files),
                      mock.patch.object(R, 'heartbeat'),
                      mock.patch.object(R, 'submit_threat', lambda **k: self.sent.append(k)),
                      mock.patch.object(R.state_store, 'store', lambda s=self._memory(): s)):
            patch.start()
            self.addCleanup(patch.stop)

    @staticmethod
    def _memory():
        class Memory(dict):
            def get(self, agent, key, default=None):
                return dict.get(self, (agent, key), default)

            def put(self, agent, key, value):
                self[(agent, key)] = value
                return True
        return Memory()

    def p(self, name):
        return os.path.join(self.dir, name)

    def add(self, msg, ident='sshd', ago=0.0, **kw):
        self.n += 1
        e = {'__CURSOR': f'c{self.n}', '__REALTIME_TIMESTAMP': str(int((time.time() - ago) * 1e6)), 'MESSAGE': msg,
             'SYSLOG_IDENTIFIER': ident, '_PID': '77', '_UID': '0', '_COMM': ident, '_HOSTNAME': 'box', 'SYSLOG_FACILITY': '4',
             '_TRANSPORT': 'syslog'}
        e.update(kw)
        with open(self.p('entries'), 'a') as f:
            f.write(json.dumps({k: v for k, v in e.items() if v is not None}) + '\n')

    def fails(self, n=1, ip='203.0.113.7', **kw):
        for i in range(n):
            self.add(f'Failed password for root from {ip} port {4000 + self.n} ssh2', **kw)

    def agent(self, cls=None):
        a = (cls or R.AuthLogAgent)()
        a.setup()
        return a

    def scan(self, a):
        a._scan_once()
        self.assertFalse(a._scan_bad, a._last_error)

    def kinds(self):
        return [s['threat_type'] for s in self.sent]

    # ── the login watcher ──

    def test_password_guessing_is_seen_without_auth_log(self):
        self.fails(9, ago=60)                            # from before the first start: not reported, as with a file
        a = self.agent()
        self.scan(a)
        self.assertEqual(self.sent, [])
        self.fails(5)
        self.scan(a)
        self.assertEqual(self.kinds(), ['brute-force'])
        self.assertEqual(a._last_error, '')
        self.scan(a)
        self.assertEqual(len(self.sent), 1, 'the same entries were read twice')

    def test_sudo_and_logins_are_read_too(self):
        a = self.agent()
        self.add('Accepted password for ann from 203.0.113.8 port 5000 ssh2')
        self.add('    bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh', 'sudo', _UID='1000')
        self.scan(a)
        self.assertEqual(sorted(self.kinds()), ['ssh-login', 'sudo-failure'])

    def test_a_restart_carries_on_and_counts_by_when_it_happened(self):
        self.scan(self.agent())
        a = self.agent()
        self.scan(a)
        self.fails(5)
        b = self.agent()                                # a new process
        self.scan(b)
        self.assertEqual(self.kinds(), ['brute-force'])
        self.assertLess(abs(b._fail_times['203.0.113.7'][0] - time.time()), 30)

    def test_a_damaged_bookmark_does_not_stop_it(self):
        a = self.agent()
        a._journal.cursor = 'garbage'
        self.fails(5)
        self.scan(a)
        self.assertEqual(self.kinds(), ['brute-force'])

    def test_lines_that_only_claim_to_be_sshd_are_dropped(self):
        a = self.agent()
        self.fails(5, _COMM='logger', _UID='1000')
        self.fails(5, _EXE='/home/eve/sshd-x', _UID='1000')
        self.fails(5, _EXE='/usr/bin/python3')
        self.add('Accepted password for root from 203.0.113.9 port 1 ssh2\n2026-01-01T00:00:00 box sudo: eve : user NOT in sudoers ;', 'x')
        self.scan(a)
        self.assertNotIn('brute-force', self.kinds())
        self.assertNotIn('sudo-failure', self.kinds())

    def test_no_permission_is_not_an_empty_log(self):
        with open(self.p('hint'), 'w') as f:
            f.write("Hint: You are currently not seeing messages from other users and the system.\n")
        a = self.agent()
        with self.assertLogs('AuthLogAgent', 'WARNING'):
            self.scan(a)
        self.assertIn('NOT being watched', a._last_error)
        self.assertIn('adm group', a._last_error)
        self.assertIsNone(L.recent_text('auth', 100000))

    # ── moving between a file and the journal ──

    def test_an_abandoned_auth_log_is_left_for_the_journal_and_nothing_is_missed(self):
        with open(self.p('auth.log'), 'w') as f:
            f.write('old line\n')
        a = self.agent()
        self.scan(a)
        self.assertEqual(a._log_path, self.p('auth.log'))
        old = time.time() - 7200
        os.utime(self.p('auth.log'), (old, old))
        self.fails(5, ago=600)
        self.scan(a)
        self.assertIsNone(a._log_path)
        self.assertEqual(self.kinds(), ['brute-force'])

    def test_a_quiet_auth_log_is_still_used(self):
        with open(self.p('auth.log'), 'w') as f:
            f.write('old line\n')
        old = time.time() - 7200
        os.utime(self.p('auth.log'), (old, old))
        self.add('a message for the other log', 'cron', SYSLOG_FACILITY='3')
        self.assertEqual(L.pick('auth'), self.p('auth.log'))

    def test_a_log_file_that_appears_is_used_without_counting_twice(self):
        a = self.agent()
        self.fails(4)
        self.scan(a)
        with open(self.p('auth.log'), 'w') as f:
            f.write(''.join(f'Dec 23 10:00:0{i} box sshd[7]: Failed password for root from 203.0.113.7 port {i} ssh2\n' for i in range(4)))
        self.scan(a)
        self.assertEqual(a._log_path, self.p('auth.log'))
        self.assertEqual(self.sent, [])

    def test_nothing_is_lost_or_doubled_while_the_log_is_rotated(self):
        def write(n, mode='a'):
            with open(self.p('auth.log'), mode) as f:
                for _ in range(n):
                    self.fails(1)                       # rsyslog and the journal both get every message
                    f.write(f'Dec 23 10:00:00 box sshd[7]: Failed password for root from 203.0.113.7 port {self.n} ssh2\n')
        write(1)
        a = self.agent()
        write(1)
        self.scan(a)
        os.rename(self.p('auth.log'), self.p('auth.log.1'))
        self.fails(1)
        self.scan(a)                                    # the file is gone for a moment
        self.assertIsNone(a._log_path)
        write(2, 'w')
        self.scan(a)
        self.assertEqual(a._log_path, self.p('auth.log'))
        self.assertEqual(len(a._fail_times['203.0.113.7']), 4)
        write(1)
        self.scan(a)
        self.assertEqual(self.kinds(), ['brute-force'])

    # ── the system watcher and the checks before a block ──

    def test_system_messages_come_from_the_journal_without_the_logins(self):
        a = self.agent(R.SyslogAgent)
        self.add('prog[12]: segfault at 0 ip 0 sp 0 error 4', 'kernel', SYSLOG_FACILITY='0', _TRANSPORT='kernel', _PID=None)
        self.add('SYN flooding, says a login message', 'login')
        self.add('SYN flooding, says an audit record', 'audit', SYSLOG_FACILITY='1', _TRANSPORT='audit')
        self.scan(a)
        self.assertEqual(self.kinds(), ['segfault'])

    def test_the_check_before_a_block_counts_the_journal(self):
        self.fails(6, ago=3600)
        self.fails(3, ago=60 * 3600)                     # older than 48 hours
        r = live_checks.check({'type': 'brute-force', 'url': '203.0.113.7'})
        self.assertEqual((r['result'], live_checks.failed_login_count('203.0.113.7')), (live_checks.CONFIRMED, 6), r)
        with open(self.p('calls')) as f:
            self.assertNotIn(' -n ', f.read(), 'a counted read is 20 times slower')

    def test_the_check_is_inconclusive_when_nothing_can_be_read(self):
        with mock.patch.object(LC, 'journal_available', return_value=False):
            r = live_checks.check({'type': 'brute-force', 'url': '203.0.113.7'})
        self.assertEqual(r['result'], live_checks.INCONCLUSIVE)

    def test_a_line_carries_the_time_it_happened(self):
        self.add(list('Failed password for root from 203.0.113.7 port 1 ssh2'.encode()), ago=5)
        line = L.recent_text('auth', 1000)
        self.assertRegex(line, r'^\d{4}-\d\d-\d\dT\S+ box sshd\[77\]: Failed password')
        self.assertLess(abs(datetime.fromisoformat(line.split()[0]).timestamp() - time.time() + 5), 2)


class HelpText(unittest.TestCase):
    @unittest.skipUnless(shutil.which('node'), 'node is not installed here')
    def test_every_auth_log_command_has_a_journal_version(self):
        js = os.path.join(BACKEND, 'static', 'ssai-help.js')
        code = ("global.window=global;require(process.argv[1]);const h=(global.SSAIHelp||module.exports);"
                "console.log(JSON.stringify(h.forFinding({type:'brute-force',url:'203.0.113.7'})))")
        out = subprocess.run(['node', '-e', code, js], capture_output=True, text=True, timeout=30)
        cmds = [c for cause in json.loads(out.stdout)['causes'] for c in cause['cmds'] if 'auth.log' in c]
        self.assertTrue(cmds)
        for c in cmds:
            self.assertRegex(c, re.compile(r'journalctl .*\| grep "', re.S))


if __name__ == '__main__':
    unittest.main()
