#!/usr/bin/env python3
"""HostHealthAgent file integrity: SHA-256 content hashes in the baseline (2026-11-15 sync).
Run:  swarmsentinel-env/bin/python3 backend/tools/test_file_integrity.py"""
import json
import logging
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(os.path.dirname(HERE), 'agents'), os.path.dirname(HERE)]
import agent_runner as R  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.f = os.path.join(self.dir, 'sshd_config')
        with open(self.f, 'w') as fh:
            fh.write('PermitRootLogin no\nPasswordAuthentication no\n')
        self.baseline = os.path.join(self.dir, 'baseline.json')

    def agent(self, paths=None):
        a = R.HostHealthAgent.__new__(R.HostHealthAgent)
        a.log = logging.getLogger('test-file-integrity')
        a.sent = []
        a._submit = lambda **k: a.sent.append(k)
        a.WATCH_PATHS = paths or [self.f]
        a.BASELINE_PATH = self.baseline
        a.EVIDENCE_LOGS = ()
        a.setup()
        return a

    def rewrite(self, text, keep_time=False):
        st = os.stat(self.f)
        with open(self.f, 'w') as fh:
            fh.write(text)
        if keep_time:
            os.utime(self.f, ns=(st.st_atime_ns, st.st_mtime_ns))

    def bump_time(self):
        st = os.stat(self.f)
        os.utime(self.f, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))


class ContentHashes(Base):
    def test_edit_with_size_and_timestamp_restored_is_a_high_alert(self):
        a = self.agent()
        self.rewrite('PermitRootLogin no\nPasswordAuthentication ok\n', keep_time=True)   # same length, time put back
        a._check_files()
        self.assertEqual(len(a.sent), 1)
        self.assertEqual(a.sent[0]['severity'], 'high')
        self.assertIn('Contents', a.sent[0]['description'])
        self.assertIn('restored', a.sent[0]['description'])

    def test_touch_is_silent(self):
        a = self.agent()
        self.bump_time()
        a._check_files()
        self.assertEqual(a.sent, [])

    def test_identical_rewrite_is_silent(self):
        a = self.agent()
        tmp = self.f + '.new'
        with open(self.f) as src, open(tmp, 'w') as dst:
            dst.write(src.read())
        os.replace(tmp, self.f)                                     # new inode, same bytes (what editors and installers do)
        self.bump_time()
        a._check_files()
        self.assertEqual(a.sent, [])

    def test_ordinary_edit_is_reported(self):
        a = self.agent()
        self.rewrite('PermitRootLogin yes\nPasswordAuthentication yes\nPort 2222\n')
        self.bump_time()
        a._check_files()
        self.assertEqual(len(a.sent), 1)
        self.assertEqual(a.sent[0]['severity'], 'medium')
        self.assertIn('Contents of', a.sent[0]['description'])

    def test_mode_change_always_alerts(self):
        a = self.agent()
        os.chmod(self.f, 0o666)
        a._check_files()
        self.assertEqual(len(a.sent), 1)
        self.assertEqual(a.sent[0]['severity'], 'high')
        self.assertIn('mode', a.sent[0]['description'])

    def test_baseline_saves_hashes_and_survives_a_restart(self):
        self.agent()
        with open(self.baseline) as fh:
            saved = json.load(fh)
        self.assertIn(self.f, saved['hashes'])
        self.rewrite('PermitRootLogin no\nPasswordAuthentication ok\n', keep_time=True)
        b = self.agent()                                           # a restart: the baseline comes from disk
        b._check_files()
        self.assertEqual(len(b.sent), 1)
        self.assertIn('while the agent was not running', b.sent[0]['description'])


class OldBaseline(Base):
    def test_baseline_from_before_hashes_still_alerts_on_metadata_change(self):
        st = os.stat(self.f)
        with open(self.baseline, 'w') as fh:                       # the 6-field format, no 'hashes' key
            json.dump({'sigs': {self.f: [st.st_mtime_ns, st.st_size, st.st_ino, st.st_mode, st.st_uid, st.st_gid]},
                       'gone': []}, fh)
        a = self.agent()
        self.bump_time()
        a._check_files()
        self.assertEqual(len(a.sent), 1)
        self.assertIn('mtime', a.sent[0]['description'])
        a.sent.clear()
        self.bump_time()                                            # the hash is stored now: a second touch is silent
        a._check_files()
        self.assertEqual(a.sent, [])


class AccountFiles(Base):
    def test_harmless_account_change_is_not_reported(self):
        a = self.agent()
        with mock.patch.object(R.change_evidence, 'ACCOUNT_FILES', (self.f,)), \
             mock.patch.object(R.change_evidence, 'assess', return_value={'harmless': True, 'reason': 'package run', 'changes': ['added svc']}):
            self.rewrite('PermitRootLogin no\nPasswordAuthentication no\nextra\n')
            self.bump_time()
            a._check_files()
        self.assertEqual(a.sent, [])

    def test_unexplained_account_change_is_reported_with_the_reason(self):
        a = self.agent()
        with mock.patch.object(R.change_evidence, 'ACCOUNT_FILES', (self.f,)), \
             mock.patch.object(R.change_evidence, 'assess', return_value={'harmless': False, 'reason': 'the password of alice was changed', 'changes': ['password-changed alice']}):
            self.rewrite('PermitRootLogin no\nPasswordAuthentication no\nextra\n')
            self.bump_time()
            a._check_files()
        self.assertEqual(len(a.sent), 1)
        self.assertIn('password of alice', a.sent[0]['description'])

    def test_mode_change_on_an_account_file_is_never_excused(self):
        a = self.agent()
        with mock.patch.object(R.change_evidence, 'ACCOUNT_FILES', (self.f,)), \
             mock.patch.object(R.change_evidence, 'assess', return_value={'harmless': True, 'reason': 'x', 'changes': []}):
            os.chmod(self.f, 0o666)
            a._check_files()
        self.assertEqual(len(a.sent), 1)
        self.assertEqual(a.sent[0]['severity'], 'high')


class OwnUpdate(Base):
    """An update replaces app.py. It is recorded as low only when the version changed and the file is the one the release ships."""
    def setUp(self):
        super().setUp()
        self.app = os.path.join(self.dir, 'backend', 'app.py')
        os.makedirs(os.path.dirname(self.app))
        self.release('v1', 'old code')
        p = mock.patch.object(R.HostHealthAgent, 'OWN_CODE', self.app, create=True)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch('lineage.code_version', lambda: open(os.path.join(self.dir, 'VERSION')).read())
        p.start()
        self.addCleanup(p.stop)

    def release(self, version, code, shipped=None):
        import hashlib
        for name, text in (('VERSION', version), ('backend/app.py', code),
                           ('RELEASE-SHA256', hashlib.sha256((shipped or code).encode()).hexdigest() + '\n')):
            with open(os.path.join(self.dir, name), 'w') as fh:
                fh.write(text)

    def after(self, *release, restart=True, **kw):
        a = self.agent([self.app])
        a._check_files()
        self.release(*release, **kw)
        if restart:
            a = self.agent([self.app])
        a._check_files()
        return a

    def test_an_update_is_recorded_as_low_and_says_which(self):
        for restart in (True, False):
            self.release('v1', 'old code')
            if os.path.exists(self.baseline):
                os.remove(self.baseline)
            sent = self.after('v2', 'new code, longer', restart=restart).sent
            self.assertEqual([x['severity'] for x in sent], ['low'])
            self.assertIn('v1 to v2', sent[0]['description'])

    def with_modes(self, before, after, **kw):
        os.chmod(self.app, before)
        a = self.agent([self.app])
        a._check_files()
        self.release('v2', 'new code, longer', **kw)
        os.chmod(self.app, after)
        a._check_files()
        return [x['severity'] for x in a.sent]

    def test_an_update_that_only_takes_permissions_away_is_low(self):
        self.assertEqual(self.with_modes(0o664, 0o644), ['low'])

    def test_an_update_that_leaves_the_contents_alone_but_takes_permissions_away_is_low(self):
        os.chmod(self.app, 0o664)
        a = self.agent([self.app])
        a._check_files()
        self.release('v2', 'old code')
        os.chmod(self.app, 0o644)
        a._check_files()
        self.assertEqual([x['severity'] for x in a.sent], ['low'])
        os.chmod(self.app, 0o600)                                       # no update this time
        a._check_files()
        self.assertEqual([x['severity'] for x in a.sent], ['low', 'high'])

    def test_an_update_that_adds_a_permission_still_alerts(self):
        for mode in (0o666, 0o755, 0o4644):
            with self.subTest(oct(mode)):
                self.release('v1', 'old code')
                if os.path.exists(self.baseline):
                    os.remove(self.baseline)
                self.assertEqual(self.with_modes(0o644, mode), ['high'])

    def test_fewer_permissions_do_not_excuse_other_contents(self):
        self.assertEqual(self.with_modes(0o664, 0o644, shipped='something else'), ['high'])

    def test_an_edit_without_an_update_still_alerts(self):
        self.assertEqual([x['severity'] for x in self.after('v1', 'evil code, longer').sent], ['medium'])

    def test_a_file_that_is_not_the_released_one_still_alerts(self):
        self.assertEqual([x['severity'] for x in self.after('v2', 'evil code, longer', shipped='new code').sent], ['medium'])

    def test_one_update_explains_one_change(self):
        a = self.after('v2', 'new code, longer')
        self.release('v2', 'edited afterwards, longer still')          # even with a forged fingerprint: the version did not change
        a._check_files()
        self.assertEqual([x['severity'] for x in a.sent], ['low', 'medium'])

    def test_the_first_update_from_a_version_that_kept_no_release_name(self):
        self.agent([self.app])._check_files()
        doc = json.load(open(self.baseline))
        doc.pop('release', None)
        json.dump(doc, open(self.baseline, 'w'))
        self.release('v2', 'new code, longer')
        a = self.agent([self.app])
        a._check_files()
        self.assertEqual([x['severity'] for x in a.sent], ['low'])

    def test_no_fingerprint_means_the_old_alert(self):
        a = self.agent([self.app])
        a._check_files()
        self.release('v2', 'new code, longer')
        os.remove(os.path.join(self.dir, 'RELEASE-SHA256'))
        a._check_files()
        self.assertEqual([x['severity'] for x in a.sent], ['medium'])


if __name__ == '__main__':
    unittest.main()
