#!/usr/bin/env python3
"""atomic_file: state files written safely by several writers at once (2026-11-27; the lab hub logged "provider check
result not saved: No such file or directory: ...provider_check.json.tmp" when two writers shared one temporary name).
Run:  swarmsentinel-env/bin/python3 backend/tools/test_atomic_file.py"""
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(os.path.dirname(HERE), 'agents'), os.path.dirname(HERE)]
import atomic_file as A  # noqa: E402


class AtomicFile(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, 'sub', 'state.json')

    def leftovers(self):
        return [n for n in os.listdir(os.path.dirname(self.path)) if n != 'state.json']

    def test_many_writers_at_once_never_fail_and_leave_one_whole_file(self):
        errors = []

        def writer(n):
            try:
                for i in range(40):
                    A.write_json(self.path, {'writer': n, 'i': i, 'pad': 'x' * 2000})
            except Exception as e:                      # the old shared '.tmp' name failed here
                errors.append(e)
        threads = [threading.Thread(target=writer, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        with open(self.path) as f:
            doc = json.load(f)                          # whole, from one writer
        self.assertEqual(len(doc['pad']), 2000)
        self.assertEqual(self.leftovers(), [])

    def test_the_mode_is_what_the_caller_asks_for(self):
        old = os.umask(0o077)                           # even a strict umask does not hide a file others must read
        try:
            A.write_json(self.path, {'a': 1})
        finally:
            os.umask(old)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o644)
        A.write_json(self.path, {'a': 2}, mode=0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_a_failed_write_keeps_the_old_file_and_leaves_no_temporary_file(self):
        A.write_json(self.path, {'old': True})
        with mock.patch.object(A.os, 'replace', side_effect=OSError('disk full')):
            with self.assertRaises(OSError):
                A.write_json(self.path, {'new': True})
        with open(self.path) as f:
            self.assertEqual(json.load(f), {'old': True})
        self.assertEqual(self.leftovers(), [])

    def test_json_options_pass_through(self):
        A.write_json(self.path, {'a': 1}, indent=2)
        with open(self.path) as f:
            self.assertEqual(f.read(), '{\n  "a": 1\n}')


class Callers(unittest.TestCase):
    """The state files that used a shared '<file>.tmp' now go through atomic_file, keeping their modes."""
    def test_provider_check_is_readable_by_the_dashboard_user(self):
        import provider_check
        path = os.path.join(tempfile.mkdtemp(), 'provider_check.json')
        with mock.patch.object(provider_check, 'state_path', return_value=path):
            provider_check.save([{'id': 'groq', 'ok': True}])
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o644)       # written by root agents, read by the web app

    def test_break_glass_state_stays_private(self):
        import break_glass
        path = os.path.join(tempfile.mkdtemp(), 'break_glass.json')
        break_glass._write({'engaged': False}, path)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_no_state_file_writer_uses_a_shared_temporary_name(self):
        backend = os.path.dirname(HERE)
        found = []
        for root, _, files in os.walk(backend):
            if os.sep + 'tools' in root or '__pycache__' in root:
                continue
            for name in files:
                if name.endswith('.py') and name != 'atomic_file.py':
                    with open(os.path.join(root, name), encoding='utf-8') as f:
                        for no, line in enumerate(f, 1):
                            if ("+ '.tmp'" in line or '+ ".tmp"' in line) and not line.lstrip().startswith('#'):
                                found.append(f'{name}:{no}')
        self.assertEqual(found, [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
