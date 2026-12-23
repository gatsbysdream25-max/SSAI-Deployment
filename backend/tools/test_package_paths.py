#!/usr/bin/env python3
"""Both installers refuse a package with a path outside its folder, wherever it is in a large package (2026-12-22).
`tar | grep -q` under pipefail said "nothing bad" when the bad path came early: grep stopped, tar died of the closed pipe.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_package_paths.py"""
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest

DEPLOY = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), 'deploy')
SCRIPTS = ('update-package.sh', 'get-ssai.sh')


def inspect(script, work):
    """Run only unpack_and_inspect() from `script` on work/package.tar.gz."""
    code = ('set -euo pipefail\ndie() { echo "DIE: $*"; exit 1; }\nWORK="$1"; LATEST=v1; TAG=v1\n'
            'eval "$(sed -n \'/^unpack_and_inspect() {/,/^}/p\' "$2")"\nunpack_and_inspect\necho ACCEPTED\n')
    return subprocess.run(['bash', '-c', code, 'bash', work, os.path.join(DEPLOY, script)],
                          capture_output=True, text=True, timeout=120).stdout


@unittest.skipUnless(os.name == 'posix' and shutil.which('tar'), 'needs bash and tar on Linux')
class PackagePaths(unittest.TestCase):
    def package(self, first=None):
        work = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        names = [first] if first else []
        names += ['SwarmSentinel/' + n for n in ('backend/app.py', 'deploy/update-package.sh', 'deploy/install.sh', 'VERSION')]
        names += [f'SwarmSentinel/filler/{"x" * 80}-{i}' for i in range(20000)]       # a listing far larger than a pipe holds
        with tarfile.open(os.path.join(work, 'package.tar.gz'), 'w:gz', compresslevel=1) as t:
            for name in names:
                body = b'v1 (abc)\n' if name.endswith('VERSION') else b''
                info = tarfile.TarInfo(name)
                info.size = len(body)
                t.addfile(info, io.BytesIO(body))
        return work

    def test_a_bad_path_at_the_start_of_a_large_package_is_refused(self):
        for bad in ('../evil', '/etc/evil', 'SwarmSentinel/../../evil'):
            for script in SCRIPTS:
                with self.subTest(script=script, bad=bad):
                    out = inspect(script, self.package(bad))
                    self.assertIn('outside its own folder', out)
                    self.assertNotIn('ACCEPTED', out)

    def test_a_good_large_package_is_accepted(self):
        for script in SCRIPTS:
            self.assertIn('ACCEPTED', inspect(script, self.package()))

    def test_a_damaged_package_is_refused_with_a_reason(self):
        work = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        with open(os.path.join(work, 'package.tar.gz'), 'w') as f:
            f.write('not a package')
        for script in SCRIPTS:
            self.assertIn('cannot be read', inspect(script, work))

    def test_a_wrong_target_folder_gets_the_real_reason(self):
        out = subprocess.run(['bash', os.path.join(DEPLOY, 'update-package.sh'), '--target', tempfile.gettempdir()],
                             capture_output=True, text=True, timeout=60)
        self.assertIn('is not a SwarmSentinel install', out.stderr)
        self.assertNotIn('command not found', out.stderr)


if __name__ == '__main__':
    unittest.main()
