"""The version a person sees: on the dashboard, in Settings and in /health. No network."""
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fleet  # noqa: E402


class DisplayVersion(unittest.TestCase):
    def shown(self, files, env=None):
        with tempfile.TemporaryDirectory() as root:
            for name, text in files.items():
                with open(os.path.join(root, name), 'w', encoding='utf-8') as handle:
                    handle.write(text)
            with mock.patch.object(fleet, '_ROOT', root), mock.patch.dict(os.environ, {'SSAI_VERSION': '', **(env or {})}):
                return fleet.display_version()

    def test_release_package(self):
        self.assertEqual(self.shown({'VERSION': 'v0.1.16 (61f4bf2b75c9)\n', 'CHANGELOG.md': '## x (v0.1.2): y\n'}), 'v0.1.16')

    def test_git_checkout_uses_the_changelog(self):
        self.assertEqual(self.shown({'CHANGELOG.md': '# C\n\n## 2026-12-24 (v0.1.16): a\n\n## 2026-12-01 (v0.1.15): b\n'}), 'v0.1.16')

    def test_unreleased_changes_are_marked(self):
        self.assertEqual(self.shown({'CHANGELOG.md': '## Unreleased: z\n## 2026-12-24 (v0.1.16): a\n'}), 'v0.1.16+')

    def test_nothing_known_and_docker(self):
        self.assertEqual(self.shown({}), 'unknown')
        self.assertEqual(self.shown({'VERSION': 'v1.0.0'}, {'SSAI_VERSION': 'v2.0.0<script>'}), 'v2.0.0script')

    def test_this_repository_has_a_release_number(self):
        with mock.patch.dict(os.environ, {'SSAI_VERSION': ''}):
            self.assertRegex(fleet.display_version(), r'^v\d+\.\d+\.\d+\+?$')


class Pages(unittest.TestCase):
    def test_dashboard_and_health_show_it(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(here, 'templates', 'dashboard.html'), encoding='utf-8') as handle:
            page = handle.read()
        self.assertIn('id="hub-version"', page)
        self.assertIn('{{ version }}', page)
        for tag in re.findall(r'<script[^>]*>', page):       # the security policy silently blocks any other script
            self.assertTrue('src=' in tag or 'nonce="{{ csp_nonce }}"' in tag, tag)
        with open(os.path.join(here, 'app.py'), encoding='utf-8') as handle:
            app = handle.read()
        self.assertIn('"version": fleet.display_version()', app)
        self.assertNotIn('0.3.0', app)


if __name__ == '__main__':
    unittest.main()
