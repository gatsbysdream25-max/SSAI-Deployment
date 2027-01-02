#!/usr/bin/env python3
"""The light theme reaches every part of the dashboard and the setup page, and can be read.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_themes.py"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_settings_page import contrast, read  # noqa: E402

STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'static')
with open(os.path.join(STATIC, 'ssai-light.css'), encoding='utf-8') as f:
    LIGHT = re.sub(r'/\*.*?\*/', '', f.read(), flags=re.S)
RULES = [(' '.join(s.split()), b) for s, b in re.findall(r'([^{}]+)\{([^{}]*)\}', LIGHT)]
PREFIX = ':root[data-scheme="light"]'
# dark in both themes on purpose: a tooltip, the veil behind a dialog, white on violet, and two animation steps
SAME_IN_BOTH = {'#ssai-tip', '#identify-modal', '.badge-count', 'to', 'from'}


def covered():
    out = set()
    for selector, _ in RULES:
        s = selector.replace(PREFIX, '').strip()
        group = re.fullmatch(r':is\((.*)\)', s)
        out |= {x.strip() for x in (group[1] if group else s).split(',')}
    return out


class LightTheme(unittest.TestCase):
    def test_every_fixed_colour_has_a_light_partner(self):
        have = covered()
        for page in ('dashboard.html', 'setup.html'):
            html = read(page)
            css = re.sub(r'/\*.*?\*/', '', html[html.index('<style>') + 7:html.index('</style>')], flags=re.S)
            for selector, body in re.findall(r'([^{}]+)\{([^{}]*)\}', css):
                selector = ' '.join(selector.split())
                fixed = re.search(r'#[0-9a-fA-F]{3,8}\b|rgba?\(', re.sub(r'var\(--[\w-]+,[^()]*\)', '', body))
                if fixed and selector != ':root' and selector not in SAME_IN_BOTH:
                    self.assertIn(selector, have, f'{page}: {selector} stays dark in the light theme')

    def test_every_dark_theme_colour_has_a_light_value(self):
        light = dict(re.findall(r'--([\w-]+):\s*(#[0-9a-f]{6})', next(b for s, b in RULES if s == PREFIX)))
        for page in ('dashboard.html', 'setup.html'):
            for name in re.findall(r'--([\w-]+):\s*#[0-9a-f]{6}', read(page)):
                self.assertIn(name, light, page)
        for text in ('text', 'text-muted', 'accent', 'green', 'yellow', 'orange', 'red', 'purple', 'critical', 'scout', 'ai', 'gh', 'cyan'):
            for surface in ('bg', 'surface', 'surface2', 'surface3', 'panel', 'card'):
                self.assertGreaterEqual(contrast(light[text], light[surface]), 4.5, f'{text} on {surface}')
        for filled in ('accent', 'accent2', 'red'):
            self.assertGreaterEqual(contrast('#ffffff', light[filled]), 4.5, filled)

    def test_labels_can_be_read(self):
        seen = 0
        for selector, body in RULES:
            pair = re.search(r'background: (#[0-9a-f]{6}).*?[; ]color: (#[0-9a-f]{6})', body)
            if pair:
                seen += 1
                self.assertGreaterEqual(contrast(*pair.groups()), 4.5, selector)
        self.assertGreaterEqual(seen, 9)

    def test_every_page_loads_the_theme_before_its_styles(self):
        for page in ('dashboard.html', 'setup.html', 'settings.html'):
            html = read(page)
            self.assertLess(html.index('/static/ssai-theme.js'), html.index('<style>'), page)
        for page in ('dashboard.html', 'settings.html'):
            self.assertIn('data-theme-choice', read(page), page)

    def test_the_dashboard_script_uses_theme_colours_only(self):
        html = read('dashboard.html')
        scripts = ''.join(re.findall(r'<script[^>]*>(.*?)</script>', html, flags=re.S))
        self.assertEqual(re.findall(r"'#[0-9a-fA-F]{6}'|(?:color|background)\s*:\s*#[0-9a-fA-F]{3,6}", scripts), [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
