#!/usr/bin/env python3
"""The Settings page can be read and got around in: contrast in both themes, sections, links, and nothing pointing at nothing.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_settings_page.py"""
import os
import re
import unittest

TEMPLATES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'templates')


def read(name):
    with open(os.path.join(TEMPLATES, name), encoding='utf-8') as f:
        return f.read()


PAGE = read('settings.html')
MARKUP, SCRIPT = PAGE.split('<script src="/static/ssai-actions.js">')
MENU = read('_settings_menu.html')
DASH = read('dashboard.html')
CSS = MARKUP[MARKUP.index('<style>'):MARKUP.index('</style>')]
IDS = set(re.findall(r'\bid="([\w-]+)"', MARKUP))


def contrast(a, b):
    """WCAG 2 contrast ratio of two #rrggbb colours."""
    def lum(c):
        v = [int(c[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        v = [x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4 for x in v]
        return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]
    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


# what the script draws later: fixed ids, the two agent lists, and one group per coverage function
ALL_IDS = IDS | set(re.findall(r'\bid=\\?"([\w-]+)\\?"', SCRIPT)) | {'agents-on', 'agents-off'} | {'cov-' + f for f in ('identify', 'protect', 'detect', 'respond', 'recover')}


class Readable(unittest.TestCase):
    def themes(self):
        blocks = [dict(re.findall(r'--([\w-]+):\s*(#[0-9a-f]{6})', b)) for b in re.findall(r'\{([^{}]*--bg:[^{}]*)\}', CSS)]
        self.assertEqual(len(blocks), 3)                      # dark, light, and light again for "match this device"
        self.assertEqual(blocks[1], blocks[2], 'the two light themes must be the same')
        return {'dark': blocks[0], 'light': blocks[1]}

    def test_every_text_colour_stands_out_on_every_surface(self):
        """(2026-12-30) Grey 10 px text at 3.4:1 on the old page could not be read."""
        for name, t in self.themes().items():
            for text in ('text', 'muted', 'accent', 'ok', 'warn', 'bad'):
                for surface in ('bg', 'panel', 'raised'):
                    self.assertGreaterEqual(contrast(t[text], t[surface]), 4.5, f'{name}: {text} on {surface}')
            self.assertGreaterEqual(contrast(t['on-primary'], t['primary']), 4.5, name)

    def test_no_tiny_text(self):
        sizes = [float(x) for x in re.findall(r'font(?:-size)?:\s*(?:[\w\s]*?\s)?([\d.]+)px', PAGE)]
        self.assertGreater(len(sizes), 8)
        self.assertGreaterEqual(min(sizes), 12.5)

    def test_the_script_uses_theme_colours_only(self):
        self.assertEqual(re.findall(r'(?:color|background|border[\w-]*)\s*:\s*[^;"]*(?:#[0-9a-f]{3,8}\b|rgba?\()', SCRIPT), [])


    def test_the_dashboard_is_readable_too(self):
        """(2027-01-02) The Developer view had 8 to 11 px text, and grey at 3.7:1."""
        colours = dict(re.findall(r'--([\w-]+):\s*(#[0-9a-f]{6})', DASH[DASH.index(':root {'):DASH.index('* { box-sizing')]))
        for text in ('text', 'text-muted', 'accent', 'green', 'yellow', 'orange', 'red', 'purple', 'critical', 'ai', 'gh', 'scout'):
            for surface in ('bg', 'surface', 'surface2', 'surface3'):
                self.assertGreaterEqual(contrast(colours[text], colours[surface]), 4.5, f'{text} on {surface}')
        for page in (DASH, read('setup.html')):
            self.assertGreaterEqual(min(float(x) for x in re.findall(r'font-size:\s*([\d.]+)px', page)), 12)


class SideMenu(unittest.TestCase):
    """One menu of settings, in Settings and in the Developer view."""
    def render(self, signed_in):
        import jinja2
        env = jinja2.Environment(loader=jinja2.FileSystemLoader(TEMPLATES), autoescape=True)
        env.policies['json.dumps_kwargs'] = {}
        return {n: env.get_template(n).render(signed_in=signed_in, readonly=not signed_in, csrf_token='x', csp_nonce='n', version='v1', build='b') for n in ('settings.html', 'dashboard.html')}

    def nav(self, page, name):
        start = page.index(f'id="{name}"')
        return re.findall(r'<a [^>]*href="([^"]+)"', page[start:page.index('</nav>', start)])

    def test_every_part_in_the_menu_exists(self):
        links = self.nav(self.render(True)['settings.html'], 'nav')
        self.assertGreater(len(links), 30)
        self.assertEqual(len(links), len(set(links)))
        self.assertEqual({x.lstrip('#') for x in links} - ALL_IDS, set())

    def test_the_coverage_groups_are_the_ones_the_hub_reports(self):
        import sys
        sys.path.insert(0, os.path.dirname(TEMPLATES))
        import attack_map
        groups = {f.lower() for f in attack_map.FUNCTIONS}
        self.assertEqual(set(re.findall(r"'cov-([a-z]+)'", MENU)), groups | {'attack'})

    def test_the_developer_view_has_the_same_settings_and_its_own_parts(self):
        pages = self.render(True)
        here, dev = self.nav(pages['settings.html'], 'nav'), self.nav(pages['dashboard.html'], 'dev-nav')
        self.assertEqual([x for x in dev if x.startswith('/settings')], ['/settings' + x for x in here])
        own = [x[1:] for x in dev if x.startswith('#')]
        self.assertGreater(len(own), 7)
        self.assertEqual(set(own) - set(re.findall(r'\bid="([\w-]+)"', pages['dashboard.html'])), set())
        nav = pages['dashboard.html'][pages['dashboard.html'].index('id="dev-nav"'):]
        for what in re.findall(r'data-(?:count-of|with)="([\w-]+)"', nav[:nav.index('</nav>')]):
            self.assertIn(f'id="{what}"', pages['dashboard.html'])

    def test_a_viewer_who_is_not_signed_in_gets_no_settings_links(self):
        self.assertEqual([x for x in self.nav(self.render(False)['dashboard.html'], 'dev-nav') if 'settings' in x], [])


class Sections(unittest.TestCase):
    def test_the_menu_and_the_sections_match(self):
        menu = re.findall(r"\{\{ section\('([\w-]+)'", MENU)
        self.assertGreater(len(menu), 7)
        self.assertEqual(menu, re.findall(r'<section class="page" id="([\w-]+)"', MARKUP))
        self.assertEqual(len(re.findall(r'<section class="page" id="[\w-]+">', MARKUP)), 1)       # one shown before the script runs

    def test_links_into_the_page_lead_somewhere(self):
        links = set(re.findall(r'/settings#([\w-]+)', read('dashboard.html'))) | set(re.findall(r'href="#([\w-]+)"', MARKUP))
        self.assertIn('auto-card', links)
        self.assertEqual(links - ALL_IDS, set())

    def test_the_script_looks_for_nothing_that_is_missing(self):
        wanted = set(re.findall(r"getElementById\('([\w-]+)'\)", SCRIPT)) | set(re.findall(r"redraw\('([\w-]+)'", SCRIPT))
        made = set(re.findall(r'\bid="([\w-]+)"', SCRIPT))
        self.assertGreater(len(wanted), 25)
        self.assertEqual(wanted - IDS - made, set())

    def test_every_box_to_type_in_says_what_it_is_for(self):
        for tag in re.findall(r'<input[^>]*>', PAGE):
            at = PAGE.index(tag)
            self.assertTrue('aria-label=' in tag or PAGE.rfind('<label', 0, at) > PAGE.rfind('</label>', 0, at), tag)


if __name__ == '__main__':
    unittest.main(verbosity=2)
