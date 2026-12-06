#!/usr/bin/env python3
"""SIEM export (gap list): a read-only feed of findings in JSON lines, CEF and Splunk HEC form, polled by id.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_siem_export.py"""
import json
import os
import re
import sys
import tempfile
import unittest
from datetime import datetime, timezone

_TMP = tempfile.mkdtemp()
os.environ['DATA_DIR'] = _TMP
os.environ['DATABASE_URL'] = f'sqlite:///{_TMP}/export-test.db'
os.environ['SSAI_API_KEY'] = 'export-test-admin-key'
os.environ['SSAI_PROVIDER_CHECK'] = '0'
os.environ.pop('SSAI_EXPORT_KEY', None)

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(BACKEND, 'agents'), BACKEND]
ADMIN = {'X-API-Key': 'export-test-admin-key'}
EXPORT_KEY = 'export-feed-key-0123456789'


class Export(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import app as appmod
        if _TMP not in appmod.app.config['SQLALCHEMY_DATABASE_URI']:
            raise RuntimeError('refusing to run against a non-test database')
        cls.app, cls.db = appmod.app, appmod.db
        cls.app.config['TESTING'] = True
        from models import Threat
        cls.Threat = Threat
        with cls.app.app_context():
            cls.db.create_all()
            verdict = {'consensus': {'consensus_verdict': 'malicious', 'consensus_severity': 'HIGH', 'confidence': 81,
                                     'ai_count': 3, 'families_agreeing': 2, 'mitre_ttps': ['T1110'],
                                     'positions': [{'model': 'x', 'text': 'long model text is not exported'}]}}
            rows = [
                dict(url='203.0.113.7', type='ssh-brute-force', severity='high', detected_by='AuthLogAgent', node_id='hub',
                     description='SSH brute force from 203.0.113.7. 9 failures in 10 minutes', ai_analyzed=True,
                     ai_verdict=json.dumps(verdict)),
                dict(url='https://bad.example/x|y=z', type='phishing-email', severity='low', status='resolved',
                     detected_by='browser-extension-chrome', description='Line one\nline two | pipe = equals \\ slash'),
                dict(url='[2001:db8::5]:443', type='c2-connection', severity='critical', detected_by='ConnectionMonitor',
                     description='Outbound to a known C2 address'),
                dict(url='', type='host-health', severity='info', detected_by='HostHealthAgent', description='Disk 81% full'),
            ]
            for r in rows:
                cls.db.session.add(Threat(timestamp=datetime(2026, 11, 18, 12, 0, tzinfo=timezone.utc), **r))
            cls.db.session.commit()
            cls.ids = [t.id for t in Threat.query.order_by(Threat.id).all()]

    def get(self, query='', headers=None):
        return self.app.test_client().get('/api/export/findings' + query, headers=ADMIN if headers is None else headers)

    def test_strangers_are_refused_and_the_export_key_is_off_until_set(self):
        self.assertEqual(self.get(headers={}).status_code, 401)
        self.assertEqual(self.get(headers={'X-Export-Key': EXPORT_KEY}).status_code, 401)
        os.environ['SSAI_EXPORT_KEY'] = 'too-short'
        try:
            self.assertEqual(self.get(headers={'X-Export-Key': 'too-short'}).status_code, 401)
        finally:
            os.environ.pop('SSAI_EXPORT_KEY')

    def test_the_export_key_reads_the_feed_and_nothing_else(self):
        os.environ['SSAI_EXPORT_KEY'] = EXPORT_KEY
        try:
            c = self.app.test_client()
            self.assertEqual(c.get('/api/export/findings', headers={'X-Export-Key': EXPORT_KEY}).status_code, 200)
            self.assertEqual(c.get('/api/export/findings', headers={'X-Export-Key': EXPORT_KEY + 'x'}).status_code, 401)
            for path in ('/api/summary', '/api/auto/settings', '/api/remediation/', '/api/threats/'):
                self.assertIn(c.get(path, headers={'X-Export-Key': EXPORT_KEY}).status_code, (401, 403, 404, 405), path)
            r = c.post(f'/api/threats/{self.ids[0]}/dismiss', headers={'X-Export-Key': EXPORT_KEY})
            self.assertIn(r.status_code, (401, 403))
        finally:
            os.environ.pop('SSAI_EXPORT_KEY')

    def test_jsonl_has_stable_fields_and_only_the_verdict_outcome(self):
        r = self.get('?format=jsonl')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.mimetype, 'application/x-ndjson')
        rows = [json.loads(line) for line in r.get_data(as_text=True).splitlines()]
        self.assertEqual([x['id'] for x in rows], self.ids)
        first = rows[0]
        for field in ('id', 'time', 'last_seen', 'severity', 'type', 'status', 'target', 'detected_by', 'node', 'description'):
            self.assertIn(field, first)
        self.assertEqual(first['time'], '2026-11-18T12:00:00Z')
        self.assertEqual(first['ai_verdict'], {'verdict': 'malicious', 'severity': 'HIGH', 'confidence': 81, 'models': 3,
                                               'families_agreeing': 2, 'mitre': ['T1110']})
        self.assertNotIn('long model text', r.get_data(as_text=True))
        self.assertEqual(r.headers['X-SSAI-Next-After-Id'], str(self.ids[-1]))

    def test_polling_by_id_returns_only_what_is_new(self):
        r = self.get(f'?after_id={self.ids[1]}&limit=1')
        rows = r.get_data(as_text=True).splitlines()
        self.assertEqual([json.loads(x)['id'] for x in rows], [self.ids[2]])
        self.assertEqual(r.headers['X-SSAI-Next-After-Id'], str(self.ids[2]))
        r = self.get(f'?after_id={self.ids[-1]}')
        self.assertEqual(r.get_data(as_text=True), '')
        self.assertEqual(r.headers['X-SSAI-Next-After-Id'], str(self.ids[-1]))     # nothing new: the cursor stays put

    def test_min_severity_filters(self):
        rows = [json.loads(x) for x in self.get('?min_severity=high').get_data(as_text=True).splitlines()]
        self.assertEqual(sorted(x['severity'] for x in rows), ['critical', 'high'])
        self.assertEqual(self.get('?min_severity=bogus').status_code, 400)
        self.assertEqual(self.get('?format=xml').status_code, 400)

    def test_cef_is_one_escaped_line_per_finding(self):
        text = self.get('?format=cef').get_data(as_text=True)
        lines = text.splitlines()
        self.assertEqual(len(lines), 4)                                       # the newline inside a description is escaped
        for line in lines:
            self.assertTrue(line.startswith('CEF:0|SwarmSentinel|SSAI|'))
        brute, phish, c2, _ = lines
        self.assertIn('|ssh-brute-force|SSH brute force from 203.0.113.7|8|', brute)
        self.assertIn('src=203.0.113.7', brute)
        self.assertIn('|10|', c2)
        self.assertIn('src=2001:db8::5', c2)
        self.assertIn('request=https://bad.example/x|y\\=z', phish)            # '=' escaped in an extension value
        self.assertIn('msg=Line one\\nline two | pipe \\= equals \\\\ slash', phish)
        header = re.split(r'(?<!\\)\|', phish)                            # split on unescaped pipes only
        self.assertEqual(header[6], '3')                                     # low

    def test_hec_events_are_ready_for_splunk(self):
        lines = self.get('?format=hec').get_data(as_text=True).splitlines()
        ev = json.loads(lines[0])
        self.assertEqual(ev['sourcetype'], 'swarmsentinel:finding')
        self.assertEqual(ev['host'], 'hub')
        self.assertEqual(ev['event']['type'], 'ssh-brute-force')

    def test_reading_the_feed_changes_nothing(self):
        before = self.get().get_data()
        self.get('?format=cef')
        self.get('?format=hec')
        self.assertEqual(self.get().get_data(), before)


    # ── STIX 2.1 (2026-11-27) ──
    def test_stix_is_one_bundle_with_an_indicator_only_for_shareable_findings(self):
        r = self.get('?format=stix')
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers['Content-Type'], 'application/stix+json;version=2.1')
        bundle = json.loads(r.get_data(as_text=True))
        self.assertEqual(bundle['type'], 'bundle')
        self.assertEqual(bundle['objects'][0]['type'], 'identity')
        inds = [o for o in bundle['objects'] if o['type'] == 'indicator']
        # 203.0.113.7 and 2001:db8::5 are documentation addresses (never public), the disk finding names nothing outside:
        # only the URL is shareable.
        self.assertEqual([i['pattern'] for i in inds], ["[url:value = 'https://bad.example/x|y=z']"])
        self.assertEqual(inds[0]['created_by_ref'], bundle['objects'][0]['id'])
        self.assertEqual(r.headers['X-SSAI-Next-After-Id'], str(self.ids[-1]))       # the cursor works the same way

    def test_stix_indicator_ids_are_stable_so_a_second_export_updates_the_same_object(self):
        a = json.loads(self.get('?format=stix').get_data(as_text=True))
        b = json.loads(self.get('?format=stix').get_data(as_text=True))
        self.assertEqual([o['id'] for o in a['objects']], [o['id'] for o in b['objects']])
        self.assertNotEqual(a['id'], b['id'])                                       # each bundle is its own envelope


class StixPieces(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from routes import export
        cls.E = export

    def rec(self, **kw):
        base = {'id': 7, 'time': '2026-11-18T12:00:00Z', 'last_seen': '2026-11-19T08:00:00Z', 'times_seen': 3,
                'severity': 'high', 'type': 'intel-match', 'status': 'active', 'target': '50.16.16.211',
                'real_source': '', 'detected_by': 'SocketWatchAgent', 'node': 'hub', 'description': 'd',
                'ai_analyzed': True, 'ai_verdict': {'verdict': 'malicious', 'confidence': 81, 'mitre': ['T1071.001', 'bad']}}
        base.update(kw)
        return base

    def test_patterns_for_each_kind_of_target(self):
        P = self.E.stix_pattern
        self.assertEqual(P('50.16.16.211'), "[ipv4-addr:value = '50.16.16.211']")
        self.assertEqual(P('50.16.16.211:443'), "[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value "
                                                "= '50.16.16.211' AND network-traffic:dst_port = 443]")
        self.assertEqual(P('2a00:1450:4001:80b::200e'), "[ipv6-addr:value = '2a00:1450:4001:80b::200e']")
        self.assertEqual(P('evil-cdn.example.com'), "[domain-name:value = 'evil-cdn.example.com']")
        self.assertEqual(P("http://evil.example.com/a'b"), "[url:value = 'http://evil.example.com/a\\'b']")

    def test_nothing_internal_masked_or_allowlisted_is_shared(self):
        for target in ('192.168.xxx.xxx:8080', '192.168.xxx.xxx', '10.0.0.5', 'fd12:3456:xxxx::', 'nas.local',
                       'pihole://192.168.xxx.xxx:8080', 'node://srv1?quiet-since=x', '8.8.8.8', '1.1.1.1:53',
                       'http://10.0.0.5/admin', 'http://192.168.xxx.xxx/x', '/etc/shadow', '', None, 'x' * 3000):
            self.assertIsNone(self.E.stix_pattern(target), target if target is None else target[:40])

    def test_an_indicator_carries_the_verdict_and_mitre_techniques(self):
        ind = self.E.to_stix_indicator(self.rec())
        self.assertEqual(ind['indicator_types'], ['malicious-activity'])
        self.assertEqual(ind['confidence'], 81)
        self.assertEqual((ind['created'], ind['modified'], ind['valid_from']),
                         ('2026-11-18T12:00:00.000Z', '2026-11-19T08:00:00.000Z', '2026-11-18T12:00:00.000Z'))
        self.assertEqual([x['external_id'] for x in ind['external_references']], ['7', 'T1071.001'])   # 'bad' is not a technique
        self.assertNotIn('revoked', ind)

    def test_dismissed_is_revoked_benign_is_left_out_and_no_verdict_uses_the_severity(self):
        self.assertTrue(self.E.to_stix_indicator(self.rec(status='dismissed'))['revoked'])
        self.assertIsNone(self.E.to_stix_indicator(self.rec(ai_verdict={'verdict': 'benign'})))
        plain = self.E.to_stix_indicator(self.rec(ai_verdict=None, severity='medium'))
        self.assertEqual((plain['indicator_types'], plain['confidence']), (['anomalous-activity'], 50))

    def test_cef_src_holds_the_address_without_its_port(self):
        line = self.E.to_cef(self.rec(target='50.16.16.211:443'), 'v1')
        self.assertRegex(line, r'(^| )src=50\.16\.16\.211( |$)')    # it used to be 'src=50.16.16.211:443'
        self.assertEqual(self.E.host_port('[2001:db8::5]:443'), ('2001:db8::5', 443))
        self.assertEqual(self.E.host_port('1.2.3.4:99999'), (None, None))
        self.assertEqual(self.E.host_port('192.168.xxx.xxx:80'), (None, None))
        self.assertEqual(self.E.host_port('example.com:443'), (None, None))


if __name__ == '__main__':
    unittest.main()
