#!/usr/bin/env python3
"""Finding the same hub again after its address changes (2026-12-09): the hub's identity key and proof, the beacon, the
node's search and its watch in the agent runner, and the ssai-hub command.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_hub_finder.py"""
import base64
import os
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

_TMP = tempfile.mkdtemp()
os.environ['DATA_DIR'] = _TMP
os.environ['DATABASE_URL'] = f'sqlite:///{_TMP}/hubfinder-test.db'
os.environ['SSAI_API_KEY'] = ADMIN = 'admin-key-for-tests'
os.environ['SSAI_HUB_KEY_PATH'] = os.path.join(_TMP, 'instance', 'hub_identity.key')
os.environ.pop('SSAI_ROLE', None)
os.environ.pop('SSAI_TRUSTED_PROXIES', None)

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(BACKEND, 'agents'), BACKEND]
import auth  # noqa: E402
import hub_beacon  # noqa: E402
import hub_finder  # noqa: E402
import hub_identity  # noqa: E402
import node_status  # noqa: E402


class Resp:
    def __init__(self, code, body=None):
        self.status_code, self._body = code, body

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


class FlaskSession:
    """requests.Session look-alike that sends to the Flask test client, whatever host the URL names."""
    def __init__(self, client, hosts=None):
        self.c, self.hosts, self.calls = client, hosts, []

    def _path(self, url):
        from urllib.parse import urlsplit
        p = urlsplit(url)
        if self.hosts is not None and p.hostname not in self.hosts:
            raise ConnectionError(f'no route to {p.hostname}')
        self.calls.append(url)
        return p.path

    def post(self, url, json=None, headers=None, timeout=None, allow_redirects=True):
        r = self.c.post(self._path(url), json=json, headers=headers or {})
        return Resp(r.status_code, r.get_json(silent=True))

    def get(self, url, timeout=None, allow_redirects=True, headers=None):
        r = self.c.get(self._path(url), headers=headers or {})
        return Resp(r.status_code, r.get_json(silent=True))


class Identity(unittest.TestCase):
    def test_key_is_made_once_owner_only_and_stable(self):
        a = hub_identity.identity()
        self.assertEqual(stat.S_IMODE(os.stat(hub_identity.key_path()).st_mode), 0o600)
        hub_identity._CACHE.clear()
        self.assertEqual(hub_identity.identity(), a)                    # read back from the file, not made again
        self.assertRegex(a['hub_id'], r'^[0-9a-f]{32}$')
        self.assertEqual(len(base64.b64decode(a['public_key'])), 32)

    def test_proof_checks_out_only_for_the_right_key_and_challenge(self):
        pub = hub_identity.identity()['public_key']
        sig = hub_identity.prove(b'c' * 32)
        self.assertTrue(hub_identity.verify(pub, b'c' * 32, sig))
        self.assertFalse(hub_identity.verify(pub, b'd' * 32, sig))
        other = base64.b64encode(b'\x01' * 32).decode()
        self.assertFalse(hub_identity.verify(other, b'c' * 32, sig))
        for bad in ('', 'not base64!', None):
            self.assertFalse(hub_identity.verify(pub, b'c' * 32, bad))
            self.assertFalse(hub_identity.verify(bad, b'c' * 32, sig))

    def test_only_the_prefixed_text_is_signed(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        pub = Ed25519PublicKey.from_public_bytes(hub_identity.public_raw())
        sig = base64.b64decode(hub_identity.prove(b'x' * 32))
        pub.verify(sig, hub_identity.PROOF_PREFIX + b'x' * 32)
        with self.assertRaises(Exception):
            pub.verify(sig, b'x' * 32)


class HubRoutes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import app as appmod
        if _TMP not in appmod.app.config['SQLALCHEMY_DATABASE_URI']:
            raise RuntimeError('refusing to run against a non-test database')
        cls.appmod, cls.app, cls.db = appmod, appmod.app, appmod.db
        from models import Node, EnrollmentCode
        cls.Node, cls.Code = Node, EnrollmentCode
        cls.app.config['TESTING'] = True
        appmod._AUDIT_PATH = os.path.join(_TMP, 'audit.jsonl')

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db.create_all()
        for m in (self.Node, self.Code):
            m.query.delete()
        self.db.session.commit()
        auth.enroll_failures = auth.SlidingWindow(5, 300)
        auth.node_ingest = auth.SlidingWindow(600, 60)
        self.appmod._rl_hits.clear()
        self.c = self.app.test_client()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def enrol(self, name='lab-node'):
        code = self.c.post('/api/nodes/enrollment-codes', headers={'X-API-Key': ADMIN}, json={}).get_json()['code']
        r = self.c.post('/api/node/register', json={'enrollCode': code, 'nodeId': name, 'hostname': name})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()

    def test_health_names_the_hub(self):
        self.assertEqual(self.c.get('/health').get_json()['hub_id'], hub_identity.identity()['hub_id'])

    def test_identity_is_public(self):
        d = self.c.get('/api/hub/identity').get_json()
        self.assertEqual({k: d[k] for k in ('hub_id', 'public_key')}, hub_identity.identity())
        self.assertEqual(d['name'], socket.gethostname())

    def test_enrolment_hands_the_node_the_hub_identity(self):
        d = self.enrol()
        ident = hub_identity.identity()
        self.assertEqual((d['hubId'], d['hubPublicKey'], d['hubName']), (ident['hub_id'], ident['public_key'], socket.gethostname()))

    def test_prove_signs_a_fresh_challenge(self):
        ch = os.urandom(32)
        d = self.c.post('/api/hub/prove', json={'challenge': ch.hex()}).get_json()
        self.assertTrue(hub_identity.verify(d['public_key'], ch, d['signature']))

    def test_prove_refuses_bad_challenges(self):
        for body in ({}, {'challenge': 'zz' * 20}, {'challenge': 'ab'}, {'challenge': 'ab' * 100}, {'challenge': 5}, []):
            r = self.c.post('/api/hub/prove', json=body)
            self.assertEqual(r.status_code, 400, body)

    def test_prove_is_rate_limited(self):
        codes = [self.c.post('/api/hub/prove', json={'challenge': '00' * 32}).status_code for _ in range(40)]
        self.assertIn(429, codes)

    def test_check_hub_against_the_real_routes(self):
        s = FlaskSession(self.c)
        pub = hub_identity.identity()['public_key']
        ok, info = hub_finder.check_hub('http://10.9.9.9:5000', pub, session=s)
        self.assertTrue(ok, info)
        ok, info = hub_finder.check_hub('http://10.9.9.9:5000', base64.b64encode(b'\x02' * 32).decode(), session=s)
        self.assertFalse(ok)
        self.assertIn('DIFFERENT hub', info)

    def test_learn_pin_trusts_on_first_use(self):
        info = hub_finder.learn_pin('http://10.9.9.9:5000', session=FlaskSession(self.c))
        self.assertEqual(info['public_key'], hub_identity.identity()['public_key'])
        self.assertEqual(info['name'], socket.gethostname())

    def test_a_moved_node_is_audited(self):
        tok = self.enrol()['token']
        code = hub_finder.confirm_credential('http://10.9.9.9:5000', tok, moved_from='http://10.0.0.5:5000', how='auto',
                                             session=FlaskSession(self.c))
        self.assertEqual(code, 200)
        with open(self.appmod._AUDIT_PATH) as f:
            last = f.read().strip().splitlines()[-1]
        self.assertIn('node-moved', last)
        self.assertIn('10.0.0.5', last)
        self.assertIn('found-automatically', last)

    def test_a_wrong_credential_is_refused(self):
        self.assertEqual(hub_finder.confirm_credential('http://h:5000', 'ssn_' + 'x' * 40, session=FlaskSession(self.c)), 401)


class Impostors(unittest.TestCase):
    """A machine that answers with the right public key but cannot sign, or signs with another key, is never trusted."""
    def setUp(self):
        self.pub = hub_identity.identity()['public_key']

    def session(self, body, code=200):
        s = mock.Mock()
        s.post.return_value = Resp(code, body)
        return s

    def test_copied_key_without_a_valid_signature(self):
        s = self.session({'public_key': self.pub, 'hub_id': 'x', 'signature': base64.b64encode(b'\0' * 64).decode()})
        ok, why = hub_finder.check_hub('http://evil:5000', self.pub, session=s)
        self.assertFalse(ok)
        self.assertIn('impostor', why)

    def test_replayed_signature(self):
        old = hub_identity.prove(b'old challenge, captured earlier.')
        ok, _ = hub_finder.check_hub('http://evil:5000', self.pub,
                                     session=self.session({'public_key': self.pub, 'signature': old}))
        self.assertFalse(ok)

    def test_not_a_hub(self):
        for resp in (Resp(404, None), Resp(500, None), Resp(200, ValueError('html')), Resp(200, ['x'])):
            s = mock.Mock()
            s.post.return_value = resp
            self.assertFalse(hub_finder.check_hub('http://x:5000', self.pub, session=s)[0])

    def test_no_answer(self):
        s = mock.Mock()
        s.post.side_effect = ConnectionError('refused')
        ok, why = hub_finder.check_hub('http://x:5000', self.pub, session=s)
        self.assertFalse(ok)
        self.assertIn('no answer', why)


class Beacon(unittest.TestCase):
    def test_packet_round_trip(self):
        b = hub_finder.parse_beacon(hub_beacon.packet('ab' * 16, 5000))
        self.assertEqual(b, {'hub_id': 'ab' * 16, 'port': 5000, 'scheme': 'http'})

    def test_bad_packets_are_ignored(self):
        for data in (b'', b'not json', b'[]', b'{"ssai":"other","hub_id":"x","port":5000}',
                     b'{"ssai":"ssai-hub-beacon/1","hub_id":"x","port":0}', b'{"ssai":"ssai-hub-beacon/1","hub_id":"x","port":"5000"}',
                     b'{"ssai":"ssai-hub-beacon/1","port":5000}', b'\xff\xfe'):
            self.assertIsNone(hub_finder.parse_beacon(data), data)

    def test_enabled_only_when_others_can_reach_the_hub(self):
        self.assertTrue(hub_beacon.enabled({'SSAI_BIND': '0.0.0.0'}))
        self.assertTrue(hub_beacon.enabled({}))
        self.assertFalse(hub_beacon.enabled({'SSAI_BIND': '127.0.0.1'}))
        self.assertFalse(hub_beacon.enabled({'SSAI_BEACON': '0'}))

    def test_listener_hears_its_own_hub_only(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]

        def send():
            time.sleep(0.3)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.sendto(hub_beacon.packet('11' * 16, 5000), ('127.0.0.1', port))     # someone else's hub
                s.sendto(hub_beacon.packet('22' * 16, 5123), ('127.0.0.1', port))
        threading.Thread(target=send, daemon=True).start()
        self.assertEqual(hub_finder.listen_for_beacons('22' * 16, 3, port=port), ['http://127.0.0.1:5123'])

    def test_listener_gives_up_in_time(self):
        t = time.monotonic()
        self.assertEqual(hub_finder.listen_for_beacons('33' * 16, 0.5, port=0), [])
        self.assertLess(time.monotonic() - t, 3)

    def test_sender_uses_the_dashboards_hub_id(self):
        b = hub_beacon.Beacon(mock.Mock(), env={'SSAI_PORT': '5000'})
        b.hub_id = '44' * 16
        sock = mock.Mock()
        with mock.patch.object(hub_beacon, 'broadcast_addresses', return_value=['255.255.255.255', '10.1.2.255']):
            self.assertEqual(b.send_once(sock), 2)
        self.assertEqual(hub_finder.parse_beacon(sock.sendto.call_args[0][0])['hub_id'], '44' * 16)

    def test_sender_waits_for_the_dashboard(self):
        b = hub_beacon.Beacon(mock.Mock(), env={'SSAI_PORT': '1'})
        sock = mock.Mock()
        self.assertEqual(b.send_once(sock), 0)
        sock.sendto.assert_not_called()


class Search(unittest.TestCase):
    PUB = base64.b64encode(b'\x07' * 32).decode()

    def cfg(self, **kw):
        d = {'api': 'http://10.0.0.5:5000/api', 'token': 'ssn_t', 'hub_id': 'aa' * 16, 'pubkey': self.PUB,
             'name': 'hubvm', 'scan': False}
        d.update(kw)
        return d

    def run_find(self, good, cfg=None, scan=False, beacons=(), names=(), scanned=()):
        checked = []

        def check(url, pub, **_):
            checked.append(url)
            return (url == good, {'hub_id': 'aa' * 16} if url == good else 'no answer')
        with mock.patch.object(hub_finder, 'check_hub', side_effect=check), \
             mock.patch.object(hub_finder, 'by_name', return_value=list(names)), \
             mock.patch.object(hub_finder, 'listen_for_beacons', return_value=list(beacons)), \
             mock.patch.object(hub_finder, 'scan_for_hub', return_value=list(scanned)) as sc, \
             mock.patch.object(hub_finder, '_my_addresses', return_value={'10.0.0.9', '127.0.0.1'}):
            found = hub_finder.find_hub(cfg or self.cfg(), scan=scan, beacon_seconds=1, log=lambda *_: None)
        return found, checked, sc

    def test_no_pin_no_search(self):
        found, checked, _ = self.run_find('http://x:5000', cfg=self.cfg(pubkey=''))
        self.assertEqual((found, checked), ('', []))

    def test_order_saved_address_then_name_then_beacon(self):
        found, checked, sc = self.run_find('http://10.0.0.77:5000', names=['http://10.0.0.6:5000'],
                                           beacons=['http://10.0.0.77:5000'])
        self.assertEqual(found, 'http://10.0.0.77:5000')
        self.assertEqual(checked, ['http://10.0.0.5:5000', 'http://10.0.0.6:5000', 'http://10.0.0.77:5000'])
        sc.assert_not_called()

    def test_scan_only_when_asked(self):
        found, _, _ = self.run_find('http://10.0.0.88:5000', scanned=['http://10.0.0.88:5000'])
        self.assertEqual(found, '')
        found, _, _ = self.run_find('http://10.0.0.88:5000', scan=True, scanned=['http://10.0.0.88:5000'])
        self.assertEqual(found, 'http://10.0.0.88:5000')
        found, _, _ = self.run_find('http://10.0.0.88:5000', cfg=self.cfg(scan=True), scanned=['http://10.0.0.88:5000'])
        self.assertEqual(found, 'http://10.0.0.88:5000')

    def test_own_addresses_are_never_tried(self):
        found, checked, _ = self.run_find('http://10.0.0.9:5000', names=['http://10.0.0.9:5000'])
        self.assertEqual(found, '')
        self.assertNotIn('http://10.0.0.9:5000', checked)

    def test_base_of(self):
        self.assertEqual(hub_finder.base_of('http://h:5000/api'), 'http://h:5000')
        self.assertEqual(hub_finder.base_of('http://h:5000/api/'), 'http://h:5000')
        self.assertEqual(hub_finder.base_of('http://h:5000'), 'http://h:5000')

    def test_by_name_uses_dns_then_mdns(self):
        def gai(name, port, type=0):
            return {'hubvm.local': [(socket.AF_INET, 0, 0, '', ('10.0.0.42', port)),
                                    (socket.AF_INET6, 0, 0, '', ('fe80::1', port, 0, 2))]}.get(name) or (_ for _ in ()).throw(OSError())
        with mock.patch.object(socket, 'getaddrinfo', side_effect=gai):
            self.assertEqual(hub_finder.by_name('hubvm', 'http', 5000), ['http://10.0.0.42:5000'])

    def test_save_address_and_pin_keep_the_rest_of_env(self):
        path = os.path.join(_TMP, 'env-save')
        with open(path, 'w') as f:
            f.write('SSAI_ROLE=node\nSSAI_API=http://10.0.0.5:5000/api\nSSAI_API_KEY=ssn_keep\n')
        os.chmod(path, 0o600)
        hub_finder.save_address('http://10.0.0.77:5000', path)
        hub_finder.save_pin(hub_identity.identity(), 'hub vm;rm -rf', path)
        text = open(path).read()
        self.assertIn('SSAI_API=http://10.0.0.77:5000/api\n', text)
        self.assertIn('SSAI_API_KEY=ssn_keep\n', text)
        self.assertIn(f"SSAI_HUB_ID={hub_identity.identity()['hub_id']}\n", text)
        self.assertIn('SSAI_HUB_NAME=hubvmrm-rf\n', text)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)


class Watch(unittest.TestCase):
    """The runner's 30-second watch: wait 90 s of silence, search in the background, switch only on an accepted credential."""
    class SyncWatch(hub_finder.HubWatch):
        def _spawn(self, fn, cfg):
            fn(cfg)

    def setUp(self):
        self.t = [1000.0]
        self.contact = {'hub_ok_at': '2026-12-09T10:00:00+00:00', 'hub_error_at': None, 'credential_refused_at': None}
        self.env = {'SSAI_ROLE': 'node', 'SSAI_API': 'http://10.0.0.5:5000/api', 'SSAI_API_KEY': 'ssn_t',
                    'SSAI_HUB_ID': 'aa' * 16, 'SSAI_HUB_PUBKEY': 'pk', 'SSAI_HUB_NAME': 'hubvm'}
        self.w = self.SyncWatch(lambda: dict(self.contact), mock.Mock(), env=self.env, path='/nonexistent',
                                clock=lambda: self.t[0])

    def go_down(self):
        self.contact['hub_error_at'] = '2026-12-09T10:05:00+00:00'

    def test_no_search_while_the_hub_answers(self):
        with mock.patch.object(hub_finder, 'find_hub') as f:
            for _ in range(10):
                self.w.tick()
                self.t[0] += 30
        f.assert_not_called()

    def test_searches_after_90_s_and_switches_on_an_accepted_credential(self):
        self.go_down()
        with mock.patch.object(hub_finder, 'find_hub', return_value='http://10.0.0.77:5000') as f, \
             mock.patch.object(hub_finder, 'confirm_credential', return_value=200) as cc, \
             mock.patch.object(hub_finder, 'save_address') as sa:
            self.w.tick()
            self.t[0] += 60
            self.w.tick()
            f.assert_not_called()
            self.t[0] += 31
            self.w.tick()
        f.assert_called_once()
        cc.assert_called_once_with('http://10.0.0.77:5000', 'ssn_t', moved_from='http://10.0.0.5:5000', how='auto')
        sa.assert_called_once_with('http://10.0.0.77:5000', '/nonexistent')
        self.assertEqual(node_status.contact()['hub_moved_from'], 'http://10.0.0.5:5000')

    def test_refused_credential_means_no_switch(self):
        self.go_down()
        self.t[0] += 0
        with mock.patch.object(hub_finder, 'find_hub', return_value='http://10.0.0.77:5000'), \
             mock.patch.object(hub_finder, 'confirm_credential', return_value=401), \
             mock.patch.object(hub_finder, 'save_address') as sa:
            self.w.tick()
            self.t[0] += 100
            self.w.tick()
        sa.assert_not_called()

    def test_backs_off_between_searches(self):
        self.go_down()
        times = []
        with mock.patch.object(hub_finder, 'find_hub', side_effect=lambda *a, **k: times.append(self.t[0]) or ''):
            for _ in range(200):                      # 100 minutes of ticks
                self.w.tick()
                self.t[0] += 30
        gaps = [b - a for a, b in zip(times, times[1:])]
        self.assertGreaterEqual(len(times), 3)
        self.assertTrue(all(g >= 120 for g in gaps), gaps)
        self.assertLessEqual(max(gaps), 930)
        self.assertEqual(gaps, sorted(gaps))

    def test_learns_the_pin_once_while_connected(self):
        self.env['SSAI_HUB_PUBKEY'] = ''
        info = {'hub_id': 'bb' * 16, 'public_key': 'k', 'name': 'hubvm'}
        with mock.patch.object(hub_finder, 'learn_pin', return_value=info) as lp, \
             mock.patch.object(hub_finder, 'save_pin') as sp:
            self.w.tick()
            self.t[0] += 30
            self.w.tick()                             # within 10 minutes: not asked again
        lp.assert_called_once_with('http://10.0.0.5:5000')
        sp.assert_called_once_with(info, 'hubvm', '/nonexistent')

    def test_no_pin_learning_while_the_credential_is_refused(self):
        self.env['SSAI_HUB_PUBKEY'] = ''
        self.contact['credential_refused_at'] = '2026-12-09T10:00:00+00:00'
        with mock.patch.object(hub_finder, 'learn_pin') as lp:
            self.w.tick()
        lp.assert_not_called()


class Command(unittest.TestCase):
    def env(self, **kw):
        d = {'SSAI_ROLE': 'node', 'SSAI_API': 'http://10.0.0.5:5000/api', 'SSAI_API_KEY': 'ssn_t',
             'SSAI_HUB_ID': 'aa' * 16, 'SSAI_HUB_PUBKEY': 'pk'}
        d.update(kw)
        return d

    def run_set(self, env, url, check=(True, {}), code=200):
        with mock.patch.object(hub_finder, 'check_hub', return_value=check), \
             mock.patch.object(hub_finder, 'confirm_credential', return_value=code) as cc, \
             mock.patch.object(hub_finder, 'save_address') as sa, \
             mock.patch.object(hub_finder, 'learn_pin', return_value=None), \
             mock.patch.object(hub_finder, '_restart_agents'), \
             mock.patch.object(hub_finder, '_my_addresses', return_value={'10.0.0.9'}), \
             mock.patch('builtins.print'):
            rc = hub_finder.cmd_set(env, url)
        return rc, sa, cc

    def test_set_switches_after_proof_and_accepted_credential(self):
        rc, sa, cc = self.run_set(self.env(), '10.0.0.77')
        self.assertEqual(rc, 0)
        sa.assert_called_once_with('http://10.0.0.77:5000')
        self.assertEqual(cc.call_args.kwargs['moved_from'], 'http://10.0.0.5:5000')

    def test_set_refuses_a_different_hub(self):
        rc, sa, _ = self.run_set(self.env(), 'http://10.0.0.77:5000', check=(False, 'a DIFFERENT hub (id x...)'))
        self.assertEqual(rc, 1)
        sa.assert_not_called()

    def test_set_refuses_a_refused_credential(self):
        rc, sa, _ = self.run_set(self.env(), 'http://10.0.0.77:5000', code=401)
        self.assertEqual(rc, 1)
        sa.assert_not_called()

    def test_set_refuses_this_machine(self):
        rc, sa, _ = self.run_set(self.env(), 'http://10.0.0.9:5000')
        self.assertEqual(rc, 1)
        sa.assert_not_called()

    def test_set_works_without_a_pin_and_learns_it(self):
        rc, sa, _ = self.run_set(self.env(SSAI_HUB_PUBKEY='', SSAI_HUB_ID=''), 'http://10.0.0.77:5000')
        self.assertEqual(rc, 0)
        sa.assert_called_once()

    def test_changing_commands_need_root(self):
        with mock.patch.object(hub_finder, '_load_env_file', return_value=self.env()), \
             mock.patch.object(hub_finder.os, 'geteuid', return_value=1000), mock.patch('builtins.print') as p:
            self.assertEqual(hub_finder.main(['ssai-hub', 'set', 'http://10.0.0.77:5000']), 1)
        self.assertIn('sudo', p.call_args[0][0])


if __name__ == '__main__':
    unittest.main(verbosity=2)
