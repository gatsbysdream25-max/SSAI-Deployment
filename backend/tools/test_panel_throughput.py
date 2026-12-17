#!/usr/bin/env python3
"""How many findings the AI panel takes per cycle, and what a person sees when it cannot judge one (2026-12-14).

  * A reused verdict (same indicator judged recently) costs no panel time and never counts against the batch.
  * The panel is asked about at least PANEL_BATCH findings a cycle; more only while the cycle has time left; never more
    than PANEL_BATCH_MAX.
  * When the panel gives up on a finding, that is written on the finding ("panel_status": gave_up), beside any earlier
    analysis. It is not a verdict: the hub does not count it as AI-analysed and nothing acts on it. A later verdict removes it.

Run:  swarmsentinel-env/bin/python3 backend/tools/test_panel_throughput.py"""
import json
import logging
import os
import sys
import tempfile
import unittest
from datetime import timedelta
from unittest import mock

_TMP = tempfile.mkdtemp()
os.environ['DATA_DIR'] = _TMP
os.environ['DATABASE_URL'] = 'sqlite:///' + os.path.join(_TMP, 'panel-test.db')
os.environ['SSAI_API_KEY'] = ADMIN = 'panel-test-admin-key'

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(BACKEND, 'agents'), BACKEND]
import agent_runner as R  # noqa: E402

VERDICT = {'consensus_verdict': 'malicious', 'ai_count': 3, 'ai_sources': ['groq', 'ollama-gemma4', 'ollama-hermes3'],
           'confidence': 90}
LATER = R.SwarmConsensusAgent.DEPLOY_CUTOFF + timedelta(minutes=1)


class Resp:
    def __init__(self, body, status=200):
        self._b, self.status_code = body, status

    def json(self):
        return self._b


class Clock:
    """A clock that moves forward `step` seconds every time the panel is asked, so a test can play a slow panel."""
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class Swarm:
    def __init__(self, clock=None, step=0.0, answer=True):
        self.seen, self.clock, self.step, self.answer = [], clock, step, answer

    _raw_threat_json = staticmethod(lambda event: '{}')

    def analyze(self, event, deadline=None):
        self.seen.append(event.title)
        if self.clock is not None:
            self.clock.now += self.step
        return dict(VERDICT) if self.answer else None

    def verify(self, event, consensus):
        return None


def agent(swarm=None, remembered=(), clock=None):
    a = R.SwarmConsensusAgent.__new__(R.SwarmConsensusAgent)       # no setup(): no network, no model discovery
    a.log = logging.getLogger('test-panel')
    a._processed = R._BoundedSet(1000)
    a._fail_counts = {}
    a.swarm = swarm or Swarm()
    a.recall = mock.Mock()
    a._recalled = lambda t: (dict(VERDICT, recalled_from=1) if t['id'] in remembered else None)
    a._check_local_evidence = lambda threat, consensus, flow: None
    if clock is not None:
        a._clock = clock
    return a


def threat(tid, severity='high', **kw):
    t = {'id': tid, 'severity': severity, 'timestamp': LATER.isoformat(), 'type': 'suspicious-process',
         'url': f'process://{tid}', 'description': f'threat {tid}', 'detected_by': 'ProcessMonitorAgent',
         'ai_analyzed': False, 'ai_verdict': None}
    t.update(kw)
    return t


def run(a, threats):
    """One scan cycle against a fake hub; returns the PUTs the agent sent, as (threat id, body)."""
    puts = []
    with mock.patch.object(R.SESSION, 'get', return_value=Resp(threats)), \
         mock.patch.object(R.SESSION, 'put', side_effect=lambda url, **kw: (puts.append((int(url.rsplit('/', 1)[1]), kw['json'])), Resp({}))[1]):
        a.scan()
    return puts


class Throughput(unittest.TestCase):
    def test_a_slow_panel_stops_at_the_minimum_batch(self):
        clock = Clock()
        a = agent(Swarm(clock, step=120.0), clock=clock)           # two minutes per finding: a CPU-only model
        run(a, [threat(i) for i in range(1, 9)])
        self.assertEqual(len(a.swarm.seen), R.SwarmConsensusAgent.PANEL_BATCH)

    def test_the_minimum_batch_is_asked_even_when_the_first_answer_is_very_slow(self):
        clock = Clock()
        a = agent(Swarm(clock, step=10_000.0), clock=clock)        # already past the time budget after one finding
        run(a, [threat(i) for i in range(1, 9)])
        self.assertEqual(len(a.swarm.seen), R.SwarmConsensusAgent.PANEL_BATCH)

    def test_a_fast_panel_never_goes_past_the_ceiling(self):
        a = agent()
        with mock.patch.object(R.SwarmConsensusAgent, 'PANEL_BATCH_MAX', 5):
            run(a, [threat(i) for i in range(1, 20)])
        self.assertEqual(len(a.swarm.seen), 5)

    def test_reused_verdicts_do_not_use_up_the_batch(self):
        clock = Clock()
        a = agent(Swarm(clock, step=120.0), remembered={1, 2, 3, 4, 5}, clock=clock)
        puts = run(a, [threat(i) for i in range(1, 12)])
        self.assertEqual(len(a.swarm.seen), R.SwarmConsensusAgent.PANEL_BATCH)       # only new indicators reach the panel
        saved = {tid for tid, _ in puts}
        self.assertTrue({1, 2, 3, 4, 5} <= saved)                                    # every reused verdict was saved anyway
        self.assertEqual(len(saved), 5 + R.SwarmConsensusAgent.PANEL_BATCH)

    def test_a_reused_verdict_after_the_batch_is_full_is_still_saved(self):
        clock = Clock()
        a = agent(Swarm(clock, step=120.0), remembered={9}, clock=clock)
        puts = run(a, [threat(i) for i in range(1, 10)])                             # 9 is last in the queue
        self.assertIn(9, {tid for tid, _ in puts})

    def test_a_bad_setting_falls_back_to_the_default(self):
        with mock.patch.dict(os.environ, {'SSAI_PANEL_BATCH': 'lots'}):
            self.assertEqual(R._whole_number_setting('SSAI_PANEL_BATCH', 3), 3)
        with mock.patch.dict(os.environ, {'SSAI_PANEL_BATCH': '0'}):
            self.assertEqual(R._whole_number_setting('SSAI_PANEL_BATCH', 3), 3)      # 0 would switch the panel off
        with mock.patch.dict(os.environ, {'SSAI_PANEL_BATCH': '8'}):
            self.assertEqual(R._whole_number_setting('SSAI_PANEL_BATCH', 3), 8)


class GaveUp(unittest.TestCase):
    def fail_until_given_up(self, t):
        a = agent(Swarm(answer=False))
        puts = []
        for _ in range(R.SwarmConsensusAgent.MAX_ATTEMPTS):
            puts += run(a, [t])
        return a, puts

    def test_the_finding_is_marked_when_the_panel_gives_up(self):
        a, puts = self.fail_until_given_up(threat(1))
        self.assertEqual(len(puts), 1)                                               # once, on the last attempt
        note = puts[0][1]['ai_verdict']
        self.assertEqual(note['panel_status']['status'], 'gave_up')
        self.assertEqual(note['panel_status']['attempts'], R.SwarmConsensusAgent.MAX_ATTEMPTS)
        self.assertNotIn('consensus', note)
        self.assertNotIn('"consensus"', json.dumps(note))      # the hub's needs_consensus filter must still find it

    def test_an_earlier_analysis_is_kept_beside_the_note(self):
        tier1 = json.dumps({'analysis': 'looks like a miner', 'model': 'hermes3'})
        _, puts = self.fail_until_given_up(threat(2, ai_analyzed=True, ai_verdict=tier1))
        self.assertEqual(puts[0][1]['ai_verdict']['analysis'], 'looks like a miner')

    def test_a_later_verdict_removes_the_note(self):
        note = json.dumps({'panel_status': {'status': 'gave_up', 'attempts': 3}})
        puts = run(agent(), [threat(3, ai_verdict=note)])
        self.assertIn('consensus', puts[0][1]['ai_verdict'])
        self.assertNotIn('panel_status', puts[0][1]['ai_verdict'])

    def test_the_hub_being_down_does_not_stop_the_agent(self):
        a = agent(Swarm(answer=False))
        with mock.patch.object(R.SESSION, 'put', side_effect=R.requests.exceptions.ConnectionError('down')):
            a._mark_gave_up(threat(4), 3)                                            # logged, not raised


class Hub(unittest.TestCase):
    """The hub stores the note but does not count it as an AI analysis, and it proposes nothing."""
    @classmethod
    def setUpClass(cls):
        import app as appmod
        from models import db, Threat
        cls.app, cls.db, cls.Threat = appmod.app, db, Threat
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            db.create_all()

    def put(self, tid, body):
        return self.app.test_client().put(f'/api/threats/{tid}', json=body, headers={'X-API-Key': ADMIN})

    def new_threat(self):
        with self.app.app_context():
            t = self.Threat(url='process://miner', type='suspicious-process', severity='high', status='active')
            self.db.session.add(t)
            self.db.session.commit()
            return t.id

    def stored(self, tid):
        with self.app.app_context():
            t = self.db.session.get(self.Threat, tid)
            return bool(t.ai_analyzed), json.loads(t.ai_verdict) if t.ai_verdict else None

    def test_a_note_alone_is_stored_but_not_counted_as_analysed(self):
        tid = self.new_threat()
        r = self.put(tid, {'ai_verdict': {'panel_status': {'status': 'gave_up', 'attempts': 3}}})
        self.assertEqual(r.status_code, 200)
        analysed, verdict = self.stored(tid)
        self.assertFalse(analysed)
        self.assertEqual(verdict['panel_status']['status'], 'gave_up')

    def test_a_note_beside_an_analysis_or_a_consensus_counts_as_analysed(self):
        for body in ({'panel_status': {'status': 'gave_up'}, 'analysis': 'x', 'model': 'hermes3'},
                     {'consensus': dict(VERDICT)}):
            tid = self.new_threat()
            self.assertEqual(self.put(tid, {'ai_verdict': body}).status_code, 200)
            self.assertTrue(self.stored(tid)[0], body)

    def test_a_note_alone_still_needs_a_verdict(self):
        tid = self.new_threat()
        self.put(tid, {'ai_verdict': {'panel_status': {'status': 'gave_up', 'attempts': 3}}})
        c = self.app.test_client()
        rows = c.get('/api/threats/?needs_consensus=true&severity=high&limit=1000', headers={'X-API-Key': ADMIN}).get_json()
        self.assertIn(tid, [row['id'] for row in rows])


if __name__ == '__main__':
    unittest.main(verbosity=2)
