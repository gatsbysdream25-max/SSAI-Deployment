#!/usr/bin/env python3
"""Verdicts and the coverage card say only what is true (2026-12-30): severity by majority, splits shown, coverage per machine, and the
AI panel judged by its record.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_consensus_coverage.py"""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
os.environ.setdefault('DATA_DIR', tempfile.mkdtemp(prefix='ssai-test-'))
os.environ['SSAI_API_KEY'] = 'test-key-coverage'
sys.path[:0] = [os.path.join(BACKEND, 'agents'), BACKEND]
import agent_catalog  # noqa: E402
import attack_map  # noqa: E402
import incident_report  # noqa: E402
from ai_swarm_agent import AiSwarmAnalyzer  # noqa: E402

WINDOWS = {'WinLoginAgent', 'WinPortAgent', 'WinProcessAgent', 'WinEventAgent', 'WinDefenderAgent', 'WinStabilityAgent'}


def vote(verdict, severity, ai, ttps=()):
    return {'verdict': verdict, 'severity': severity, 'confidence': 80, 'ai': ai, 'mitre_ttps': list(ttps), 'attack_type': 'x',
            'recommended_action': 'look', 'specialist_note': 'n'}


def panel(*votes):
    return AiSwarmAnalyzer._consensus([vote(v, s, f'm{i}', t) for i, (v, s, *rest) in enumerate(votes) for t in [rest[0] if rest else ()]], weights={})


class Severity(unittest.TestCase):
    def test_one_model_of_three_cannot_make_it_critical(self):
        c = panel(('malicious', 'CRITICAL'), ('malicious', 'HIGH'), ('malicious', 'MEDIUM'))
        self.assertEqual(c['consensus_severity'], 'HIGH')
        self.assertEqual(c['quorum']['severity_agreed'], 2)

    def test_two_high_ratings_count_together_even_when_they_differ(self):
        c = panel(('malicious', 'CRITICAL'), ('malicious', 'HIGH'), ('suspicious', 'MEDIUM'), ('suspicious', 'MEDIUM'))
        self.assertEqual(c['consensus_severity'], 'HIGH')

    def test_automatic_actions_still_see_the_most_serious_rating(self):
        import action_risk
        c = panel(('malicious', 'HIGH'), ('malicious', 'MEDIUM'), ('malicious', 'LOW'))
        self.assertEqual((c['consensus_severity'], c['highest_severity']), ('MEDIUM', 'HIGH'))
        self.assertEqual(action_risk.stricter('medium', c['consensus_severity'], c['highest_severity']), 'high')
        for name in ('auto_response.py', 'autonomy.py'):                      # both doors to acting alone must ask for it
            with open(os.path.join(BACKEND, name), encoding='utf-8') as f:
                self.assertIn('consensus.get("highest_severity")', f.read(), name)

    def test_benign_stays_low(self):
        c = panel(('benign', 'LOW'), ('benign', 'HIGH'), ('suspicious', 'CRITICAL'))
        self.assertEqual((c['consensus_severity'], c['highest_severity']), ('LOW', 'LOW'))
        self.assertNotIn('severity_agreed', c['quorum'])


class Wording(unittest.TestCase):
    def test_a_split_is_said_out_loud(self):
        c = panel(('malicious', 'HIGH'), ('malicious', 'HIGH'), ('suspicious', 'MEDIUM'), ('suspicious', 'MEDIUM'))
        self.assertEqual(c['consensus_verdict'], 'suspicious')
        self.assertIn('4 of 4 agreed it is at least suspicious (2 said malicious)', c['quorum']['label'])

    def test_a_plain_agreement_reads_as_before(self):
        for v in ('malicious', 'suspicious', 'benign'):
            self.assertTrue(panel((v, 'HIGH'), (v, 'HIGH'), (v, 'HIGH'))['quorum']['label'].endswith('3 of 3 agreed'), v)

    def test_techniques_show_how_many_models_named_them(self):
        c = panel(('malicious', 'HIGH', ['T1059', 'T1059']), ('malicious', 'HIGH', ['T1059', 'T1105']), ('benign', 'LOW', ['T9999']))
        self.assertEqual((c['mitre_ttps'], c['mitre_votes']), (['T1059', 'T1105'], {'T1059': 2, 'T1105': 1}))
        text = incident_report.to_markdown(incident_report.build({'id': 1, 'ai_verdict': json.dumps({'consensus': c})}))
        self.assertIn('T1059 (named by 2), T1105 (named by 1)', text)

    def test_the_report_warns_when_the_severity_was_contested(self):
        def caveats(*votes):
            return ' '.join(incident_report.build({'ai_verdict': json.dumps({'consensus': panel(*votes)})})['caveats'])
        self.assertIn('SEVERITY CONTESTED: only 1 of 3 models rated it HIGH or worse',
                      caveats(('malicious', 'HIGH'), ('suspicious', 'MEDIUM'), ('benign', 'LOW')))
        self.assertNotIn('CONTESTED', caveats(('malicious', 'HIGH'), ('malicious', 'HIGH'), ('malicious', 'MEDIUM')))

    def test_an_old_verdict_without_the_new_fields_still_reads(self):
        old = {'consensus_verdict': 'malicious', 'consensus_severity': 'HIGH', 'mitre_ttps': ['T1059'],
               'quorum': {'label': 'High confidence, 3 of 3 agreed', 'agreed': 3, 'answered': 3, 'panel': 3}}
        self.assertIn('MITRE ATT&CK: T1059', incident_report.to_markdown(incident_report.build({'ai_verdict': json.dumps({'consensus': old})})))


def agent(name, status='active', error=None):
    return {'name': name, 'status': status, 'last_error': error}


def job(name, *rows, record=None):
    c = attack_map.coverage(rows, record)
    return next(j for f in c['functions'] for j in f['jobs'] if name in j['agents'])


class Coverage(unittest.TestCase):
    def test_every_agent_is_listed_or_left_out_on_purpose(self):
        listed = {n for row in attack_map.COVERAGE for n in row[2]}
        self.assertEqual(listed | attack_map.NOT_A_JOB, set(agent_catalog.CATALOG) | WINDOWS)

    def test_the_windows_list_here_is_the_real_one(self):
        import re
        path = os.path.join(os.path.dirname(BACKEND), 'windows_agent', 'ssai_agent', 'sensors.py')
        with open(path, encoding='utf-8') as f:
            self.assertEqual(set(re.findall(r'agent_name = "(Win\w+)"', f.read())) - {'WinSensor'}, WINDOWS)     # the base class

    def test_one_working_machine_does_not_cover_a_blind_one(self):
        j = job('AuthLogAgent', agent('AuthLogAgent'), agent('AuthLogAgent@node1', error='auth.log does not exist'))
        self.assertEqual((j['state'], j['machines'], j['not_on']), ('partial', ['this hub'], ['node1']))
        self.assertIn('on 1 of 2 machines; not on node1 (auth.log does not exist)', j['why'])

    def test_a_machine_without_the_sensor_is_named(self):
        rows = [agent('HostHealthAgent'), agent('AuthLogAgent'), agent('WinLoginAgent@pc')]
        self.assertEqual((job('HostHealthAgent', *rows)['state'], job('HostHealthAgent', *rows)['not_on']), ('partial', ['pc']))
        self.assertEqual(job('AuthLogAgent', *rows)['state'], 'working')       # each machine has its own kind of login watcher

    def test_a_job_done_once_does_not_ask_for_every_machine(self):
        self.assertEqual(job('NetworkScanAgent', agent('NetworkScanAgent'), agent('AuthLogAgent@node1'))['state'], 'working')

    def test_loaded_lists_alone_match_nothing(self):
        self.assertEqual(job('IntelFeedAgent', agent('IntelFeedAgent'))['state'], 'problem')
        self.assertEqual(job('IntelFeedAgent', agent('IntelFeedAgent'), agent('SocketWatchAgent'))['state'], 'working')
        self.assertEqual(job('IntelFeedAgent', agent('IntelFeedAgent'), agent('SocketWatchAgent'), agent('WinPortAgent@pc'))['not_on'], ['pc'])

    def test_the_panel_counts_by_what_it_did(self):
        def record(**k):
            return dict({'days': 30, 'total': 0, 'full': 0, 'degraded': 0, 'gave_up': 0, 'not_judged': 0, 'waiting': 0, 'checked': 0}, **k)
        rows = [agent('SwarmConsensusAgent'), agent('ConsensusVerifierAgent')]
        j = job('SwarmConsensusAgent', *rows, record=record(total=11, full=1, degraded=10))
        self.assertEqual(j['state'], 'partial')
        self.assertIn('1 of 11 got a full verdict; 10 degraded', j['why'])
        self.assertEqual(job('SwarmConsensusAgent', *rows, record=record(total=61, full=56, degraded=4, waiting=1))['state'], 'working')
        self.assertEqual(job('SwarmConsensusAgent', *rows, record=record())['state'], 'idle')
        self.assertEqual(job('ConsensusVerifierAgent', *rows, record=record(total=60, full=56, degraded=4, checked=25))['state'], 'partial')
        off = agent('SwarmConsensusAgent', status='offline')
        self.assertEqual(job('SwarmConsensusAgent', off, record=record(total=5, full=5))['state'], 'problem')


class Record(unittest.TestCase):
    FULL = json.dumps({'consensus': {'consensus_verdict': 'benign', 'quorum': {'degraded': False}, 'verification': {'status': 'confirmed'}}})

    def test_one_models_opinion_is_not_a_verdict(self):
        import panel_record as p
        self.assertEqual(p.outcome(self.FULL), 'full')
        self.assertEqual(p.outcome(json.dumps({'consensus': {'quorum': {'degraded': True}}})), 'degraded')
        self.assertEqual(p.outcome(json.dumps({'consensus': {'consensus_verdict': 'benign'}})), 'degraded')
        self.assertEqual(p.outcome(json.dumps({'analysis': 'x', 'model': 'hermes3'})), 'single')
        self.assertEqual(p.outcome(json.dumps({'panel_status': {'status': 'gave_up'}, 'analysis': 'x'})), 'gave_up')
        for bad in (None, '', '{', '[]', '7', '{"consensus": 3}'):
            self.assertEqual(p.outcome(bad), 'none', bad)
            self.assertFalse(p.checked(bad))
        self.assertTrue(p.checked(self.FULL))

    def test_waiting_and_never_judged_are_told_apart(self):
        import panel_record as p
        now = datetime(2026, 12, 30, 12)
        s = p.summarise([(None, now - timedelta(hours=1)), (json.dumps({'analysis': 'x'}), now - timedelta(days=3)), (self.FULL, now)], now)
        self.assertEqual((s['total'], s['waiting'], s['not_judged'], s['full'], s['checked']), (3, 1, 1, 1, 1))


class Hub(unittest.TestCase):
    H = {'X-API-Key': 'test-key-coverage'}

    @classmethod
    def setUpClass(cls):
        import app as appmod
        cls.app, cls.c = appmod.app, appmod.app.test_client()

    def test_totals_and_card(self):
        from models import Agent, Threat, db
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        with self.app.app_context():
            base = Threat.query.filter(Threat.ai_verdict.like('%"consensus"%')).count()
            for i, v in enumerate((Record.FULL, json.dumps({'analysis': 'x', 'model': 'm'}))):
                db.session.add(Threat(url=f'198.51.100.{i}', type='brute-force', severity='high', status='active', ai_analyzed=True, ai_verdict=v, timestamp=now))
            db.session.add(Agent(name='AuthLogAgent@gone-machine', type='x', status='active', last_seen=now))
            db.session.commit()
        self.assertEqual(self.c.get('/api/summary', headers=self.H).get_json()['panel_judged'], base + 1)
        snap = self.c.get('/api/dashboard_snapshot', headers=self.H).get_json()['summary']
        self.assertEqual(snap['panel_judged'], base + 1)
        self.assertGreater(snap['ai_analyzed'], snap['panel_judged'])
        body = self.c.get('/api/status/coverage', headers=self.H).get_json()
        self.assertGreaterEqual(body['panel']['full'], 1)
        self.assertNotIn('gone-machine', json.dumps(body))                    # a machine removed from the hub is not a gap


class NothingToDoYet(unittest.TestCase):
    def test_a_panel_or_checker_that_had_no_work_is_ready_not_working(self):
        import attack_map
        rec = {'days': 30, 'total': 0, 'full': 0, 'degraded': 0, 'gave_up': 0, 'not_judged': 0, 'waiting': 0, 'checked': 0}
        rows = [{'name': n, 'status': 'active', 'last_error': None} for n in ('SwarmConsensusAgent', 'ConsensusVerifierAgent')]
        def states(record):
            out = attack_map.coverage(rows, record)
            f = next(x for x in out['functions'] if x['name'] == 'Respond')
            return f, [j['state'] for j in f['jobs'] if set(j['agents']) & {'SwarmConsensusAgent', 'ConsensusVerifierAgent'}]
        f, s = states(rec)
        self.assertEqual((s, f['idle']), (['idle', 'idle'], 2))
        self.assertEqual(states(dict(rec, total=2, full=2, checked=2))[1], ['working', 'working'])
        self.assertEqual(states(dict(rec, total=2, not_judged=2))[1], ['partial', 'idle'])


if __name__ == '__main__':
    unittest.main()
