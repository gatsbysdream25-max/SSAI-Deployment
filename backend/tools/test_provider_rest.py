#!/usr/bin/env python3
"""A provider that is out of credits or quota rests (stops voting), is rechecked on a schedule, and returns by itself.
Run:  swarmsentinel-env/bin/python3 backend/tools/test_provider_rest.py"""
import os
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(BACKEND, 'agents'), BACKEND]
_TMP = tempfile.mkdtemp()
os.environ['SSAI_PROVIDER_REST_FILE'] = os.path.join(_TMP, 'rest.json')
import ai_swarm_agent as swarm  # noqa: E402
import provider_errors as pe  # noqa: E402
import provider_rest as pr  # noqa: E402


def http_error(code, body=''):
    resp = requests.Response()
    resp.status_code, resp._content = code, body.encode()
    return requests.exceptions.HTTPError(f'{code} error', response=resp)


def analyzer():
    a = swarm.AiSwarmAnalyzer.__new__(swarm.AiSwarmAnalyzer)       # skip provider discovery (network)
    a._providers, a._health, a._health_lock = [], {}, threading.Lock()
    return a


def run_recheck(a, row):
    """Run the background recheck with a canned health-check answer and wait for it to finish."""
    import provider_check
    with mock.patch.object(provider_check, 'check_provider', return_value=row), \
            mock.patch.object(swarm.model_config, 'load', return_value={'groq': {}}):
        before = set(threading.enumerate())
        a.maybe_wake_resting()
        for t in set(threading.enumerate()) - before:
            t.join(5)


def make_due(pid):
    state = pr.all_resting()
    state[pid]['next_check'] = '2000-01-01T00:00:00+00:00'
    pr._save(state)


class Base(unittest.TestCase):
    def setUp(self):
        if os.path.exists(pr._path()):
            os.remove(pr._path())


class Naming(unittest.TestCase):
    def test_a_spent_daily_quota_is_told_apart_from_a_short_rate_limit(self):
        self.assertEqual(pe.classify(http_error(429, 'RESOURCE_EXHAUSTED: quota exceeded for this day'))[0], pe.QUOTA_USED)
        self.assertEqual(pe.classify(http_error(429, 'Rate limit reached: 30 requests per minute'))[0], pe.RATE_LIMITED)
        self.assertEqual(pe.classify(http_error(402, 'Payment Required'))[0], pe.NO_CREDITS)

    def test_quota_used_is_not_retried(self):
        self.assertNotIn(pe.QUOTA_USED, pe.RETRYABLE)


class Rest(Base):
    def test_resting_and_waking(self):
        self.assertTrue(pr.rest('gemini', pe.QUOTA_USED, 'quota'))
        self.assertFalse(pr.rest('gemini', pe.QUOTA_USED, 'quota'), 'resting twice is reported once')
        self.assertTrue(pr.is_resting('gemini'))
        self.assertTrue(pr.wake('gemini'))
        self.assertFalse(pr.is_resting('gemini'))
        self.assertFalse(pr.wake('gemini'))

    def test_not_due_at_first_then_due_later_and_backs_off(self):
        pr.rest('hf', pe.NO_CREDITS, 'x')
        self.assertEqual(pr.due(), [])
        make_due('hf')
        self.assertEqual(pr.due(), ['hf'])
        pr.still_out('hf', 'still no credits')
        self.assertEqual(pr.due(), [])
        self.assertEqual(pr.all_resting()['hf']['tries'], 1)

    def test_a_damaged_file_means_nobody_is_resting(self):
        with open(pr._path(), 'w') as f:
            f.write('{not json')
        self.assertEqual(pr.all_resting(), {})


class InThePanel(Base):
    def test_no_credits_error_rests_it_and_it_stops_voting(self):
        a = analyzer()
        prov = mock.Mock()
        prov.name = 'groq'
        self.assertTrue(swarm.panel_allowed(prov, overrides={'groq': True}, weights={}))
        a._record_error('groq', 'HTTP 402', pe.NO_CREDITS)
        self.assertTrue(pr.is_resting('groq'))
        self.assertFalse(swarm.panel_allowed(prov, overrides={'groq': True}, weights={}))

    def test_an_ordinary_failure_does_not_rest_it(self):
        analyzer()._record_error('groq', 'timed out', pe.TIMEOUT)
        self.assertFalse(pr.is_resting('groq'))

    def test_a_success_puts_it_back(self):
        a = analyzer()
        a._record_error('groq', 'HTTP 402', pe.NO_CREDITS)
        a._record_success('groq')
        self.assertFalse(pr.is_resting('groq'))

    def test_health_shows_the_rest(self):
        a = analyzer()
        a._record_error('groq', 'HTTP 402', pe.NO_CREDITS)
        self.assertEqual(a.get_health()['groq']['resting']['kind'], pe.NO_CREDITS)

    def test_the_operators_switch_is_not_touched(self):
        a = analyzer()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'ai_providers.json')
            swarm.set_provider_enabled('groq', False, path)
            a._record_error('groq', 'HTTP 402', pe.NO_CREDITS)
            a._record_success('groq')
            self.assertFalse(swarm.load_provider_overrides(path)['groq'], 'a person switched it off: it stays off')

    def test_recheck_wakes_it_when_it_answers_again(self):
        a = analyzer()
        a._record_error('groq', 'HTTP 402', pe.NO_CREDITS)
        make_due('groq')
        run_recheck(a, {'working': True, 'status': 'ok', 'detail': ''})
        self.assertFalse(pr.is_resting('groq'))

    def test_recheck_keeps_it_resting_when_still_out(self):
        a = analyzer()
        a._record_error('groq', 'HTTP 402', pe.NO_CREDITS)
        make_due('groq')
        run_recheck(a, {'working': False, 'status': 'no_credits', 'detail': 'HTTP 402'})
        self.assertTrue(pr.is_resting('groq'))
        self.assertEqual(pr.all_resting()['groq']['tries'], 1)


class DamagedSwitches(unittest.TestCase):
    """(2026-11-29) A damaged ai_providers.json used to mean 'the defaults', quietly switching a cloud provider the operator
    had turned OFF back on, and saving one switch over it erased all the others."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.path = os.path.join(self.d, 'ai_providers.json')
        self.saved = dict(swarm._overrides_cache)
        p = mock.patch.object(swarm, '_PROVIDERS_PATH', self.path)
        p.start()
        self.addCleanup(p.stop)
        swarm._overrides_cache.update(mtime=None, data={}, good=None)

    def tearDown(self):
        swarm._overrides_cache.clear()
        swarm._overrides_cache.update(self.saved)

    def damage(self):
        with open(self.path, 'w') as f:
            f.write('{"enabled": {"groq": false,}}')
        os.utime(self.path, (5, 5))

    def test_the_last_readable_choices_are_kept(self):
        swarm.set_provider_enabled('groq', False)
        self.assertFalse(swarm.provider_enabled('groq'))
        self.damage()
        self.assertFalse(swarm.provider_enabled('groq'), 'the operator switched it off: it stays off')

    def test_with_no_earlier_choices_every_cloud_provider_counts_as_off_and_local_ones_keep_their_default(self):
        self.damage()
        o = swarm.load_provider_overrides()
        self.assertFalse(swarm.provider_enabled('groq', o))
        self.assertFalse(swarm.provider_enabled('gemini', o))
        self.assertEqual(swarm.provider_enabled('ollama', o), bool(swarm._REGISTRY_BY_ID['ollama']['default_on']))

    def test_saving_a_switch_over_a_damaged_file_is_refused_not_an_erase(self):
        self.damage()
        with self.assertRaises(ValueError):
            swarm.set_provider_enabled('gemini', True)
        with open(self.path) as f:
            self.assertIn('"groq": false', f.read())                         # left for a person to repair

    def test_no_file_at_all_is_still_just_the_defaults(self):
        self.assertEqual(swarm.load_provider_overrides(), {})
        swarm.set_provider_enabled('gemini', True)
        self.assertTrue(swarm.provider_enabled('gemini'))


class VoiceDown(Base):
    """(2026-11-28) A voice failing on every call for hours raises ONE dashboard alert per failing spell."""

    def test_an_alert_after_six_hours_of_failures_once_and_again_only_after_it_recovered(self):
        a, raised, clock = analyzer(), [], [1000.0]
        with mock.patch.object(swarm.time, 'monotonic', lambda: clock[0]), \
                mock.patch.dict(sys.modules, {'alerts': mock.Mock(raise_alert=lambda *x, **k: raised.append(x))}), \
                mock.patch.dict(os.environ, {'SSAI_VOICE_DOWN_HOURS': ''}):
            a._record_error('ollama', "model 'llama3.1:latest' not found", pe.BAD_MODEL)
            clock[0] += 5 * 3600
            a._record_error('ollama', 'still not found', pe.BAD_MODEL)
            self.assertEqual(raised, [])                                        # five hours: not yet
            clock[0] += 3600
            a._record_error('ollama', 'still not found', pe.BAD_MODEL)
            clock[0] += 3600
            a._record_error('ollama', 'still not found', pe.BAD_MODEL)
            self.assertEqual(len(raised), 1)                                    # once for this spell
            self.assertEqual(raised[0][0], 'ai-voice-down')
            self.assertIn("'ollama'", raised[0][1])
            a._record_success('ollama')                                         # it recovered: a new spell starts over
            a._record_error('ollama', 'down again', pe.TIMEOUT)
            clock[0] += 7 * 3600
            a._record_error('ollama', 'down again', pe.TIMEOUT)
            self.assertEqual(len(raised), 2)


if __name__ == '__main__':
    unittest.main()
