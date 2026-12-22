#!/usr/bin/env python3
"""LocalAnalyzerAgent: a tier whose model is not installed pauses instead of asking Ollama for it on every threat, every
5 minutes (2026-12-22: the laptop hub's high tier asked for llama3 and got 404 158 times in 12 hours).
Run:  swarmsentinel-env/bin/python3 backend/tools/test_local_analyzer.py"""
import logging
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(os.path.dirname(HERE), 'agents'), os.path.dirname(HERE)]
import agent_runner as R  # noqa: E402

import requests  # noqa: E402

THREATS = [{'id': 7, 'severity': 'high', 'type': 'suspicious-script', 'url': 'PowerShell', 'description': 'd'},
           {'id': 11, 'severity': 'high', 'type': 'ransomware-protection-off', 'url': 'x', 'description': 'd'}]
TIER = {'label': 'Ollama', 'query': 'severity=high%2B', 'host': 'http://127.0.0.1:11434', 'model': 'llama3',
        'timeout': 60, 'every': 300, 'prompt': lambda t: f"judge {t['id']}"}


class Resp:
    def __init__(self, body=None, status=200):
        self._b, self.status_code = body if body is not None else {}, status

    def json(self):
        return self._b

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(f'{self.status_code}')


class FakeServer:
    """The hub API and one Ollama server, recorded."""

    def __init__(self, installed, generate_status=200):
        self.installed, self.generate_status = list(installed), generate_status
        self.tags_calls, self.generated, self.saved = 0, [], []

    def get(self, url, **kw):
        self.tags_calls += 1
        return Resp({'models': [{'name': n} for n in self.installed]})

    def post(self, url, json=None, **kw):
        self.generated.append(json['model'])
        return Resp({'response': 'looks bad'}, self.generate_status)

    def put(self, url, json=None, **kw):
        self.saved.append((url.rsplit('/', 1)[-1], json['ai_verdict']['model']))
        return Resp({})


def agent():
    a = R.LocalAnalyzerAgent.__new__(R.LocalAnalyzerAgent)
    a.log = logging.getLogger('test-local-analyzer')
    a.setup()
    return a


class ModelCheck(unittest.TestCase):
    def run_tier(self, a, server, at):
        with mock.patch.object(R, '_api_get', return_value=Resp(THREATS)), \
                mock.patch.object(R.SESSION, 'get', side_effect=server.get), \
                mock.patch.object(R.SESSION, 'post', side_effect=server.post), \
                mock.patch.object(R.SESSION, 'put', side_effect=server.put), \
                mock.patch.object(R.time, 'monotonic', return_value=at):
            a._scan_tier(TIER)

    def test_missing_model_is_never_asked_for_and_is_reported_once(self):
        a, server = agent(), FakeServer(['gemma4:12b', 'mistral:latest'])
        with self.assertLogs('test-local-analyzer', 'WARNING') as logs:
            self.run_tier(a, server, at=1000.0)
            self.run_tier(a, server, at=1300.0)                 # next cycle, inside the pause: not even the model list is fetched
            self.run_tier(a, server, at=1700.0)                 # pause over: checks again, still missing, no new warning
        self.assertEqual(server.generated, [])                   # no other model is swapped in either
        self.assertEqual(server.tags_calls, 2)
        self.assertEqual(sum("'llama3' is not installed" in line for line in logs.output), 1)

    def test_model_installed_under_its_latest_tag_is_used(self):
        a, server = agent(), FakeServer(['llama3:latest'])
        self.run_tier(a, server, at=1000.0)
        self.assertEqual(server.generated, ['llama3:latest', 'llama3:latest'])
        self.assertEqual(server.saved, [('7', 'llama3:latest'), ('11', 'llama3:latest')])

    def test_analysis_resumes_once_the_model_is_pulled(self):
        a, server = agent(), FakeServer(['mistral:latest'])
        self.run_tier(a, server, at=1000.0)
        server.installed.append('llama3:latest')
        with self.assertLogs('test-local-analyzer', 'INFO') as logs:
            self.run_tier(a, server, at=1000.0 + R.LocalAnalyzerAgent.MODEL_RECHECK)
        self.assertEqual(len(server.generated), 2)
        self.assertTrue(any('is installed now' in line for line in logs.output))

    def test_404_mid_batch_pauses_the_tier(self):
        a, server = agent(), FakeServer(['llama3:latest'], generate_status=404)
        with self.assertLogs('test-local-analyzer', 'WARNING'):
            self.run_tier(a, server, at=1000.0)
            self.run_tier(a, server, at=1300.0)
        self.assertEqual(server.generated, ['llama3:latest'])    # one 404, then nothing more until the recheck
        self.assertEqual(server.saved, [])

    def test_unreachable_server_is_retried_next_cycle(self):
        a, server = agent(), FakeServer(['llama3:latest'])

        def down(url, **kw):
            raise requests.exceptions.ConnectionError('refused')
        with mock.patch.object(server, 'get', side_effect=down), self.assertLogs('test-local-analyzer', 'WARNING'):
            self.run_tier(a, server, at=1000.0)
        self.run_tier(a, server, at=1300.0)                      # not paused for 10 minutes: back as soon as it answers
        self.assertEqual(len(server.generated), 2)

    def test_no_threats_means_no_call_to_ollama(self):
        a, server = agent(), FakeServer(['llama3:latest'])
        with mock.patch.object(R, '_api_get', return_value=Resp([])), \
                mock.patch.object(R.SESSION, 'get', side_effect=server.get):
            a._scan_tier(TIER)
        self.assertEqual(server.tags_calls, 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
