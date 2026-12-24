#!/usr/bin/env python3
"""The voter exam, who may vote, adding and removing models while SwarmSentinel runs, and stand-in voters. No network."""
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
_DATA = tempfile.mkdtemp()
os.environ.update(DATA_DIR=_DATA, SSAI_PROVIDER_CHECK="0")
sys.path[:0] = [os.path.join(BACKEND, "agents"), BACKEND, HERE]

import ai_swarm_agent as swarm  # noqa: E402
import model_config  # noqa: E402
import voter_exam  # noqa: E402
import voters  # noqa: E402

INSTANCE = os.path.join(_DATA, "backend", "instance")
CASES = voter_exam.cases()
TRUTH = {c["finding"]["description"]: c["expect"] for c in CASES}


def reply(verdict):
    return json.dumps({"verdict": verdict, "severity": "HIGH", "confidence": 80, "recommended_action": "look"})


class FakeOllama:
    """Answers /api/tags, /api/pull and /api/generate; `mind(expected verdict)` is the model."""

    def __init__(self, mind=lambda right: right):
        self.models, self.mind = {}, mind
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, body, code=200):
                self.send_response(code)
                self.end_headers()
                self.wfile.write(body.encode())

            def do_GET(self):
                self._send(json.dumps({"models": [{"name": n, "digest": d} for n, d in outer.models.items()]}))

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path == "/api/pull":
                    if body["model"].startswith("nope"):
                        return self._send(json.dumps({"error": "pull model manifest: file does not exist"}))
                    outer.models[voters.tagged(body["model"])] = "build-1"
                    return self._send('{"status":"downloading","completed":5,"total":10}\n{"status":"success"}')
                right = next((v for d, v in TRUTH.items() if json.dumps(d)[1:-1] in body["prompt"]), "suspicious")
                self._send(json.dumps({"response": reply(outer.mind(right))}))

        self.server = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Clean(unittest.TestCase):
    def setUp(self):
        os.makedirs(INSTANCE, exist_ok=True)
        for f in os.listdir(INSTANCE):
            if f.startswith("ai_"):
                os.unlink(os.path.join(INSTANCE, f))
        model_config._cache.update(stamp=None)
        swarm._overrides_cache.update(mtime=None, data={}, good=None)
        swarm._apply_model_config()


class Exam(unittest.TestCase):
    def take(self, mind):
        return voter_exam.take(lambda c: reply(mind(c["expect"])))

    def test_a_good_model_passes_and_careless_ones_do_not(self):
        self.assertTrue(self.take(lambda right: right)["passed"])
        self.assertIn("harmless findings malicious", " ".join(self.take(lambda r: "malicious")["why"]))
        self.assertIn("attacks benign", " ".join(self.take(lambda r: "benign")["why"]))
        self.assertIn("exactly right", " ".join(self.take(lambda r: "suspicious")["why"]))

    def test_a_model_that_never_answers_is_given_up_on_early(self):
        asked = []

        def ask(case):
            asked.append(1)
            return "I think this is bad"
        r = voter_exam.take(ask)
        self.assertEqual(len(asked), voter_exam.GIVE_UP_AFTER)
        self.assertFalse(r["passed"])
        self.assertIn("not a usable JSON answer", r["why"][0])

    def test_too_slow_is_a_failure_with_the_seconds(self):
        ticks = iter(range(0, 10 ** 6, 120))
        r = voter_exam.take(lambda c: reply(c["expect"]), clock=lambda: next(ticks))
        self.assertIn("too slow here", " ".join(r["why"]))


class Families(unittest.TestCase):
    def test_relatives_share_a_family(self):
        for a, b in (("qwen3.5:4b", "qwen3.5:9b"), ("hermes3", "llama3.2:3b"), ("ministral-3:3b", "mistral"), ("cogito:3b", "hermes3"), ("gemma4:12b", "gemma4:e2b")):
            self.assertEqual(voters.family(a), voters.family(b), (a, b))
        self.assertEqual(len({voters.family(m) for m in ("qwen3.5:4b", "granite4.1:3b", "gemma4:12b", "hermes3", "phi4-mini:3.8b", "mistral")}), 6)


class Joining(Clean):
    def test_bad_names_and_outside_servers_are_refused(self):
        for bad in ("", "a b", "../../etc", "x;rm -rf /", "-flag"):
            with self.assertRaises(voters.VoterError, msg=bad):
                voters.add(bad)
        with self.assertRaises(voters.VoterError):
            voters.add("granite4.1:3b", "http://models.example.com:11434")

    def test_added_model_has_no_vote_until_it_passes_then_votes_and_leaves(self):
        srv = FakeOllama()
        self.addCleanup(srv.close)
        pid = voters.add("newmodel:3b", srv.url)
        self.assertEqual(voters.add("newmodel:3b", srv.url), pid)
        self.assertFalse(voters.may_vote(pid, "newmodel:3b"))
        swarm.set_provider_enabled(pid, True)
        self.assertNotIn(pid, [m["provider"] for m in swarm.panel_members()])
        self.assertTrue(voters.work(pid)["passed"])
        self.assertIn(pid, [m["provider"] for m in swarm.panel_members()])
        self.assertEqual(voters.progress()["stage"], "passed")
        # another build under the same name has to be examined again
        self.assertEqual(voters.standing(pid, "newmodel:3b", "build-2")["state"], "changed")
        self.assertFalse(voters.may_vote(pid, "newmodel:3b", "build-2"))
        voters.remove(pid)
        self.assertIsNone(model_config.get(pid))
        self.assertNotIn(pid, [m["provider"] for m in swarm.panel_members()])

    def test_a_model_that_fails_gets_no_vote_unless_a_person_allows_it(self):
        srv = FakeOllama(lambda right: "malicious")
        self.addCleanup(srv.close)
        pid = voters.add("paranoid:1b", srv.url)
        self.assertFalse(voters.work(pid)["passed"])
        self.assertFalse(swarm.provider_enabled(pid))
        self.assertFalse(voters.may_vote(pid, "paranoid:1b"))
        voters.allow(pid, True)
        self.assertTrue(voters.may_vote(pid, "paranoid:1b"))
        voters.allow(pid, False)
        self.assertFalse(voters.may_vote(pid, "paranoid:1b"))

    def test_a_failed_download_says_why(self):
        srv = FakeOllama()
        self.addCleanup(srv.close)
        pid = voters.add("nope:1b", srv.url)
        with self.assertRaises(voters.VoterError) as e:
            voters.work(pid)
        self.assertIn("could not download", str(e.exception))
        self.assertEqual(voters.progress()["stage"], "problem")

    def test_a_shipped_voice_can_be_removed_and_added_back(self):
        voters.remove("ollama-mistral")
        self.assertIsNone(model_config.get("ollama-mistral"))
        voters.add("mistral")
        self.assertIsNotNone(model_config.get("ollama-mistral"))
        with self.assertRaises(voters.VoterError):
            voters.remove("groq")

    def test_only_one_exam_at_a_time_and_an_interrupted_one_says_so(self):
        with voters._locked(voters.JOB):
            self.assertTrue(voters.job_running())
            with self.assertRaises(voters.Busy):
                voters.work("ollama-mistral")
        self.assertFalse(voters.job_running())
        with mock.patch.object(voters.time, "time", return_value=1000.0):
            voters._say("x", "examining", done=1, total=54)
        self.assertEqual(voters.progress()["stage"], "stopped")

    def test_a_damaged_file_is_refused_not_overwritten(self):
        path = os.path.join(INSTANCE, "ai_models.json")
        with open(path, "w") as f:
            f.write("{broken")
        with self.assertRaises(voters.VoterError):
            voters.add("granite9:3b")
        with open(path) as f:
            self.assertEqual(f.read(), "{broken")

    def test_a_running_panel_picks_a_new_voter_up_by_itself(self):
        srv = FakeOllama()
        self.addCleanup(srv.close)
        with mock.patch.dict(os.environ, {"OLLAMA_URL": srv.url}):
            a = swarm.AiSwarmAnalyzer()
            a._maybe_rediscover()
            pid = voters.add("latecomer:3b", srv.url)
            voters.work(pid)
            a._maybe_rediscover()
            for _ in range(100):
                if pid in [p.name for p in a._providers]:
                    break
                threading.Event().wait(0.05)
        self.assertIn(pid, [p.name for p in a._providers])


class Event:
    id, title, detail, category, source, agent = 1, "t", "t", "c2-beacon", "10.0.0.5", "X"

    class severity:
        name = "MEDIUM"


def voice(name, model, verdict="malicious"):
    p = swarm._OllamaModelProvider.__new__(swarm._OllamaModelProvider)
    p.name, p.model, p.base_url, p.available, p.problem, p.digest = name, model, "http://127.0.0.1:11434", True, "", None
    p.analyze = lambda prompt: reply(verdict) if verdict else ""
    return p


class Panel(Clean):
    def panel(self, voices, on, passed=()):
        a = swarm.AiSwarmAnalyzer.__new__(swarm.AiSwarmAnalyzer)
        a._health, a._health_lock, a._degraded_logged, a._providers = {}, threading.Lock(), {}, voices
        voters._edit("ai_models.json", lambda d: d.update(providers={
            v.name: {"kind": "ollama", "model": v.model, "endpoint": v.base_url, "default_on": False} for v in voices}))
        swarm._apply_model_config()
        for v in voices:
            if v.name in on:
                swarm.set_provider_enabled(v.name, True)
        voters._edit("ai_exams.json", lambda d: d.update(results={v.name: {"model": v.model, "passed": True, "marks": {"exact": 40, "cases": 54}}
                                                                  for v in voices if v.name in passed or v.name in on}))
        a._maybe_rediscover = lambda: None
        return a.analyze(Event())

    def test_three_families_make_a_full_verdict(self):
        r = self.panel([voice("a", "gemma4:12b"), voice("b", "granite4.1:3b"), voice("c", "qwen3.5:4b")], on="abc")
        self.assertFalse(r["quorum"]["degraded"], r["quorum"]["degraded_reason"])

    def test_two_sizes_of_one_model_are_not_two_opinions(self):
        r = self.panel([voice("a", "qwen3.5:9b"), voice("b", "granite4.1:3b"), voice("c", "qwen3.5:4b")], on="abc")
        self.assertIn("2 of the 3 families", r["quorum"]["degraded_reason"])

    def test_a_qualified_stand_in_is_asked_when_a_voter_is_silent(self):
        r = self.panel([voice("a", "gemma4:12b"), voice("b", "granite4.1:3b"), voice("c", "qwen3.5:4b", None), voice("d", "phi4-mini:3.8b")],
                       on="abc", passed="d")
        self.assertEqual(r["reserves"], ["d"])
        self.assertEqual(r["ai_count"], 3)
        self.assertFalse(r["quorum"]["degraded"], r["quorum"]["degraded_reason"])

    def test_the_stand_ins_stay_on_record_after_the_challenge_round(self):
        with mock.patch.object(Event.severity, "name", "HIGH"):
            r = self.panel([voice("a", "gemma4:12b"), voice("b", "granite4.1:3b"), voice("d", "phi4-mini:3.8b")], on="ab", passed="d")
        self.assertTrue(r["challenge"]["ran"])
        self.assertEqual(r["reserves"], ["d"])
        self.assertFalse(r["quorum"]["degraded"], r["quorum"]["degraded_reason"])

    def test_an_unexamined_or_switched_off_model_never_stands_in(self):
        voices = [voice("a", "gemma4:12b"), voice("b", "granite4.1:3b"), voice("d", "unheard-of:3b")]
        self.assertTrue(self.panel(voices, on="ab")["quorum"]["degraded"])
        swarm.set_provider_enabled("d", False)
        self.assertNotIn("reserves", self.panel(voices, on="ab", passed="d"))


class Shipped(unittest.TestCase):
    """The project's own exam results must be the ones the rules produce."""

    def test_results_file(self):
        with open(voters.SHIPPED_RESULTS, encoding="utf-8") as f:
            doc = json.load(f)
        self.assertEqual(doc["exam"], voter_exam.cases_id(CASES), "the questions changed: examine the models again")
        for r in doc["results"]:
            self.assertEqual(r["passed"], not voter_exam.failures(r["marks"]), r["model"])


class Web(unittest.TestCase):
    def test_every_button_on_the_settings_page_is_registered(self):
        """An unregistered name does nothing at all when clicked, with no error anywhere."""
        import re
        with open(os.path.join(BACKEND, "templates", "settings.html"), encoding="utf-8") as f:
            page = f.read()
        registered = set(re.findall(r"\w+", " ".join(re.findall(r"SSAI\.register\(\{(.*?)\}\)", page, re.S))))
        used = set(re.findall(r'data-on-\w+="(\w+)"', page)) | set(re.findall(r"btn\('(\w+)'", page))
        self.assertIn("examVoter", used)
        self.assertEqual(used - registered, set())

    def test_the_page_and_api_need_an_admin(self):
        from app import app
        c = app.test_client()
        self.assertEqual(c.get("/api/settings/voters").status_code, 401)
        self.assertIn(c.post("/api/settings/voters", json={"action": "add", "model": "x"}).status_code, (401, 403))

    def test_the_api_adds_starts_the_exam_and_reports_mistakes(self):
        import routes.settings as rs
        from app import app
        started = []
        with mock.patch.object(rs._auth, "is_admin", return_value=True), mock.patch.object(rs, "_start_exam", started.append), \
                app.test_request_context(json={"action": "add", "model": "web-model:3b"}):
            self.assertEqual(rs.change_voters().get_json()["id"], "ollama-web-model-3b")
        self.assertEqual(started, ["ollama-web-model-3b"])
        for body, code in (({"action": "add", "model": "bad name"}, 400), ({"action": "exam", "id": "nobody"}, 400), ({"action": "dance"}, 400)):
            with mock.patch.object(rs._auth, "is_admin", return_value=True), app.test_request_context(json=body):
                self.assertEqual(rs.change_voters()[1], code, body)


if __name__ == "__main__":
    unittest.main()
