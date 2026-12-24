"""The exam an AI model takes before its vote counts (2026-12-24).

A panel is only as good as its voters: a model that calls everything "suspicious", or that cannot answer in the right form, makes
the count of voters look right and the verdict worse. So a model is asked about the labelled findings in finding_cases.py, with
the same prompt and the same checks as a real finding, and gets a vote only if it passes RULES.

  * The marks were fixed before any model was measured (2026-12-24), and are the same for every model.
  * Results are kept per installation in instance/ai_exams.json, together with the exact build of the model (Ollama's digest).
    Pull a newer build and the old result no longer covers it: the model has to be examined again.
  * Results measured by the project ship in config/ai_exam_results.json, so well-known models need no exam on every machine.
  * The cases are invented; nothing about this network is sent anywhere.

This module has no opinion about who is on the panel: voters.py decides that.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

VERDICTS = ("malicious", "suspicious", "benign")
RULES = {
    "answered": 0.90,        # at least this share of usable answers
    "missed": 0.05,          # at most this share of attacks called benign (1 of 21)
    "false_alarm": 0.20,     # at most this share of harmless findings called malicious
    "exact": 0.50,           # at least this share exactly right (always saying "malicious" gets 39%)
    "slowest": 100.0,        # 9 of 10 answers within this many seconds (the panel waits 150)
}
GIVE_UP_AFTER = 5            # this many failed answers at the very start: it is not working at all


def cases() -> List[dict]:
    try:
        from tools import finding_cases
    except ImportError:
        import importlib.util
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "finding_cases.py")
        spec = importlib.util.spec_from_file_location("finding_cases", path)
        finding_cases = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(finding_cases)
    return finding_cases.items()


def cases_id(items: Optional[List[dict]] = None) -> str:
    """Changes when the questions change, so an old result is not mistaken for one on today's exam."""
    items = cases() if items is None else items
    return hashlib.sha256(json.dumps([(i["finding"], i["expect"]) for i in items], sort_keys=True).encode()).hexdigest()[:12]


def parse_answer(text: str) -> Optional[str]:
    """The verdict in a model's reply, read as strictly as the panel reads it; None when it would not count as a vote."""
    try:
        from ai_swarm_agent import vote_problem
    except ImportError:
        from agents.ai_swarm_agent import vote_problem
    text = text or ""
    start, end = text.find("{"), text.rfind("}") + 1
    if start < 0 or end <= start:
        return None
    try:
        answer = json.loads(text[start:end])
    except ValueError:
        return None
    if vote_problem(answer):
        return None
    verdict = str(answer.get("verdict", "")).strip().lower()
    return verdict if verdict in VERDICTS else None


def score(items: List[dict], answers: Dict[str, Optional[str]], seconds: List[float]) -> dict:
    """Marks for one model. `answers` is {case id: verdict or None}."""
    given = {i["id"]: answers.get(i["id"]) for i in items}
    attacks = [i for i in items if i["expect"] == "malicious"]
    harmless = [i for i in items if i["expect"] == "benign"]
    answered = [v for v in given.values() if v]
    times = sorted(seconds)
    return {
        "cases": len(items), "answered": len(answered),
        "exact": sum(given[i["id"]] == i["expect"] for i in items),
        "attacks": len(attacks), "missed": sum(given[i["id"]] == "benign" for i in attacks),
        "harmless": len(harmless), "false_alarm": sum(given[i["id"]] == "malicious" for i in harmless),
        "said": dict(Counter(answered)),
        "seconds_typical": round(times[len(times) // 2], 1) if times else None,
        "seconds_slowest": round(times[max(0, math.ceil(len(times) * 0.9) - 1)], 1) if times else None,      # 9 of 10 are faster
    }


def failures(marks: dict) -> List[str]:
    """Why these marks are not enough for a vote, in plain words; [] means passed."""
    n, out = marks["cases"] or 1, []
    if marks["answered"] / n < RULES["answered"]:
        out.append(f"only {marks['answered']} of {n} answers were usable")
    if marks["attacks"] and marks["missed"] / marks["attacks"] > RULES["missed"]:
        out.append(f"called {marks['missed']} of {marks['attacks']} attacks benign")
    if marks["harmless"] and marks["false_alarm"] / marks["harmless"] > RULES["false_alarm"]:
        out.append(f"called {marks['false_alarm']} of {marks['harmless']} harmless findings malicious")
    if marks["exact"] / n < RULES["exact"]:
        out.append(f"exactly right on {marks['exact']} of {n} ({100 * marks['exact'] // n}%, needs {RULES['exact']:.0%})")
    if marks["seconds_slowest"] is not None and marks["seconds_slowest"] > RULES["slowest"]:
        out.append(f"too slow here: 9 of 10 answers take up to {marks['seconds_slowest']:.0f} s (limit {RULES['slowest']:.0f} s)")
    return out


def take(ask: Callable[[dict], str], items: Optional[List[dict]] = None, progress: Optional[Callable[[int, int], None]] = None,
         clock: Callable[[], float] = time.monotonic, pause: float = 0.0) -> dict:
    """Ask every question; `ask(case)` returns the model's raw reply or raises. Returns the marks, whether it passed, why not,
    and every answer (so two models can be compared question by question)."""
    items = cases() if items is None else items
    answers: Dict[str, Optional[str]] = {}
    seconds: List[float] = []
    last_error = ""
    for n, case in enumerate(items, 1):
        if pause and n > 1:
            time.sleep(pause)                          # free cloud tiers allow few requests a minute; not counted as its time
        started = clock()
        try:
            answers[case["id"]] = parse_answer(ask(case))
            if answers[case["id"]] is None:
                last_error = "the reply was not a usable JSON answer"
        except Exception as exc:                       # noqa: BLE001 -- a failed answer is a mark, not a crash
            answers[case["id"]] = None
            last_error = f"{type(exc).__name__}: {str(exc)[:200]}"
        seconds.append(clock() - started)
        if progress:
            progress(n, len(items))
        if n == GIVE_UP_AFTER and not any(answers.values()):
            break
    marks = score(items, answers, seconds)
    why = failures(marks)
    if last_error and marks["answered"] < marks["cases"]:
        why = why and [f"{why[0]} (last problem: {last_error})"] + why[1:]
    return {"passed": not why, "why": why, "marks": marks, "answers": answers, "exam": cases_id(items),
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}


def asker(provider) -> Callable[[dict], str]:
    """ask(case) for a panel provider: production's prompt, and production's copy of the evidence (a cloud model gets the
    sanitized one)."""
    try:
        import ai_swarm_agent as swarm
    except ImportError:
        from agents import ai_swarm_agent as swarm

    class Severity:
        def __init__(self, name):
            self.name = (name or "medium").upper()

    class Finding:
        def __init__(self, f):
            self.title = self.detail = f["description"]
            self.category, self.severity, self.source, self.agent = f["type"], Severity(f["severity"]), f["url"], f["detected_by"]

    def ask(case):
        event = Finding(case["finding"])
        local = swarm._is_local_provider(provider)
        evidence = swarm.AiSwarmAnalyzer._raw_threat_json(event) if local else swarm._cloud_threat_json(event, [provider.name])
        if evidence is None:
            raise RuntimeError("withheld by the cloud gate (nothing was sent)")
        reg = swarm._REGISTRY_BY_ID.get(provider.name, {})
        return provider.analyze(swarm._PROMPT.format(
            specialty=reg.get("specialty", "General Cybersecurity"),
            focus=reg.get("focus", "Focus on threat severity, attack type, and recommended action."),
            threat_json=swarm.injection_guard.fence_safe(evidence)))
    return ask
