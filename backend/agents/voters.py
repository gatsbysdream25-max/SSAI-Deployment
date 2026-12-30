"""Who may vote on the AI panel, and how a model joins or leaves it (2026-12-24).

    add(model)      describe a local Ollama model as a voice. It starts off, with no vote.
    work(pid)       download it if needed, examine it (voter_exam.py), and switch it on if it passed. Runs in its own process
                    (tools/ai_voters.py) because it can take from two minutes to an hour.
    remove(pid)     take a voice off the panel. The model's files stay in Ollama.
    standing(...)   passed / failed / changed / unexamined, and why.
    may_vote(...)   the one rule the panel asks.
    family(...)     which models are relatives. Two sizes of one model make the same mistakes, so they are one opinion when the
                    voters are counted.

Everything is read from files at the moment a finding is judged, so a change counts from the next finding: no restart.

The rule
  * passed                         votes
  * failed, or a different build   does not vote until it passes, unless a person allowed it anyway (allow())
    than the one examined
  * never examined                 does not vote if it was added here; a voice that was on the panel before this rule existed keeps
                                   its vote and is shown as not examined, so an update never empties a panel without saying so
"""
from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

from model_family import known_family

try:
    import atomic_file
    import model_config
    import voter_exam
except ImportError:                       # imported as agents.voters by the web app
    import atomic_file
    from agents import model_config, voter_exam

log = logging.getLogger("ai_swarm")

SHIPPED_RESULTS = os.path.join(os.path.dirname(model_config.DEFAULT_PATH), "ai_exam_results.json")
MODEL_NAME = re.compile(r"^[A-Za-z0-9][\w.\-]*(?:/[\w.\-]+){0,3}(?::[\w.\-]{1,64})?$")
LOCAL_OLLAMA = "http://localhost:11434"
CLOUD_PAUSE = 6.0                         # seconds between exam questions to a cloud model: free tiers allow few a minute


class VoterError(Exception):
    """Something the person can fix; the text says what."""


class Busy(VoterError):
    """Another model is being added or examined."""


# ── files ──

def _instance(name: str) -> str:
    return os.path.join(os.path.dirname(model_config.instance_path()), name)


def _read(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


@contextlib.contextmanager
def _locked(name: str, wait: bool = True):
    """Hold instance/<name>.lock. With wait=False a lock someone else holds raises Busy."""
    path = _instance(name + ".lock")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        f = open(path, "a")
    except OSError as exc:
        raise VoterError(f"cannot write {path} ({exc.strerror}); run this as the account SwarmSentinel runs as") from exc
    with f:
        try:
            import fcntl
        except ImportError:                # Windows: the hub does not run there natively
            yield
            return
        try:
            fcntl.flock(f, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except OSError as exc:
            raise Busy("another model is being added or examined; wait until it is done") from exc
        yield


def _edit(name: str, change) -> dict:
    """Read-change-write one JSON file in the instance folder. A damaged file is refused, never overwritten."""
    path = _instance(name)
    with _locked(name):
        doc: dict = {}
        if os.path.exists(path):
            doc = _read(path)
            if not doc and os.path.getsize(path) > 2:
                raise VoterError(f"{path} cannot be read; fix or delete it first")
        change(doc)
        atomic_file.write_json(path, doc, indent=1)
        return doc


def stamp() -> tuple:
    """Changes whenever a voice was added, removed, examined or allowed."""
    out = []
    for p in (model_config.instance_path(), _instance("ai_exams.json"), model_config.DEFAULT_PATH, SHIPPED_RESULTS):
        try:
            st = os.stat(p)
            out.append((st.st_mtime_ns, st.st_ino))
        except OSError:
            out.append(None)
    return tuple(out)


# ── what a model is ──

def tagged(model: str) -> str:
    """Ollama reads "mistral" as "mistral:latest"."""
    model = (model or "").strip().lower()
    return model if ":" in model.rsplit("/", 1)[-1] or not model else model + ":latest"


def family(model: str) -> str:
    """The maker behind a model ("qwen3.5:4b" -> alibaba); for one the table does not know, the first word of its name."""
    known = known_family(model)
    if known:
        return known
    m = re.match(r"[a-z]+", (model or "").lower().rsplit("/", 1)[-1])
    return m.group(0) if m else ""


def _model_of(provider) -> str:
    model = getattr(provider, "model", "")
    return model if isinstance(model, str) else ""


def provider_family(provider) -> str:
    return family(_model_of(provider)) or provider.name


# ── exam results ──

_shipped_cache: dict = {"stamp": None, "by_model": {}}


def _shipped() -> Dict[str, dict]:
    try:
        mtime = os.path.getmtime(SHIPPED_RESULTS)
    except OSError:
        return {}
    if _shipped_cache["stamp"] != mtime:
        rows = _read(SHIPPED_RESULTS).get("results")
        _shipped_cache.update(stamp=mtime, by_model={tagged(r["model"]): r for r in rows or []
                                                     if isinstance(r, dict) and isinstance(r.get("model"), str)})
    return _shipped_cache["by_model"]


def standing(pid: str, model: str, digest: Optional[str] = None, exams: Optional[dict] = None) -> dict:
    """{'state', 'why', 'result', 'source'} for one voice. This machine's own result wins over the project's, because it also
    measured whether the model is fast enough here."""
    exams = _read(_instance("ai_exams.json")) if exams is None else exams
    mine = (exams.get("results") or {}).get(pid)
    if isinstance(mine, dict) and tagged(mine.get("model", "")) == tagged(model):
        if digest and mine.get("digest") and mine["digest"] != digest:
            return {"state": "changed", "why": ["a different build of this model is installed now; examine it again"],
                    "result": mine, "source": "this machine"}
        return {"state": "passed" if mine.get("passed") else "failed", "why": mine.get("why") or [], "result": mine,
                "source": "this machine"}
    theirs = _shipped().get(tagged(model))
    if theirs:
        return {"state": "passed" if theirs.get("passed") else "failed", "why": theirs.get("why") or [], "result": theirs,
                "source": "the project"}
    return {"state": "unexamined", "why": ["it has not taken the exam"], "result": None, "source": ""}


def may_vote(pid: str, model: str, digest: Optional[str] = None, exams: Optional[dict] = None) -> bool:
    exams = _read(_instance("ai_exams.json")) if exams is None else exams
    if (exams.get("allowed") or {}).get(pid) is True:
        return True
    state = standing(pid, model, digest, exams)["state"]
    if state == "unexamined":
        return not (model_config.get(pid) or {}).get("needs_exam")
    return state == "passed"


def provider_may_vote(provider, exams: Optional[dict] = None) -> bool:
    return may_vote(provider.name, _model_of(provider), getattr(provider, "digest", None), exams)


def exams_doc() -> dict:
    return _read(_instance("ai_exams.json"))


# ── joining and leaving ──

def _switch(pid: str, on: bool) -> None:
    try:
        import ai_swarm_agent as swarm
    except ImportError:
        from agents import ai_swarm_agent as swarm
    try:
        swarm.set_provider_enabled(pid, on)
    except ValueError as exc:
        raise VoterError(str(exc)) from exc


def _private(url: str) -> bool:
    try:
        from ai_providers import _private_endpoint
    except ImportError:
        from agents.ai_providers import _private_endpoint
    return _private_endpoint(url)


def add(model: str, endpoint: str = "") -> str:
    """Describe a local model as a voice and return its id. A model that is already described keeps its id. It has no vote until
    it passes the exam."""
    model, endpoint = (model or "").strip(), (endpoint or os.environ.get("OLLAMA_URL") or LOCAL_OLLAMA).strip().rstrip("/")
    if len(model) > 128 or not MODEL_NAME.match(model):
        raise VoterError('that is not a model name; use the name on ollama.com/library, for example "granite4.1:3b"')
    if not re.match(r"^https?://", endpoint) or not _private(endpoint):
        raise VoterError("the model server must be on this machine or your own network: a local model sees the full evidence")
    for pid, e in model_config.load().items():
        if e["kind"] == "ollama" and pid != "ollama" and tagged(model_config.model_of(e)) == tagged(model) \
                and (model_config.endpoint_of(e) or LOCAL_OLLAMA) == endpoint:
            return pid
    pid = "ollama-" + re.sub(r"[^a-z0-9]+", "-", model.lower()).strip("-")[:56]

    def change(doc):
        voices = doc.setdefault("providers", {})
        if not isinstance(voices, dict):
            raise VoterError('"providers" in ai_models.json is not an object; fix it first')
        voices[pid] = {"kind": "ollama", "model": model, "endpoint": endpoint, "name": f"{model} (local)",
                       "specialty": "General Cybersecurity", "tier": "local", "verified": False, "default_on": False,
                       "think": False, "json_mode": True, "needs_exam": True,
                       "notes": f"Added from the dashboard or ai_voters.py on {datetime.now(timezone.utc):%Y-%m-%d}."}
    _edit("ai_models.json", change)
    return pid


def remove(pid: str) -> None:
    """Take a voice off the panel for good: switched off, its description and its exam result removed."""
    e = model_config.get(pid)
    if e is None:
        raise VoterError(f"there is no voice called {pid}")
    if e["kind"] != "ollama" or pid == "ollama":
        raise VoterError("only a named local model can be removed; switch this one off instead")
    _switch(pid, False)
    shipped = pid in (_read(model_config.DEFAULT_PATH).get("providers") or {})

    def drop(doc):
        voices = doc.setdefault("providers", {})
        voices.pop(pid, None)
        if shipped:
            voices[pid] = {"remove": True}        # the description ships with SwarmSentinel: hide it here
    _edit("ai_models.json", drop)

    def forget(doc):
        for part in ("results", "allowed"):
            if isinstance(doc.get(part), dict):
                doc[part].pop(pid, None)
    _edit("ai_exams.json", forget)


def allow(pid: str, yes: bool) -> None:
    """A person's decision to let a voice vote although it did not pass (or to take that back)."""
    if model_config.get(pid) is None:
        raise VoterError(f"there is no voice called {pid}")

    def change(doc):
        allowed = doc.setdefault("allowed", {})
        if yes:
            allowed[pid] = True
        else:
            allowed.pop(pid, None)
    _edit("ai_exams.json", change)


# ── the exam job ──

PROGRESS = "ai_exam_progress.json"
JOB = "ai_exam_job"


def _say(pid: str, stage: str, **more) -> None:
    atomic_file.write_json(_instance(PROGRESS), {"id": pid, "stage": stage, "at": time.time(), **more})


def announce(pid: str) -> None:
    """Show the job as started before its process is up."""
    _say(pid, "waiting", model=model_config.model_of(model_config.get(pid) or {"model": ""}))


def job_running() -> bool:
    try:
        with _locked(JOB, wait=False):
            return False
    except Busy:
        return True
    except VoterError:
        return False


def progress() -> Optional[dict]:
    """The current or last job. One that stopped half-way (a restart) says so instead of looking busy for ever."""
    p = _read(_instance(PROGRESS))
    if not p:
        return None
    if p.get("stage") in ("waiting", "downloading", "examining") and not job_running() and time.time() - p.get("at", 0) > 20:
        p.update(stage="stopped", detail="it was interrupted (SwarmSentinel or this machine restarted); start it again")
    return p


def _digest(endpoint: str, model: str) -> Optional[str]:
    import requests
    r = requests.get(f"{endpoint}/api/tags", timeout=5)
    r.raise_for_status()
    return next((m.get("digest") for m in r.json().get("models", []) if tagged(m.get("name", "")) == tagged(model)), None)


def _download(pid: str, endpoint: str, model: str) -> None:
    """Have Ollama fetch the model, reporting how far it is."""
    import requests
    last = 0.0
    with requests.post(f"{endpoint}/api/pull", json={"model": model}, stream=True, timeout=(5, 300)) as r:
        if r.status_code != 200:
            raise VoterError(f"Ollama could not download {model}: {r.text[:200]}")
        for raw in r.iter_lines():
            if not raw:
                continue
            step = json.loads(raw)
            if step.get("error"):
                raise VoterError(f"Ollama could not download {model}: {str(step['error'])[:200]}")
            if step.get("total") and time.monotonic() - last > 1:
                last = time.monotonic()
                _say(pid, "downloading", model=model, done=step.get("completed", 0), total=step["total"])


def work(pid: str, switch_on: bool = True) -> dict:
    """Download (if needed), examine, record, and switch on when passed. Returns the exam result. One at a time per machine."""
    with _locked(JOB, wait=False):
        try:
            return _work(pid, switch_on)
        except VoterError as exc:
            _say(pid, "problem", detail=str(exc))
            raise
        except Exception as exc:                      # noqa: BLE001 -- the page must show why, not a job that never ends
            _say(pid, "problem", detail=f"{type(exc).__name__}: {str(exc)[:200]}")
            raise


def _work(pid: str, switch_on: bool) -> dict:
    import requests
    try:
        from ai_providers import _build_provider
        import usage_caps
    except ImportError:
        from agents.ai_providers import _build_provider
        from agents import usage_caps
    entry = model_config.get(pid)
    if entry is None:
        raise VoterError(f"there is no voice called {pid}")
    model, digest, local = model_config.model_of(entry), None, entry["kind"] == "ollama"
    _say(pid, "waiting", model=model)
    if local:
        endpoint = model_config.endpoint_of(entry) or LOCAL_OLLAMA
        try:
            digest = _digest(endpoint, model)
            if digest is None:
                _say(pid, "downloading", model=model, done=0, total=0)
                _download(pid, endpoint, model)
                digest = _digest(endpoint, model)
        except requests.RequestException as exc:
            raise VoterError(f"no Ollama answered at {endpoint} (install it with: sudo deploy/get-models.sh)") from exc
    provider = _build_provider(pid, entry)
    if provider is None or not provider.available:
        raise VoterError(getattr(provider, "problem", "") or f"{pid} is not set up (no key?)")
    ask = voter_exam.asker(provider)
    questions = voter_exam.cases()

    def counted(case):
        if not local:
            ok, why = usage_caps.check(pid, entry)
            if not ok:
                raise RuntimeError(why)
            usage_caps.count_request(pid)
        return ask(case)
    keep = os.environ.get("SSAI_OLLAMA_KEEP_ALIVE")
    if local:
        os.environ["SSAI_OLLAMA_KEEP_ALIVE"] = keep or "120"     # stay loaded between questions; this process only
        with contextlib.suppress(Exception):                    # the first call loads the model: not part of its marks
            ask(questions[0])
    result = voter_exam.take(counted, questions, pause=0 if local else CLOUD_PAUSE,
                             progress=lambda n, of: _say(pid, "examining", model=model, done=n, total=of))
    result.update(model=model, digest=digest)
    if model_config.get(pid) is None:
        raise VoterError("it was removed while it was being examined")
    kept = {k: v for k, v in result.items() if k != "answers"}
    _edit("ai_exams.json", lambda doc: doc.setdefault("results", {}).__setitem__(pid, kept))
    if result["passed"] and switch_on:
        _switch(pid, True)
    _say(pid, "passed" if result["passed"] else "failed", model=model, detail="; ".join(result["why"]), marks=result["marks"])
    return result


# ── for the Settings page and the command line ──

def overview() -> dict:
    """Every voice with its state, and whether the panel can reach a full verdict."""
    try:
        import ai_swarm_agent as swarm
    except ImportError:
        from agents import ai_swarm_agent as swarm
    exams, rows = exams_doc(), []
    voting = {m["provider"] for m in swarm.panel_members()}
    described = model_config.load()
    for pid, e in described.items():
        model = model_config.model_of(e)
        s = standing(pid, model, None, exams)
        marks = (s["result"] or {}).get("marks") or {}
        rows.append({"id": pid, "name": e.get("name", pid), "model": model, "family": family(model), "local": e["kind"] == "ollama",
                     "on": swarm.provider_enabled(pid), "votes": pid in voting, "state": s["state"], "why": s["why"],
                     "source": s["source"], "allowed": (exams.get("allowed") or {}).get(pid) is True,
                     "exact": f"{marks['exact']}/{marks['cases']}" if marks.get("cases") else "",
                     "missed": marks.get("missed"), "false_alarm": marks.get("false_alarm"), "seconds": marks.get("seconds_typical"),
                     "set_up": e["kind"] == "ollama" or bool(model_config.key_of(e)),
                     "removable": e["kind"] == "ollama" and pid != "ollama"})
    families = sorted({r["family"] for r in rows if r["votes"]})
    have = {tagged(r["model"]) for r in rows if r["votes"]}
    suggestions = [{"model": r["model"], "size_gb": r.get("size_gb"), "family": family(r["model"]),
                    "exact": f"{r['marks']['exact']}/{r['marks']['cases']}"}
                   for r in _shipped().values() if r.get("passed") and r.get("size_gb") and tagged(r["model"]) not in have]
    suggestions.sort(key=lambda r: (r["family"] in families, r["size_gb"]))
    return {"voices": rows, "voting": len(voting), "families": families, "needed": swarm.MIN_VOTERS, "suggestions": suggestions,
            "job": progress(), "rules": voter_exam.RULES}


def exam_score(provider, exams: Optional[dict] = None) -> int:
    """How many exam findings this voice got exactly right; 0 when it was never examined."""
    s = standing(provider.name, _model_of(provider), getattr(provider, "digest", None), exams)
    return ((s["result"] or {}).get("marks") or {}).get("exact") or 0


def recognises_harmless(provider, exams: Optional[dict] = None) -> bool:
    """Whether this voice called at least a quarter as many exam findings benign as there were harmless ones. One that never says
    benign is no use as a checker: it disputes every harmless finding (2026-12-30: granite4.1:3b and mistral, 0 of 19)."""
    s = standing(provider.name, _model_of(provider), getattr(provider, "digest", None), exams)
    marks = (s["result"] or {}).get("marks") or {}
    return ((marks.get("said") or {}).get("benign") or 0) * 4 >= (marks.get("harmless") or 0) > 0


def reserves(providers: List, primary: List, answered: List, usable) -> List:
    """Installed models that passed the exam but are not on the panel: asked only when too few voters answered. The best one of
    each family that has not answered yet. `usable(p)` is the panel's own rule (local, not switched off by a person ...)."""
    exams = exams_doc()
    taken = {provider_family(p) for p in answered}
    out = []
    for p in providers:
        if p in primary or not usable(p):
            continue
        s = standing(p.name, _model_of(p), getattr(p, "digest", None), exams)
        fam = provider_family(p)
        if s["state"] == "passed" and fam not in taken:
            marks = (s["result"] or {}).get("marks") or {}
            out.append((-(marks.get("exact") or 0), fam, p))
    best, seen = [], set()
    for _, fam, p in sorted(out, key=lambda t: t[:2]):
        if fam not in seen:
            seen.add(fam)
            best.append(p)
    return best
