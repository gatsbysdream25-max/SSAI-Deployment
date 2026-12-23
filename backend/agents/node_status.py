"""This machine's own view of how it is doing, for `ssai-status` (deploy/status.sh) (install test, 2026-12-04).

A node is usually a headless box with no dashboard of its own, and when one could not reach its hub nothing on the
node said so. The agent runner now records every contact with the hub here and, every 30 seconds, writes a small
summary to instance/node_status.json:

    role, node_id, hub          who this machine is and where it reports
    agents_alive, agents_total  how many of its agents are running
    agent_problems              agents that run but cannot do their job, and why: [{name, error, failing}]
    hub_ok_at                   the last time the hub answered (any answer: it was reachable)
    hub_error, hub_error_at     the last time it could not be reached, and why
    waiting, dropped            findings in the outbox, and how many were lost because it filled up
    version, updated_at

No secrets go in this file (no keys, no tokens, no finding contents), so it is readable by anyone on the machine
(0644): `ssai-status` works without sudo.
"""
from __future__ import annotations

import os
import threading
from datetime import datetime, timezone
from typing import Optional

_LOCK = threading.Lock()
_CONTACT = {"hub_ok_at": None, "hub_error": None, "hub_error_at": None, "credential_refused_at": None,
            "hub_moved_from": None, "hub_moved_at": None}


def path() -> str:
    if os.environ.get("SSAI_NODE_STATUS"):               # tests
        return os.environ["SSAI_NODE_STATUS"]
    import ssai_config
    return os.path.join(ssai_config.INSTANCE_DIR, "node_status.json")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def hub_answered(status_code: int = 200) -> None:
    """The hub answered a call (any HTTP status means it is reachable). A 401/403 also records that it refused this
    machine's credential; a later accepted call clears that."""
    with _LOCK:
        _CONTACT["hub_ok_at"] = _now()
        if status_code in (401, 403):
            _CONTACT["credential_refused_at"] = _CONTACT["hub_ok_at"]
        elif status_code < 400:
            _CONTACT["credential_refused_at"] = None


def hub_unreachable(error: BaseException) -> None:
    """A call to the hub failed before any answer came back."""
    text = f"{type(error).__name__}: {error}"
    with _LOCK:
        _CONTACT["hub_error"], _CONTACT["hub_error_at"] = text[:300], _now()


def hub_moved(old: str, new: str) -> None:
    """The hub finder (hub_finder.py) found this machine's hub at a new address and switched to it."""
    with _LOCK:
        _CONTACT["hub_moved_from"], _CONTACT["hub_moved_at"] = old[:200], _now()


def contact() -> dict:
    with _LOCK:
        return dict(_CONTACT)


def write(role: str, node_id: str, hub: str, agents_alive: int, agents_total: int, waiting: int, dropped: int,
          version: str, target: Optional[str] = None, agent_problems: Optional[list] = None) -> bool:
    """Write the summary atomically. Returns False (never raises) when it cannot be written."""
    body = {"role": role, "node_id": node_id, "hub": hub, "agents_alive": agents_alive, "agents_total": agents_total,
            "waiting": waiting, "dropped": dropped, "version": version,
            "agent_problems": agent_problems or [], "updated_at": _now(), **contact()}
    try:
        import atomic_file                       # backend/atomic_file.py: its own temporary name per write
        atomic_file.write_json(target or path(), body, mode=0o644, indent=1)
        return True
    except OSError:
        return False
