"""Watch a fixed threat closely for a while after it was fixed (2026-12-06).

Before this, a finding a person marked fixed (resolved) or that was blocked went quiet for good: when the same thing was
seen again, findings.py only counted it, so a fix that did not hold looked exactly like a fix that did.

Now every fix starts a watch of SSAI_WATCH_DAYS (default 7):

  * The hub notes when the finding was fixed (Threat.fixed_at, set by an event on Threat.status in models, so every
    path counts: the Resolve button, an approved block, the automatic response, the API).
  * Each time the same finding (same fingerprint) is seen again during the watch, Threat.returns_after_fix goes up and the
    Remediation tab shows "came back N times since it was fixed".
  * A RESOLVED finding that comes back SSAI_WATCH_RETURNS times (default 3) during its watch is put back in front of a
    person: active again, at least 'high', labelled as having come back since it was marked fixed, and sent to the AI panel
    for a fresh look (ai_analyzed is cleared). This is the owner's rule for fixes that do not hold (2026-10-08 policy:
    a resolved flag that keeps recurring goes back into the human review queue).
  * A BLOCKED finding is never reopened by this: the block is still doing its job when the blocked address keeps
    knocking, and reopening it would end the block's status. Its returns are counted and shown, so a person can see that
    something is still trying.
  * A DISMISSED finding (a person said "not a threat") is not a fix and is not watched.

Severity escalation still comes first (findings.reopen_escalated): a fixed finding that comes back MORE severe is reopened
at once, whatever the watch says.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Optional

FIXED = ("resolved", "blocked")
DEFAULT_DAYS = 7
DEFAULT_RETURNS = 3
_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def days() -> float:
    try:
        return max(1.0, float(os.environ.get("SSAI_WATCH_DAYS") or DEFAULT_DAYS))
    except ValueError:
        return float(DEFAULT_DAYS)


def returns_limit() -> int:
    try:
        return max(1, int(os.environ.get("SSAI_WATCH_RETURNS") or DEFAULT_RETURNS))
    except ValueError:
        return DEFAULT_RETURNS


def _utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def mark_fixed(threat, now: Optional[datetime] = None) -> None:
    """Start (or restart) the watch: called whenever a finding's status becomes resolved or blocked."""
    threat.fixed_at = now or datetime.now(timezone.utc)
    threat.returns_after_fix = 0


def watch_ends(threat) -> Optional[datetime]:
    fixed = _utc(getattr(threat, "fixed_at", None))
    return fixed + timedelta(days=days()) if fixed else None


def watching(threat, now: Optional[datetime] = None) -> bool:
    """True while a fixed finding is still inside its watch."""
    ends = watch_ends(threat)
    if threat.status not in FIXED or ends is None:
        return False
    return (now or datetime.now(timezone.utc)) < ends


def came_back(threat, now: datetime) -> dict:
    """A fixed finding was seen again (its sighting is already counted by findings.sighted). Returns
    {'action': 'none'} outside a watch, {'action': 'counted', 'returns': n} while watching, or
    {'action': 'reopened', 'returns': n} when a resolved finding came back too often and is active again."""
    if not watching(threat, now):
        return {"action": "none"}
    threat.returns_after_fix = (threat.returns_after_fix or 0) + 1
    n = threat.returns_after_fix
    if threat.status != "resolved" or n < returns_limit():
        return {"action": "counted", "returns": n}
    threat.status = "active"                      # back in front of a person (the status event leaves fixed_at as it was)
    if _RANK.get(str(threat.severity or "").lower(), 0) < _RANK["high"]:
        threat.severity = "high"                  # a fix that did not hold is not a low-priority item
    threat.timestamp = threat.last_reported = now
    threat.times_reported = (threat.times_reported or 1) + 1
    threat.ai_analyzed = False                    # the AI panel looks at it again, with what is happening now
    note = (f"[Came back {n} times within {days():g} days of being marked fixed: the fix may not have held. "
            "Reopened for a person to look at again.]")
    if note not in (threat.description or ""):
        threat.description = f"{threat.description or ''} {note}".strip()
    return {"action": "reopened", "returns": n}
