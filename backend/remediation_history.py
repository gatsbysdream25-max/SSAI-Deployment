"""Everything SwarmSentinel did, or was asked to do, about threats, in one list (the dashboard's Remediation tab, 2026-12-06).

Fixes were recorded in four places and shown in two: a block waiting for approval appeared on the dashboard and vanished
once decided, the automatic response's log lived under Settings, and actions sent to machines and findings marked fixed
had no view at all. This module reads all four and returns plain-language rows in five groups:

    needs_you    block proposals waiting for a person (approve-first queue)
    in_progress  actions a person approved for a machine that the machine has not finished yet
    automatic    what the automatic response did, or would have done in practice mode
    decisions    what people approved or turned down: hub blocks and machine actions, and how they ended
    watching     findings fixed (resolved or blocked) within the watch period (watch.py), with how often each came back,
                 plus findings the watch reopened because a fix did not hold

Read-only: nothing here changes a record. Admin only (routes/remediation.py). Addresses are shown as the records hold them:
a finding's url is already masked; block targets are what was blocked (shown to the same admin elsewhere already).
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Optional

import watch
from models import AutoAction, NodeAction, PendingRemediation, Threat

MAX_ROWS = 200

AUTO_LABELS = {
    "block-attacker-ip": "Blocked an attacking address",
    "block-bad-ip": "Blocked a known-bad address",
    "block-bad-domain": "Blocked a known-bad domain",
    "freeze-process": "Paused a suspicious program",
}
AUTO_STATUS = {
    "would-have": "Practice mode: would have done this (nothing was changed)",
    "done": "Done",
    "failed": "Could not be done",
    "undone": "Undone",
    "expired": "Ended when its time ran out",
    "terminated": "Program stopped for good",
}
NODE_LABELS = {
    "block-ip": "Block an address",
    "block-domain": "Block a domain",
    "defender-scan": "Run a Microsoft Defender scan",
    "defender-remove": "Remove what Microsoft Defender found",
    "kill-process": "Stop a program",
    "isolate-host": "Cut the machine off the network",
    "undo": "Undo an earlier action",
}
NODE_STATUS = {
    "queued": "Waiting for the machine to pick it up",
    "sent": "Sent to the machine, waiting for its answer",
    "done": "Done",
    "failed": "Could not be done",
    "undone": "Undone",
    "expired": "Ended when its time ran out",
}
PROPOSAL_STATUS = {
    "pending": "Waiting for your OK",
    "approving": "Being applied",
    "approved": "Blocked",
    "rejected": "Turned down",
    "expired": "Expired without a decision",
    "rolled_back": "Block lifted",
}
UNDOABLE_NODE = ("block-ip", "block-domain", "isolate-host")


def _iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return dt.isoformat()


def _naive(dt: datetime) -> datetime:
    """SQLite stores these columns without a zone (UTC); compare like with like."""
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


def _proposal(p) -> dict:
    return {
        "source": "proposal", "id": p.id, "threat_id": p.threat_id,
        "when": _iso(p.decided_at or p.proposed_at), "proposed_at": _iso(p.proposed_at),
        "what": f"Block {p.kind or 'target'} {p.target or ''}".strip(), "target": p.target, "machine": "hub",
        "status": p.status, "status_text": PROPOSAL_STATUS.get(p.status, p.status),
        "by": p.decided_by, "reason": (p.reason or "")[:500], "confidence": p.confidence,
        "until": _iso(p.expires_at) if p.status == "approved" else None,
        "can_approve": p.status == "pending", "can_undo": False,
    }


def _auto(a) -> dict:
    status_text = AUTO_STATUS.get(a.status, a.status)
    if a.status in ("undone", "terminated") and a.ended_by:
        status_text += f" by {a.ended_by}"
    return {
        "source": "automatic", "id": a.id, "threat_id": a.threat_id, "when": _iso(a.created_at),
        "what": AUTO_LABELS.get(a.action, a.action), "target": a.target, "machine": "hub",
        "status": a.status, "status_text": status_text, "practice": bool(a.dry_run),
        "detail": (a.detail or "")[:500], "until": _iso(a.expires_at) if a.status == "done" else None,
        "ended_at": _iso(a.ended_at), "can_approve": False,
        "can_undo": a.status == "done" and not a.dry_run,
    }


def _node(n) -> dict:
    try:
        args = json.loads(n.args or "{}")
    except ValueError:
        args = {}
    target = args.get("ip") or args.get("domain") or (f"program {args.get('pid')}" if args.get("pid") else "") \
        or (f"action #{args.get('of')}" if args.get("of") else "")
    return {
        "source": "machine", "id": n.id, "threat_id": n.threat_id, "when": _iso(n.finished_at or n.sent_at or n.created_at),
        "what": NODE_LABELS.get(n.action, n.action), "target": target or None, "machine": n.node_id,
        "status": n.status, "status_text": NODE_STATUS.get(n.status, n.status) + (f": {n.result}" if n.status == "failed" and n.result else ""),
        "by": n.created_by, "reason": (n.reason or "")[:300],
        "until": _iso(n.created_at + timedelta(hours=n.ttl_hours)) if n.status == "done" and n.ttl_hours and n.created_at else None,
        "can_approve": False, "can_undo": n.status == "done" and n.action in UNDOABLE_NODE,
    }


def _watched(t, now: datetime) -> dict:
    returns = t.returns_after_fix or 0
    reopened = t.status == "active"
    if reopened:
        status_text = f"Came back {returns} times after it was fixed: reopened for you to look at again"
    elif t.status == "blocked":
        status_text = (f"Blocked; it kept trying {returns} time{'s' if returns != 1 else ''} since (the block held)"
                       if returns else "Blocked; not seen since")
    else:
        status_text = (f"Fixed, but seen again {returns} time{'s' if returns != 1 else ''}" if returns
                       else "Fixed; not seen since")
    ends = watch.watch_ends(t)
    return {
        "source": "finding", "id": t.id, "threat_id": t.id, "when": _iso(t.fixed_at),
        "what": f"{(t.type or 'finding').replace('-', ' ')}: {t.url or ''}".strip(), "target": t.url,
        "machine": t.node_id or "hub", "severity": (t.severity or "low").lower(),
        "status": t.status, "status_text": status_text, "returns": returns, "reopened": reopened,
        "watch_ends": _iso(ends) if ends and not reopened else None,
        "last_seen": _iso(t.last_seen), "can_approve": False, "can_undo": False,
    }


def history(days: int = 30, now: Optional[datetime] = None) -> dict:
    """The five groups, newest first, each at most MAX_ROWS long, plus counts for the tab's badges."""
    now = now or datetime.now(timezone.utc)
    since = _naive(now - timedelta(days=days))
    watch_since = _naive(now - timedelta(days=watch.days()))

    proposals = (PendingRemediation.query.filter((PendingRemediation.status == "pending") |
                                                 (PendingRemediation.proposed_at >= since))
                 .order_by(PendingRemediation.proposed_at.desc()).limit(MAX_ROWS * 2).all())
    machine = (NodeAction.query.filter((NodeAction.status.in_(("queued", "sent"))) | (NodeAction.created_at >= since))
               .order_by(NodeAction.created_at.desc()).limit(MAX_ROWS * 2).all())
    automatic = (AutoAction.query.filter(AutoAction.created_at >= since)
                 .order_by(AutoAction.created_at.desc()).limit(MAX_ROWS).all())
    fixed = (Threat.query.filter(Threat.fixed_at.isnot(None), Threat.fixed_at >= watch_since,
                                 Threat.status.in_(("resolved", "blocked", "active")))
             .order_by(Threat.fixed_at.desc()).limit(MAX_ROWS * 2).all())

    needs_you = [_proposal(p) for p in proposals if p.status == "pending"][:MAX_ROWS]
    in_progress = [_node(n) for n in machine if n.status in ("queued", "sent")][:MAX_ROWS]
    decisions = sorted([_proposal(p) for p in proposals if p.status != "pending"] +
                       [_node(n) for n in machine if n.status not in ("queued", "sent")],
                       key=lambda r: r["when"] or "", reverse=True)[:MAX_ROWS]
    watching = []
    for t in fixed:
        if t.status == "active" and (t.returns_after_fix or 0) < watch.returns_limit():
            continue                      # reopened for another reason (a person, or a more severe sighting): not the watch
        if t.status != "active" and not watch.watching(t, now):
            continue
        watching.append(_watched(t, now))
    watching.sort(key=lambda r: r["when"] or "", reverse=True)                 # newest fix first ...
    watching.sort(key=lambda r: (not r["reopened"], -(r["returns"] or 0)))     # ... after the ones that came back
    watching = watching[:MAX_ROWS]

    return {
        "days": days, "watch_days": watch.days(), "watch_returns": watch.returns_limit(), "generated_at": _iso(now),
        "needs_you": needs_you, "in_progress": in_progress, "automatic": [_auto(a) for a in automatic],
        "decisions": decisions, "watching": watching,
        "counts": {
            "needs_you": len(needs_you), "in_progress": len(in_progress), "automatic": len(automatic),
            "automatic_done": sum(1 for a in automatic if a.status == "done" and not a.dry_run),
            "decisions": len(decisions), "watching": len(watching),
            "came_back": sum(1 for w in watching if w["returns"]), "reopened": sum(1 for w in watching if w["reopened"]),
        },
    }
