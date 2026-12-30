"""What the AI panel really did with the serious findings (2026-12-30): how many got a full verdict, how many a degraded one, and how
many none. Shown on the coverage card, because "the AI panel is running" says nothing about whether enough models answered.

"AI analysed" is not the same thing: one local model looking at a finding is an analysis, not a consensus."""
import json
from datetime import datetime, timedelta, timezone

DAYS = 30
WAITING_HOURS = 24            # as the dashboard: no verdict after a day is no longer "waiting"
HAS_CONSENSUS = '%"consensus"%'


def outcome(raw) -> str:
    """full | degraded | gave_up | single (one local model only) | none, from a finding's stored AI verdict."""
    try:
        doc = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        doc = None
    if not isinstance(doc, dict):
        return 'none'
    consensus = doc.get('consensus')
    if isinstance(consensus, dict) and consensus:
        quorum = consensus.get('quorum')
        # A verdict saved before the quorum was recorded cannot show that enough models answered, so it is not called full.
        return 'full' if isinstance(quorum, dict) and quorum.get('degraded') is False else 'degraded'
    if isinstance(doc.get('panel_status'), dict) and doc['panel_status'].get('status') == 'gave_up':
        return 'gave_up'
    return 'single' if doc.get('analysis') else 'none'


def checked(raw) -> bool:
    """Did a model from another maker really give its opinion on this verdict (whatever it said)?"""
    try:
        verification = json.loads(raw)['consensus']['verification']
        return verification['status'] in ('confirmed', 'partial', 'disputed')
    except (TypeError, ValueError, KeyError):
        return False


def summarise(rows, now=None) -> dict:
    """`rows`: (stored AI verdict, when it was reported) of the findings the panel should judge."""
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    out = {'days': DAYS, 'total': 0, 'full': 0, 'degraded': 0, 'gave_up': 0, 'not_judged': 0, 'waiting': 0, 'checked': 0}
    for raw, when in rows:
        kind = outcome(raw)
        if kind in ('single', 'none'):
            kind = 'waiting' if when and now - when < timedelta(hours=WAITING_HOURS) else 'not_judged'
        out['total'] += 1
        out[kind] += 1
        out['checked'] += checked(raw)
    return out


def recent(now=None) -> dict:
    """The record of the last DAYS days on this hub."""
    import findings
    from models import Threat, db
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    rows = (db.session.query(Threat.ai_verdict, Threat.timestamp)
            .filter(Threat.timestamp >= now - timedelta(days=DAYS), Threat.severity.in_(('medium', 'high', 'critical')),
                    db.or_(Threat.type.is_(None), Threat.type.notin_(findings.NO_VOTE_TYPES))).all())
    return summarise(rows, now)


def judged_total() -> int:
    """How many stored findings have a verdict from the panel (not from one model alone)."""
    from models import Threat
    return Threat.query.filter(Threat.ai_verdict.like(HAS_CONSENSUS)).count()
