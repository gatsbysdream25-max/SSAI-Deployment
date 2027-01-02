from flask import Blueprint, request, jsonify
from models import db, Threat, normalize_severity
from agents.ai_swarm_agent import analyze_screenshot_image, screenshot_unavailable_reason
from datetime import datetime, timezone
from sqlalchemy import or_

from auth import identity, is_admin, node_rate_limited
from request_helpers import MAX_ID, id_arg, int_arg
import findings

import watch
threats_bp = Blueprint('threats', __name__)


def _check_auth():
    """Admin only (dismiss, resolve, block, update...). Submitting a threat also accepts an enrolled node."""
    return is_admin()

_VALID_SEVERITIES = {'info', 'low', 'medium', 'high', 'critical'}
_VALID_STATUSES = {'active', 'resolved', 'dismissed', 'blocked'}
# Findings another trusted service has ALREADY dealt with (2026-11-18). A report saying so is stored as low and resolved: a
# record, not an alert, and no AI vote. Only these exact pairs; anything else in `handled_by` is ignored.
HANDLED_ELSEWHERE = {('phishing-email', 'gmail-spam'): "Gmail's spam filter"}

# Threat types that represent an ongoing *condition* (still true on rescan)
# rather than a distinct *event* (happened at this moment) — only these are
# deduped on resubmission. ssh-login/brute-force/file-modification/
# suspicious-process are left alone: each occurrence is a separate thing an
# operator should see, not a restatement of the same fact.
_STATEFUL_TYPES = {
    'suspicious-port', 'disk-full', 'service-failure',
    'unexpected-listener', 'dns-anomaly', 'malicious-domain', 'malware-url', 'intel-match',
}

def _only_panel_note(verdict) -> bool:
    """True when a stored AI verdict holds nothing but the panel's status note (for example "gave up"): no consensus and no
    analysis by any model."""
    return isinstance(verdict, dict) and set(verdict) == {'panel_status'}


def _as_text(v):
    """Coerce caller-supplied JSON values to str|None for String/Text columns.

    SQLite only binds None/int/float/str/bytes; a JSON object or array here
    raises an unhandled sqlite3.ProgrammingError at commit time (HTTP 500).
    """
    if v is None or isinstance(v, str):
        return v
    return str(v)

def _threat_from_data(data):
    """Build an unsaved Threat from submitted JSON. Values are made safe for the database, an unknown severity becomes
    'medium' (it then waits for the AI vote; Week 2), and the admin-only real address is kept from `real_url`."""
    raw_sev = data.get('severity', 'medium')
    severity = normalize_severity(raw_sev)
    if severity not in _VALID_SEVERITIES:
        severity = 'medium'        # Week 2: not low, the only severity acted on when a finding arrives
    kind = _as_text(data.get('type'))
    description = _as_text(data.get('description'))
    status = 'active'
    handled = HANDLED_ELSEWHERE.get((kind, _as_text(data.get('handled_by')) or ''))
    if handled:
        severity, status = 'low', 'resolved'
        description = f'Already handled by {handled}; no action needed. ' + (description or '')
    return Threat(
        url         = _as_text(data.get('url')),
        type        = kind,
        severity    = severity,
        status      = status,
        description = description,
        detected_by = _as_text(data.get('detected_by') or data.get('agentId', 'extension')),
        real_source = (_as_text(data.get('real_url')) or '')[:500] or None,
        node_id     = (_as_text(data.get('node_id')) or '')[:200] or None,
    )

@threats_bp.route('/', methods=['GET'])
def get_threats():
    """List threats newest first, a page at a time. Optional filters: severity, status, unanalyzed
    and needs_consensus."""
    # FIX #9: server-side pagination — was loading all 4400+ rows on every request.
    # Default limit 200; callers pass ?limit=N&offset=M.
    # Also support optional ?severity= and ?unanalyzed=true filters so AI agents
    # can fetch only what they need (fix #13 — avoids massive client-side filtering).
    limit = int_arg('limit', 200, 1, 1000)
    offset = int_arg('offset', 0, 0, MAX_ID)

    q = Threat.query

    sev_filter = request.args.get('severity', '').strip().lower()
    if sev_filter in _VALID_SEVERITIES:
        q = q.filter(Threat.severity == sev_filter)
    elif sev_filter == 'high+':
        # Convenience: severity=high+ means high or critical
        q = q.filter(Threat.severity.in_(['high', 'critical']))

    status = request.args.get('status', '').strip().lower()          # e.g. dismissed, for the list in Settings
    if status:
        if status not in _VALID_STATUSES:
            return jsonify({'error': 'status must be one of ' + ', '.join(sorted(_VALID_STATUSES))}), 400
        q = q.filter(Threat.status == status)

    if request.args.get('unanalyzed', '').lower() in ('true', '1', 'yes'):
        q = q.filter(Threat.ai_analyzed == False)  # noqa: E712
    # needs_consensus: not yet judged by the AI panel. A tier-one local analyzer (Ollama/Hermes/Watchtower, optional)
    # marks a threat analysed when it stores its own verdict, so ?unanalyzed=true hid exactly those threats from the
    # panel and they were never escalated (code review 2026-09-30, finding 9).
    if request.args.get('needs_consensus', '').lower() in ('true', '1', 'yes'):
        q = q.filter(or_(Threat.ai_analyzed == False, Threat.ai_verdict.is_(None),  # noqa: E712
                         ~Threat.ai_verdict.like('%"consensus"%')))
        q = q.filter(or_(Threat.type.is_(None), Threat.type.notin_(findings.NO_VOTE_TYPES)))

    q = q.order_by(Threat.timestamp.desc())
    threats = q.offset(offset).limit(limit).all()
    return jsonify([t.to_dict() for t in threats])

@threats_bp.route('/recall', methods=['GET'])
def recall_verdicts():
    """What the swarm already concluded about an indicator, so nobody analyses (or documents) it twice.

    ?url=<indicator>&category=<threat type>[&exclude_id=N] -> {found, consensus, threat_id, timestamp}
    with no ?url -> the most recent threats that carry a consensus, used to warm an agent's recall cache."""
    import time
    from agents import recall
    url = (request.args.get('url') or '').strip()
    if not url:
        limit = int_arg('limit', 500, 1, 1000)
        rows = (Threat.query.filter(Threat.ai_verdict.like('%"consensus"%'))
                .order_by(Threat.timestamp.desc()).limit(limit).all())
        return jsonify([t.to_dict() for t in rows])

    category = (request.args.get('category') or '').strip()
    cands = recall.candidate_urls(url)
    if not cands or recall.recall_key(url, category) is None:      # empty, oversized, masked, or about one machine only
        return jsonify({'found': False})
    q = Threat.query.filter(Threat.url.in_(cands), Threat.ai_verdict.like('%"consensus"%'))
    if recall.is_scoped(url):
        q = q.filter(Threat.type == category)
    exclude_id = id_arg('exclude_id')
    if exclude_id is not None:
        q = q.filter(Threat.id != exclude_id)
    now = time.time()
    for t in q.order_by(Threat.timestamp.desc()).limit(10).all():
        row = t.to_dict()
        c = recall.consensus_of(row)
        at = recall.verdict_epoch(row, c)               # when the panel decided, not when the finding last re-alerted
        if c is not None and at is not None and now - at <= recall.ttl_seconds(c.get('consensus_verdict')):
            return jsonify({'found': True, 'consensus': c, 'threat_id': t.id,
                            'timestamp': datetime.fromtimestamp(at, timezone.utc).isoformat()})   # the agent ages its copy by this
    return jsonify({'found': False})


@threats_bp.route('/<int:threat_id>/report', methods=['GET'])
def incident_report(threat_id):
    """The incident report for one finding: verdict, quorum, each model's position, local proof, proposed fix, timeline.
    ?format=md returns it as Markdown text. Admin only: it names detectors and indicators in full."""
    if not is_admin():
        return jsonify({'error': 'Unauthorized'}), 401
    from agents import incident_report as ir
    threat = db.session.get(Threat, threat_id)
    if threat is None:
        return jsonify({'error': 'not found'}), 404
    proposal = None
    try:
        from models import PendingRemediation
        row = PendingRemediation.query.filter_by(threat_id=threat_id).order_by(PendingRemediation.id.desc()).first()
        proposal = row.to_dict() if row else None
    except Exception:                                    # noqa: BLE001 -- a report without the proposal is still a report
        proposal = None
    report = ir.build(threat.to_dict(), proposal)
    if request.args.get('format') == 'md':
        return ir.to_markdown(report), 200, {'Content-Type': 'text/markdown; charset=utf-8'}
    return jsonify(report)


@threats_bp.route('/related', methods=['GET'])
def related_findings():
    """Other findings about the same indicator in the last 30 days, in compact form: the local proof the consensus agent checks a
    verdict against (agents/local_evidence.py). ?url=<indicator>[&exclude_id=N] -> [{id, type, detected_by, severity, times_seen, timestamp}]"""
    from datetime import timedelta
    from agents import recall
    cands = recall.candidate_urls((request.args.get('url') or '').strip())
    if not cands:                                        # empty, oversized or masked: nothing to match on
        return jsonify([])
    q = Threat.query.filter(Threat.url.in_(cands), Threat.timestamp >= datetime.now(timezone.utc) - timedelta(days=30))
    exclude_id = id_arg('exclude_id')
    if exclude_id is not None:
        q = q.filter(Threat.id != exclude_id)
    rows = q.order_by(Threat.timestamp.desc()).limit(25).all()
    return jsonify([{'id': t.id, 'type': t.type, 'detected_by': t.detected_by, 'severity': t.severity,
                     'times_seen': t.times_seen, 'status': t.status,
                     'timestamp': t.timestamp.isoformat() if t.timestamp else None} for t in rows])


def _find_existing(threat):
    """The earlier finding this one repeats, or None if it is new. Also sets the new finding's fingerprint."""
    # FIX (2026-08-19): agents (NetworkScanAgent etc.) resubmit on every scan
    # interval with no memory of prior sightings, so a single ongoing
    # condition (e.g. one open port) piled up thousands of duplicate 'active'
    # rows over months, and dismissing/resolving one did nothing — a fresh
    # row just reappeared next cycle. Dedup on the same (url, type) signature:
    #   - an existing 'active' row for this signature -> bump its timestamp
    #     instead of inserting a duplicate (still "ongoing", not "new").
    #   - an existing 'dismissed'/'resolved' row -> the operator already
    #     acted on this exact signature; suppress recreation entirely. Use
    #     the reopen endpoint to resume detection if the condition changes.
    tracked = threat.type not in findings.every_occurrence_types()
    threat.fingerprint = findings.fingerprint(threat.type, threat.node_id, threat.real_source, threat.url)
    existing = None
    if tracked:
        # Finding memory (findings.py): the same type + machine + indicator is ONE finding, however often it is seen.
        existing = (Threat.query.filter_by(fingerprint=threat.fingerprint)
                    .order_by(Threat.timestamp.desc()).first())
    if existing is None and threat.type in _STATEFUL_TYPES:
        q = Threat.query.filter_by(url=threat.url, type=threat.type)
        if threat.real_source:
            # Every LAN address shares one masked url, so devices are told apart by their real address. A row recorded
            # before real addresses were kept (real_source NULL) is adopted by the first device that matches it, which
            # preserves the operator's earlier dismiss/resolve decisions.
            q = (q.filter(or_(Threat.real_source == threat.real_source, Threat.real_source.is_(None)))
                  .order_by((Threat.real_source == threat.real_source).desc()))
        if threat.node_id:
            # the same condition on two machines (a full disk, an open port) is two threats; rows from before machines
            # were named (node_id NULL) are adopted by the first machine that matches them, as with real_source
            q = (q.filter(or_(Threat.node_id == threat.node_id, Threat.node_id.is_(None)))
                  .order_by((Threat.node_id == threat.node_id).desc()))
        existing = q.order_by(Threat.timestamp.desc()).first()
    return existing


def _record_repeat(existing, threat, now):
    """Note a repeat sighting of an earlier finding. Returns the reply to send, or None when the earlier row is in some other state
    and the new one should be created."""
    if threat.real_source and not existing.real_source:
        existing.real_source = threat.real_source
    if threat.node_id and not existing.node_id:
        existing.node_id = threat.node_id
    if not existing.fingerprint:
        existing.fingerprint = threat.fingerprint        # a row from before fingerprints: remembered from now on
    if existing.status == 'active':
        # Seen recently: stay quiet, note the sighting. Still active after the severity's interval: report it
        # again, with the count and how long it has been going (a re-alert), so an ongoing attack is not silenced.
        changed = findings.new_event_needs_verdict(existing, threat.severity, threat.description, now)
        decision = findings.observe(existing, threat.severity, now)
        if decision['reason'] == 'escalated' or changed:
            findings.ask_again(existing, now, 'it got more serious' if decision['reason'] == 'escalated' else 'it changed again')
        if decision['reason'] == 'escalated' or (threat.type in findings.NEW_EVENT_TYPES and threat.severity == existing.severity):
            existing.description = threat.description or existing.description      # the text must be about what is reported now
        db.session.commit()
        out = {'success': True, 'threat': existing.to_dict(), 'deduped': True,
               'realert': decision['realert'], 'reason': decision['reason']}
        if decision['realert']:
            out['message'] = findings.still_active(existing, now)
        return jsonify(out), 200
    if existing.status in ('dismissed', 'resolved', 'blocked'):
        # The operator already acted: quiet, but keep counting. A blocked finding used to fall through and become a NEW
        # active finding for an address that was already blocked. A dismissed or resolved one comes back only when it is
        # now more severe than what the person decided about (findings.reopen_escalated).
        previous = existing.status
        milder = existing.severity
        if findings.reopen_escalated(existing, threat.severity, now):
            existing.description = threat.description or existing.description
            findings.ask_again(existing, now, f'it came back after it was {previous}')
            db.session.commit()
            from app import _AUDIT_PATH
            import remediation
            remediation.audit(_AUDIT_PATH, action='reopen', threat_id=existing.id, threat_type=existing.type,
                              previous_status=previous, status='active', severity=existing.severity, ok=True,
                              by='escalation', ip=None)
            return jsonify({'success': True, 'threat': existing.to_dict(), 'deduped': True, 'realert': True,
                            'reason': 'escalated', 'reopened_from': previous,
                            'message': (f'Reopened: it was {previous} as a milder finding and is now {existing.severity}' if existing.severity != milder
                                        else f'Reopened: it was {previous}, and this is a new detection' if existing.type == 'malware-detected'
                                        else f'Reopened: it was {previous}, and the file has changed again')}), 200
        if previous in watch.FIXED:
            # Watch after a fix (watch.py): count a return while the watch lasts; a resolved finding that keeps coming back
            # is put back in front of a person. A blocked one is only counted: its block is still doing the work.
            seen_again = watch.came_back(existing, now)
            if seen_again['action'] == 'reopened':
                findings.ask_again(existing, now, 'it came back after it was marked fixed')
                db.session.commit()
                from app import _AUDIT_PATH
                import remediation
                remediation.audit(_AUDIT_PATH, action='reopen', threat_id=existing.id, threat_type=existing.type,
                                  previous_status=previous, status='active', severity=existing.severity, ok=True,
                                  by='watch', returns_after_fix=seen_again['returns'], ip=None)
                return jsonify({'success': True, 'threat': existing.to_dict(), 'deduped': True, 'realert': True,
                                'reason': 'came-back', 'reopened_from': previous,
                                'message': f"Reopened: it came back {seen_again['returns']} times after it was marked fixed"}), 200
        db.session.commit()
        return jsonify({'success': True, 'suppressed': True, 'reason': previous}), 200
    return None


@threats_bp.route('/', methods=['POST'])
def submit_threat():
    """Ingest a threat (admin key or an enrolled node's token). A repeat of a finding already known is merged into it
    instead of creating a duplicate; otherwise a new row is saved and 201 returned."""
    # FIX (2026-08-20): this was the last open ingest endpoint — anyone on
    # the LAN could inject an arbitrary threat row. All real callers
    # (agent_runner.py's submit_threat(), the browser extension) already
    # send X-API-Key as of this same change.
    who = identity()
    if who is None:
        return jsonify({'error': 'Unauthorized'}), 401
    if who.kind == 'node' and node_rate_limited(who.node):
        return jsonify({'error': 'rate limited'}), 429
    data = request.get_json()
    if not isinstance(data, dict) or not data:      # a JSON list or string used to reach data.get() and fail with a 500
        return jsonify({'error': 'JSON object required'}), 400
    threat = _threat_from_data(data)
    if who.kind == 'node':
        threat.node_id = who.node.node_id      # a node speaks only for itself, whatever the request claims
        threat.detected_by = f"{(threat.detected_by or 'node')[:60]}@{who.node.node_id}"[:100]     # the hub, not the node, says who reported
    return ingest(threat, who)


def ingest(threat, who):
    """Store one reported finding: the path every report takes (here and the older /api/signal in nodes.py). A repeat of a
    known finding is merged into it (200), a repeat of a dismissed or resolved one stays suppressed (200), anything else is
    saved (201) and offered to the automatic response."""
    now = datetime.now(timezone.utc)
    existing = _find_existing(threat)
    if existing:
        reply = _record_repeat(existing, threat, now)
        if reply is not None:
            if existing.status == 'active':
                _automatic_response(existing, who, description=threat.description)   # the newest wording (a new process id ...)
            return reply

    findings.start(threat, now)
    db.session.add(threat)
    db.session.commit()
    _automatic_response(threat, who)
    return jsonify({'success': True, 'threat': threat.to_dict()}), 201


def _automatic_response(row, who, description=None):
    """Offer a stored or repeated finding to the opt-in automatic response (auto_response.py). Off by default, when it costs one
    small file read. Whatever happens there, the finding is already saved and the reply is unchanged."""
    try:
        import auto_response
        from app import _AUDIT_PATH
        auto_response.on_finding(row, who.kind, _AUDIT_PATH, description=description)
    except Exception as e:                     # noqa: BLE001 -- never break ingest
        import logging
        logging.getLogger(__name__).warning('automatic response hook failed for threat %s: %s', getattr(row, 'id', '?'), e)


@threats_bp.route('/<int:id>/reopen', methods=['POST'])
def reopen_threat(id):
    """Clear a dismissed/resolved threat back to active so it can be
    re-detected and re-reported again (e.g. the operator wants to re-check
    a previously-suppressed host:port)."""
    if not _check_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    threat = Threat.query.get_or_404(id)
    previous, threat.status = threat.status, 'active'
    db.session.commit()
    if previous != 'active':
        from app import _audit_status_change
        _audit_status_change('reopen', threat, previous)
    return jsonify(threat.to_dict())

@threats_bp.route('/collective', methods=['GET'])
def collective_threats():
    threats = Threat.query.order_by(Threat.timestamp.desc()).limit(100).all()
    return jsonify({
        'success': True,
        'threats': [t.to_dict() for t in threats],
        'total':   Threat.query.count()
    })

@threats_bp.route('/<int:id>', methods=['PUT'])
def update_threat(id):
    """Admin only: change a threat's status and/or store the AI verdict on it. A consensus inside the verdict may queue a
    block proposal for a person to approve."""
    if not _check_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    threat = Threat.query.get_or_404(id)
    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({'error': 'JSON object required'}), 400
    previous = threat.status
    if 'status' in data:
        # Any text used to be stored, and a finding with an unknown status drops out of every view (and dedup) for good.
        if not isinstance(data['status'], str) or data['status'] not in _VALID_STATUSES:   # a list is not hashable: a 500
            return jsonify({'error': f"status must be one of {', '.join(sorted(_VALID_STATUSES))}"}), 400
        threat.status = data['status']
    # FIX #7: allow external callers (AI agents) to mark a threat as analyzed
    # and store the verdict JSON in ai_verdict.
    if 'ai_analyzed' in data:
        threat.ai_analyzed = bool(data['ai_analyzed'])
    consensus = None
    if 'ai_verdict' in data:
        import json as _j
        verdict_data = data['ai_verdict']
        if not isinstance(verdict_data, (dict, str, type(None))):   # a list or number could not be stored (a 500)
            return jsonify({'error': 'ai_verdict must be a JSON object'}), 400
        asked = findings.open_request(findings.stored_verdict(threat))
        if asked and isinstance(verdict_data, dict):
            if isinstance(verdict_data.get('consensus'), dict):
                if verdict_data.get('answers') != asked:       # the finding changed while the panel was thinking
                    return jsonify({'error': 'this finding changed since it was read; the panel must look at it again'}), 409
            elif 'panel_status' not in verdict_data:           # a local model's own note must not lose the request
                verdict_data = {**verdict_data, 'panel_status': findings.stored_verdict(threat)['panel_status']}
        if isinstance(verdict_data, dict) and isinstance(verdict_data.get('consensus'), dict):
            import action_risk                     # each vote's model family, from this hub's registry (Week 3 record)
            action_risk.annotate(verdict_data['consensus'])
        try:                                       # NaN/Infinity parse here but break the dashboard's JSON.parse later
            threat.ai_verdict = _j.dumps(verdict_data, allow_nan=False) if isinstance(verdict_data, dict) else verdict_data
        except ValueError:
            return jsonify({'error': 'ai_verdict must not contain NaN or Infinity'}), 400
        # 2026-12-14: a note that the AI panel gave up on a finding is stored so the dashboard can say so, but it is not an
        # analysis: it must not count in the "AI analyzed" total or hide the finding from anything looking for unanalyzed ones.
        if not _only_panel_note(verdict_data):
            threat.ai_analyzed = True
        if isinstance(verdict_data, dict):
            consensus = verdict_data.get('consensus')
    db.session.commit()
    if threat.status != previous:                  # the same record the resolve/dismiss buttons leave
        from app import _audit_status_change
        _audit_status_change('status-change', threat, previous)
    # A fresh high-confidence "malicious" consensus proposes a block/sinkhole for an operator to
    # approve or reject; it never acts on its own. See remediation_queue.py.
    if consensus is not None:
        try:
            import remediation_queue
            from app import _never_block_ips
            remediation_queue.propose(threat, consensus, never_block_ips=_never_block_ips())
        except Exception as e:                 # noqa: BLE001 -- a proposal failing must never break the verdict save
            import logging
            logging.getLogger(__name__).warning('remediation_queue.propose failed for threat %s: %s', id, e)
        # Week 2: a second look by the automatic responses, now that the panel has voted (action_risk.py decides by severity).
        try:
            import auto_response
            from app import _AUDIT_PATH
            auto_response.on_verdict(threat, consensus, _AUDIT_PATH)          # never raises
        except Exception as e:                 # noqa: BLE001 -- the import itself must not break the verdict save either
            import logging
            logging.getLogger(__name__).warning("automatic response after the verdict failed for threat %s: %s", id, e)
    return jsonify(threat.to_dict())


_ALLOWED_IMAGE_TYPES = {"image/png", "image/jpeg", "image/webp"}
_MAX_IMAGE_BYTES = 8 * 1024 * 1024  # 8MB


@threats_bp.route('/from_screenshot', methods=['POST'])
def submit_threat_from_screenshot():
    """Admin only: draft a finding from an uploaded screenshot (png, jpeg or webp, at most 8MB) read by a local vision
    model. The draft is capped at medium severity until the whole panel has judged it."""
    # Same auth gate as submit_threat() above — this is another ingest path,
    # not exempt from the X-API-Key requirement.
    if not _check_auth():
        return jsonify({'error': 'Unauthorized'}), 401

    if 'image' not in request.files:
        return jsonify({'error': "multipart field 'image' required"}), 400
    file = request.files['image']
    mime_type = file.mimetype
    if mime_type not in _ALLOWED_IMAGE_TYPES:
        return jsonify({'error': f'unsupported image type {mime_type}; use png/jpeg/webp'}), 400

    image_bytes = file.read(_MAX_IMAGE_BYTES + 1)
    if len(image_bytes) > _MAX_IMAGE_BYTES:
        return jsonify({'error': 'image too large, 8MB max'}), 413

    why_not = screenshot_unavailable_reason()
    if why_not:
        return jsonify({
            'error': 'screenshots are read only by a local vision model and never sent to cloud AI, and none is set up: '
                     + why_not + '. Submit the finding manually via POST /api/threats/'
        }), 503
    verdict = analyze_screenshot_image(image_bytes, mime_type)
    if not verdict:
        return jsonify({
            'error': 'the local vision model did not return a usable draft (is it running and does it support images? '
                     'see SSAI_VISION_PROVIDER); submit manually via POST /api/threats/'
        }), 503

    severity = normalize_severity(verdict.get('severity', 'medium'))
    if severity not in _VALID_SEVERITIES:
        severity = 'medium'

    # One model's reading of one picture is a draft, not a finding (audit F-16): it is capped at medium so the whole panel, not this
    # model, decides whether it is high or critical, and the description says where it came from.
    drafted = severity
    if severity in ('high', 'critical'):
        severity = 'medium'
    note = f"[Drafted by {verdict.get('source', 'a local model')} from a screenshot, not yet checked by the panel" + (f"; it rated this {drafted}]" if drafted != severity else "]")
    threat = Threat(
        url=_as_text(request.form.get('url') or 'screenshot-upload'),
        type=_as_text(verdict.get('threat_type', 'other')),
        severity=severity,
        description=f"{note} {_as_text(verdict.get('description'))}"[:2000],
        detected_by=f"screenshot-upload:{verdict.get('source', 'ai')}",
    )
    db.session.add(threat)
    db.session.commit()
    return jsonify({
        'success': True,
        'threat': threat.to_dict(),
        'ai_confidence': verdict.get('confidence'),
    }), 201
