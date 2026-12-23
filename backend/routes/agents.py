from flask import Blueprint, request, jsonify
from models import db, Agent, Node
from datetime import datetime, timezone
import json
import time

import fleet
from auth import identity, node_rate_limited
from request_helpers import _clean_str

agents_bp = Blueprint('agents', __name__)
_MAX_COUNT = 2 ** 62        # a counter past SQLite's 64-bit integers failed the commit with a 500
_MAX_HEALTH = 64 * 1024


def _text(data, key, maxlen, default=''):
    """A text field cut to its column's length; a number, list or object counts as not sent (it used to be stored as is,
    or fail the commit). Missing -> `default`."""
    v = data.get(key)
    return _clean_str(v, maxlen) if isinstance(v, str) else default


def _agent_id(data):
    for key in ('agentId', 'name'):
        v = _text(data, key, 100)
        if v:
            return v
    return ''


def _check_auth():
    """Any authenticated caller: the admin key or an enrolled node's own token."""
    return identity() is not None


def _gate(agent_id):
    """A node may only speak for its own agents (named <agent>@<its node id>), and only so fast."""
    who = identity()
    if who is not None and who.kind == 'node':
        if node_rate_limited(who.node):
            return jsonify({'error': 'rate limited'}), 429
        name, _, owner = str(agent_id).rpartition('@')
        if not name or '@' in name or owner != who.node.node_id:      # exactly <agent>@<this node>
            return jsonify({'error': f"this machine's agents must be named <agent>@{who.node.node_id}"}), 403
    return None

# The hub's own Node.last_seen. An enrolled machine's is refreshed by identity() whenever its token is used; the hub's
# local agent runner uses the admin key, so nothing refreshed the hub's row after start-up (the dashboard showed
# "last seen 13h ago", 2026-09-26). Its agents' heartbeats now refresh it, at most every HUB_TOUCH_EVERY seconds.
HUB_TOUCH_EVERY = 30
_hub_touch = {'at': 0.0}


def _touch_hub():
    """Refresh the hub's own Node.last_seen, at most every HUB_TOUCH_EVERY seconds, so the dashboard does not show the
    hub as long unseen."""
    now = time.monotonic()
    if now - _hub_touch['at'] < HUB_TOUCH_EVERY:
        return
    _hub_touch['at'] = now
    node = Node.hub()
    if node is not None:
        node.last_seen = datetime.now(timezone.utc)      # committed with the heartbeat below


def _remember_version(data):
    """If an enrolled machine says which version it runs, note it on its Node row (shown in the Settings fleet list).
    The admin key's calls are the hub's own runner, whose version the hub already knows. Committed by the caller."""
    who = identity()
    if who is None or who.kind != 'node':
        return
    version = fleet.clean_version(data.get('version'))
    if version and who.node.agent_version != version:
        who.node.agent_version = version


@agents_bp.route('/', methods=['GET'])
def get_agents():
    agents = Agent.query.order_by(Agent.last_seen.desc()).all()
    return jsonify([a.to_dict() for a in agents])

@agents_bp.route('/register', methods=['POST'])
def register_agent():
    """Register an agent, or refresh one already known, so it shows on the dashboard. Needs the admin key or an enrolled
    node's token; a node may only register agents named <agent>@<its own node id>."""
    if not _check_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    data = request.get_json()
    if not isinstance(data, dict) or not data:      # a JSON list or string used to reach data.get() and fail with a 500
        return jsonify({'error': 'JSON object required'}), 400
    agent_id = _agent_id(data)
    if not agent_id:
        return jsonify({'error': 'agentId required'}), 400
    denied = _gate(agent_id)
    if denied:
        return denied
    agent = Agent.query.filter_by(name=agent_id).first()
    if not agent:
        agent = Agent(
            name=agent_id,
            type=_text(data, 'agentMode', 100) or _text(data, 'type', 100) or 'scanner',
            role=_text(data, 'role', 100),
            description=_text(data, 'description', 300),
            hostname=_text(data, 'hostname', 200),
            platform=_text(data, 'platform', 50),
            status='active',
        )
        db.session.add(agent)
    else:
        agent.last_seen   = datetime.now(timezone.utc)
        agent.status      = 'active'
        agent.last_error  = None                     # it has just (re)started: an old error no longer applies
        agent.role        = _text(data, 'role', 100, agent.role or '')
        agent.description = _text(data, 'description', 300, agent.description or '')
        agent.hostname    = _text(data, 'hostname', 200, agent.hostname or '')
        agent.platform    = _text(data, 'platform', 50, agent.platform or '')
    _remember_version(data)
    db.session.commit()
    return jsonify({'success': True, 'agent': agent.to_dict()}), 201

@agents_bp.route('/heartbeat', methods=['POST'])
def heartbeat():
    """An agent's regular 'still alive' call: updates its status, last-seen time, counters and AI-provider health.
    Unknown agents get a 404 (register first). Counters that are not numbers are ignored."""
    # FIX (M2): heartbeat now requires the same API key as register, and no longer
    # silently auto-creates unknown agents — previously register was the one that
    # required auth (and always failed with SSAI_API_KEY unset) while heartbeat had
    # no auth at all and would happily create an "agent" record for any caller.
    if not _check_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    data = request.get_json()
    if not isinstance(data, dict) or not data:      # a JSON list or string used to reach data.get() and fail with a 500
        return jsonify({'error': 'JSON object required'}), 400
    agent_id = _agent_id(data)
    if not agent_id:
        return jsonify({'error': 'agentId required'}), 400
    denied = _gate(agent_id)
    if denied:
        return denied
    agent = Agent.query.filter_by(name=agent_id).first()
    if not agent:
        return jsonify({'error': 'unknown agent — register first'}), 404
    agent.status    = _text(data, 'status', 50) or 'active'
    agent.last_seen = datetime.now(timezone.utc)
    for key, column in (('scan_count', 'scans_count'), ('threat_count', 'threats_found')):
        if key in data:
            try:
                setattr(agent, column, max(0, min(_MAX_COUNT, int(data[key]))))
            except (TypeError, ValueError, OverflowError):            # OverflowError: Infinity is accepted by the JSON parser
                pass
    if 'last_error' in data:                         # '' clears it
        agent.last_error = _text(data, 'last_error', 300) or None
    if data.get('last_scan'):
        try:
            agent.last_scan = datetime.fromisoformat(data['last_scan'])
        except (ValueError, TypeError):
            agent.last_scan = datetime.now(timezone.utc)
    if 'provider_health' in data:
        try:
            health = json.dumps(data['provider_health'], allow_nan=False)     # NaN would break the browser's JSON.parse
            if len(health) <= _MAX_HEALTH:                            # a few hundred bytes in practice; never megabytes
                agent.provider_health = health
        except (TypeError, ValueError):
            pass
    _remember_version(data)
    who = identity()
    if who is not None and who.kind == 'admin':          # the hub's own runner (a node's token refreshed its own row)
        _touch_hub()
    db.session.commit()
    return jsonify(agent.to_dict())
