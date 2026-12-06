"""The port allowlist: "stop flagging this port for this threat type, network-wide" (the /api/allowlist routes).

A deliberate, disclosed trade-off, not an oversight: an entry silences a kind of finding everywhere, so changing the list needs the
admin key. NetworkScanAgent (agents/agent_runner.py) reads the same file before it submits a threat.
"""
import os
from datetime import datetime, timezone

from flask import Blueprint, jsonify

import ssai_config
import auth as _auth
from request_helpers import _clean_str, json_object

allowlist_bp = Blueprint("allowlist", __name__)
# ── Threat allowlist (added 2026-08-19) ─────────────────────────────────────
# Scoped to (threat_type, port), not a specific device: mask_private_ip()
# collapses every LAN IP to the same "192.168.xxx.xxx" string on this /24
# network, so per-host targeting isn't possible with the data actually
# stored anywhere in the system. An entry here means "stop flagging this
# port for this threat type, network-wide" — a deliberate, disclosed
# trade-off (see project memory), not an oversight. Checked by
# NetworkScanAgent in agent_runner.py before it ever submits a threat.
_ALLOWLIST_PATH = ssai_config.ALLOWLIST_PATH


def _read_allowlist():
    """The saved allowlist entries, or an empty list when the file is missing or unreadable."""
    import json as _json_al
    if not os.path.exists(_ALLOWLIST_PATH):
        return []
    try:
        with open(_ALLOWLIST_PATH) as f:
            data = _json_al.load(f)
    except (OSError, ValueError):
        return []
    # an edited or damaged file (an object, or entries without an id) made every route here fail with a 500
    return [e for e in data if isinstance(e, dict) and 'id' in e] if isinstance(data, list) else []


def _write_allowlist(entries):
    """All at once (atomic_file): a crash or full disk mid-write used to leave a cut-off file, and the allowlist was lost."""
    import atomic_file
    atomic_file.write_json(_ALLOWLIST_PATH, entries, mode=0o600, indent=2)


def _audit(**event):
    """An allowlist entry silences a port network-wide, so adding and removing one is recorded with who did it."""
    import remediation
    from app import _AUDIT_PATH
    remediation.audit(_AUDIT_PATH, ok=True, by=f"{_auth.approving_person() or 'key'} @ {_auth.client_ip()}"[:100], **event)


@allowlist_bp.route('/api/allowlist', methods=['GET'])
def get_allowlist():
    if not _auth.is_admin():
        return jsonify({'error': 'Unauthorized'}), 401
    return jsonify(_read_allowlist())


@allowlist_bp.route('/api/allowlist', methods=['POST'])
def add_allowlist():
    """Admin only: add a (threat type, port) entry. The id is a hash of type and port, so adding the same pair twice is
    harmless and is reported as already_exists."""
    if not _auth.is_admin():
        return jsonify({'error': 'Unauthorized'}), 401
    import hashlib as _hashlib_al
    data = json_object()
    ttype = _clean_str(data.get('type', ''), 64)
    try:
        port = int(data.get('port'))
        if not 0 <= port <= 65535:
            raise ValueError(port)
    except (TypeError, ValueError, OverflowError):          # OverflowError: Infinity, which the JSON parser accepts
        return jsonify({'error': 'port is required and must be a number from 0 to 65535'}), 400
    if not ttype:
        return jsonify({'error': 'type is required'}), 400
    note = _clean_str(data.get('note', ''), 256)
    entry_id = _hashlib_al.sha256(f'{ttype}:{port}'.encode()).hexdigest()[:12]
    entries = _read_allowlist()
    if any(e['id'] == entry_id for e in entries):
        return jsonify({'ok': True, 'id': entry_id, 'already_exists': True})
    entries.append({
        'id':       entry_id,
        'type':     ttype,
        'port':     port,
        'note':     note,
        'added_at': datetime.now(timezone.utc).isoformat(),
    })
    _write_allowlist(entries)
    _audit(action='allowlist-add', entry=entry_id, threat_type=ttype, port=port, note=note)
    return jsonify({'ok': True, 'id': entry_id}), 201


@allowlist_bp.route('/api/allowlist/<entry_id>', methods=['DELETE'])
def remove_allowlist(entry_id):
    """Admin only: delete one entry by id; 404 when there is no such entry."""
    if not _auth.is_admin():
        return jsonify({'error': 'Unauthorized'}), 401
    entries = _read_allowlist()
    kept = [e for e in entries if e['id'] != entry_id]
    if len(kept) == len(entries):
        return jsonify({'error': 'not found'}), 404
    _write_allowlist(kept)
    gone = next(e for e in entries if e['id'] == entry_id)
    _audit(action='allowlist-remove', entry=entry_id, threat_type=gone.get('type'), port=gone.get('port'))
    return jsonify({'ok': True})
