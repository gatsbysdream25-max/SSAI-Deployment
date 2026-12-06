"""TAXII 2.1 (read-only): threat-intel platforms pull SwarmSentinel's indicators themselves (gap list: STIX/TAXII).

    GET /taxii2/                                         discovery
    GET /taxii2/ssai/                                    the API root
    GET /taxii2/ssai/collections/                        one collection: "SwarmSentinel indicators"
    GET /taxii2/ssai/collections/<id>/                   that collection
    GET /taxii2/ssai/collections/<id>/objects/?added_after=<time>&limit=<n>&next=<cursor>

The objects are the STIX 2.1 indicators of routes/export.py (format=stix): one per finding that names a public address,
domain or URL; nothing internal, masked, about a machine itself, or judged benign. The collection is read-only.

Sign-in: TAXII clients (Microsoft Sentinel's TAXII connector, OpenCTI, MISP) use HTTP Basic. The password is the export key
(SSAI_EXPORT_KEY, 16+ characters; the user name is not checked), or send it as X-Export-Key, or use the admin key. With no
export key set, only an admin can read. Anything else gets 401 with a Basic challenge.
"""
import hmac
import json
import os
import uuid
from datetime import datetime, timezone

from flask import Blueprint, Response, request

from auth import is_admin
from routes import export as _export

taxii_bp = Blueprint("taxii", __name__)

MEDIA = "application/taxii+json;version=2.1"
STIX_MEDIA = "application/stix+json;version=2.1"
ROOT = "/taxii2/ssai/"
COLLECTION_ID = str(uuid.uuid5(_export.STIX_NAMESPACE, "collection-indicators"))
DEFAULT_LIMIT, MAX_LIMIT = 100, 1000
SCAN_BATCH, SCAN_BATCHES = 1000, 20           # at most 20,000 findings looked at per request, whatever the limit


def _allowed() -> bool:
    if is_admin():
        return True
    key = os.environ.get("SSAI_EXPORT_KEY", "")
    if len(key) < _export.MIN_KEY_LEN:
        return False
    given = request.headers.get("X-Export-Key", "")
    if not given and request.authorization is not None:
        given = request.authorization.password or ""
    return bool(given) and hmac.compare_digest(given.encode(), key.encode())


def _reply(body: dict, status: int = 200, headers: dict = None) -> Response:
    resp = Response(json.dumps(body, separators=(",", ":")), status=status, content_type=MEDIA)
    resp.headers["Cache-Control"] = "no-store"
    for k, v in (headers or {}).items():
        resp.headers[k] = v
    return resp


def _error(status: int, title: str, description: str = "") -> Response:
    """A TAXII error message; 401 carries the Basic challenge so a client knows to send its password."""
    headers = {"WWW-Authenticate": 'Basic realm="SwarmSentinel TAXII"'} if status == 401 else None
    body = {"title": title, "http_status": str(status)}
    if description:
        body["description"] = description
    return _reply(body, status, headers)


def _guard():
    return None if _allowed() else _error(401, "Unauthorized", "send the export key as the Basic password, or X-Export-Key")


def _collection() -> dict:
    return {"id": COLLECTION_ID, "title": "SwarmSentinel indicators",
            "description": "Public addresses, domains and URLs that SwarmSentinel found in this network's traffic and logs.",
            "can_read": True, "can_write": False, "media_types": [STIX_MEDIA]}


def _parse_time(text):
    """A TAXII timestamp (RFC 3339, UTC) as an aware datetime, or None if it is not one."""
    try:
        dt = datetime.fromisoformat(str(text).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


@taxii_bp.route("/taxii2/", methods=["GET"])
def discovery():
    return _guard() or _reply({"title": "SwarmSentinel TAXII", "description": "Read-only indicators from SwarmSentinel.",
                               "default": ROOT, "api_roots": [ROOT]})


@taxii_bp.route(ROOT, methods=["GET"])
def api_root():
    return _guard() or _reply({"title": "SwarmSentinel", "versions": [MEDIA], "max_content_length": 10 * 1024 * 1024})


@taxii_bp.route(ROOT + "collections/", methods=["GET"])
def collections():
    return _guard() or _reply({"collections": [_collection()]})


@taxii_bp.route(ROOT + "collections/<collection_id>/", methods=["GET"])
def collection(collection_id):
    refused = _guard()
    if refused:
        return refused
    if collection_id != COLLECTION_ID:
        return _error(404, "Collection not found")
    return _reply(_collection())


@taxii_bp.route(ROOT + "collections/<collection_id>/objects/", methods=["GET"])
def objects(collection_id):
    """The indicators, oldest first, a page at a time. `next` is an opaque cursor (the last finding looked at)."""
    refused = _guard()
    if refused:
        return refused
    if collection_id != COLLECTION_ID:
        return _error(404, "Collection not found")
    limit = _export._bounded(request.args.get("limit"), DEFAULT_LIMIT, 1, MAX_LIMIT)
    cursor_text = request.args.get("next") or ""
    if cursor_text and not cursor_text.isdigit():
        return _error(400, "Bad next", "next must be the value a previous page returned")
    cursor = int(cursor_text) if cursor_text else 0
    after = None
    if request.args.get("added_after"):
        after = _parse_time(request.args["added_after"])
        if after is None:
            return _error(400, "Bad added_after", "added_after must be a timestamp such as 2026-11-27T00:00:00Z")
    wanted_types = {t.strip() for t in (request.args.get("match[type]") or "").split(",") if t.strip()}

    want_indicators = not wanted_types or "indicator" in wanted_types
    # The identity (who made the indicators) goes on the first page and counts toward the limit, as the spec asks. With a
    # limit of 1 it is left out: a page holding only it would have to point back at the first page again.
    want_identity = not cursor and (not wanted_types or "identity" in wanted_types) and (limit >= 2 or not want_indicators)
    room = limit - (1 if want_identity else 0)

    from models import Threat
    out, last_id, more = [], cursor, False
    for _ in range(SCAN_BATCHES if want_indicators else 0):
        rows = Threat.query.filter(Threat.id > last_id).order_by(Threat.id.asc()).limit(SCAN_BATCH).all()
        if not rows:
            break
        for t in rows:
            last_id = t.id
            when = t.first_seen or t.timestamp
            if after is not None and when is not None and (when if when.tzinfo else when.replace(tzinfo=timezone.utc)) <= after:
                continue
            ind = _export.to_stix_indicator(_export._record(t))
            if ind is None:
                continue
            out.append(ind)
            if len(out) >= room:
                break
        if len(out) >= room:
            more = Threat.query.filter(Threat.id > last_id).first() is not None
            break
        if len(rows) < SCAN_BATCH:
            break
    else:
        if want_indicators:                                   # the scan budget ran out first
            more = Threat.query.filter(Threat.id > last_id).first() is not None

    if want_identity:
        out.insert(0, _export.to_stix_bundle([])["objects"][0])
    body = {"more": more, "objects": out}
    if more:
        body["next"] = str(last_id)
    headers = {}
    dated = [o for o in out if o["type"] == "indicator"]
    if dated:
        headers = {"X-TAXII-Date-Added-First": dated[0]["created"], "X-TAXII-Date-Added-Last": dated[-1]["created"]}
    return _reply(body, headers=headers)
