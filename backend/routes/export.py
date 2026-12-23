"""SIEM export: a read-only feed of findings for the customer's own security tools (gap list: SIEM export).

    GET /api/export/findings?format=jsonl|cef|hec|stix&after_id=N&limit=500[&min_severity=medium]

A SIEM polls this with the id it saw last (`after_id`); the response header X-SSAI-Next-After-Id gives the next value, and the
answer is empty when there is nothing new. A finding that is seen again keeps its id (findings are grouped), so a poll by id
reports each finding once, when it first appears.

Formats:
  jsonl  one JSON object per line (Elastic / Filebeat, Splunk file monitor, any log shipper)
  cef    ArcSight Common Event Format, one line per finding (Microsoft Sentinel through its CEF/syslog connector, QRadar...)
  hec    Splunk HTTP Event Collector event JSON, one per line, ready to forward to /services/collector/event
  stix   one STIX 2.1 bundle: an indicator per finding that names a public address, domain or URL (MISP, OpenCTI, Sentinel TI)

Access: the admin key or a signed-in admin, or the export key SSAI_EXPORT_KEY (16+ characters, set by the owner in .env)
sent as X-Export-Key. The export key can read this feed and nothing else; with it unset only an admin can read the feed.
Read-only: nothing here changes a finding. The feed holds what the hub stores (addresses inside the network are already
masked by the agents where they mask them); it is meant for the organisation's own SIEM, not a third party.
"""
import hmac
import ipaddress
import json
import os
import re
import uuid
from datetime import timezone
from urllib.parse import urlsplit

from flask import Blueprint, Response, jsonify, request

import attack_map
from auth import is_admin
from request_helpers import bounded as _bounded     # also used by routes/taxii.py as export._bounded

export_bp = Blueprint("export", __name__)

MIN_KEY_LEN = 16
MAX_LIMIT = 2000
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CEF_SEVERITY = {"info": 1, "low": 3, "medium": 5, "high": 8, "critical": 10}
FORMATS = {"jsonl": "application/x-ndjson", "cef": "text/plain; charset=utf-8", "hec": "application/x-ndjson",
           "stix": "application/stix+json;version=2.1"}


def _export_key_given() -> bool:
    key = os.environ.get("SSAI_EXPORT_KEY", "")
    given = request.headers.get("X-Export-Key", "")
    return len(key) >= MIN_KEY_LEN and bool(given) and hmac.compare_digest(given.encode(), key.encode())


def _iso(dt):
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _record(t) -> dict:
    """The fields a SIEM needs, under stable names. The AI verdict is reduced to its outcome (not the models' text)."""
    verdict = None
    if t.ai_verdict:
        try:
            c = (json.loads(t.ai_verdict) or {}).get("consensus") or {}
            if isinstance(c, dict):
                verdict = {"verdict": c.get("consensus_verdict"), "severity": c.get("consensus_severity"),
                           "confidence": c.get("confidence"), "agreement": c.get("agreement"), "models": c.get("ai_count"),
                           "families_agreeing": c.get("families_agreeing"), "mitre": c.get("mitre_ttps"),
                           "recommended_action": c.get("recommended_action")}
                verdict = {k: v for k, v in verdict.items() if v not in (None, "", [])} or None
        except (TypeError, ValueError, AttributeError):
            verdict = None
    return {
        "id": t.id,
        "time": _iso(t.first_seen or t.timestamp),
        "last_seen": _iso(t.last_seen or t.timestamp),
        "times_seen": t.times_seen or 1,
        "severity": (t.severity or "info").lower(),
        "type": t.type or "unknown",
        "status": t.status or "active",
        "target": t.url or "",
        "real_source": t.real_source or "",
        "detected_by": t.detected_by or "",
        "node": t.node_id or "",
        "description": t.description or "",
        "attack": [x["id"] for x in attack_map.techniques(t.type, t.url)],
        "ai_analyzed": bool(t.ai_analyzed),
        "ai_verdict": verdict or None,
    }


def _cef_header(text) -> str:
    return str(text).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _cef_value(text) -> str:
    return (str(text).replace("\\", "\\\\").replace("=", "\\=").replace("\r", "\\r").replace("\n", "\\n"))


def to_cef(r: dict, version: str) -> str:
    title = (r["description"].split(". ")[0] or r["type"])[:200]
    ext = {"rt": r["time"] or "", "externalId": r["id"], "cat": r["type"], "act": r["status"], "cs1Label": "detectedBy",
           "cs1": r["detected_by"], "cs2Label": "node", "cs2": r["node"], "cnt": r["times_seen"],
           "msg": r["description"][:1000]}
    ip = host_port(r["target"])[0] or host_port(r["real_source"])[0]
    if ip:
        ext["src"] = ip                              # the address alone: CEF's src holds no port (it used to carry ':443')
    elif r["target"]:
        ext["request"] = r["target"][:500]
    head = "|".join(_cef_header(x) for x in ("CEF:0", "SwarmSentinel", "SSAI", version, r["type"], title,
                                             CEF_SEVERITY.get(r["severity"], 1)))
    return head + "|" + " ".join(f"{k}={_cef_value(v)}" for k, v in ext.items() if v not in ("", None))


def to_hec(r: dict, host: str) -> str:
    return json.dumps({"time": r["time"], "host": r["node"] or host, "source": "swarmsentinel", "sourcetype": "swarmsentinel:finding",
                       "event": r}, separators=(",", ":"))


def host_port(text):
    """(address, port) when the text is an IP address with or without a port: '1.2.3.4', '1.2.3.4:443', '2001:db8::1',
    '[2001:db8::1]:443'. (None, None) for anything else (a name, a URL, a masked address such as 192.168.xxx.xxx)."""
    t = str(text or "").strip()
    port = None
    if t.startswith("["):
        host, _, rest = t[1:].partition("]")
        if rest:
            if not (rest.startswith(":") and rest[1:].isdigit()):
                return None, None
            port = int(rest[1:])
    elif t.count(":") == 1:
        host, _, p = t.partition(":")
        if not p.isdigit():
            return None, None
        port = int(p)
    else:
        host = t
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return None, None
    if port is not None and not 0 < port < 65536:
        return None, None
    return str(addr), port


# ── STIX 2.1 ─────────────────────────────────────────────────────────────────
# Threat-intel platforms (MISP, OpenCTI, Microsoft Sentinel's threat-intelligence upload, ThreatConnect...) take STIX. A finding
# becomes an indicator only when it names something outside the network that others could watch for: a public address, an
# address and port, a domain or a URL. Masked or internal addresses and findings about a machine itself (a changed file, a
# stopped service) are not threat intelligence and are left out of this format. Ids are derived from the finding id, so a
# finding exported twice updates one indicator; a finding a person dismissed is exported as revoked (it was a false alarm).
STIX_NAMESPACE = uuid.UUID("7d1f3e0c-2b8a-4c55-9a59-55a1c0b1e5a1")      # fixed: the same finding always gets the same id
STIX_IDENTITY = "identity--" + str(uuid.uuid5(STIX_NAMESPACE, "swarmsentinel"))
STIX_CONFIDENCE = {"info": 15, "low": 30, "medium": 50, "high": 75, "critical": 90}


def _stix_time(iso):
    """STIX timestamps: UTC with milliseconds."""
    return (iso or "1970-01-01T00:00:00Z").replace("Z", ".000Z")


def _stix_str(text):
    """A string literal for a STIX pattern: backslash and single quote escaped."""
    return str(text).replace("\\", "\\\\").replace("'", "\\'")


_INTERNAL_SUFFIXES = (".local", ".lan", ".home", ".internal", ".arpa", ".corp", ".localdomain", ".home.arpa")


def _shareable_domain(name):
    """A public-looking domain name, or None: masked addresses (192.168.xxx.xxx) and internal names are not shared."""
    try:
        from agents.intel import clean_domain
    except ImportError:                                   # run with backend/agents itself on the path
        from intel import clean_domain
    d = clean_domain(name)
    if not d or "xxx" in d.split(".") or d.endswith(_INTERNAL_SUFFIXES):
        return None
    return d


def stix_pattern(target):
    """The STIX pattern for what a finding points at, or None when it is not something outside the network."""
    try:
        from agents.intel import ip_allowlisted
    except ImportError:
        from intel import ip_allowlisted
    t = str(target or "").strip()
    if not t or len(t) > 2000:
        return None
    if t.lower().startswith(("http://", "https://")):
        try:
            host = urlsplit(t).hostname or ""
        except ValueError:
            return None
        ip = host_port(host)[0]
        if ip:
            if not ipaddress.ip_address(ip).is_global or ip_allowlisted(ip):
                return None
        elif not _shareable_domain(host):
            return None
        return f"[url:value = '{_stix_str(t)}']"
    ip, port = host_port(t)
    if ip:
        if not ipaddress.ip_address(ip).is_global or ip_allowlisted(ip):
            return None
        kind = "ipv6-addr" if ":" in ip else "ipv4-addr"
        if port:
            return (f"[network-traffic:dst_ref.type = '{kind}' AND network-traffic:dst_ref.value = '{ip}' "
                    f"AND network-traffic:dst_port = {port}]")
        return f"[{kind}:value = '{ip}']"
    domain = _shareable_domain(t)
    return f"[domain-name:value = '{_stix_str(domain)}']" if domain else None


def to_stix_indicator(r: dict):
    """One finding as a STIX 2.1 indicator, or None when it has nothing shareable (see stix_pattern) or the AI panel judged it
    benign (most likely a false alarm, which must not spread to other organisations' blocklists)."""
    v = r.get("ai_verdict") or {}
    verdict = str(v.get("verdict") or "").lower()
    if verdict == "benign":
        return None
    pattern = stix_pattern(r["target"])
    if pattern is None:
        return None
    malicious = verdict == "malicious"
    confidence = v.get("confidence") if isinstance(v.get("confidence"), int) and 0 <= v.get("confidence") <= 100 \
        else STIX_CONFIDENCE.get(r["severity"], 15)
    ind = {
        "type": "indicator", "spec_version": "2.1",
        "id": "indicator--" + str(uuid.uuid5(STIX_NAMESPACE, f"finding-{r['id']}")),
        "created_by_ref": STIX_IDENTITY,
        "created": _stix_time(r["time"]), "modified": _stix_time(r["last_seen"]),
        "name": f"{r['type']}: {r['target']}"[:250],
        "description": r["description"][:2000],
        "indicator_types": ["malicious-activity" if malicious else "anomalous-activity"],
        "pattern": pattern, "pattern_type": "stix", "pattern_version": "2.1",
        "valid_from": _stix_time(r["time"]),
        "confidence": confidence,
        "labels": [r["type"], r["severity"]],
        "external_references": [{"source_name": "SwarmSentinel", "external_id": str(r["id"])}],
        "x_ssai_status": r["status"], "x_ssai_times_seen": r["times_seen"], "x_ssai_detected_by": r["detected_by"],
    }
    if r["status"] == "dismissed":
        ind["revoked"] = True
    voted = v.get("mitre") or []
    if isinstance(voted, list):
        techniques = dict.fromkeys([*r.get("attack", []), *map(str, voted)])       # the fixed table first, then the AI panel's; no repeats
        refs = [{"source_name": "mitre-attack", "external_id": str(x)[:20]} for x in techniques
                if re.match(r"^T\d{4}(\.\d{3})?$", str(x))]
        ind["external_references"] += refs
    return ind


def to_stix_bundle(records) -> dict:
    """A STIX 2.1 bundle: SwarmSentinel's identity, then one indicator per shareable finding."""
    identity = {"type": "identity", "spec_version": "2.1", "id": STIX_IDENTITY, "created": "2026-01-01T00:00:00.000Z",
                "modified": "2026-01-01T00:00:00.000Z", "name": "SwarmSentinel", "identity_class": "system"}
    indicators = [i for i in (to_stix_indicator(r) for r in records) if i is not None]
    return {"type": "bundle", "id": "bundle--" + str(uuid.uuid4()), "objects": [identity] + indicators}


@export_bp.route("/api/export/findings", methods=["GET"])
def export_findings():
    if not (is_admin() or _export_key_given()):
        return jsonify({"error": "Unauthorized: the admin key, or the export key (SSAI_EXPORT_KEY) as X-Export-Key"}), 401
    fmt = (request.args.get("format") or "jsonl").lower()
    if fmt not in FORMATS:
        return jsonify({"error": "format must be one of: " + ", ".join(FORMATS)}), 400
    after_id = _bounded(request.args.get("after_id"), 0, 0, 2 ** 62)
    limit = _bounded(request.args.get("limit"), 500, 1, MAX_LIMIT)
    floor = (request.args.get("min_severity") or "info").lower()
    if floor not in SEVERITY_RANK:
        return jsonify({"error": "min_severity must be one of: " + ", ".join(SEVERITY_RANK)}), 400

    from models import Threat
    q = Threat.query.filter(Threat.id > after_id)
    if SEVERITY_RANK[floor] > 0:
        q = q.filter(Threat.severity.in_([s for s, n in SEVERITY_RANK.items() if n >= SEVERITY_RANK[floor]]))
    rows = q.order_by(Threat.id.asc()).limit(limit).all()

    try:
        from agents import lineage
        version = lineage.code_version()[:40] or "dev"
    except Exception:                                    # the version is a label only; never fail the feed over it
        version = "dev"
    host = os.uname().nodename if hasattr(os, "uname") else "hub"
    records = [_record(t) for t in rows]
    if fmt == "stix":
        body = json.dumps(to_stix_bundle(records), separators=(",", ":"))
    elif fmt == "cef":
        body = "\n".join(to_cef(r, version) for r in records)
    elif fmt == "hec":
        body = "\n".join(to_hec(r, host) for r in records)
    else:
        body = "\n".join(json.dumps(r, separators=(",", ":")) for r in records)
    resp = Response(body + ("\n" if body else ""), content_type=FORMATS[fmt])
    resp.headers["X-SSAI-Next-After-Id"] = str(rows[-1].id if rows else after_id)
    resp.headers["X-SSAI-Count"] = str(len(rows))
    resp.headers["Cache-Control"] = "no-store"
    return resp
