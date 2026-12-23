"""Turns Suricata's alerts into findings (2026-12-22).

Suricata is the network intrusion detector Kali Purple and Security Onion use. It inspects the traffic itself against
tens of thousands of maintained signatures, which SSAI does not try to do. Where it is installed, SSAI reads its alert file
(eve.json) so its alerts get what every finding gets: grouping, the AI panel, a plain-language card and an approval button.

Only the signature's own words are used. Nothing captured from the traffic (payloads, URLs, host names) is copied: an
attacker writes those, and they would reach the AI panel.
"""
import json
import os
import re

DEFAULT_PATH = '/var/log/suricata/eve.json'
SEVERITY = {1: 'high', 2: 'medium', 3: 'low'}
_LOWER = {'high': 'medium', 'medium': 'low', 'low': 'low'}
_TECHNIQUE = re.compile(r'^T\d{4}(?:\.\d{3})?$')
MAX_LINE = 256 * 1024


def path():
    return os.environ.get('SSAI_SURICATA_EVE', '').strip() or DEFAULT_PATH


def _clean(text, limit):
    return ' '.join(re.sub(r'[^\x20-\x7e]', ' ', str(text or '')).split())[:limit]


def parse(line, is_private):
    """One eve.json line -> {'sid', 'ip', 'severity', 'text'}, or None when it is not an alert worth showing.
    `is_private(address)` tells which end is ours: the finding names the outside end, or the sender when both are inside."""
    if '"alert"' not in line or len(line) > MAX_LINE:
        return None
    try:
        e = json.loads(line)
    except ValueError:
        return None
    if not isinstance(e, dict) or e.get('event_type') != 'alert' or not isinstance(e.get('alert'), dict):
        return None
    a = e['alert']
    name = _clean(a.get('signature'), 160)
    # Suricata's own notes about odd packets ("SURICATA STREAM ...") are about the connection's quality, not an attack.
    if not name or name.startswith('SURICATA ') or a.get('category') == 'Not Suspicious Traffic':
        return None
    src, dst = str(e.get('src_ip') or ''), str(e.get('dest_ip') or '')
    ip = dst if is_private(src) and dst and not is_private(dst) else src
    if not ip:
        return None
    severity = SEVERITY.get(a.get('severity'), 'low')
    blocked = a.get('action') == 'blocked'
    if blocked:
        severity = _LOWER[severity]
    meta = a.get('metadata') if isinstance(a.get('metadata'), dict) else {}
    ids = meta.get('mitre_technique_id') or []
    techniques = [t for t in (ids if isinstance(ids, list) else [ids]) if _TECHNIQUE.match(str(t))][:3]
    port = e.get('dest_port')
    text = (f"Suricata: {name} ({_clean(a.get('category'), 60) or 'no category'}), {src} to {dst}"
            + (f' port {port}' if isinstance(port, int) else '') + (', blocked by Suricata' if blocked else '')
            + (f"; ATT&CK {', '.join(techniques)}" if techniques else ''))
    return {'sid': a.get('signature_id'), 'ip': ip, 'severity': severity, 'text': text}
