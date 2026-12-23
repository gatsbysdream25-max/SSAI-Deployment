#!/usr/bin/env python3
"""RustDesk sign-ins on this machine (2026-12-21, remote-node fix list item 6).

Why: RustDesk checks its own password, so a remote-desktop sign-in never reaches auth.log and AuthLogAgent cannot see
it. Someone guessing the RustDesk password of a node, or getting in, went unnoticed.

What RustDesk itself records (read from its source, rustdesk master 2026-12-20, src/server/connection.rs):
  its log file     "#<n> Connection opened from <ip>:<port>." and "#<n> Connection closed: <reason>" only. A wrong
                   password, a successful sign-in and a lockout are NOT written there.
  audit reports    everything, as JSON POSTs to <API server>/api/audit/conn, /file and /alarm, whenever RustDesk's
                   "API server" option names something other than RustDesk's public service:
                     conn  {"action": "new", "ip"}              someone connected (before any password)
                           {"peer": [id, name], "type", ...}    they signed in (password, click-to-accept, 2FA ...)
                           {"action": "close"}                  the session ended
                     alarm {"typ": n, "info": "<json>"}         lockout, blocked address or ID, scope violation ...
                     file  {"type", "path", "info": "<json>"}   files transferred
                   every record carries "conn_id" and a "nonce" (RustDesk retries a post; the nonce removes repeats).

So this machine runs a small receiver on 127.0.0.1 (port SSAI_RUSTDESK_PORT, default 5098) and RustDesk is pointed at
it once, as root:   sudo rustdesk --option api-server http://127.0.0.1:5098
The receiver turns the reports into ordinary findings, which go to the hub through the same outbox as every other
sensor (kept while the hub is unreachable). Nothing is changed on the hub, no secret goes into RustDesk's settings, and
the address RustDesk trusts never leaves this machine.

RustDesk trusts its API server: a heartbeat answer may ask it to disconnect sessions or change some settings. This
receiver only ever answers "{}" or an empty body, so it never asks for anything.

Findings (url = the remote address; the hub masks LAN addresses as for every other finding):
  rustdesk-lockout              high    RustDesk locked out an address after too many wrong passwords
  rustdesk-session-scope        high    a signed-in session tried something outside what it was allowed
  rustdesk-outside-range        high    a connection came from outside SSAI_RUSTDESK_ALLOWED (default: loopback,
                                        private LAN ranges, Tailscale 100.64.0.0/10)
  rustdesk-failed-attempts      medium  3 or more connections from one address ended without signing in within 10 min
  rustdesk-blocked              medium  RustDesk's own IP or ID allow list refused a connection (the defence worked)
  rustdesk-terminal-login       medium  repeated or concurrent terminal sign-ins
  rustdesk-failed-attempt       low     one connection ended without signing in (wrong password, or cancelled)
  rustdesk-sign-in              info    someone signed in: who (RustDesk ID and name), how, and what kind of session
  rustdesk-file-transfer        info    files were transferred during a session

Without the audit reports (RustDesk not pointed here), the agent still reads RustDesk's log file and reports a
connection from outside the allowed ranges; that is all the log can tell.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Dict, List, Optional

DEFAULT_PORT = 5098
MAX_BODY = 64 * 1024
DEFAULT_LOG = "/root/.local/share/logs/RustDesk/server/RustDesk_rCURRENT.log"
DEFAULT_ALLOWED = ("127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                   "100.64.0.0/10", "fc00::/7", "fe80::/10")
BURST = 3                 # failed connections from one address ...
BURST_WINDOW = 600        # ... within this many seconds = rustdesk-failed-attempts
STALE = 6 * 3600          # a connection never closed is forgotten after this long

# AlarmAuditType in RustDesk's connection.rs
ALARMS = {
    0: ("rustdesk-blocked", "medium", "RustDesk refused a connection: the address is not on its IP allow list"),
    1: ("rustdesk-lockout", "high", "RustDesk locked out an address after more than 30 wrong passwords"),
    2: ("rustdesk-lockout", "high", "RustDesk locked out an address after more than 6 wrong passwords within a minute"),
    6: ("rustdesk-lockout", "high", "RustDesk locked out an IPv6 network after too many wrong passwords"),
    7: ("rustdesk-terminal-login", "medium", "Repeated failed terminal sign-ins over RustDesk (backing off)"),
    8: ("rustdesk-terminal-login", "medium", "Too many concurrent terminal sign-ins over RustDesk"),
    9: ("rustdesk-session-scope", "high", "A RustDesk session tried something outside what it was allowed"),
    10: ("rustdesk-blocked", "medium", "RustDesk refused a connection: the caller's RustDesk ID is not on its ID allow list"),
}
SESSION_TYPES = {0: "remote control", 1: "file transfer", 2: "port forward", 3: "camera view", 4: "terminal"}
PRIMARY_AUTH = {1: "accepted by a click on this machine", 2: "one-time password", 3: "permanent password",
                4: "switched sides"}
TWO_FACTOR = {1: "2FA code", 2: "trusted device"}


def port(env=None) -> int:
    env = os.environ if env is None else env
    try:
        p = int(str(env.get("SSAI_RUSTDESK_PORT") or DEFAULT_PORT))
        return p if 0 <= p <= 65535 else DEFAULT_PORT
    except ValueError:
        return DEFAULT_PORT


def log_file(env=None) -> str:
    env = os.environ if env is None else env
    return (env.get("SSAI_RUSTDESK_LOG") or DEFAULT_LOG).strip()


def allowed_networks(env=None) -> list:
    """SSAI_RUSTDESK_ALLOWED: comma-separated networks a RustDesk connection may come from. Bad entries are skipped;
    if none is usable, the defaults apply (never 'nothing allowed', which would turn every sign-in into an alarm)."""
    env = os.environ if env is None else env
    raw = [x.strip() for x in str(env.get("SSAI_RUSTDESK_ALLOWED") or "").split(",") if x.strip()]
    nets = []
    for item in raw or DEFAULT_ALLOWED:
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return nets or [ipaddress.ip_network(x) for x in DEFAULT_ALLOWED]


def _addr(ip) -> Optional[ipaddress._BaseAddress]:
    try:
        a = ipaddress.ip_address(str(ip).strip().strip("[]"))
    except ValueError:
        return None
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped is not None:
        return a.ipv4_mapped
    return a


def is_allowed(ip, nets) -> bool:
    """True when `ip` lies in one of `nets`. An address that cannot be read counts as allowed (nothing to alarm on)."""
    a = _addr(ip)
    if a is None:
        return True
    return any(a.version == n.version and a in n for n in nets)


def _clean(ip) -> str:
    a = _addr(ip)
    return str(a) if a is not None else str(ip or "")


def _text(v, limit=80) -> str:
    """A value from a report, as short printable text (reports come from the network side of RustDesk)."""
    s = "" if v is None else str(v)
    s = "".join(ch if ch.isprintable() else "?" for ch in s)
    return s[:limit]


def _info(body) -> dict:
    """RustDesk sends alarm and file details as a JSON string inside the JSON."""
    raw = body.get("info")
    if isinstance(raw, dict):
        return raw
    try:
        v = json.loads(raw) if isinstance(raw, str) else {}
    except ValueError:
        return {}
    return v if isinstance(v, dict) else {}


def _finding(url, threat_type, severity, description) -> dict:
    return {"url": url or "rustdesk", "threat_type": threat_type, "severity": severity, "description": description[:400]}


class Tracker:
    """Turns RustDesk audit reports into findings. Not thread-safe by itself: the Receiver holds a lock around it."""

    def __init__(self, nets=None, clock: Callable[[], float] = time.time):
        self.nets = nets if nets is not None else allowed_networks()
        self.clock = clock
        self.conns: Dict[str, dict] = {}
        self.failures: Dict[str, deque] = {}
        self.nonces: deque = deque(maxlen=2000)
        self._nonce_set: set = set()

    def _seen(self, body) -> bool:
        nonce = body.get("nonce")
        if not isinstance(nonce, str) or not nonce:
            return False
        if nonce in self._nonce_set:
            return True
        if len(self.nonces) == self.nonces.maxlen:
            self._nonce_set.discard(self.nonces[0])
        self.nonces.append(nonce)
        self._nonce_set.add(nonce)
        return False

    def handle(self, kind: str, body) -> List[dict]:
        if not isinstance(body, dict) or self._seen(body):
            return []
        if kind == "conn":
            return self.conn(body)
        if kind == "alarm":
            return self.alarm(body)
        if kind == "file":
            return self.file(body)
        return []

    def conn(self, body) -> List[dict]:
        key = str(body.get("conn_id"))
        now = self.clock()
        self.expire(now)
        action = body.get("action")
        if action == "new":
            ip = _clean(body.get("ip"))
            self.conns[key] = {"ip": ip, "t": now, "authed": False}
            if not is_allowed(ip, self.nets):
                return [_finding(ip, "rustdesk-outside-range", "high",
                                 f"A RustDesk connection came from {ip}, outside the allowed networks "
                                 f"(SSAI_RUSTDESK_ALLOWED). Check RustDesk's IP allow list and whether direct access "
                                 f"or the public relay should be reachable at all.")]
            return []
        if action == "close":
            rec = self.conns.pop(key, None)
            if rec is None or rec["authed"]:
                return []
            return self._failed(rec["ip"], now)
        if "peer" in body:                              # the sign-in record: no "action"
            rec = self.conns.setdefault(key, {"ip": "", "t": now, "authed": False})
            rec["authed"] = True
            ip = rec["ip"]
            peer = body.get("peer")
            pid, pname = (peer + [None, None])[:2] if isinstance(peer, list) else (None, None)
            kind = SESSION_TYPES.get(body.get("type"), "session")
            how = PRIMARY_AUTH.get(body.get("primary_auth"), "")
            tfa = TWO_FACTOR.get(body.get("two_factor"), "")
            via = ", ".join(x for x in (how, tfa) if x)
            who = f"RustDesk ID {_text(pid, 20)}" + (f" ({_text(pname)})" if pname else "")
            where = f" from {ip}" if ip else ""
            return [_finding(ip, "rustdesk-sign-in", "info",
                             f"RustDesk {kind} signed in{where}: {who}" + (f", {via}" if via else "") + ".")]
        return []

    def _failed(self, ip, now) -> List[dict]:
        q = self.failures.setdefault(ip, deque())
        q.append(now)
        while q and now - q[0] > BURST_WINDOW:
            q.popleft()
        if len(q) >= BURST:
            return [_finding(ip, "rustdesk-failed-attempts", "medium",
                             f"{len(q)} RustDesk connections from {ip} ended without signing in within "
                             f"{BURST_WINDOW // 60} minutes: wrong passwords, or someone trying. RustDesk locks an "
                             f"address out only after 6 wrong passwords in a minute.")]
        return [_finding(ip, "rustdesk-failed-attempt", "low",
                         f"A RustDesk connection from {ip} ended without signing in (a wrong password, or cancelled).")]

    def alarm(self, body) -> List[dict]:
        typ = body.get("typ")
        threat_type, severity, text = ALARMS.get(typ, ("rustdesk-alarm", "medium", f"RustDesk raised alarm type {_text(typ, 8)}"))
        info = _info(body)
        ip = _clean(info.get("ip")) if info.get("ip") else ""
        bits = []
        if ip:
            bits.append(f"address {ip}")
        if info.get("id"):
            bits.append(f"RustDesk ID {_text(info.get('id'), 20)}")
        if info.get("name"):
            bits.append(f"name {_text(info.get('name'))}")
        if info.get("message"):
            bits.append(_text(info.get("message"), 120))
        return [_finding(ip, threat_type, severity, text + (": " + ", ".join(bits) if bits else "") + ".")]

    def file(self, body) -> List[dict]:
        info = _info(body)
        ip = _clean(info.get("ip")) if info.get("ip") else self.conns.get(str(body.get("conn_id")), {}).get("ip", "")
        n = info.get("num")
        direction = {0: "sent from this machine", 1: "received by this machine"}.get(body.get("type"), "transferred")
        who = _text(info.get("name")) or f"RustDesk ID {_text(body.get('peer_id'), 20)}"
        path = _text(body.get("path"), 120)
        count = f"{n} file(s)" if isinstance(n, int) else "Files"
        return [_finding(ip, "rustdesk-file-transfer", "info",
                         f"RustDesk: {count} {direction} ({path}), session of {who}" + (f" from {ip}" if ip else "") + ".")]

    def expire(self, now=None) -> None:
        now = self.clock() if now is None else now
        for key in [k for k, v in self.conns.items() if now - v["t"] > STALE]:
            del self.conns[key]
        for ip in [i for i, q in self.failures.items() if not q or now - q[-1] > BURST_WINDOW]:
            del self.failures[ip]


_OPENED = re.compile(r"Connection opened from \[?([0-9A-Fa-f:.]+?)\]?:(\d+)\.?\s*$")


def parse_log_line(line: str) -> Optional[str]:
    """The remote address in a RustDesk "Connection opened from <ip>:<port>." log line, else None."""
    m = _OPENED.search(line.rstrip())
    if not m:
        return None
    a = _addr(m.group(1))
    return str(a) if a is not None else None


def log_findings(lines, nets) -> List[dict]:
    """What RustDesk's own log can tell: a connection from outside the allowed networks."""
    out = []
    for line in lines:
        ip = parse_log_line(line)
        if ip and not is_allowed(ip, nets):
            out.append(_finding(ip, "rustdesk-outside-range", "high",
                                f"A RustDesk connection came from {ip}, outside the allowed networks "
                                f"(SSAI_RUSTDESK_ALLOWED; seen in RustDesk's log)."))
    return out


class _Handler(BaseHTTPRequestHandler):
    server_version = "ssai-rustdesk"
    sys_version = ""

    def log_message(self, fmt, *args):                 # quiet: RustDesk heartbeats every few seconds
        pass

    def _reply(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._reply(404)

    def do_POST(self):
        path = self.path.split("?", 1)[0].rstrip("/")
        try:
            size = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            size = -1
        if size < 0 or size > MAX_BODY:
            self._reply(413)
            return
        raw = self.rfile.read(size) if size else b""
        if path.startswith("/api/audit/"):
            try:
                body = json.loads(raw.decode("utf-8", "replace") or "{}")
            except ValueError:
                self._reply(400)
                return
            self.server.receiver.accept(path.rsplit("/", 1)[-1], body)
            self._reply(200)                           # empty body = stored, for RustDesk
        elif path == "/api/heartbeat":
            self.server.receiver.note_heartbeat()
            self._reply(200, b"{}")                    # never ask RustDesk to disconnect or change anything
        elif path in ("/api/sysinfo", "/api/sysinfo_ver"):
            self._reply(200)
        else:
            self._reply(404)


class Receiver:
    """The 127.0.0.1 HTTP listener RustDesk posts its audit reports to. Findings wait in a queue for the agent."""

    def __init__(self, tracker: Tracker, host: str = "127.0.0.1", port_: Optional[int] = None):
        self.tracker = tracker
        self.lock = threading.Lock()
        self.queue: deque = deque(maxlen=1000)
        self.last_report = None
        self.last_heartbeat = None
        self.httpd = ThreadingHTTPServer((host, port() if port_ is None else port_), _Handler)
        self.httpd.daemon_threads = True
        self.httpd.receiver = self
        self.thread = threading.Thread(target=self.httpd.serve_forever, name="rustdesk-receiver", daemon=True)

    @property
    def address(self):
        return self.httpd.server_address

    def start(self):
        self.thread.start()
        return self

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def accept(self, kind, body):
        with self.lock:
            self.last_report = time.time()
            self.queue.extend(self.tracker.handle(kind, body))

    def note_heartbeat(self):
        self.last_heartbeat = time.time()

    def drain(self) -> List[dict]:
        with self.lock:
            self.tracker.expire()
            out = list(self.queue)
            self.queue.clear()
        return out
