"""The hub's beacon: "I am hub <id>, port 5000", broadcast on the LAN every 10 s, so its nodes find it after its address
changes (2026-12-09; the node side is hub_finder.py).

The beacon is only a hint. It holds nothing secret (the hub id is public, /health shows it), and a node never trusts it:
it checks the sender by asking it to sign a fresh challenge with the key the node pinned at enrolment.

Sent to 255.255.255.255 and to every interface's own broadcast address (UDP, SSAI_BEACON_PORT, default 5099). Not sent
when the dashboard listens on this machine only (SSAI_BIND=127.0.0.1, a standalone or WSL hub: no node could reach it
anyway), or when SSAI_BEACON=0. The hub id comes from the running dashboard's /health, so this process (root) never
touches the key file the dashboard owns.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import threading

import hub_finder

INTERVAL = 10


def enabled(env=None) -> bool:
    env = os.environ if env is None else env
    if env.get("SSAI_BEACON", "1").lower() in ("0", "false", "no", "off"):
        return False
    return env.get("SSAI_BIND", "0.0.0.0") not in ("127.0.0.1", "localhost", "::1")


def packet(hub_id: str, port: int, scheme: str = "http") -> bytes:
    return json.dumps({"ssai": hub_finder.BEACON_MAGIC, "hub_id": hub_id, "port": port, "scheme": scheme},
                      separators=(",", ":")).encode()


def broadcast_addresses() -> list:
    out = ["255.255.255.255"]
    try:
        text = subprocess.run(["ip", "-o", "-4", "addr", "show", "scope", "global"], capture_output=True, text=True,
                              timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return out
    for line in text.splitlines():
        parts = line.split()
        if "brd" in parts:
            b = parts[parts.index("brd") + 1]
            if b not in out:
                out.append(b)
    return out


class Beacon(threading.Thread):
    def __init__(self, log, port=None, env=None):
        super().__init__(name="hub-beacon", daemon=True)
        env = os.environ if env is None else env
        self.log = log
        self.web_port = int(env.get("SSAI_PORT") or 5000)
        self.port = port or hub_finder.beacon_port()
        self.stop_event = threading.Event()
        self.hub_id = ""

    def _hub_id(self):
        if not self.hub_id:
            try:
                r = hub_finder._session().get(f"http://127.0.0.1:{self.web_port}/health", timeout=4)
                self.hub_id = r.json().get("hub_id", "") or ""
            except Exception:                                     # noqa: BLE001 -- the dashboard is still starting
                pass
        return self.hub_id

    def send_once(self, sock) -> int:
        hub_id = self._hub_id()
        if not hub_id:
            return 0
        data, sent = packet(hub_id, self.web_port), 0
        for addr in broadcast_addresses():
            try:
                sock.sendto(data, (addr, self.port))
                sent += 1
            except OSError:
                pass
        return sent

    def run(self):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        except OSError as e:
            self.log.warning(f"hub beacon not started: {e}")
            return
        self.log.info(f"hub beacon: announcing this hub on UDP {self.port} every {INTERVAL} s, so its machines find it "
                      "if its address changes (SSAI_BEACON=0 turns this off)")
        with sock:
            while not self.stop_event.is_set():
                self.send_once(sock)
                self.stop_event.wait(INTERVAL)
