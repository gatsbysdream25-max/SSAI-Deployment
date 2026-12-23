"""Decoy ports: doors nobody has a reason to open (2026-12-22). Off by default.

A few TCP ports that look like services attackers go for (telnet, a database, remote desktop) but lead nowhere. Nothing on
the network has a reason to connect to them, so a connection is a strong sign that someone inside is looking around: the step
after a first break-in, which log watchers miss because no password was tried and no real service was touched.

Safe by construction: a decoy accepts the connection, notes the address, and closes it. It reads nothing, sends nothing
and runs nothing, so there is no fake service to attack. Memory is bounded however hard it is hit.

A port already used by a real program is skipped. The machine's own firewall must let the ports in, or nobody can touch them.
"""
import selectors
import socket
import threading
import time
from collections import deque

# Look worth attacking, need no special rights, and are not on NetworkScanAgent's list (it would report our own decoys).
DEFAULT_PORTS = (1433, 2323, 5901, 6379)
MAX_PORTS = 16
MAX_WAITING = 2000             # touches remembered between two scans; past that the oldest go

ACTIVE_PORTS = set()           # open right now: SocketWatchAgent must not report them as unexpected listeners


def parse_ports(text):
    """'2323, 6379' -> (2323, 6379); empty or unusable text -> DEFAULT_PORTS."""
    ports = []
    for part in str(text or '').replace(',', ' ').split():
        if part.isdigit() and 0 < int(part) < 65536 and int(part) not in ports:
            ports.append(int(part))
    return tuple(ports[:MAX_PORTS]) or DEFAULT_PORTS


class Decoys:
    def __init__(self, ports, host='0.0.0.0'):
        self.wanted, self.host = tuple(ports), host
        self.open, self.skipped = [], []
        self._touches = deque(maxlen=MAX_WAITING)
        self._stop = threading.Event()
        self._sel = selectors.DefaultSelector()
        self._thread = None

    def start(self):
        for port in self.wanted:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind((self.host, port))
                s.listen(16)
                s.setblocking(False)
            except OSError as e:
                s.close()
                self.skipped.append((port, e.strerror or str(e)))
                continue
            real = s.getsockname()[1]
            self._sel.register(s, selectors.EVENT_READ, real)
            self.open.append(real)
            ACTIVE_PORTS.add(real)
        self._thread = threading.Thread(target=self._loop, name='decoys', daemon=True)
        self._thread.start()

    def _loop(self):
        while not self._stop.is_set():
            for key, _ in self._sel.select(timeout=0.5):
                try:
                    conn, peer = key.fileobj.accept()
                except OSError:                                  # gone again before we looked, or out of file handles
                    self._stop.wait(0.05)
                    continue
                conn.close()
                self._touches.append((time.time(), peer[0], key.data))

    def take(self):
        """{address: sorted ports it touched} since the last call."""
        found = {}
        while self._touches:
            _, ip, port = self._touches.popleft()
            found.setdefault(ip, set()).add(port)
        return {ip: sorted(ports) for ip, ports in found.items()}

    def close(self):
        if self._stop.is_set():                                  # already closed
            return
        self._stop.set()
        if self._thread is not None:
            self._thread.join(3)
        for key in list(self._sel.get_map().values()):
            self._sel.unregister(key.fileobj)
            key.fileobj.close()
            ACTIVE_PORTS.discard(key.data)
        self._sel.close()
