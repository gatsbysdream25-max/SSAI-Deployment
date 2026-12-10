#!/usr/bin/env python3
"""Find this node's own hub again when its address changes, and the `ssai-hub` command (2026-12-09).

Lab test, 2026-12-09: the lab's DHCP gave the hub VM a new address, and the node kept calling the old one with no way
to learn the new one. A node now knows WHICH hub it belongs to, not only where it was:

  SSAI_HUB_ID, SSAI_HUB_PUBKEY   the hub's id and public key (backend/hub_identity.py), saved when the node enrols, or
                                 the first time it reaches its hub after an update (trust on first use)
  SSAI_HUB_NAME                  the hub's computer name, for a lookup by name

When the hub stops answering for a while, the agent runner (HubWatch below) looks for it, in this order:
  1. by name: SSAI_HUB_NAME, then SSAI_HUB_NAME.local (mDNS; the installer sets up avahi on the hub)
  2. by beacon: the hub announces "I am hub <id>, port 5000" on the LAN every 10 s (UDP broadcast, port 5099)
  3. by scanning this machine's /24 for port 5000, ONLY if SSAI_HUB_SCAN=1 (a scan can set off a campus network's alarms)
Every address found is checked the same way before anything is sent to it: the candidate must sign a fresh random
challenge with the pinned key (POST /api/hub/prove). Only then does the node send its credential, and only an accepted
credential (HTTP 200 on /api/node/heartbeat) makes it switch. A machine that copies the hub id from a beacon gets nothing.
The switch is written to .env (SSAI_API), which the runner reloads within 30 s, recorded in ssai-status, and the hub's
audit log records the move.

Command line (deploy/hub.sh, installed as `ssai-hub`):
  ssai-hub                       where this machine reports, and which hub it trusts
  sudo ssai-hub set URL          report to the hub at URL (checked first; the credential is kept, no new code)
  sudo ssai-hub find [--scan]    look for this machine's hub now (name, beacon, and with --scan the local /24)
"""
from __future__ import annotations

import ipaddress
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
if os.path.dirname(HERE) not in sys.path:
    sys.path.insert(0, os.path.dirname(HERE))

BEACON_MAGIC = "ssai-hub-beacon/1"
DEFAULT_BEACON_PORT = 5099


def beacon_port() -> int:
    try:
        return int(os.environ.get("SSAI_BEACON_PORT") or DEFAULT_BEACON_PORT)
    except ValueError:
        return DEFAULT_BEACON_PORT


def base_of(api: str) -> str:
    """'http://10.0.0.5:5000/api' -> 'http://10.0.0.5:5000'."""
    api = (api or "").rstrip("/")
    return api[:-4] if api.endswith("/api") else api


def host_of(base: str) -> str:
    return urllib.parse.urlsplit(base).hostname or ""


def _url(scheme: str, host: str, port: int) -> str:
    h = f"[{host}]" if ":" in host else host
    return f"{scheme}://{h}:{port}"


def _my_addresses() -> set:
    out = {"127.0.0.1", "::1", "localhost"}
    try:
        out.update(subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=3).stdout.split())
    except (OSError, subprocess.SubprocessError):
        pass
    return out


def _session():
    import requests
    s = requests.Session()
    s.trust_env = False                    # a proxy setting must not route the hub check somewhere else
    return s


# ─── checking one address ────────────────────────────────────────────────────
def check_hub(base: str, pinned_key: str, timeout: float = 5.0, session=None):
    """Is `base` the hub that owns `pinned_key`? Returns (True, info) or (False, reason). Sends no credential."""
    import hub_identity
    session = session or _session()
    challenge = secrets.token_bytes(32)
    try:
        r = session.post(f"{base}/api/hub/prove", json={"challenge": challenge.hex()}, timeout=timeout,
                         allow_redirects=False)
    except Exception as e:                                         # noqa: BLE001
        return False, f"no answer ({type(e).__name__})"
    if r.status_code == 404:
        return False, "answers, but is an older SwarmSentinel (no /api/hub/prove) or not a hub"
    if r.status_code != 200:
        return False, f"HTTP {r.status_code}"
    try:
        d = r.json()
    except ValueError:
        return False, "not a SwarmSentinel hub"
    if not isinstance(d, dict) or not isinstance(d.get("public_key"), str) or not isinstance(d.get("signature"), str):
        return False, "not a SwarmSentinel hub"
    if pinned_key and d["public_key"] != pinned_key:
        return False, f"a DIFFERENT hub (id {str(d.get('hub_id'))[:12]}...), not the one this machine is enrolled with"
    if not hub_identity.verify(d["public_key"], challenge, d["signature"]):
        return False, "its identity proof is wrong (an impostor, or a broken hub)"
    return True, d


def confirm_credential(base: str, token: str, moved_from: str = "", how: str = "", timeout: float = 8.0, session=None):
    """POST /api/node/heartbeat with this machine's credential; returns the HTTP status (0 = no answer)."""
    session = session or _session()
    body = {"movedFrom": moved_from, "how": how} if moved_from else {}
    try:
        r = session.post(f"{base}/api/node/heartbeat", json=body, headers={"X-API-Key": token}, timeout=timeout,
                         allow_redirects=False)
        return r.status_code
    except Exception:                                             # noqa: BLE001
        return 0


# ─── where the hub might be ──────────────────────────────────────────────────
def by_name(name: str, scheme: str, port: int) -> list:
    """Addresses for the hub's computer name, then name.local (mDNS). Each becomes a candidate URL."""
    out = []
    if not name:
        return out
    for n in (name, name if name.endswith(".local") else name + ".local"):
        try:
            infos = socket.getaddrinfo(n, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            continue
        for fam, _t, _p, _c, sa in infos:
            ip = sa[0].split("%", 1)[0]
            if fam == socket.AF_INET6 and ipaddress.ip_address(ip).is_link_local:
                continue                                          # a link-local v6 address needs a zone id: skip
            out.append(_url(scheme, ip, port))
    return out


def parse_beacon(data: bytes):
    """A beacon packet -> {'hub_id', 'port', 'scheme'} or None."""
    try:
        d = json.loads(data[:1024].decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(d, dict) or d.get("ssai") != BEACON_MAGIC or not isinstance(d.get("hub_id"), str):
        return None
    port = d.get("port")
    if not isinstance(port, int) or not 1 <= port <= 65535:
        return None
    scheme = d.get("scheme") if d.get("scheme") in ("http", "https") else "http"
    return {"hub_id": d["hub_id"][:64], "port": port, "scheme": scheme}


def listen_for_beacons(hub_id: str, seconds: float, port: int = None) -> list:
    """Listen for the hub's beacon for up to `seconds`; returns candidate URLs whose beacon names `hub_id`."""
    port = beacon_port() if port is None else port
    found = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return found
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.bind(("", port))
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            s.settimeout(max(0.1, end - time.monotonic()))
            try:
                data, (ip, _p) = s.recvfrom(2048)
            except socket.timeout:
                break
            b = parse_beacon(data)
            if b and b["hub_id"] == hub_id:
                url = _url(b["scheme"], ip, b["port"])
                if url not in found:
                    found.append(url)
                    break                                         # one matching beacon is enough; it is checked next
    except OSError:
        pass
    finally:
        s.close()
    return found


def _local_v4_networks() -> list:
    """This machine's IPv4 networks, each capped to its /24 (a scan never goes wider)."""
    nets = []
    try:
        out = subprocess.run(["ip", "-o", "-4", "addr", "show", "scope", "global"], capture_output=True, text=True,
                             timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return nets
    for line in out.splitlines():
        parts = line.split()
        if "inet" not in parts:
            continue
        try:
            iface = ipaddress.ip_interface(parts[parts.index("inet") + 1])
        except (ValueError, IndexError):
            continue
        net = iface.network if iface.network.prefixlen >= 24 else ipaddress.ip_interface(f"{iface.ip}/24").network
        if net.is_private and net not in nets:
            nets.append(net)
    return nets


def scan_for_hub(hub_id: str, port: int, scheme: str = "http", timeout: float = 0.8) -> list:
    """Ask every address of this machine's private /24 networks for /health on `port`; return those naming `hub_id`."""
    session = _session()
    mine = _my_addresses()
    targets = [str(ip) for net in _local_v4_networks() for ip in net.hosts() if str(ip) not in mine]

    def probe(ip):
        url = _url(scheme, ip, port)
        try:
            r = session.get(f"{url}/health", timeout=timeout, allow_redirects=False)
            if r.status_code == 200 and r.json().get("hub_id") == hub_id:
                return url
        except Exception:                                         # noqa: BLE001
            return None
        return None

    with ThreadPoolExecutor(max_workers=32) as pool:
        return [u for u in pool.map(probe, targets) if u]


# ─── the whole search ────────────────────────────────────────────────────────
def settings(env=None) -> dict:
    env = os.environ if env is None else env
    return {"api": env.get("SSAI_API", ""), "token": env.get("SSAI_API_KEY", ""), "hub_id": env.get("SSAI_HUB_ID", ""),
            "pubkey": env.get("SSAI_HUB_PUBKEY", ""), "name": env.get("SSAI_HUB_NAME", ""),
            "scan": env.get("SSAI_HUB_SCAN", "").lower() in ("1", "true", "yes")}


def find_hub(cfg: dict, scan: bool = False, beacon_seconds: float = 25, log=print) -> str:
    """Look for the pinned hub; returns its verified base URL, or ''. Needs SSAI_HUB_PUBKEY (no pin, no search)."""
    if not cfg.get("pubkey") or not cfg.get("hub_id"):
        log("this machine has not saved which hub it belongs to yet (it does so the first time it reaches its hub on "
            "v0.1.13 or later), so it cannot look for it; point it there by hand: sudo ssai-hub set http://HUB:5000")
        return ""
    current = base_of(cfg["api"])
    parts = urllib.parse.urlsplit(current or "http://x:5000")
    scheme, port = parts.scheme or "http", parts.port or 5000
    mine = _my_addresses()
    tried = set()

    def first_good(urls, how):
        for u in urls:
            if u in tried or host_of(u) in mine:
                continue
            tried.add(u)
            ok, info = check_hub(u, cfg["pubkey"])
            log(f"   {how}: {u} -> {'this machine' + chr(39) + 's hub' if ok else info}")
            if ok:
                return u
        return ""

    found = first_good([current], "the saved address") if current else ""
    if not found and cfg.get("name"):
        found = first_good(by_name(cfg["name"], scheme, port), f"by name ({cfg['name']})")
    if not found and beacon_seconds > 0:
        log(f"   listening for the hub's beacon (UDP {beacon_port()}) for up to {int(beacon_seconds)} s")
        found = first_good(listen_for_beacons(cfg["hub_id"], beacon_seconds), "beacon")
    if not found and (scan or cfg.get("scan")):
        log(f"   scanning this machine's local network for port {port}")
        found = first_good(scan_for_hub(cfg["hub_id"], port, scheme), "scan")
    return found


def env_path() -> str:
    import ssai_config
    return ssai_config.ENV_PATH


def save_address(base: str, path: str = None) -> None:
    import envfile
    envfile.set_values(path or env_path(), {"SSAI_API": base.rstrip("/") + "/api"})


def save_pin(info: dict, name: str = "", path: str = None) -> None:
    import envfile
    import hub_identity
    import base64
    raw = base64.b64decode(info["public_key"])
    values = {"SSAI_HUB_ID": hub_identity.hub_id_of(raw), "SSAI_HUB_PUBKEY": info["public_key"]}
    if name:
        values["SSAI_HUB_NAME"] = "".join(c for c in name if c.isalnum() or c in ".-_")[:253]
    envfile.set_values(path or env_path(), values)


def learn_pin(base: str, session=None):
    """Trust on first use, for a node enrolled before v0.1.13: ask the hub it already reports to for its key, and keep the
    key only if the hub proves it holds it. Returns the proof info (with 'name') or None."""
    session = session or _session()
    try:
        r = session.get(f"{base}/api/hub/identity", timeout=6, allow_redirects=False)
        d = r.json() if r.status_code == 200 else None
    except Exception:                                             # noqa: BLE001
        return None
    if not isinstance(d, dict) or not isinstance(d.get("public_key"), str):
        return None
    ok, info = check_hub(base, d["public_key"], session=session)
    if not ok:
        return None
    info = dict(info)
    info["name"] = d.get("name") if isinstance(d.get("name"), str) else ""
    return info


# ─── the agent runner's watch (node role) ────────────────────────────────────
class HubWatch:
    """Called every 30 s by the agent runner on a node. Learns the hub's key once (trust on first use) and, when the hub
    has not answered for GIVE_UP_AFTER seconds, searches for it in a background thread, backing off between searches."""
    GIVE_UP_AFTER = 90
    FIRST_BACKOFF, MAX_BACKOFF = 120, 900

    def __init__(self, contact, log, env=None, path=None, clock=time.monotonic):
        self.contact, self.log, self.env, self.path, self.clock = contact, log, env, path, clock
        self.down_since = None
        self.next_search = 0.0
        self.backoff = self.FIRST_BACKOFF
        self.next_pin_try = 0.0
        self.busy = threading.Lock()

    def _cfg(self):
        return settings(self.env)

    def tick(self):
        c = self.contact()
        ok_at, err_at = c.get("hub_ok_at"), c.get("hub_error_at")
        reachable = bool(ok_at) and (not err_at or ok_at >= err_at)
        now = self.clock()
        cfg = self._cfg()
        if reachable:
            self.down_since, self.backoff, self.next_search = None, self.FIRST_BACKOFF, 0.0
            if not cfg["pubkey"] and not c.get("credential_refused_at") and now >= self.next_pin_try:
                self.next_pin_try = now + 600
                self._spawn(self._learn_pin, cfg)
            return
        if not err_at:
            return                                                 # nothing tried yet
        if self.down_since is None:
            self.down_since = now
        if now - self.down_since < self.GIVE_UP_AFTER or now < self.next_search:
            return
        self.next_search = now + self.backoff
        self.backoff = min(self.backoff * 2, self.MAX_BACKOFF)
        self._spawn(self._search, cfg)

    def _spawn(self, fn, cfg):
        if not self.busy.acquire(blocking=False):
            return
        def run():
            try:
                fn(cfg)
            except Exception as e:                                # noqa: BLE001
                self.log.warning(f"hub finder: {type(e).__name__}: {e}")
            finally:
                self.busy.release()
        threading.Thread(target=run, name="hub-finder", daemon=True).start()

    def _learn_pin(self, cfg):
        base = base_of(cfg["api"])
        info = learn_pin(base)
        if info:
            save_pin(info, info.get("name", ""), self.path)
            self.log.info(f"saved which hub this machine belongs to (hub id {info['hub_id'][:12]}...), so it can find "
                          "it again if its address changes")

    def _search(self, cfg):
        old = base_of(cfg["api"])
        self.log.warning(f"the hub at {old} has not answered for a while; looking for it")
        lines = []
        new = find_hub(cfg, log=lines.append)
        for ln in lines:
            self.log.info("hub finder:" + ln)
        if not new or new == old:
            self.log.warning("hub finder: this machine's hub was not found; trying again later")
            return
        code = confirm_credential(new, cfg["token"], moved_from=old, how="auto")
        if code != 200:
            self.log.warning(f"hub finder: found the hub at {new}, but it answered HTTP {code} to this machine's "
                             "credential; not switching")
            return
        save_address(new, self.path)
        import node_status
        node_status.hub_moved(old, new)
        self.log.warning(f"the hub moved: {old} -> {new}; this machine now reports there")


# ─── command line: ssai-hub ──────────────────────────────────────────────────
def _load_env_file():
    vals = {}
    try:
        with open(env_path(), encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    vals[k.strip()] = v.strip()
    except PermissionError:
        sys.exit(f"cannot read {env_path()}: run with sudo")
    except FileNotFoundError:
        sys.exit(f"no settings file at {env_path()}: is SwarmSentinel installed here?")
    return vals


def _restart_agents():
    if os.path.isdir("/run/systemd/system"):
        subprocess.run(["systemctl", "restart", "ssai-agents"], check=False)


def cmd_show(env):
    cfg = settings(env)
    if env.get("SSAI_ROLE") != "node":
        # Asked of the running dashboard, not read from the key file: run as root, reading could CREATE the key owned by
        # root, which the dashboard (another user) then could not open.
        hub_id = ""
        try:
            r = _session().get(f"http://127.0.0.1:{env.get('SSAI_PORT') or 5000}/health", timeout=4)
            hub_id = r.json().get("hub_id", "")
        except Exception:                                         # noqa: BLE001
            pass
        print(f"This machine is a hub. Hub id: {hub_id or 'unknown (is the dashboard running?)'}")
        return 0
    print(f"Reports to:   {base_of(cfg['api']) or '(not set)'}")
    print(f"Its hub:      {cfg['hub_id'] or '(not saved yet: saved automatically the next time it reaches the hub)'}"
          + (f"  ({cfg['name']})" if cfg["name"] else ""))
    print(f"Search by scan: {'on' if cfg['scan'] else 'off (sudo ssai-hub find --scan, or SSAI_HUB_SCAN=1 in .env)'}")
    if cfg["api"] and cfg["pubkey"]:
        ok, info = check_hub(base_of(cfg["api"]), cfg["pubkey"])
        print(f"Right now:    {'the hub answers and proves who it is' if ok else info}")
    return 0


def cmd_set(env, url, force_new=False):
    url = url.rstrip("/")
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parts = urllib.parse.urlsplit(url)
    if not parts.hostname:
        print("give the hub's address, for example: sudo ssai-hub set http://192.168.1.10:5000")
        return 2
    if not parts.port and parts.scheme == "http":
        url = _url("http", parts.hostname, 5000)
    url = base_of(url)
    if parts.hostname in _my_addresses():
        print(f"{parts.hostname} is THIS machine; use the hub's address (on the hub: hostname -I)")
        return 1
    cfg = settings(env)
    if not cfg["token"]:
        print("this machine has no credential: enrol it first (deploy/install.sh --role node --enroll-code CODE)")
        return 1
    print(f"checking {url}")
    if cfg["pubkey"]:
        ok, info = check_hub(url, cfg["pubkey"])
        if not ok:
            print(f"   not switching: {info}")
            if "DIFFERENT hub" in str(info):
                print("   This machine's credential belongs to another hub. To move it to this one, get a code there and run:")
                print(f"   sudo deploy/install.sh --role node --hub-url {url} --re-enroll --enroll-code CODE")
            return 1
        print("   the hub proved who it is")
    code = confirm_credential(url, cfg["token"], moved_from=base_of(cfg["api"]), how="hand")
    if code != 200:
        print(f"   not switching: the hub answered HTTP {code or 'nothing'} to this machine's credential"
              + (" (revoked, or enrolled on another hub)" if code in (401, 403) else ""))
        return 1
    save_address(url)
    if not cfg["pubkey"]:
        info = learn_pin(url)
        if info:
            save_pin(info, info.get("name", ""))
            print(f"   saved this hub's identity ({info['hub_id'][:12]}...), so this machine can find it by itself next time")
    _restart_agents()
    print(f"done: this machine now reports to {url}")
    return 0


def cmd_find(env, scan):
    cfg = settings(env)
    print("looking for this machine's hub")
    new = find_hub(cfg, scan=scan, beacon_seconds=25)
    if not new:
        print("not found. Is the hub on? On the hub run: hostname -I, then here: sudo ssai-hub set http://THAT-ADDRESS:5000"
              + ("" if scan else "\n(or try once more with --scan, to check every address on this network)"))
        return 1
    old = base_of(cfg["api"])
    if new == old:
        print(f"the hub is still at {new}")
        return 0
    return cmd_set(env, new)


def main(argv):
    args = argv[1:]
    env = _load_env_file()
    if not args or args[0] in ("show", "status"):
        return cmd_show(env)
    if args[0] in ("-h", "--help", "help"):
        print(__doc__.split("Command line", 1)[1].split("\n", 1)[1])
        return 0
    if os.geteuid() != 0:
        print("this changes the machine's settings: run it with sudo (sudo ssai-hub ...)")
        return 1
    if env.get("SSAI_ROLE") != "node":
        print("this machine is a hub; ssai-hub set/find are for the machines that report to it")
        return 1
    if args[0] == "set" and len(args) >= 2:
        return cmd_set(env, args[1])
    if args[0] == "find":
        return cmd_find(env, scan="--scan" in args)
    print("usage: ssai-hub [show] | sudo ssai-hub set URL | sudo ssai-hub find [--scan]")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
