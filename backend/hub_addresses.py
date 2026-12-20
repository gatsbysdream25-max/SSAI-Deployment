"""The addresses other machines can use to reach this hub (2026-12-20).

Settings > Machines builds the enrollment command from the address the page was opened at. Opened on the hub itself, that
is 127.0.0.1, which on any other machine means that machine: a node at another site was given
--hub-url http://127.0.0.1:5000 and only its installer caught it. So the hub says which of its own addresses others can
use, and the page offers those instead.

    reachable()  {"addresses": [{"address", "kind": "lan" | "tailscale", "interface", "url"}, ...],
                  "local_only": the hub listens on this machine only (SSAI_BIND=127.0.0.1), so no address helps,
                  "wsl_nat": the hub runs in WSL with its default NAT networking, which shows Ubuntu only its own
                             internal address; the Windows PC's address is the one to use, and the hub cannot see it}

Container bridges (Docker, libvirt, LXD, VirtualBox host-only...), loopback and link-local addresses are left out: no
machine elsewhere reaches the hub through them. Local-network addresses come first, then Tailscale (100.64.0.0/10).
Nothing here is sent anywhere; only a signed-in admin sees the list.
"""
import ipaddress
import os
import subprocess

TAILSCALE = ipaddress.ip_network("100.64.0.0/10")
_WSL_NAT_RANGE = ipaddress.ip_network("172.16.0.0/12")       # where WSL's default NAT networking puts Ubuntu
_BRIDGES = ("docker", "br-", "veth", "virbr", "cni", "flannel", "lxdbr", "lxcbr", "podman", "vmnet", "vboxnet")


def parse_ip_addr(text: str) -> list:
    """[(interface, address)] from `ip -o -4 addr show` output."""
    out = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[2] != "inet":
            continue
        out.append((parts[1].split("@")[0], parts[3].split("/")[0]))
    return out


def _ip_addr_text() -> str:
    try:
        return subprocess.run(["ip", "-o", "-4", "addr", "show", "scope", "global"], capture_output=True, text=True,
                              timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def in_wsl() -> bool:
    try:
        with open("/proc/sys/kernel/osrelease") as f:
            return "microsoft" in f.read().lower()
    except OSError:
        return False


def reachable(env=None, ip_text=None, wsl=None) -> dict:
    env = os.environ if env is None else env
    try:
        port = int(env.get("SSAI_PORT") or 5000)
    except ValueError:
        port = 5000
    local_only = (env.get("SSAI_BIND") or "0.0.0.0").strip() in ("127.0.0.1", "localhost", "::1")
    found = []
    for iface, text in parse_ip_addr(_ip_addr_text() if ip_text is None else ip_text):
        if iface == "lo" or iface.startswith(_BRIDGES):     # mirrored WSL puts an address on lo too (10.255.255.254)
            continue
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            continue
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
            continue
        kind = "tailscale" if ip in TAILSCALE or iface.startswith("tailscale") else "lan"
        if any(a["address"] == text for a in found):
            continue
        found.append({"address": text, "kind": kind, "interface": iface, "url": f"http://{text}:{port}"})
    found.sort(key=lambda a: a["kind"] == "tailscale")          # local network first (stable sort keeps the rest in order)
    wsl = in_wsl() if wsl is None else wsl
    # Mirrored WSL networking shows Ubuntu the PC's real addresses; the default NAT shows only one 172.16/12 address.
    wsl_nat = bool(wsl and found and all(a["kind"] == "lan" and ipaddress.ip_address(a["address"]) in _WSL_NAT_RANGE
                                         for a in found))
    if local_only or wsl_nat:
        found = []
    return {"addresses": found, "local_only": local_only, "wsl_nat": wsl_nat}
