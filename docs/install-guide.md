# Installing SwarmSentinel: which way, and what you get

SwarmSentinel runs on almost any machine. **How much it can protect depends on the machine**, and it tells you plainly (Settings, "Protection level", or `python3 backend/agents/capability.py`). This page helps you pick the install route first, then explains the four levels.

## The fastest way: one line

On Ubuntu or Debian, one command downloads the newest release, checks it, unpacks it and installs it. Nothing to clone or edit first:

```bash
curl -fsSL https://github.com/gatsbysdream25-max/SSAI-Deployment/releases/latest/download/get-ssai.sh | sudo bash
```

That makes a hub on this machine, and shows the new admin password once at the end. To make this machine report to a hub you already run, create a code on the hub (Settings, Machines) and add its options:

```bash
curl -fsSL https://github.com/gatsbysdream25-max/SSAI-Deployment/releases/latest/download/get-ssai.sh | sudo bash -s -- --role node --hub-url http://HUB:5000 --enroll-code CODE
```

Options after `--` go to the installer (`--standalone`, `--port`, `--bind` and the rest of `deploy/install.sh --help`). Two more belong to the one-liner: `--dir FOLDER` (where to unpack; default is `SwarmSentinel` in your home folder) and `--version TAG` (an older release). The download must match the checksum published beside it, but the checksum does not prove who published it; signed releases are a later step. On a Windows PC, use the native agent's one-liner in [windows-agent.md](windows-agent.md). Later, update with `bash ~/SwarmSentinel/deploy/update.sh`.

## 1. Pick a route

| Your machine | Use | Command |
|---|---|---|
| Ubuntu or Debian, with systemd (a PC, a server, a mini-PC, a VM) | **Native install**. Every check SwarmSentinel has. | `sudo deploy/install.sh` |
| Anything that runs Docker (Windows, Mac, any Linux) | **Docker**. Dashboard and AI panel work everywhere; watching the host itself is limited, see below. | `docker compose up -d` |
| Windows or Mac | **Docker Desktop** (above). On Windows you can also use WSL2 with Ubuntu and the native route inside it. To watch a Windows PC itself, install the **native Windows agent** (`docs/windows-agent.md`): one small program, no WSL or Python needed, reporting to a hub. There is no Mac agent yet, so on a Mac only the dashboard, the AI panel and the feeds run, not the host sensors. `deploy\install-windows.ps1 -CheckOnly` checks the PC; without `-CheckOnly` and with `-Package` it sets up WSL2, Ubuntu and the installer in one go. *(WSL2 has not been tested on a real PC yet.)* | `docker compose up -d` |
| Windows, wanting the hub and Windows itself watched, in one go | **WSL2 + Docker + native agent**. `deploy\install-windows-docker.ps1` sets up WSL2, Docker Engine inside Ubuntu, the hub, and the Windows agent. Run it with `-CheckOnly` first. *(Not yet run end to end on a real PC.)* | `powershell -ExecutionPolicy Bypass -File deploy\install-windows-docker.ps1` |
| A Linux machine with Docker where you want the host watched too | **Docker, host mode** | `docker compose -f docker-compose.yml -f docker-compose.linux-host.yml up -d` |
| A small or extra machine that should report to one you already run | **Node** | `sudo deploy/install.sh --role node --hub-url http://HUB:5000 --enroll-code CODE` |
| No internet, or showing it somewhere else | **USB kit** | see [portable-and-relocation.md](portable-and-relocation.md) |

Not sure? Native on Ubuntu or Debian is the most complete; Docker is the quickest way to look at it.

**Tested.** On 2026-10-22 the installer and the whole test suite were run in clean containers of Ubuntu 22.04 (Python 3.10), Ubuntu 24.04 (3.12), Debian 12 (3.11) and Debian 13 (3.13): the install succeeded and every test passed on each. A container has no systemd, so those runs used `--no-systemd`: the step that installs and starts the services was not repeated there. It runs every day on the Ubuntu 24.04 machine that hosts this project. Other distributions are untested; the installer needs Python 3.10 or newer, `python3-venv` and (for the services) systemd.

## 2. The four levels

Levels 1 to 3 add protection. Level 4 adds independence from the internet, not more detection. Each level includes the one before. The installer prints yours when it finishes, and Settings shows it any time (with what to do to reach the next one).

| Level | Name | What it does | What the machine needs |
|---|---|---|---|
| 1 | **Watch** | Watches this machine: failed logins, odd processes, open ports, file changes, disk and service health | Linux with systemd, about 1 GB of memory |
| 2 | **Guard** | Adds the dashboard, public threat lists matched against this network's traffic, local proof checks, a scan of the local network | 2 GB of memory, 2 GB free disk, `nmap` for the network scan |
| 3 | **Panel** | Adds the AI panel: several AI models judge each serious finding, and a person approves any action | Enough models to reach the minimum number of voters (3): free cloud keys on the `/setup` page, or local models |
| 4 | **Sovereign** (offline-capable) | The same panel as Level 3, run on this machine's own models, so it works with no internet and no data leaves the building. This is independence, not extra detection strength: a Level 3 panel with strong cloud models can judge as well or better | Two local models on this machine: at least about 8 GB of memory. The suggested models (below) needs about 15 GB of memory and 12 GB of disk |

### Why a machine may sit lower than you hoped

- **Too little memory for the dashboard.** Install it as a *node* reporting to a bigger machine. It still watches itself.
- **Inside Docker.** A container cannot see the host's logs or services. The host-mode override (Linux only) mounts them; otherwise install natively. Docker's memory limit is respected: a container limited to 1 GB reports Level 1.
- **Models on another machine.** They vote, so you can reach Level 3, but the machine is not independent of the network, so it is not Sovereign. Install models here with `deploy/local-ai.sh` to get Level 4.
- **Fewer than 3 voters.** The panel refuses to call a serious verdict on less. A machine that is on its own can use `--standalone`, which accepts 2 local voters.

### Which local models fit

| Memory | Suggestion |
|---|---|
| under 4 GB | No local models. Use free cloud keys, or let a bigger hub run the panel |
| 4 to 6 GB | `granite4.1:3b`. Use free cloud keys for the other voices |
| 7 GB and more | `gemma4:e2b`, `granite4.1:3b` and `qwen3.5:4b` (about 10 GB of disk) |
| 15 GB and more, with an 8 GB NVIDIA card | `gemma4:12b`, `olmo-3:7b-instruct` and `qwen3.5:4b` (about 15 GB) |

Three models from three makers reach a full verdict with no cloud key. All of them passed the voter exam
([how voting works](consensus-operating-guide.md)). `deploy/get-models.sh` picks these by itself, and a Linux hub install runs it unless
you add `--no-models`. Other models can be added at any time in Settings, Voting models. On a slow processor, examine each voter once
there: if one is too slow for the panel, the exam says so.

## 3. After installing

1. Copy the one-time admin password the installer prints, then sign in.
2. Open **Settings**. The top card says what level you reached and what would raise it.
3. Add AI keys in **Settings, AI models and API keys** (free tiers are fine), or install local models with `sudo deploy/get-models.sh`. It picks models by this machine's memory, installs Ollama if needed, downloads them and puts them on the panel. (Offline machine: `deploy/local-ai.sh` copies them from a USB kit instead.)
4. If the machine has a firewall (`ufw`), allow your network to reach the dashboard port.
5. To add another machine, use Settings, "Machines", or `deploy/new-node.sh`.

Nothing is sent to an AI provider until you add a key for it, and nothing sensitive is ever sent: every cloud call goes through the sanitizer first and fails closed. Details in [consensus-operating-guide.md](consensus-operating-guide.md); how the code is laid out in [code-map.md](code-map.md).

## Who can open the dashboard

A hub installed with `--standalone`, or inside WSL on Windows, listens on `127.0.0.1` only: just that machine can open it.
A hub that serves other machines listens on all interfaces. Override either way with `--bind ADDR`.

## A machine at another location

A node on a different network (another house, an office) reaches the hub over [Tailscale](https://tailscale.com), a private
network between your own machines. **Never forward port 5000 on your router instead:** the hub speaks plain HTTP, so the
node's credential and every finding would cross the internet unencrypted (see [deploy/tls/README.md](../deploy/tls/README.md)).

1. Install Tailscale on the hub and on the new machine, and sign both in to the same Tailscale account. On a Windows hub
   that runs SwarmSentinel in WSL, install Tailscale on Windows only, not inside WSL as well.
2. Let Tailscale reach the hub's port 5000:
   - Windows hub: run `deploy\install-windows.ps1` again. When Tailscale is installed it adds a firewall rule that lets
     in Tailscale addresses only (or add `-AllowTailscale`). The summary at the end prints the hub's Tailscale address.
   - Linux hub with ufw: `sudo ufw allow in on tailscale0 to any port 5000 proto tcp`
   - The hub must listen beyond `127.0.0.1` (see "Who can open the dashboard" above).
3. From the new machine, check the hub answers: `curl http://100.x.y.z:5000/health` (the hub's Tailscale address) should
   print `healthy`.
4. Enroll with that address. Settings, "Machines" lists the hub's Tailscale address next to its LAN address, and on a
   Linux hub `deploy/new-node.sh` prints a command for each (`--tailscale` prints only the Tailscale one):

   ```bash
   sudo deploy/install.sh --role node --hub-url http://100.x.y.z:5000 --enroll-code CODE
   ```

The Tailscale address stays the same when either machine changes networks, so the node keeps reaching its hub. A node
already enrolled with a LAN address can move to the Tailscale one without a new code: `sudo ssai-hub set http://100.x.y.z:5000`.
The automatic hub search (by name, `.local`, and the hub's beacon) only works on the same LAN, so it will not find the hub
from another location; the fixed Tailscale address is what makes that unnecessary.

If you reach the machine with RustDesk, see [rustdesk.md](rustdesk.md): one command makes its sign-ins, failed
attempts and lockouts show up on the hub.

If the node install says it cannot reach the hub, its "Why:" line tells a dropped connection (a firewall, usually the
hub's) from a refused one (the hub is not running, or listens only on itself). If `tailscale ping` answers but the check
does not, it is the hub's firewall.

## Blocking bad addresses (ufw) and threat feeds

- The dashboard's "block this address" uses the Ubuntu firewall, `ufw`. The installer installs it on a hub but does **not**
  switch it on (switching it on can cut off an SSH session). Turn it on yourself with `sudo ufw enable` after allowing SSH.
  The installer pre-allows the machine's own loopback traffic (`lo`, and `loopback0` under WSL mirrored networking), so
  turning ufw on does not cut the dashboard off from its agents.
- abuse.ch retired the keyless ThreatFox and URLhaus downloads. ThreatFox now needs a free key from https://auth.abuse.ch,
  set as `ABUSECH_AUTH_KEY` in `.env`; without it that one feed stays off. Feodo Tracker needs no key. The URLhaus feeds are
  retired and the agent that used them stays idle.
