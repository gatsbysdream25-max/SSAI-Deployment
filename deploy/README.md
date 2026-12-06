# Deploying SwarmSentinel

Everything needed to install, update and remove SwarmSentinel on a Linux machine is in this repository. No
hand-editing of unit files, no copying files over SSH.

## Requirements

- Linux with systemd (Debian, Ubuntu, Raspberry Pi OS, Fedora, ...), Python 3.10+, `python3-venv`, `git`, `curl`
- **`curl` first.** The one-line install downloads itself with curl, so a fresh machine without it cannot start. Install
  it before anything else: `sudo apt install -y curl`. (The installer adds the other missing packages by itself.)
- Root (`sudo`) to install services. The dashboard runs as your normal user; the agents run as root so they can read
  system logs and inspect connections. On a fresh **Debian** the first user is often not allowed to use sudo
  ("user is not in the sudoers file"). Fix it once: `su -`, then `usermod -aG sudo YOUR-USER`, then log out and back in.
- **Install the operating system onto the disk first.** A machine (or VM) still running from the install ISO's "live"
  session keeps nothing: SwarmSentinel installs, then everything is gone after a restart.
- Optional but recommended: `ufw` (firewall blocking), `iproute2` and `ping` (device identification)

No Docker needed. A Docker image is also provided (see below).

## Install a hub (the machine that hosts the dashboard)

Quickest, one line (downloads the newest release, checks its checksum, and runs the installer below):

```bash
sudo apt install -y curl
curl -fsSL https://github.com/gatsbysdream25-max/SSAI-Deployment/releases/latest/download/get-ssai.sh | sudo bash
```

It installs into `~/SwarmSentinel`. Or from a clone:

```bash
git clone https://github.com/gatsbysdream25-max/SSAI-Deployment.git
cd SSAI-Deployment
sudo deploy/install.sh
```

The installer creates a virtualenv, installs the dependencies, writes `.env` with freshly generated secrets (an
existing `.env` is never overwritten), installs and starts the services, and waits for the dashboard to answer.
Run it again at any time to repair or upgrade: it is idempotent. Add `--dry-run` to see what it would do.

At the end the installer prints the dashboard address, a sign-in page and a **one-time admin password, shown once and not
stored anywhere**: copy it now (change it later under Settings, or reset it with `deploy/set-password.sh`). If the machine
has a firewall (`ufw`), allow your network to reach the dashboard, for example `sudo ufw allow from 192.168.1.0/24 to any port 5000`
(use your own network). If it stops with "python3-venv is missing", run `sudo apt install python3-venv` and run it again.

Then open the URL it prints and add an AI provider key on the **/setup** page.

## Add another machine (a node)

A node runs the host-level sensors (logs, ports, processes, connections, file integrity, disk, services) and reports
to the hub. It runs no dashboard, no LAN scanner and no AI panel.

Each node gets **its own credential**. The hub's admin key never leaves the hub.

1. On the hub, create a single-use enrollment code (valid for an hour): run `deploy/new-node.sh` (add `--node-id NAME`
   to name the machine), or open **Settings -> Machines -> Create enrollment code**. Either prints the exact command.
2. On the new machine:

```bash
git clone https://github.com/gatsbysdream25-max/SSAI-Deployment.git
cd SSAI-Deployment
sudo deploy/install.sh --role node --hub-url http://HUB-ADDRESS:5000 --enroll-code XXXX-XXXX-XXXX-XXXX
```

Or in one line, without cloning: `curl -fsSL https://github.com/gatsbysdream25-max/SSAI-Deployment/releases/latest/download/get-ssai.sh | sudo bash -s -- --role node --hub-url http://HUB-ADDRESS:5000 --enroll-code XXXX-XXXX-XXXX-XXXX`

Before it uses the code, the installer checks that this machine can actually reach the hub. If it cannot, it stops,
says why (the hub address is this machine's own, nothing answers there, or something that is not a hub answers), lists
what to check, and **the code is not used**: fix the problem and run the same command again. The installer then trades
the code for the machine's token before it builds anything, so a wrong or expired code stops it right away. The token is
stored only as a hash on the hub and in `.env` (mode 600) on the machine. Re-running the installer keeps the existing
credential; `--re-enroll` with a new code replaces it. At the end it checks that the hub accepts the new credential, so
"done" means connected.

**Cloned VMs.** A cloned VM keeps its computer name, and the hub will not enroll a second machine with the same name. When
you did not pass `--node-id`, the installer then enrolls the clone as `<name>-<4 random characters>` and says so. Pass
`--node-id NAME` to choose the name yourself.

**The hub's address changed** (DHCP, or the VM moved to a bridged network)? No new code is needed. On each node run
`sudo ~/SwarmSentinel/deploy/install.sh --role node --hub-url http://NEW-ADDRESS:5000` (or the path where you installed
it): it keeps the credential and only changes the address. Giving the hub a reserved address in your router (a DHCP
reservation) avoids this.

**Is it working?** Run `ssai-status` on any machine (no sudo needed). It says whether the services run, whether the hub
answers right now, when this machine last got through, and how many findings are waiting to be sent. The installer adds
the command; on a machine updated with `deploy/update.sh`, run `deploy/status.sh` instead (or run the installer once).

**When the hub is unreachable** (restarting, network down), a node keeps its findings in `backend/instance/outbox.db`
(owner-only), including across a reboot, and sends them every 30 seconds once the hub answers again, each marked with
when it was really seen. It keeps up to 5000 (`SSAI_OUTBOX_MAX` in `.env`); past that the oldest are dropped and
`ssai-status` counts them. On the hub, `FleetWatchAgent` raises a finding when an enrolled machine has not reported for
an hour (`SSAI_SILENT_NODE_MINUTES`). By default it watches Linux machines only, because PCs are switched off every day;
`SSAI_SILENT_NODE_PLATFORMS=linux,windows` adds Windows PCs.

What a node's credential can do: register its own agents (`<agent>@<machine>`) and report threats, which are always
stamped with that machine's name. It cannot dismiss, block, change settings, read keys or create credentials. A machine
is rate-limited on its own, and the same finding on two machines is two separate threats.

To cut a machine off, use **Settings -> Machines -> Revoke credential**: its token stops working immediately and its
history is kept. Enroll it again with a new code (bound to its name) to bring it back. Codes are single-use, and an
address that tries five wrong codes in five minutes is locked out for a while.

If the hub runs `ufw`, allow the nodes to reach it: `sudo ufw allow from <your-lan>/24 to any port 5000`.

### What was fixed: the Remediation tab

The dashboard's **Remediation** tab (Home view) lists what is waiting for your OK, threats being watched after a fix, what
the automatic response did, actions in progress on your machines, and the decisions people made. A threat marked fixed is
watched for 7 days (`SSAI_WATCH_DAYS`); if it comes back 3 times (`SSAI_WATCH_RETURNS`) it is reopened for you.

### Testing with VirtualBox

VirtualBox's default network for a VM is **"NAT"**: every VM gets the same address, `10.0.2.15`, and VMs cannot reach
each other. A node pointed at a hub on `10.0.2.15` is pointing at itself. For a hub and nodes in VMs, open
**File > Tools > Network Manager**, add a **NAT Network**, and set every VM's adapter to that NAT Network (VMs reach each
other and the internet), or set them to **Bridged Adapter** (VMs join your real network and get addresses from your router,
which can change: see "The hub's address changed" above). Restart the VMs, then use the hub's new address (`hostname -I`
on the hub). Clone VMs only after the operating system is installed onto their disk.

### Windows PCs

The usual Windows setup is **one hub, every PC a machine that reports to it**:

- **The hub** runs on one PC (or a Linux box). On Windows it runs inside WSL2: in an administrator PowerShell, run
  `deploy/install-windows.ps1 -CheckOnly` first, then `deploy/install-windows.ps1 -Package <swarmsentinel-*.tar.gz>`.
  It lets the other PCs on your network reach the hub ("mirrored" WSL networking on Windows 11 22H2 or newer, a port
  forward on older Windows, and firewall rules for port 5000 from the local network only) and prints the address they
  use. Give that PC a reserved address in your router. The hub starts when you sign in; `-StartBeforeSignIn` starts it at
  boot (Windows asks for your password once). `-LocalOnly` keeps it to that one PC. If your organization has turned WSL
  off by policy, the check says so: run the hub on a Linux machine or VM instead.
- **Every other PC** runs the native Windows agent: no WSL and no Python, one .exe. In an administrator PowerShell, run
  `deploy/install-windows-agent.ps1 -HubUrl http://HUB-ADDRESS:5000 -EnrollCode XXXX-XXXX-XXXX-XXXX` (the hub shows the
  exact command, with a fresh code, under **Settings -> Machines**). It starts at boot and adds a dashboard icon to the
  Desktop and Start menu. Install it on the hub's own PC too: the hub's sensors watch the Ubuntu inside WSL2, not Windows.

## Operations

| Task | Command |
|---|---|
| Change or reset the admin password | `deploy/set-password.sh` (or Settings once signed in) |
| Sandbox the services with systemd (undoes itself if anything breaks) | `sudo deploy/harden.sh apply` / `revert` / `status` |
| See what old data could be removed (changes nothing) | `swarmsentinel-env/bin/python3 backend/retention.py` |
| Remove it (writes a backup first) | `backend/retention.py --apply` |
| Names never to publish in the threat ledger | `SSAI_PRIVATE_NAMES=name1,name2` in `.env` (hostnames the hub has seen are added automatically) |
| Remove private data from an existing ledger | `swarmsentinel-env/bin/python3 backend/github_reporter.py --scrub` |
| Regenerate the third-party licence list | `swarmsentinel-env/bin/python3 deploy/gen_notices.py > THIRD-PARTY-NOTICES.md` |

## Update

```bash
deploy/update.sh            # or: deploy/update.sh --check
```

It fetches, refuses if you have local edits or your history has diverged, fast-forwards, runs the new code's test
suite, and only then restarts the services and checks they are healthy. If the tests or the health check fail, the
previous version is restored automatically. Database changes are applied by the app itself on start.

For unattended updates, install with `--auto-update` (a daily systemd timer runs `deploy/update.sh`).

A hub also gets a daily **retention** timer (03:30, `ssai-retention.timer`): `backend/retention.py --apply --vacuum
--keep-backups 7` removes low-severity rows older than 30 days, info rows older than 14 days, and resolved/dismissed
medium+ rows older than a year. Active medium, high and critical findings are never removed. It writes a backup next to
the database before deleting and keeps the 7 newest. Run `backend/retention.py` alone for a dry run; install with
`--no-retention` to opt out.

## Roles

| | hub | node |
|---|---|---|
| Dashboard, API, database | yes | no |
| Host sensors (auth log, syslog, ports, processes, connections, file integrity, disk, services) | yes | yes |
| Feed store for connection matching (abuse.ch) | yes | yes |
| LAN scan, Pi-hole, email, browser extension, reference feed, AI consensus | yes | no |

Which agents run can be changed per machine in **Settings** on a hub, or in `backend/instance/agents.json`. Setting
`SSAI_ROLE=node` in `.env` is what makes a machine a node.

## Docker

```bash
docker compose up -d
```

State lives in the `ssai_data` volume (`/data`), including operator settings, so upgrading the image keeps them.
Inside a container the LAN scan and the firewall action cannot see the host network; every other agent works. For the
full feature set on a Linux host use `docker compose -f docker-compose.yml -f docker-compose.linux-host.yml up -d`.

## Uninstall

```bash
sudo deploy/uninstall.sh          # removes services and sudo rules, keeps your data
sudo deploy/uninstall.sh --purge  # also deletes the database, settings and logs (asks first)
```

## Known limits

- People sign in to the dashboard (a password, or single sign-on); its pages never contain the admin API key, which
  stays in the hub's `.env` for machines only. Someone who opens the dashboard without signing in sees counts, not findings.
- The dashboard, the sign-in password and the node credentials travel over **plain HTTP**: from another machine, your
  password crosses the network unencrypted. Put the hub behind a TLS reverse proxy (`deploy/tls/`) before using it beyond
  a trusted network (`--hub-url https://...` is supported), or sign in on the hub itself. Set `SSAI_TRUSTED_PROXIES` to
  the proxy's address so rate limits see the real client.
- Nodes are Linux machines or Windows PCs (the Windows agent, above). macOS is not supported yet. A Windows hub runs
  inside WSL2, so its own host sensors watch that Linux, not Windows (add the Windows agent for that).
- The public threat ledger auto-push (`ssai-github`) is not installed by this script; it needs repository credentials
  and is opt-in.
