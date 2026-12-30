# Defence coverage: what SwarmSentinel does, next to Kali Purple

Kali Purple sorts its defensive tools by the five functions of the NIST Cybersecurity Framework. This page uses the same
five to say what SwarmSentinel does, what it leaves to a specialist tool, and what is still yours to do. The **Defence
coverage** card in Settings shows the same list for your own installation, live: a job counts only while an agent doing it
is working, not because it is installed.

What the card's marks mean:

- **✅ working:** done now, on every machine that needs it. Each machine's sensors watch only that machine, so a login watcher on one
  does not cover another.
- **🟡 partly:** done on some machines (the card names the others), or, for the AI panel and the independent check, done for fewer
  than 80% of the medium, high and critical findings of the last 30 days. A running panel that keeps lacking models is not a consensus.
- **❌ problem:** switched on, but it cannot do its job; the reason is shown.
- **⚪ off** and **✋ yours to do.**

"AI Panel Judged" on the dashboard counts findings the panel voted on. A finding that only one local model looked at is not in it.

| Function | SwarmSentinel does | Leaves to a specialist tool |
|---|---|---|
| Identify | Risky open ports on the network (`NetworkScanAgent`); weak settings and missing security updates on each Linux machine (`HostPostureAgent`) | Scanning devices for known vulnerabilities (CVEs): GVM/OpenVAS |
| Protect | Tests its own defences every 6 hours (`RedTeamAgent`); `deploy/harden.sh` locks down its services | Changing your settings: it tells you the command, you run it |
| Detect | Logins, RustDesk sign-ins ([setup](rustdesk.md)), programs, connections, system files, threat lists, name lookups, silent machines; decoy ports (`DecoyAgent`); Suricata's alerts (`SuricataAgent`) | Inspecting traffic: Suricata does it, SwarmSentinel reads its alerts. Full packet capture: Arkime, Zeek, Malcolm. Scanning files for malware: Defender on Windows, ClamAV on Linux |
| Respond | Several AI models vote on each serious finding, a person approves, a block ends by itself; incident reports; SIEM, STIX and TAXII export | Case management for a team: TheHive |
| Recover | `deploy/backup_full.sh`, `deploy/test-restore.sh` (you run them) | Backing up everything else you own |

## The hardening audit

`HostPostureAgent` runs on every Linux machine, every 6 hours, and changes nothing. It reports:

| Finding | Severity |
|---|---|
| An account with no password; a second administrator account (user id 0); password hashes or SwarmSentinel's keys readable by everyone; SSH accepting empty passwords | high |
| SSH accepting guesses at the root password; security updates waiting 14 days or more | medium |
| SSH accepting passwords; no firewall; security updates waiting; no update check for 14 days; a restart needed for 7 days | low |

Each finding contains the command that fixes it. These are facts, not suspicions, so they are not sent to the AI panel and
cost nothing, and they are never written to the public threat ledger. Updates are checked on Debian, Ubuntu and Mint only.
If a check cannot look (it needs root), the agent's card says which one.

## Decoy ports

Off until you switch `DecoyAgent` on in Settings. It opens four ports (1433, 2323, 5901, 6379; change them with
`SSAI_DECOY_PORTS=2323,8023` in `.env`) that accept a connection, note who it was, and hang up. Nothing has a reason to
connect to them, so:

- a machine **on your network** that does is a **high** finding: it may be looking for a way into other machines;
- an address **on the internet** is a **low** one (the internet scans everything), and tells you the port is reachable.

If the machine's firewall is on, let the decoys in, or nobody can touch them: `sudo ufw allow 2323/tcp`. Your own scans (nmap,
OpenVAS) will set it off.

## Suricata

Where Suricata runs on the same machine, `SuricataAgent` starts by itself within 30 seconds and turns its alerts into
findings. To add it on Debian/Ubuntu: `sudo apt install suricata && sudo suricata-update && sudo systemctl enable --now suricata`.
Another location for the alert file: `SSAI_SURICATA_EVE=/path/eve.json`. Only the signature's own words are used; nothing
captured from the traffic reaches a finding or an AI model. Suricata sees the machine's own traffic, unless the machine is
connected to a mirror port of your switch.

## MITRE ATT&CK

Every finding that fits one carries its ATT&CK technique ("T1110 Brute Force"), in the "What this could be?" window, the API
(`attack`) and the SIEM/STIX export. It means "what this would be if it is an attack", not proof of one. The table is
`backend/attack_map.py`.

## When an agent cannot do its job

An agent whose scans fail three times in a row shows **failing** with the reason, on its card and in `ssai-status`. One that has
nothing to look at (no log file and no readable journal, for example) stays active but says so in the same places.
