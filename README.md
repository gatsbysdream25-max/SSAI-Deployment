# SwarmSentinel (SSAI): threat detection judged by an AI panel

> **Patent Pending** · Provisional filed 2026-02-22
> © 2026 SSAI-SwarmSentinel. All rights reserved. Current release and what changed: [CHANGELOG.md](CHANGELOG.md).

SwarmSentinel watches a network and the machines on it, and has **several AI models judge every serious finding before
anything is done about it**. Every verdict shows how many models stood behind it ("High confidence, 3 of 3 agreed"), so a
verdict from 2 models never looks like one from 6. A person approves any action on a serious finding.

It installs on one machine (the **hub**, with the dashboard) and grows by adding **nodes** that report to it. Everything runs
on your own network: findings are stored on the hub, local AI models see the real evidence, and cloud AI models only ever
see a copy with internal addresses, host names and user names replaced by tokens.

---

## Contents

- [The promise, exactly](#the-promise-exactly)
- [How one finding is judged](#how-one-finding-is-judged)
- [What runs where](#what-runs-where)
- [What it watches](#what-it-watches)
- [Install](#install)
- [AI models](#ai-models)
- [API](#api)
- [Settings](#settings)
- [Security](#security)
- [Roadmap](#roadmap)
- [License and patent](#license-and-patent)

---

## The promise, exactly

**AI consensus before any action, and every verdict says how many models agreed.**

- A finding appears on the dashboard as soon as it is found, marked *waiting for AI panel*. Nothing is done about a medium,
  high or critical finding until the panel has voted.
- Medium findings can be acted on automatically only with **full consensus** (at least 2 different model families agreeing
  it is malicious, with high confidence, not degraded, and confirmed by a direct check of the machine) and only if a person
  switched automatic response on. High and critical findings always go to a person; the one exception is pausing a miner or
  reverse shell, which is off by default and needs a tested alert channel.
- A verdict from fewer than 3 answering models (or fewer than 2 local ones, where the panel has two) is labelled
  **DEGRADED, needs a person** and is never acted on automatically.
- If no model can answer after 3 tries, the finding says **AI panel gave up**: nothing is done, and a person looks.
- Low and info findings are **not sent to the AI panel**. They are logged, or handled by fixed rules (a threat-feed match,
  20+ failed logins) if a person switched automatic response on. Automatic response is off by default and starts in dry run.

The full rules, in plain words, with every setting: [docs/consensus-operating-guide.md](docs/consensus-operating-guide.md).

## How one finding is judged

1. **Found.** A detector stores the finding once; repeats are counted, not judged again.
2. **Fingerprint check.** If the same indicator was judged recently, that verdict is reused.
3. **Screen.** Evidence that tries to give the AI instructions is spotted; that finding is judged by local models only.
4. **Review.** Every model on the panel judges it in parallel, with a time limit.
5. **Challenge** (high and critical). Each model sees the others' answers, unnamed, and may change its mind once.
6. **Verify.** The hub checks its own records (a threat-feed hit, a second detector). Models agreeing is not proof: a verdict
   is *unverified* until something on this network confirms it. A model from a different maker double-checks when one is
   available, and the verdict says when none was.
7. **Score.** The quorum ("3 of 4 agreed"), who disagreed, and any outlier are saved with the verdict.
8. **A person decides** on any proposed block, unless a person has granted a narrow, time-limited standing permission.

The panel is asked about at least 3 new findings every 5 minutes and keeps going while the cycle has time left (a fast panel
clears a busy queue; a CPU-only one stops at 3), up to 10. Reused verdicts do not count. See `SSAI_PANEL_BATCH` below.

Every finding has an incident report: `GET /api/threats/<id>/report` (`?format=md` for text).

## What runs where

| Part | What it is |
|---|---|
| **Hub** (`backend/`) | Flask app and SQLite database: the dashboard and API on port 5000, plus the agent runner (a separate service) with the detectors and the AI panel |
| **Node** | A machine enrolled with a single-use code. Runs host sensors only and reports to the hub with its own revocable token |
| **Windows agent** (`windows_agent/`) | One `.exe` that watches a Windows PC and reports to a hub. See [docs/windows-agent.md](docs/windows-agent.md) |
| **Browser extension** (`client/browser-extension/`) | Chrome, Brave, Edge and Firefox. Off by default; scores Gmail messages locally and reports only warning signs, never the text of an e-mail |
| **Copilot / Teams agent** (`copilot/`) | A small separate service. Microsoft Copilot sees only a sanitized brief |

No cloud service is needed. The hub can also export to a SIEM (`/api/export/findings`) and share indicators over
TAXII 2.1 (`/taxii2/`).

## What it watches

The agents are listed in `backend/agents/agent_catalog.py`; each can be switched on or off in Settings, and the **Defence
coverage** card there shows which jobs are covered right now, on which machines, and how many findings really got a full AI
verdict in the last 30 days ([docs/defence-coverage.md](docs/defence-coverage.md)).

- **Network:** nmap sweep of the LAN (new hosts, risky open ports), Pi-hole DNS, listening sockets
- **Host:** logins and system messages (`auth.log` and `syslog`, or the systemd journal), RustDesk sign-ins, suspicious processes (reverse shells, miners), disk and service health
- **Weak spots:** SSH settings, accounts without a password, no firewall, missing security updates, each with its fix
- **Intruders inside:** decoy ports nobody has a reason to touch (off by default), and Suricata's alerts where it is installed
- **E-mail:** quarantined phishing imported for review
- **Threat intelligence:** free feeds (abuse.ch ThreatFox and Feodo) matched against this network's traffic
- **The AI panel itself:** the consensus agent, an independent verifier, a sweep that expires unapproved block proposals
  and undoes approved blocks when their time limit ends, fleet health (machines that stop reporting), and a **red-team agent** that attacks SSAI's own pipeline every 6 hours (data leakage, a spoofed AI
  voice, prompt injection, AI-triggered actions) and raises a finding when a protection breaks

## Install

Which route fits your machine, and what protection level you get: **[docs/install-guide.md](docs/install-guide.md)**.

**Linux (Ubuntu or Debian), one line.** Downloads the newest release, checks its checksum and installs a hub. A fresh
machine needs curl first:

```bash
sudo apt install -y curl
curl -fsSL https://github.com/gatsbysdream25-max/SSAI-Deployment/releases/latest/download/get-ssai.sh | sudo bash
```

The new admin password is shown once at the end. A hub also downloads local AI models sized to its memory (several GB;
skip with `--no-models`). Add a machine: on the hub, Settings, Machines gives a one-time code; then on the machine:

```bash
curl -fsSL https://github.com/gatsbysdream25-max/SSAI-Deployment/releases/latest/download/get-ssai.sh | sudo bash -s -- --role node --hub-url http://HUB:5000 --enroll-code CODE
```

**From a clone:** `sudo deploy/install.sh` (hub) or `sudo deploy/install.sh --role node --hub-url ... --enroll-code ...`.
Safe to run again. Update with `deploy/update.sh` (tests the new code first, rolls back on failure).

**Windows:** the native agent ([docs/windows-agent.md](docs/windows-agent.md)) for watching a PC, or
`deploy\install-windows.ps1` for a hub inside WSL2 (run it with `-CheckOnly` first).

**Docker:** `docker compose up -d`, then open `http://localhost:5000/setup`. Bridge networking keeps the container from
seeing your LAN, so the network scan and firewall blocking need host networking on Linux:
`docker compose -f docker-compose.yml -f docker-compose.linux-host.yml up -d`.

More: [deploy/README.md](deploy/README.md) (nodes, updates, uninstall), [docs/portable-and-relocation.md](docs/portable-and-relocation.md)
(offline USB kit, moving a hub).

## AI models

Every model choice lives in `backend/config/ai_models.json`; a deployment's own changes go in `backend/instance/ai_models.json`
and survive updates.

- **Local models** (Ollama on your own network) see the real evidence and cost nothing per call. The installer adds three small ones
  from three makers, sized to the machine (such as Google Gemma, IBM Granite and Alibaba Qwen), so a full verdict needs no cloud key.
- **Cloud models** get only the sanitized copy. Groq (free tier) is on by default once its key is added on `/setup`.
  Gemini, OpenAI, Anthropic, Grok, Kimi and others are listed but off until a key is added and someone switches them on.
  The rule is to benchmark a model before it gets a vote (below).
- A full verdict needs **3 answering models from 3 different makers**. When one is silent, an installed stand-in that passed the exam
  is asked instead.
- **A vote is earned, not given.** Each model takes an exam of 54 labelled findings and votes only if it passes. Add a new model, examine
  it again or remove it in Settings, Voting models, or with `backend/tools/ai_voters.py`; no restart. Paid voices have daily request and
  monthly spend caps. How it works, and what the exam does not show: [docs/consensus-operating-guide.md](docs/consensus-operating-guide.md).

## API

Machines authenticate with `X-API-Key` (or `Authorization: Bearer`). People sign in to the dashboard. Threat data and
the panel's settings are readable only by a signed-in admin, the admin key, or a display's read-only viewer key.

### Enroll a node

An admin creates a single-use code (`deploy/new-node.sh`, or Settings, Machines). The machine trades it for its own token,
shown once and stored only as a hash on the hub.

```http
POST /api/node/register
Content-Type: application/json

{ "enrollCode": "XXXX-XXXX-XXXX-XXXX", "nodeId": "web-1", "hostname": "web-1", "platform": "linux" }
```

**Response:** `{ "nodeId": "web-1", "token": "ssn_...", "apiBase": "http://hub:5000/api" }`. A node token may register its
own agents (`<agent>@<node>`), send heartbeats and submit findings, and nothing else. Wrong, used or expired codes get `401`;
repeated failures from one address get `429`.

### Submit a finding

```http
POST /api/threats/
X-API-Key: ssn_...
Content-Type: application/json

{ "url": "http://malicious-site.example/login", "type": "phishing", "severity": "high",
  "description": "Credential harvesting page", "detected_by": "chrome-extension" }
```

### Submit a raw indicator

The node id is taken from the token, never from the body.

```http
POST /api/signal
X-API-Key: ssn_...
Content-Type: application/json

{ "source": "http://192.168.1.99:4444", "type": "c2-beacon", "severity": "critical", "ttps": ["T1071"], "platform": "windows" }
```

### Read

```http
GET /api/threats/                    findings, newest first (?severity=, ?limit=, ?offset=)
GET /api/threats/<id>/report         the incident report for one finding
GET /api/signal/feed?limit=50        raw indicators
GET /api/status/governance           provider approvals, red-team results, lineage, feed sync log (admin)
GET /api/export/findings             SIEM feed (admin key or SSAI_EXPORT_KEY)
GET /taxii2/                         TAXII 2.1 indicators
GET /health                          liveness (public; names nothing)
GET /api/status/  GET /api/stats     aggregate counters (public; name nothing)
```

## Settings

All settings come from the `.env` file the installer writes (or `backend/instance/`), never from the code.
`SECRET_KEY`, `SSAI_API_KEY` and `SSAI_VIEWER_KEY` are generated on install.

| Setting | Default | What it does |
|---|---|---|
| `OLLAMA_URL` | `http://localhost:11434` | Where the local models are served |
| `SSAI_DEPLOYMENT` | `home` | `home`, `lab`, `college` or `bank`. A voice whose `allowed_deployments` does not list it never votes (Kimi is not allowed for `bank`) |
| `SSAI_MIN_VOTERS` | `3` | Fewest models that must answer before a verdict is not degraded |
| `SSAI_MIN_LOCAL_VOTERS` | `2` | Fewest local models that must answer (never more than the panel has) |
| `SSAI_PANEL_BATCH` | `3` | New findings the panel is always asked about per 5-minute cycle |
| `SSAI_PANEL_BATCH_MAX` | `10` | Most it is asked about per cycle, however fast it answers |
| `SSAI_CHALLENGE_SEVERITIES` | `HIGH,CRITICAL` | Which findings get the challenge round (detector's or panel's severity) |
| `SSAI_APPROVAL_REQUIRES_PERSON` | `1` | Approving a block needs a signed-in person |
| `SSAI_REQUIRE_PROVIDER_APPROVAL` | `0` | `1` keeps every cloud provider without a written approval (`backend/config/provider_approvals.json`) off the panel. Turn on for customer deployments |
| `SSAI_CONSENSUS_CATCHUP_HOURS` | `24` | After a restart, the panel judges findings from the downtime, at most this far back |
| `SSAI_REDTEAM_INTERVAL_HOURS` | `6` | How often the red-team agent attacks SSAI's own pipeline |
| `SSAI_FEED_REFRESH_MINUTES` | `25` | A threat feed refreshed more recently than this is not downloaded again |
| `SSAI_STATE_DB` | `instance/agent_state.db` | The agents' local state (resume points, sync log, lineage) |

## Security

- **Your data and AI:** local models see raw findings. Cloud providers and the Copilot lane get a sanitized copy through
  one gate (`backend/sanitizer.py`): credentials, every IP address (internal and external), MAC addresses, internal host
  names, e-mail addresses, home folder paths and personal data such as card numbers become tokens. Every crossing is logged with its destination, and nothing is sent if sanitizing fails.
- **Third-party AI:** who owns what for each outside AI service, the pre-approval checklist, and the gate that enforces it:
  [docs/third-party-ai/](docs/third-party-ai/README.md).
- **Lineage:** every verdict records the exact model, provider and configuration that produced it; configuration changes
  are logged and can be rolled back (`backend/tools/lineage_cli.py`).
- **Tokens and secrets:** node tokens are 64-character random values stored only as hashes. No secret is in the code.
- **CORS:** browser extensions and localhost only; LAN access is controlled at the network level.
- **TLS:** the hub speaks plain HTTP on its own. Any pilot must put a TLS proxy in front: [deploy/tls/README.md](deploy/tls/README.md).
- **Tests:** `python backend/tools/run_all_tests.py` runs every test file in its own process with no internet and no secrets.

### Responsible disclosure

This platform is for defensive security only. Report vulnerabilities to **gatsbyssai@hotmail.com**, not in public GitHub
issues. See [SECURITY.md](SECURITY.md).

## Roadmap

See [CHANGELOG.md](CHANGELOG.md) for what has shipped.

Done:
- [x] Multi-model AI panel with quorum on every verdict, challenge round, independent verifier, local proof
- [x] Web dashboard, including a Remediation tab (what was fixed, done automatically, waiting on you, watched after a fix)
- [x] Native Windows agent
- [x] Screenshot analysis by a local vision model (images never go to a cloud AI)
- [x] STIX/TAXII 2.1 indicator sharing and SIEM export
- [x] Nodes keep findings on disk while the hub is away, and find the hub again when its address changes
- [x] Cosmos DB retired: SQLite on the hub; nodes enroll directly with it

Not yet:
- [ ] TLS on by default
- [ ] A self-check for home users (simple status light, one-click fix, one-click log export)
- [ ] Password leak detection (HIBP)
- [ ] Indicator enrichment (VirusTotal, AbuseIPDB, Shodan)
- [ ] Mobile agent (Android, iOS)
- [ ] Compliance documentation (SOC 2 first, then FedRAMP for any cloud parts)
- [ ] License keys and billing tiers

## License and patent

**Patent pending:** provisional application filed 2026-02-22.

All rights reserved. This software is proprietary and confidential. No part may be reproduced, distributed, transmitted,
or used in any form without express written permission from the copyright holder.

**Licensing inquiries:** gatsbyssai@hotmail.com. See [LICENSE](LICENSE), [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)
and [SECURITY.md](SECURITY.md).
