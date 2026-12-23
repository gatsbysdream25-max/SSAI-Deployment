# Watching RustDesk sign-ins

RustDesk checks its own password, so a remote-desktop sign-in never reaches the system's login log, and the login
sensor cannot see it. `RustDeskAgent` fills that gap on any Linux machine (hub or node) where RustDesk is installed.
It starts by itself there and stays off everywhere else.

## Set it up (once, on each machine with RustDesk)

```bash
sudo rustdesk --option api-server http://127.0.0.1:5098
```

That points RustDesk's reports at a small receiver SwarmSentinel runs on the same machine, on `127.0.0.1` only. RustDesk
then reports every connection, sign-in, lockout and file transfer there, and they reach the hub as findings, through the
same queue as every other sensor (kept while the hub is unreachable). To undo it:
`sudo rustdesk --option api-server ""`.

Without this step the agent still reads RustDesk's own log, but that log only says that someone connected and from
where. It does not record wrong passwords, sign-ins or lockouts.

## What you will see

| Finding | Severity | Meaning |
|---|---|---|
| `rustdesk-lockout` | high | RustDesk locked an address out after too many wrong passwords |
| `rustdesk-outside-range` | high | a connection came from outside the allowed networks (below) |
| `rustdesk-session-scope` | high | a signed-in session tried something it was not allowed to |
| `rustdesk-failed-attempts` | medium | 3 or more connections from one address ended without signing in within 10 minutes |
| `rustdesk-blocked` | medium | RustDesk's own IP or ID allow list refused a connection (the defence worked) |
| `rustdesk-failed-attempt` | low | one connection ended without signing in: a wrong password, or cancelled |
| `rustdesk-sign-in` | info | someone signed in: their RustDesk ID and name, how (password, click, 2FA) and the session type |
| `rustdesk-file-transfer` | info | files were sent or received during a session |

The allowed networks are loopback, the private LAN ranges and Tailscale addresses. Change them with
`SSAI_RUSTDESK_ALLOWED` in `.env` (comma-separated, for example only Tailscale). The receiver's port is
`SSAI_RUSTDESK_PORT` (default 5098); if you change it, point RustDesk at the new one.

## Harden RustDesk itself

The findings tell you about an attack; these settings make one unlikely. In RustDesk, Settings, Security:

- **Use IP Whitelisting:** allow only your Tailscale range, so nothing on the machine's own network, or the internet, can
  even try a password.
- **Two-factor authentication:** on.
- **A long permanent password**, or none and accept each session by a click on the machine.
- **Direct IP access:** off unless you use it; if you do, the IP allow list above limits who can reach it.

## Things to know

- RustDesk trusts whatever answers on its "API server" address: an answer could ask it to disconnect sessions or change
  some settings. The receiver only ever answers with nothing, and it listens on `127.0.0.1`, so nothing else on the
  network can answer in its place.
- Any program on the machine itself could send the receiver a fake report. That can only create a false finding, not
  hide a real one or change anything.
- Only Linux so far. The Windows agent does not watch RustDesk yet.
