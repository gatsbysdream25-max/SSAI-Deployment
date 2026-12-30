"""What each kind of finding means in the two languages security people share (2026-12-22):

  MITRE ATT&CK   which attacker technique a finding points to (T1110 = guessing passwords)
  NIST CSF       which job a feature does: Identify, Protect, Detect, Respond, Recover. Kali Purple sorts its tools this way.

One table, used by the API, the SIEM export and the coverage card in Settings, so they cannot disagree. A technique here is
"what this would be if it is an attack", not proof of one. Kinds with no honest match (a full disk) have none.
"""

TECHNIQUES = {
    'T1021': 'Remote Services', 'T1021.004': 'SSH', 'T1046': 'Network Service Discovery',
    'T1053.003': 'Scheduled Task/Job: Cron', 'T1053.005': 'Scheduled Task',
    'T1059': 'Command and Scripting Interpreter', 'T1059.001': 'PowerShell', 'T1070.001': 'Clear Windows Event Logs',
    'T1071': 'Application Layer Protocol', 'T1071.004': 'Application Layer Protocol: DNS', 'T1078': 'Valid Accounts',
    'T1098': 'Account Manipulation', 'T1098.004': 'SSH Authorized Keys', 'T1110': 'Brute Force',
    'T1136.001': 'Create Account: Local Account', 'T1204': 'User Execution', 'T1219': 'Remote Access Tools', 'T1489': 'Service Stop',
    'T1499': 'Endpoint Denial of Service', 'T1543.002': 'Systemd Service', 'T1543.003': 'Windows Service',
    'T1546.004': 'Unix Shell Configuration Modification', 'T1547.013': 'XDG Autostart Entries',
    'T1548.003': 'Sudo and Sudo Caching', 'T1556.003': 'Pluggable Authentication Modules',
    'T1562.001': 'Disable or Modify Tools', 'T1565.001': 'Stored Data Manipulation', 'T1566': 'Phishing',
    'T1571': 'Non-Standard Port', 'T1574.006': 'Dynamic Linker Hijacking', 'T1595': 'Active Scanning',
}

BY_TYPE = {
    'ssh-login': ('T1021.004', 'T1078'), 'remote-login': ('T1021', 'T1078'),
    'brute-force': ('T1110',), 'distributed-brute-force': ('T1110',), 'slow-brute-force': ('T1110',),
    'brute-force-success': ('T1110', 'T1078'), 'sudo-failure': ('T1548.003',),
    'suspicious-port': ('T1021',), 'unexpected-listener': ('T1571',), 'c2-beacon': ('T1571', 'T1071'),
    'intel-match': ('T1071',), 'dns-anomaly': ('T1071.004',), 'malicious-domain': ('T1204',), 'malware-url': ('T1204',),
    'suspicious-process': ('T1059',), 'suspicious-script': ('T1059.001',), 'malware-detected': ('T1204',),
    'file-modification': ('T1565.001',), 'persistence-change': ('T1098',),
    'new-account': ('T1136.001',), 'admin-change': ('T1098',), 'new-service': ('T1543.003',),
    'new-scheduled-task': ('T1053.005',), 'log-cleared': ('T1070.001',), 'service-failure': ('T1489',),
    'node-silent': ('T1562.001',), 'syn-flood': ('T1499',), 'firewall-block': ('T1595',), 'refused-connection': ('T1595',),
    'intrusion-attempt': ('T1021.004',), 'phishing-email': ('T1566',), 'email-quarantine': ('T1566',),
    'decoy-touched': ('T1046',),
    'rustdesk-sign-in': ('T1219',), 'rustdesk-outside-range': ('T1219',), 'rustdesk-session-scope': ('T1219',),
    'rustdesk-failed-attempts': ('T1110',), 'rustdesk-lockout': ('T1110',), 'rustdesk-terminal-login': ('T1110',),
}

# A changed file says more than its kind: which technique depends on where the file is. First match wins.
BY_PATH = (
    ('ld.so.preload', 'T1574.006'), ('authorized_keys', 'T1098.004'), ('/etc/sudoers', 'T1548.003'), ('/etc/pam.d', 'T1556.003'),
    ('/cron', 'T1053.003'), ('/systemd/', 'T1543.002'), ('autostart', 'T1547.013'),
    ('/etc/passwd', 'T1136.001'), ('/etc/shadow', 'T1098'), ('/etc/group', 'T1098'),
    ('profile', 'T1546.004'), ('bash', 'T1546.004'), ('zshrc', 'T1546.004'),
)


def techniques(type_, target=''):
    """[{'id', 'name'}] for one finding; empty when no technique honestly fits."""
    kind = str(type_ or '').lower()
    ids = BY_TYPE.get(kind, ())
    if kind in ('file-modification', 'persistence-change'):
        ids = next(((t,) for part, t in BY_PATH if part in str(target or '')), ids)
    return [{'id': i, 'name': TECHNIQUES[i]} for i in ids]


# What does each job. Fields: function, what it does in plain words, agent names (any one is enough on a machine), finding kinds it
# raises, and where it has to run:
#   EVERY   on every machine: a machine without it is named, because its neighbour's sensor does not watch it
#   ONCE    once for the whole installation, or only where the thing it watches exists
EVERY, ONCE = 'every machine', 'once'
COVERAGE = (
    ('Identify', 'Finds devices with risky open ports', ('NetworkScanAgent',), ('suspicious-port',), ONCE),
    ('Identify', 'Finds weak settings and missing security updates (Linux)', ('HostPostureAgent',), (), ONCE),
    ('Protect', 'Attacks SwarmSentinel itself to check that it holds', ('RedTeamAgent',), (), ONCE),
    ('Detect', 'Watches logins and password guessing', ('AuthLogAgent', 'WinLoginAgent'),
     ('ssh-login', 'brute-force', 'brute-force-success', 'sudo-failure', 'remote-login'), EVERY),
    ('Detect', 'Watches RustDesk remote-desktop sign-ins', ('RustDeskAgent',), ('rustdesk-sign-in', 'rustdesk-lockout'), ONCE),
    ('Detect', 'Watches programs for miners and reverse shells', ('ProcessMonitorAgent', 'WinProcessAgent'),
     ('suspicious-process', 'suspicious-script'), EVERY),
    ('Detect', 'Notices programs that start accepting connections', ('SocketWatchAgent', 'WinPortAgent'), ('unexpected-listener',), EVERY),
    ('Detect', 'Watches connections for malware calling home', ('SocketWatchAgent',), ('c2-beacon',), EVERY),
    ('Detect', 'Matches connections and name lookups against lists of known bad addresses', ('IntelFeedAgent',), ('intel-match',), EVERY),
    ('Detect', 'Watches system files and start-up locations', ('HostHealthAgent',),
     ('file-modification', 'persistence-change', 'service-failure'), EVERY),
    ('Detect', 'Reads system messages for break-in attempts and crashes', ('SyslogAgent', 'WinStabilityAgent'),
     ('intrusion-attempt', 'syn-flood', 'firewall-block', 'refused-connection'), EVERY),
    ('Detect', 'Notices new services, accounts, scheduled tasks and cleared logs (Windows)', ('WinEventAgent',),
     ('new-service', 'new-account', 'admin-change', 'new-scheduled-task', 'log-cleared'), ONCE),
    ('Detect', 'Reports what Microsoft Defender finds, and when it is off (Windows)', ('WinDefenderAgent',), ('malware-detected',), ONCE),
    ('Detect', 'Watches name lookups (Pi-hole)', ('PiHoleAgent',), ('dns-anomaly', 'malicious-domain'), ONCE),
    ('Detect', 'Brings in quarantined phishing e-mail for review', ('EmailQuarantineAgent',), ('email-quarantine',), ONCE),
    ('Detect', 'Inspects network traffic (Suricata)', ('SuricataAgent',), (), ONCE),
    ('Detect', 'Decoy ports that catch someone looking around inside', ('DecoyAgent',), ('decoy-touched',), ONCE),
    ('Detect', 'Notices when a machine goes quiet', ('FleetWatchAgent',), ('node-silent',), ONCE),
    ('Respond', 'Several AI models judge each medium, high and critical finding', ('SwarmConsensusAgent',), (), ONCE),
    ('Respond', 'A model from another maker checks the verdict', ('ConsensusVerifierAgent',), (), ONCE),
    ('Respond', 'Blocks end by themselves when their time is up', ('RemediationSweepAgent',), (), ONCE),
)
# An agent whose own work is only half of the job: one of these must work too.
NEEDS_TOO = {'IntelFeedAgent': (('SocketWatchAgent', 'PiHoleAgent'), 'the lists are loaded, but no agent that compares traffic with them is working')}
# In the catalog, but not a defensive job of its own. A test checks that every other agent is in COVERAGE.
NOT_A_JOB = frozenset({'LocalAnalyzerAgent'})           # one model's opinion, before the panel votes

FUNCTIONS = ('Identify', 'Protect', 'Detect', 'Respond', 'Recover')

# Jobs no agent does, said out loud so the card never reads as complete when it is not.
NOT_COVERED = (
    ('Identify', 'Known vulnerabilities (CVEs) in network devices are not scanned for', 'use GVM/OpenVAS, for example from Kali Purple'),
    ('Protect', 'Phones, TVs and other devices without an agent are seen only from the network', 'keep them updated; put them on a guest network'),
    ('Detect', 'Files are not scanned for malware (on Windows, Defender does that)', 'on Linux, use a virus scanner such as ClamAV'),
    ('Recover', 'Backups are not made or checked for you', 'run deploy/backup_full.sh regularly and deploy/test-restore.sh after it'),
)
ENOUGH = 0.8                  # the panel's and the verifier's jobs count as done when they were for at least this share of findings


def _machine(agent):
    """'node1' for 'AuthLogAgent@node1'; the hub's own agents have no '@'."""
    return str(agent.get('name') or '').partition('@')[2] or 'this hub'


def _works(agent):
    return agent.get('status') == 'active' and not agent.get('last_error')


def _state(names, scope, by_name, machines):
    """(state, why, working machines, machines without it) for one job."""
    rows = [r for n in names for r in by_name.get(n, ())]
    on = sorted({_machine(r) for r in rows if _works(r)})
    broken = [r for r in rows if not _works(r) and r.get('status') != 'disabled' and _machine(r) not in on]
    absent = sorted(m for m in machines if m not in on) if scope == EVERY else sorted({_machine(r) for r in broken})
    reason = next((r['last_error'] for r in broken if r.get('last_error')), None)
    if not on:
        if broken:
            return 'problem', reason or f"{broken[0].get('name')} is {broken[0].get('status')}", on, absent
        return 'off', 'switched off, or not set up here', on, absent
    for name in names:
        needed, why = NEEDS_TOO.get(name, ((), ''))
        if needed and not any(_works(r) for n in needed for r in by_name.get(n, ())):
            return 'problem', why, [], absent
    if absent:
        return 'partial', f"on {len(on)} of {len(on) + len(absent)} machines; not on {', '.join(absent)}" + (f' ({reason})' if reason else ''), on, absent
    return 'working', f'on {len(on)} machines' if len(on) > 1 else '', on, absent


def _panel_state(names, state, why, record):
    """The panel's and the verifier's jobs go by what they did, not by whether the agent runs: a panel that keeps answering with too
    few models is running, but it is not a consensus, and one with nothing to do yet ('idle') has not shown that it works."""
    if state != 'working' or not record:
        return state, why
    if 'SwarmConsensusAgent' in names:
        due = record['total'] - record['waiting']
        if not due:
            return 'idle', f"ready; no finding needed a verdict in the last {record['days']} days"
        parts = [f"{record[k]} {text}" for k, text in (('degraded', 'degraded (not enough models behind them)'), ('gave_up', 'no answer'),
                                                       ('not_judged', 'not judged')) if record[k]]
        why = f"last {record['days']} days: {record['full']} of {due} got a full verdict" + (f"; {', '.join(parts)}" if parts else '')
        return ('working' if record['full'] >= ENOUGH * due else 'partial'), why
    if 'ConsensusVerifierAgent' in names:
        judged = record['full'] + record['degraded']
        if not judged:
            return 'idle', f"ready; no verdict to check in the last {record['days']} days"
        why = f"last {record['days']} days: {record['checked']} of {judged} verdicts were checked"
        return ('working' if record['checked'] >= ENOUGH * judged else 'partial'), why
    return state, why


def coverage(agents, record=None):
    """What this installation covers now. `agents`: [{'name', 'status', 'last_error'}] as Agent.to_dict() gives them, every
    machine together; `record`: panel_record.recent(). A job counts as working only while its agent is active and can see, on every
    machine that needs it. One done on some machines only, or a panel that often lacks models, is 'partial'; a failing, silent or
    blind agent is a 'problem' with its reason. Counting installed parts instead of working ones would be a false comfort."""
    agents = list(agents)
    by_name = {}
    for a in agents:
        by_name.setdefault(str(a.get('name') or '').split('@')[0], []).append(a)
    machines = {_machine(a) for a in agents}
    functions = {f: {'name': f, 'working': 0, 'partial': 0, 'idle': 0, 'total': 0, 'jobs': []} for f in FUNCTIONS}
    seen = set()
    for function, what, names, kinds, scope in COVERAGE:
        state, why, on, absent = _state(names, scope, by_name, machines)
        state, why = _panel_state(names, state, why, record)
        if on:
            seen.update(t['id'] for k in kinds for t in techniques(k))
        functions[function]['jobs'].append({'what': what, 'state': state, 'why': why, 'agents': list(names), 'machines': on, 'not_on': absent})
    for function, what, fix in NOT_COVERED:
        functions[function]['jobs'].append({'what': what, 'state': 'manual', 'why': fix, 'agents': [], 'machines': [], 'not_on': []})
    for f in functions.values():
        f['total'] = len(f['jobs'])
        f['working'] = sum(j['state'] == 'working' for j in f['jobs'])
        f['partial'] = sum(j['state'] == 'partial' for j in f['jobs'])
        f['idle'] = sum(j['state'] == 'idle' for j in f['jobs'])
    return {'functions': [functions[f] for f in FUNCTIONS], 'panel': record,
            'techniques': [{'id': i, 'name': TECHNIQUES[i]} for i in sorted(seen)]}
