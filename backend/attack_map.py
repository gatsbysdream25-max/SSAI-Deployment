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


# What does each job: (function, what it does in plain words, agent names of which any one is enough, finding kinds it raises)
COVERAGE = (
    ('Identify', 'Finds devices with risky open ports', ('NetworkScanAgent',), ('suspicious-port',)),
    ('Identify', 'Finds weak settings and missing security updates', ('HostPostureAgent',), ()),
    ('Protect', 'Attacks SwarmSentinel itself to check that it holds', ('RedTeamAgent',), ()),
    ('Detect', 'Watches logins and password guessing', ('AuthLogAgent', 'WinLoginAgent'),
     ('ssh-login', 'brute-force', 'brute-force-success', 'sudo-failure', 'remote-login')),
    ('Detect', 'Watches RustDesk remote-desktop sign-ins', ('RustDeskAgent',), ('rustdesk-sign-in', 'rustdesk-lockout')),
    ('Detect', 'Watches programs for miners and reverse shells', ('ProcessMonitorAgent', 'WinProcessAgent'),
     ('suspicious-process', 'suspicious-script')),
    ('Detect', 'Watches connections for malware calling home', ('SocketWatchAgent',), ('c2-beacon', 'intel-match', 'unexpected-listener')),
    ('Detect', 'Watches system files and start-up locations', ('HostHealthAgent',),
     ('file-modification', 'persistence-change', 'service-failure')),
    ('Detect', 'Matches traffic against lists of known bad addresses', ('IntelFeedAgent',), ('intel-match',)),
    ('Detect', 'Watches name lookups (Pi-hole)', ('PiHoleAgent',), ('dns-anomaly', 'malicious-domain')),
    ('Detect', 'Inspects network traffic (Suricata)', ('SuricataAgent',), ()),
    ('Detect', 'Decoy ports that catch someone looking around inside', ('DecoyAgent',), ('decoy-touched',)),
    ('Detect', 'Notices when a machine goes quiet', ('FleetWatchAgent',), ('node-silent',)),
    ('Respond', 'Several AI models judge each serious finding', ('SwarmConsensusAgent',), ()),
    ('Respond', 'Blocks end by themselves when their time is up', ('RemediationSweepAgent',), ()),
)

FUNCTIONS = ('Identify', 'Protect', 'Detect', 'Respond', 'Recover')

# Jobs no agent does, said out loud so the card never reads as complete when it is not.
NOT_COVERED = (
    ('Recover', 'Backups are not made or checked for you', 'run deploy/backup_full.sh regularly and deploy/test-restore.sh after it'),
    ('Identify', 'Known vulnerabilities (CVEs) in network devices are not scanned for', 'use GVM/OpenVAS, for example from Kali Purple'),
)


def coverage(agents):
    """What this installation covers now. `agents`: [{'name', 'status', 'last_error'}] as Agent.to_dict() gives them, every
    machine together. A job counts as covered only while an agent doing it is active and can see: a failing, silent or blind one
    is listed with its reason, because a coverage chart that counts installed parts instead of working ones is a false comfort."""
    by_name = {}
    for a in agents:
        by_name.setdefault(str(a.get('name') or '').split('@')[0], []).append(a)
    functions = {f: {'name': f, 'working': 0, 'total': 0, 'jobs': []} for f in FUNCTIONS}
    seen = set()
    for function, what, names, kinds in COVERAGE:
        rows = [r for n in names for r in by_name.get(n, ())]
        good = [r for r in rows if r.get('status') == 'active' and not r.get('last_error')]
        if good:
            state, why = 'working', f'on {len(good)} machine(s)' if len(good) > 1 else ''
            seen.update(t['id'] for k in kinds for t in techniques(k))
        else:
            bad = next((r for r in rows if r.get('last_error')), None) or next((r for r in rows if r.get('status') != 'disabled'), None)
            state = 'problem' if bad else 'off'
            why = (bad.get('last_error') or f"{bad.get('name')} is {bad.get('status')}") if bad else 'switched off, or not set up here'
        functions[function]['jobs'].append({'what': what, 'state': state, 'why': why, 'agents': list(names)})
    for function, what, fix in NOT_COVERED:
        functions[function]['jobs'].append({'what': what, 'state': 'manual', 'why': fix, 'agents': []})
    for f in functions.values():
        f['total'] = len(f['jobs'])
        f['working'] = sum(j['state'] == 'working' for j in f['jobs'])
    return {'functions': [functions[f] for f in FUNCTIONS],
            'techniques': [{'id': i, 'name': TECHNIQUES[i]} for i in sorted(seen)]}
