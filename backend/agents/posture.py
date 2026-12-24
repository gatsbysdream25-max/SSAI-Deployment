"""Hardening audit of this machine: weak settings and missing security updates (2026-12-22).

The other host sensors notice an attack. This one looks for what would let an attack work, the "Identify" and "Protect"
half of the NIST Cybersecurity Framework that Kali Purple is organised around (its GVM and Lynis tools do a far deeper
job; this is the short list where every item is worth a person's time and has a one-line fix).

Read-only: it reads files and runs commands that change nothing. Every check answers a list of issues, an empty list when all
is well, and raises when it could not look, so "could not check" is never shown as "fine".

An issue is {key, severity, type, text, fix}. Severity is deliberately modest: a weak setting is not an attack.
"""
import glob
import os
import re
import shutil
import stat
import subprocess
import time

PATCH_GRACE_DAYS = 14          # security updates waiting longer than this are 'medium', before that 'low'
LISTS_STALE_DAYS = 14          # the machine has not even asked for updates for this long
REBOOT_GRACE_DAYS = 7
DAY = 86400


def _run(cmd, timeout=60):
    """(exit code, stdout) of a read-only command; raises when it cannot be run."""
    env = {**os.environ, 'LC_ALL': 'C', 'PATH': os.environ.get('PATH', '') + ':/usr/sbin:/sbin'}
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    return r.returncode, r.stdout


def _have(program):
    return shutil.which(program, path=os.environ.get('PATH', '') + ':/usr/sbin:/sbin') is not None


def issue(key, severity, text, fix, type_='weak-setting'):
    return {'key': key, 'severity': severity, 'type': type_, 'text': text, 'fix': fix}


# ── SSH ──
def ssh_issues(settings):
    """Weak points in sshd's effective settings, given as {lower-case name: value} (what `sshd -T` prints)."""
    out = []
    conf = '/etc/ssh/sshd_config.d/00-hardening.conf'

    def fix(line):
        return f'echo "{line}" | sudo tee -a {conf} && sudo sshd -t && sudo systemctl reload ssh'
    if settings.get('permitemptypasswords') == 'yes':
        out.append(issue('ssh-empty-passwords', 'high', 'SSH accepts accounts that have no password at all',
                         fix('PermitEmptyPasswords no')))
    if settings.get('passwordauthentication') == 'yes':
        out.append(issue('ssh-passwords', 'low', 'SSH accepts passwords, so it can be guessed; login keys cannot',
                         'first make sure you can log in with a key, then: ' + fix('PasswordAuthentication no')))
        if settings.get('permitrootlogin') == 'yes':
            out.append(issue('ssh-root-password', 'medium', 'SSH lets anyone who guesses the root password in as administrator',
                             fix('PermitRootLogin prohibit-password')))
    return out


# Ubuntu starts sshd on the first connection, and until then /run/sshd is missing and `sshd -T` refuses to answer. Ask again with
# that folder present in a private view of /run that ends with the command: nothing changes on the machine itself.
_SSHD_T_PRIVATE = ['unshare', '--mount', 'sh', '-c', 'mount -t tmpfs tmpfs /run && mkdir -m 755 /run/sshd && exec sshd -T']


def check_ssh(run=_run, have=_have, run_dir='/run/sshd'):
    if not have('sshd'):
        return []
    code, out = run(['sshd', '-T'])
    if code != 0 and not os.path.isdir(run_dir) and have('unshare'):
        code, out = run(_SSHD_T_PRIVATE)
    if code != 0:
        raise RuntimeError('sshd -T could not read the SSH settings (it needs root)')
    pairs = (line.split(None, 1) for line in out.splitlines())
    return ssh_issues({p[0].lower(): p[1].strip().lower() for p in pairs if len(p) == 2})


# ── accounts ──
def account_issues(passwd, shadow):
    """Accounts anyone can use: no password, or a second administrator (uid 0) under another name."""
    out = []
    shells = {}
    for line in passwd.splitlines():
        p = line.split(':')
        if len(p) < 7:
            continue
        shells[p[0]] = p[6]
        if p[2] == '0' and p[0] != 'root':
            out.append(issue(f'uid0-{p[0]}', 'high', f'the account "{p[0]}" has full administrator rights (user id 0), like root',
                             f'if nobody made it on purpose: sudo passwd -l {p[0]}, then find out who added it'))
    for line in shadow.splitlines():
        p = line.split(':')
        shell = shells.get(p[0], '')
        if len(p) > 1 and p[1] == '' and shell and not shell.endswith(('nologin', 'false')):
            out.append(issue(f'no-password-{p[0]}', 'high', f'the account "{p[0]}" has no password', f'sudo passwd {p[0]}'))
    return out


def check_accounts():
    with open('/etc/passwd', errors='replace') as f, open('/etc/shadow', errors='replace') as g:
        return account_issues(f.read(), g.read())


# ── file permissions ──
def check_permissions(env_path=None, shadow='/etc/shadow'):
    out = []
    for path, key, what in ((shadow, 'shadow-readable', 'the password hashes'),
                            (env_path, 'ssai-env-readable', "SwarmSentinel's own keys")):
        if not path or not os.path.exists(path):
            continue
        if stat.S_IMODE(os.stat(path).st_mode) & 0o007:
            out.append(issue(key, 'high', f'every account on this machine can read {what} ({path})', f'sudo chmod o-rwx {path}'))
    return out


# ── firewall ──
def check_firewall(run=_run, have=_have):
    """No packet filter for incoming connections. Any of ufw, firewalld, nftables or iptables counts."""
    seen = 0
    if have('ufw'):
        code, out = run(['ufw', 'status'])
        if code == 0:
            seen += 1
            if re.search(r'^Status: active', out, re.M):
                return []
    if have('firewall-cmd'):
        code, out = run(['firewall-cmd', '--state'])
        seen += 1
        if code == 0:
            return []
    for cmd in (['iptables', '-S', 'INPUT'], ['ip6tables', '-S', 'INPUT']):
        if have(cmd[0]):
            code, out = run(cmd)
            if code == 0:
                seen += 1
                if '-P INPUT DROP' in out or re.search(r'^-A INPUT .*-j (DROP|REJECT)', out, re.M):
                    return []
    if have('nft'):
        code, out = run(['nft', 'list', 'ruleset'])
        if code == 0:
            seen += 1
            for chain in re.findall(r'chain [^{]*\{[^}]*hook input[^}]*\}', out):
                if re.search(r'policy drop|\bdrop\b|\breject\b', chain):
                    return []
    if not seen:
        raise RuntimeError('no firewall tool could be asked (they need root)')
    return [issue('no-firewall', 'low', 'no firewall is filtering connections to this machine',
                  'sudo ufw allow OpenSSH && sudo ufw enable   (on a hub also: sudo ufw allow 5000/tcp)')]


# ── updates ──
def security_updates(simulated):
    """Package names with a waiting security update, from `apt-get -s upgrade` output."""
    names = []
    for line in simulated.splitlines():
        m = re.match(r'Inst (\S+) .*\((\S+) (.*)\)', line)
        if m and re.search(r'-security\b|Debian-Security', m.group(3), re.I):
            names.append(m.group(1))
    return sorted(set(names))


def update_issues(names, waiting_days, lists_age_days, reboot_days):
    out = []
    if names:
        shown = ', '.join(names[:6]) + (f' and {len(names) - 6} more' if len(names) > 6 else '')
        late = waiting_days >= PATCH_GRACE_DAYS
        out.append(issue('security-updates', 'medium' if late else 'low',
                         f'{len(names)} security update(s) are waiting: {shown}'
                         + (f'; some have waited for {int(waiting_days)} days' if late else ''),
                         'sudo apt update && sudo apt upgrade   (to have it done daily: sudo apt install unattended-upgrades)',
                         'missing-patches'))
    if lists_age_days is not None and lists_age_days >= LISTS_STALE_DAYS:
        out.append(issue('updates-not-checked', 'low', f'this machine has not looked for updates for {int(lists_age_days)} days, '
                         'so it cannot know which security fixes it is missing', 'sudo apt update', 'missing-patches'))
    if reboot_days is not None and reboot_days >= REBOOT_GRACE_DAYS:
        out.append(issue('reboot-needed', 'low', f'an installed update has needed a restart for {int(reboot_days)} days; until then '
                         'the old, vulnerable version keeps running', 'sudo reboot', 'missing-patches'))
    return out


def _age_days(path, now):
    try:
        return max(0.0, (now - os.stat(path).st_mtime) / DAY)
    except OSError:
        return None


def check_updates(waiting_since, now=None, run=_run, have=_have, lists='/var/lib/apt/lists',
                  reboot='/var/run/reboot-required'):
    """`waiting_since(names)` answers when (epoch seconds) the oldest of these updates was first seen waiting; the agent
    remembers that. Debian/Ubuntu/Mint only; other systems are not checked."""
    if not have('apt-get'):
        return []
    now = time.time() if now is None else now
    code, out = run(['apt-get', '-s', '-o', 'Debug::NoLocking=true', 'dist-upgrade'], 120)
    if code != 0:
        raise RuntimeError('apt-get could not list the waiting updates (try: sudo apt update)')
    names = security_updates(out)
    ages = [a for a in (_age_days(p, now) for p in glob.glob(os.path.join(lists, '*Release')) + [os.path.join(lists, 'partial')]) if a is not None]
    return update_issues(names, (now - waiting_since(names)) / DAY if names else 0, min(ages) if ages else None,
                         _age_days(reboot, now))
