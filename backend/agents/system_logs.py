"""Where this machine keeps its login and system messages: a log file, or the systemd journal (2026-12-23).

Debian 12+, Fedora, Arch and many small images no longer write /var/log/auth.log or /var/log/syslog: the same messages are
only in the journal. Everything that reads them (AuthLogAgent, SyslogAgent, the direct checks before a block, the evidence
for an account change) asks this module, so they never look in different places.

    pick(kind)          the log file to read, or None for "use the journal". kind is 'auth' or 'system'.
    recent_text(...)    the last part of the log as text, or None when it cannot be read.
    Tail(...).read()    the lines written since the last read, for an agent.

A file is preferred when it is alive. A file nobody writes to any more (rsyslog was removed, auth.log stayed behind) looks
healthy and says nothing, so an old one is compared with the journal and skipped when the journal is ahead of it.

Journal entries are turned into ordinary log lines ("2026-12-23T10:00:00+00:00 host sshd[12]: Failed password ..."), so the
same patterns read both. Any user can write to the journal (as to syslog) with `logger -t sshd`; the journal also records who
really wrote, so entries that only claim to be sshd or sudo are dropped.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
from collections import deque
from datetime import datetime
from typing import Optional

FILES = {'auth': ('/var/log/auth.log', '/var/log/secure'), 'system': ('/var/log/syslog', '/var/log/messages')}
AUTH_FACILITIES = ('4', '10')           # auth and authpriv: what rsyslog puts in auth.log
STALE_AFTER = 3600                      # a file untouched this long is compared with the journal
STALE_MARGIN = 300                      # ... and skipped when the journal is this much newer
STALE_RECHECK = 600
CATCH_UP = 48 * 3600                    # after a long stop, read at most this far back (the failed-login memory is as long)
MAX_ENTRIES = 20000                     # per read; the rest follows at the next one
TIMEOUT = 30
_FIELDS = 'MESSAGE,SYSLOG_IDENTIFIER,SYSLOG_PID,SYSLOG_FACILITY,_PID,_UID,_EXE,_COMM,_HOSTNAME,_TRANSPORT'
_stale = {}                             # path -> (checked at, is it stale)


class LogUnavailable(Exception):
    """There is no log here that can be read. The text says why and what to do."""


def journal_available() -> bool:
    return shutil.which('journalctl') is not None


def _forged(e: dict, name: str) -> bool:
    """An entry that calls itself sshd or sudo but was written by another program. A field the journal could not fill in
    (the program had already ended) is not held against it."""
    for real in ('sshd', 'sudo'):
        if name.startswith(real):
            who = os.path.basename(str(e.get('_EXE') or '')) or str(e.get('_COMM') or '')
            return bool(who and not who.startswith(real)) or (real == 'sshd' and str(e.get('_UID', '0')) != '0')
    return False


def _line(e: dict) -> Optional[str]:
    """One journal entry as a log line, or None when it holds nothing to read."""
    msg = e.get('MESSAGE')
    if isinstance(msg, list):                               # not valid text: the journal gives the raw bytes
        try:
            msg = bytes(msg).decode('utf-8', 'replace')
        except (TypeError, ValueError):
            return None
    if not isinstance(msg, str):
        return None
    name = '_'.join(str(e.get('SYSLOG_IDENTIFIER') or e.get('_COMM') or 'unknown').split()) or 'unknown'
    if _forged(e, name):
        return None
    pid = str(e.get('SYSLOG_PID') or e.get('_PID') or '')
    when = datetime.fromtimestamp(_at(e)).astimezone().isoformat()
    host = '_'.join(str(e.get('_HOSTNAME') or 'localhost').split())
    # one entry is one line: a line break inside a message must not start a second, made-up one
    return f"{when} {host} {name}{f'[{pid}]' if pid.isdigit() and name != 'kernel' else ''}: {' '.join(msg.splitlines())}"


def _at(e: dict) -> float:
    return int(e['__REALTIME_TIMESTAMP']) / 1e6


def _wanted(e: dict, kind: str) -> bool:
    """The same split as rsyslog's: auth messages in one log, everything else in the other. Audit records are in neither."""
    if e.get('_TRANSPORT') == 'audit':
        return False
    return (str(e.get('SYSLOG_FACILITY')) in AUTH_FACILITIES) == (kind == 'auth')


def _journal(kind: str, *where: str, limit: Optional[int] = MAX_ENTRIES, keep: Optional[int] = None, timeout: float = TIMEOUT):
    """Entries of `kind`, oldest first: at most `limit` read, of which the newest `keep` are returned. Returns (wanted entries, last entry read or None). Raises
    LogUnavailable when the journal cannot be read, RuntimeError when journalctl fails."""
    if not journal_available():
        raise LogUnavailable('there is no systemd journal here')
    cmd = ['journalctl', '--no-pager', '-o', 'json', f'--output-fields={_FIELDS}', *where]
    if kind == 'auth':
        cmd += [f'SYSLOG_FACILITY={f}' for f in AUTH_FACILITIES]
    out, last, seen, late = deque(maxlen=keep), None, 0, threading.Event()
    with tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err, env=dict(os.environ, LC_ALL='C'))

        def give_up():
            late.set()
            proc.kill()
        timer = threading.Timer(timeout, give_up)
        timer.start()
        try:
            for raw in proc.stdout:
                try:
                    e = json.loads(raw)
                    _at(e)
                except (ValueError, KeyError, TypeError):
                    continue                                # "-- No entries --", or a line cut short
                last, seen = e, seen + 1
                if _wanted(e, kind):
                    out.append(e)
                if limit and seen >= limit:
                    break
        finally:
            full = bool(limit) and seen >= limit
            if full:
                proc.kill()
            proc.stdout.close()
            code = proc.wait()
            timer.cancel()
        err.seek(0)
        said = err.read(4000).decode('utf-8', 'replace').strip()
    # Without the right to read it, journalctl shows the caller's own messages, prints a hint and still reports success.
    if 'not seeing messages from other users' in said or 'insufficient permissions' in said:
        raise LogUnavailable('no permission to read the systemd journal (run as root or join the adm group)')
    if 'No journal files were found' in said:
        raise LogUnavailable('the systemd journal is empty or switched off')
    if late.is_set() and not full:
        raise RuntimeError(f'journalctl did not finish in {timeout} s')
    if code and not full:
        raise RuntimeError(f'journalctl stopped with code {code}: {said[:200]}')
    return list(out), last


def _is_stale(kind: str, path: str) -> bool:
    """Has the journal moved on while this file stood still?"""
    try:
        written = os.stat(path).st_mtime
    except OSError:
        return False
    if time.time() - written < STALE_AFTER or not journal_available():
        return False
    checked, verdict = _stale.get(path, (float('-inf'), False))
    if time.monotonic() - checked < STALE_RECHECK:
        return verdict
    try:
        entries, _ = _journal(kind, '-n', '200')
        verdict = any(_at(e) > written + STALE_MARGIN for e in entries)
    except (LogUnavailable, RuntimeError, OSError):
        verdict = False                                     # nothing better to read than the file
    _stale[path] = (time.monotonic(), verdict)
    return verdict


def pick(kind: str) -> Optional[str]:
    """The log file to read for `kind`, or None when the journal is the place to look."""
    for path in FILES[kind]:
        if os.path.exists(path) and not _is_stale(kind, path):
            return path
    return None


def recent_text(kind: str, size: int) -> Optional[str]:
    """The last `size` bytes of the log file, or the journal's last 48 hours up to about as much. None when neither can be
    read: the caller must treat that as "unknown", never as "nothing happened"."""
    path = pick(kind)
    try:
        if path is not None:
            with open(path, 'rb') as f:
                f.seek(0, os.SEEK_END)
                f.seek(max(0, f.tell() - size))
                return f.read().decode('utf-8', 'replace')
        count = max(1000, size // 100)                      # a login line is a little over 100 bytes
        try:
            # not "-n count": journalctl then walks backwards, 20 times slower (11.5 s against 0.5 s, measured 2026-12-23)
            entries, _ = _journal(kind, f'--since=@{int(time.time() - CATCH_UP)}', limit=None, keep=count, timeout=TIMEOUT / 2)
        except RuntimeError:                                # a flood of entries: the newest few thousand still tell the story
            entries, _ = _journal(kind, '-n', '5000')
        return '\n'.join(filter(None, map(_line, entries)))
    except (LogUnavailable, RuntimeError, OSError):
        return None


class Tail:
    """Reads the journal from where the last read stopped. `state` is what position() returned earlier ({} at first)."""

    def __init__(self, kind: str, state: Optional[dict] = None):
        self.kind = kind
        state = state if isinstance(state, dict) else {}
        at, cursor = state.get('at'), state.get('cursor')
        now = time.time()
        self.at = float(at) if isinstance(at, (int, float)) and 0 < at <= now else now
        self.cursor = cursor if isinstance(cursor, str) and cursor else None

    def position(self) -> dict:
        return {'cursor': self.cursor, 'at': self.at}

    def read(self) -> list:
        """[(time, line)] written since the last read."""
        oldest = time.time() - CATCH_UP
        if self.at < oldest:
            self.at, self.cursor = oldest, None
        since = f'--since=@{self.at:.6f}'
        try:
            entries, last = _journal(self.kind, f'--after-cursor={self.cursor}' if self.cursor else since)
        except RuntimeError:
            if not self.cursor:
                raise
            self.cursor = None                              # a damaged bookmark: go by the time instead
            entries, last = _journal(self.kind, since)
        if last is not None:
            self.cursor, self.at = last.get('__CURSOR'), _at(last)
        return [(_at(e), line) for e in entries for line in [_line(e)] if line]
