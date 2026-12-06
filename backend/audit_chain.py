"""Tamper-evident audit lines (audit to-do AU-1, Week 2 "signed audit").

Every line written to the action audit (remediation_audit.jsonl: blocks, approvals, automatic responses, break-glass,
sign-ins) carries "prev": the SHA-256 of the line before it, exactly as it was written. Changing or deleting any earlier line
breaks the chain at that point, and `verify` names the first line that no longer fits.

With SSAI_AUDIT_KEY set (the owner's secret, in .env; never written by SwarmSentinel itself), each line also carries "mac",
an HMAC-SHA256 of the line under that key: then a person who can edit the file but does not know the key cannot rewrite the
whole chain from the edit onwards either.

What it does NOT do: without the key, someone who can write the file can rebuild the whole chain after an edit, and cutting
lines off the END leaves a valid (shorter) chain. Copying the newest "prev" somewhere else now and then (a backup, the
public ledger) is what catches that. Lines written before this change have no "prev"; they are counted as unchained, not
as broken.

    python3 backend/audit_chain.py verify backend/instance/remediation_audit.jsonl [more files, oldest first]
"""
import hashlib
import hmac
import json
import os
import re
import sys
from contextlib import contextmanager

import logsafe

GENESIS = "0" * 64                                    # "prev" of the first line of a new audit trail
_MAC_TAIL = re.compile(r',"mac":"([0-9a-f]{64})"\}$')
_TAIL_READ = 65536


def line_hash(line: str) -> str:
    return hashlib.sha256(line.rstrip("\n").encode("utf-8")).hexdigest()


def _key():
    key = os.environ.get("SSAI_AUDIT_KEY", "")
    return key.encode("utf-8") if len(key) >= 16 else None          # a short key is no protection: ignore it


def _mac(key: bytes, body: str) -> str:
    return hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()


def last_line(path: str) -> str:
    """The last non-empty line of a file, read from the end (audit files reach 20 MB). '' when there is none."""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            end = f.tell()
            data = b""
            while end > 0:
                start = max(0, end - _TAIL_READ)
                f.seek(start)
                data = f.read(end - start) + data
                end = start
                lines = data.rstrip(b"\n").split(b"\n")
                if len(lines) > 1 or start == 0:
                    return lines[-1].decode("utf-8", "replace") if lines and lines[-1] else ""
    except OSError:
        return ""
    return ""


@contextmanager
def _locked_file(path: str, mode: int):
    """Open the audit file for appending and hold an exclusive lock on it: one writer at a time across processes (the
    dashboard workers run as the install's user, the agents as root, and both write this file). The lock is on the audit
    file itself, never on a separate lock file, so whoever can write the audit can also lock it. If another writer rotated
    the file while this one waited, the lock is on the old file: open the new one and lock again. Without fcntl (Windows)
    there is no lock: only the Linux hub writes these files."""
    try:
        import fcntl
    except ImportError:
        fcntl = None
    while True:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, mode)
        if fcntl is None:
            break
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            if os.fstat(fd).st_ino == os.stat(path).st_ino:
                break
        except OSError:                                               # renamed away and not yet re-created
            pass
        os.close(fd)                                                  # closing drops the lock
    try:
        yield fd
    finally:
        os.close(fd)


def append(path: str, event: dict, mode: int = 0o600) -> str:
    """Write one audit event as a chained line and return the line. Raises OSError when it cannot be written (callers
    decide whether that stops the action)."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    event = {k: v for k, v in event.items() if k not in ("prev", "mac")}
    for _ in range(5):
        with _locked_file(path, mode) as fd:
            # Rotate only while holding the lock on the file being renamed (2026-11-28). Rotating first let a writer that
            # already held the old file add its line AFTER the next writer had read that file's last line, so the new
            # file's first line pointed past it and `verify` reported a break that was never a tamper. Writers waiting on
            # the old file see the rename and lock the new one.
            if logsafe.rotate_if_big(path):
                continue
            before = last_line(path) or last_line(path + ".1")        # after a rotation the chain carries on from .1
            body = dict(event, prev=line_hash(before) if before else GENESIS)
            line = json.dumps(body, separators=(",", ":"))
            key = _key()
            if key:
                line = line[:-1] + ',"mac":"' + _mac(key, line) + '"}'
            data = (line + "\n").encode("utf-8")
            written = os.write(fd, data)
            if written != len(data):
                raise OSError(f"only {written} of {len(data)} bytes of the audit line were written")
            return line
    raise OSError(f"the audit file {path} kept being rotated; the line was not written")


def verify(paths, key=None):
    """Check one audit trail given as files OLDEST FIRST (remediation_audit.jsonl.2, .1, then the live file).
    Returns {"ok", "lines", "chained", "unchained", "signed", "problems": [(file, line number, what)], "head"}."""
    key = key if key is not None else _key()
    out = {"ok": True, "lines": 0, "chained": 0, "unchained": 0, "signed": 0, "problems": [], "head": ""}
    prev_line = None
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as f:
            for n, raw in enumerate(f, 1):
                line = raw.rstrip("\n")
                if not line.strip():
                    continue
                out["lines"] += 1
                try:
                    event = json.loads(line)
                except ValueError:
                    out["problems"].append((path, n, "not a JSON line"))
                    prev_line = line
                    continue
                if "prev" not in event:
                    out["unchained"] += 1                              # written before the chain existed
                else:
                    out["chained"] += 1
                    want = line_hash(prev_line) if prev_line is not None else None
                    if want is None:
                        if event["prev"] != GENESIS:
                            out["problems"].append((path, n, "the first line points to an earlier line that is not in "
                                                             "these files (give the older files too, oldest first)"))
                    elif event["prev"] != want:
                        out["problems"].append((path, n, "does not follow the line before it: that line was changed, "
                                                         "removed or added afterwards"))
                    m = _MAC_TAIL.search(line)
                    if m:
                        out["signed"] += 1
                        if key and not hmac.compare_digest(m.group(1), _mac(key, line[:m.start()] + "}")):
                            out["problems"].append((path, n, "signature does not match: the line was changed"))
                    elif key:
                        out["problems"].append((path, n, "not signed although a key is set"))
                prev_line = line
    out["head"] = line_hash(prev_line) if prev_line is not None else GENESIS
    out["ok"] = not out["problems"]
    return out


def _main(argv):
    if len(argv) < 3 or argv[1] != "verify":
        print(__doc__.strip().splitlines()[-1].strip())
        return 2
    r = verify(argv[2:])
    print(f"{r['lines']} lines: {r['chained']} chained, {r['unchained']} from before the chain, {r['signed']} signed")
    for path, n, what in r["problems"][:50]:
        print(f"  BROKEN {path}:{n}: {what}")
    print("chain intact" if r["ok"] else f"{len(r['problems'])} problem(s)")
    print("newest line's hash (keep a copy elsewhere to detect lines cut off the end):", r["head"])
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    sys.exit(_main(sys.argv))
