"""Findings waiting to be sent to the hub (install test, 2026-12-04).

When the hub could not be reached, the agent runner kept unsent findings in a list in memory: at most 500, gone after a
reboot, and only re-sent after the NEXT new finding got through. A node that lost its hub overnight and was then
restarted lost everything it saw in between.

Now an unsent finding is written to a small SQLite file on this machine and the runner retries on a timer (every 30
seconds), whether or not anything new is found.

    add(payload)      keep one finding to send later (oldest are dropped past SSAI_OUTBOX_MAX, default 5000)
    peek(limit)       the oldest waiting findings, as (id, payload, queued_at, attempts)
    bump(id)          count one more server error for this finding; returns the new count
    remove(id)        forget one finding once the hub has it (or refused it for good)
    count()           how many are waiting
    dropped()         how many were dropped because the outbox was full (since it was created)

File: instance/outbox.db, owner-only (0600). The payloads can hold a device's real LAN address (the admin-only
`real_url` field), so unlike the agent state store this file is not readable by the web app's account.

Failure policy: same as the state store. If the file cannot be used, the findings are kept in memory instead (the old
behaviour), so this can only ever do better than before, never worse.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
from collections import deque
from datetime import datetime, timezone
from typing import List, Optional, Tuple

log = logging.getLogger("outbox")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS outbox (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    queued_at TEXT NOT NULL,
    payload   TEXT NOT NULL,             -- JSON, exactly what would have been POSTed to /api/threats/
    attempts  INTEGER NOT NULL DEFAULT 0 -- times the hub answered this one with a server error (see bump)
);
CREATE TABLE IF NOT EXISTS outbox_meta (
    key   TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
"""
DEFAULT_MAX = 5000
MEMORY_MAX = 500                       # the in-memory fallback keeps the old limit


def max_items() -> int:
    try:
        return max(10, int(os.environ.get("SSAI_OUTBOX_MAX", DEFAULT_MAX)))
    except ValueError:
        return DEFAULT_MAX


def default_path() -> str:
    if os.environ.get("SSAI_OUTBOX_DB"):                # tests, or an operator who wants it elsewhere
        return os.environ["SSAI_OUTBOX_DB"]
    try:
        import ssai_config
        return os.path.join(ssai_config.INSTANCE_DIR, "outbox.db")
    except ImportError:
        return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "instance", "outbox.db")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Outbox:
    """One SQLite file, one connection guarded by one lock (findings arrive a few at a time, so this is plenty)."""

    def __init__(self, path: Optional[str] = None):
        self.path = path or default_path()
        self._lock = threading.Lock()
        self._conn: Optional[sqlite3.Connection] = None
        self._memory: deque = deque(maxlen=MEMORY_MAX)     # used only while the file cannot be
        self._memory_next = -1                             # negative ids, so they never clash with file rows
        self._warned = False

    # ── plumbing ────────────────────────────────────────────────────────────
    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            old_umask = os.umask(0o077)                    # created owner-only, never readable for a moment
            try:
                c = sqlite3.connect(self.path, timeout=10, check_same_thread=False)
                c.execute("PRAGMA journal_mode=DELETE")
                c.executescript(_SCHEMA)
                c.commit()
            finally:
                os.umask(old_umask)
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
            self._conn = c
        return self._conn

    def _fail(self, what: str, exc: BaseException) -> None:
        if not self._warned:
            self._warned = True
            log.warning(f"outbox file {self.path} unusable ({what}: {type(exc).__name__}: {exc}); "
                        f"keeping unsent findings in memory (at most {MEMORY_MAX}, lost on restart)")

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    # ── public ──────────────────────────────────────────────────────────────
    def add(self, payload: dict) -> bool:
        """Keep one finding to send later. Returns True when it was saved to disk, False when only kept in memory."""
        with self._lock:
            try:
                c = self._db()
                c.execute("INSERT INTO outbox (queued_at, payload) VALUES (?, ?)", (_now(), json.dumps(payload)))
                over = c.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] - max_items()
                if over > 0:                                   # full: the oldest go first, and the loss is counted
                    c.execute("DELETE FROM outbox WHERE id IN (SELECT id FROM outbox ORDER BY id LIMIT ?)", (over,))
                    c.execute("INSERT INTO outbox_meta (key, value) VALUES ('dropped', ?) "
                              "ON CONFLICT(key) DO UPDATE SET value = value + excluded.value", (over,))
                    log.warning(f"outbox full ({max_items()} findings waiting); dropped the {over} oldest")
                c.commit()
                return True
            except Exception as exc:                           # noqa: BLE001 -- never lose the finding over this
                self._fail("write", exc)
                self._memory.append([self._memory_next, payload, _now(), 0])
                self._memory_next -= 1
                return False

    def peek(self, limit: int = 50) -> List[Tuple[int, dict, str, int]]:
        """The oldest waiting findings first: [(id, payload, queued_at, attempts)]. Findings held in memory come first."""
        with self._lock:
            out = [tuple(m) for m in list(self._memory)[:limit]]
            if len(out) >= limit:
                return out
            try:
                rows = self._db().execute("SELECT id, payload, queued_at, attempts FROM outbox ORDER BY id LIMIT ?",
                                          (limit - len(out),)).fetchall()
            except Exception as exc:                           # noqa: BLE001
                self._fail("read", exc)
                return out
            for rid, text, queued_at, attempts in rows:
                try:
                    out.append((rid, json.loads(text), queued_at, int(attempts or 0)))
                except ValueError:                             # a damaged row can never be sent: drop it
                    self._db().execute("DELETE FROM outbox WHERE id = ?", (rid,))
                    self._db().commit()
            return out

    def bump(self, item_id: int) -> int:
        """The hub answered this finding with a server error: count it. Returns the new count (0 if unknown)."""
        with self._lock:
            if item_id < 0:
                for m in self._memory:
                    if m[0] == item_id:
                        m[3] += 1
                        return m[3]
                return 0
            try:
                c = self._db()
                c.execute("UPDATE outbox SET attempts = attempts + 1 WHERE id = ?", (item_id,))
                c.commit()
                row = c.execute("SELECT attempts FROM outbox WHERE id = ?", (item_id,)).fetchone()
                return int(row[0]) if row else 0
            except Exception as exc:                           # noqa: BLE001
                self._fail("write", exc)
                return 0

    def remove(self, item_id: int) -> None:
        with self._lock:
            if item_id < 0:
                self._memory = deque((m for m in self._memory if m[0] != item_id), maxlen=MEMORY_MAX)
                return
            try:
                c = self._db()
                c.execute("DELETE FROM outbox WHERE id = ?", (item_id,))
                c.commit()
            except Exception as exc:                           # noqa: BLE001 -- sent twice is better than lost
                self._fail("delete", exc)

    def count(self) -> int:
        with self._lock:
            n = len(self._memory)
            try:
                n += self._db().execute("SELECT COUNT(*) FROM outbox").fetchone()[0]
            except Exception as exc:                           # noqa: BLE001
                self._fail("count", exc)
            return n

    def dropped(self) -> int:
        with self._lock:
            try:
                row = self._db().execute("SELECT value FROM outbox_meta WHERE key = 'dropped'").fetchone()
                return int(row[0]) if row else 0
            except Exception as exc:                           # noqa: BLE001
                self._fail("read", exc)
                return 0


_BOX: Optional[Outbox] = None
_BOX_LOCK = threading.Lock()


def box() -> Outbox:
    """The process-wide outbox at the default path."""
    global _BOX
    if _BOX is None:
        with _BOX_LOCK:
            if _BOX is None:
                _BOX = Outbox()
    return _BOX
