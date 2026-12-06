"""Write a state file all at once, safely when several processes write it.

Every state file used to be written through `<file>.tmp` and a rename. The web app (two workers) and the agent runner
can write the same file, and with one shared temporary name one writer's rename took the other's half-written file or
failed ("provider check result not saved: No such file or directory: ...provider_check.json.tmp", seen on the lab hub).
Here each write gets its own temporary file in the same folder, so the rename is still atomic and writers never share.

`mode` is set explicitly: some files are written by the root-run agents and read by the dashboard's own user (0o644),
others hold settings only their owner should read (0o600).
"""
import json
import os
import tempfile


def write_text(path: str, text: str, mode: int = 0o644) -> None:
    """Replace `path` with `text` in one step: readers see the old file or the new one, never a part of it."""
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + os.path.basename(path) + ".", suffix=".tmp", dir=folder)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)                     # before any data is written, so it is never readable more widely
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_json(path: str, obj, mode: int = 0o644, **dump_kwargs) -> None:
    """write_text for a JSON document (json.dumps keyword arguments such as indent pass through)."""
    write_text(path, json.dumps(obj, **dump_kwargs), mode=mode)
