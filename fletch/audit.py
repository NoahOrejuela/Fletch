"""Append-only audit log. Each line carries the hash of the one before it, so an edited, removed or inserted line
breaks the chain at that point."""

from __future__ import annotations

import datetime
import hashlib
import json
import os
from pathlib import Path

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None
try:
    import msvcrt
except ImportError:  # POSIX
    msvcrt = None

GENESIS = "0" * 64


def _digest(prev: str, entry: dict) -> str:
    body = json.dumps({k: v for k, v in entry.items() if k != "hash"}, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256((prev + "\n" + body).encode()).hexdigest()


def _last_hash(path: Path) -> str:
    if not path.is_file() or path.stat().st_size == 0:
        return GENESIS
    with path.open("rb") as f:
        f.seek(max(0, path.stat().st_size - 65536))
        lines = f.read().splitlines()
    return json.loads(lines[-1])["hash"]


class Audit:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

    def write(self, kind: str, **fields) -> dict:
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            if fcntl:
                fcntl.flock(f, fcntl.LOCK_EX)  # two writers must not both chain onto the same last line
            elif msvcrt:  # the watcher and `fletch queue approve` write at once: lock byte 0 (appends still append)
                _win_lock(f.fileno())
            prev = _last_hash(self.path)
            entry = {"t": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "kind": kind,
                     **fields, "prev": prev}
            entry = json.loads(json.dumps(entry, ensure_ascii=False, default=str))  # hash exactly what is stored
            entry["hash"] = _digest(prev, entry)
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            if msvcrt and not fcntl:
                f.flush()
                os.lseek(f.fileno(), 0, os.SEEK_SET)
                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
        return entry


def _win_lock(fd: int) -> None:
    os.lseek(fd, 0, os.SEEK_SET)
    for _ in range(6):  # LK_LOCK itself retries for about 10 s: a minute in all
        try:
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            return
        except OSError:
            continue
    raise OSError("the audit log stayed locked for a minute")


def verify(path: str | Path) -> tuple[bool, str]:
    """(ok, message). The message names the first line that breaks the chain."""
    path = Path(path)
    if not path.is_file():
        return True, "no audit log yet"
    prev, n = GENESIS, 0
    with path.open(encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return False, f"line {n} is not valid JSON"
            if entry.get("prev") != prev:
                return False, f"line {n} does not follow line {n - 1}: a line was removed, inserted or reordered"
            if entry.get("hash") != _digest(prev, entry):
                return False, f"line {n} was edited"
            prev = entry["hash"]
    return True, f"{n} lines, chain intact"
