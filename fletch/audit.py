"""Append-only audit log. Each line carries the hash of the one before it, so an edited, removed or inserted line
breaks the chain at that point."""

from __future__ import annotations

import contextlib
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


def _last_hash(path: Path) -> tuple[str, bool]:
    """(hash of the last whole line, whether the file ends mid-line). A crash can cut the last line short: the next
    one goes on a line of its own and follows the last whole one, so the log keeps working and `verify` still names
    the damaged line."""
    size = path.stat().st_size if path.is_file() else 0
    for back in (65536, size):  # the tail is enough unless its last line is longer than that
        if not size:
            break
        with path.open("rb") as f:
            f.seek(max(0, size - back))
            data = f.read()
        for line in reversed(data.splitlines()):
            with contextlib.suppress(ValueError, KeyError, TypeError):
                return json.loads(line)["hash"], not data.endswith(b"\n")
    return GENESIS, bool(size)


class Audit:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

    def write(self, kind: str, **fields) -> dict:
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f, _win_lock(self.path):
            if fcntl:
                fcntl.flock(f, fcntl.LOCK_EX)  # two writers must not both chain onto the same last line
            prev, torn = _last_hash(self.path)
            entry = {"t": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "kind": kind,
                     **fields, "prev": prev}
            entry = json.loads(json.dumps(entry, ensure_ascii=False, default=str))  # hash exactly what is stored
            entry["hash"] = _digest(prev, entry)
            f.write(("\n" if torn else "") + json.dumps(entry, ensure_ascii=False) + "\n")
        return entry


@contextlib.contextmanager
def _win_lock(log: Path):
    """Windows: the watcher and `fletch queue approve` may write at once. Windows locks are mandatory, so the lock is
    taken on a sidecar file, never on the log itself, which the writer must still read to chain onto its last line.
    Elsewhere flock on the log does the same, and this does nothing."""
    if fcntl or not msvcrt:
        yield
        return
    fd = os.open(f"{log}.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        for attempt in range(6):  # LK_LOCK itself retries for about 10 s: a minute in all
            try:
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                break
            except OSError:
                if attempt == 5:
                    raise OSError("the audit log stayed locked for a minute") from None
        try:
            yield
        finally:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    finally:
        os.close(fd)


def entries(path: str | Path) -> list[dict]:
    """Every whole line, in order; one a crash cut short is left out (`verify` reports it)."""
    out = []
    if Path(path).is_file():
        for line in Path(path).read_text(encoding="utf-8", errors="replace").split("\n"):  # splitlines() breaks at U+2028 too
            with contextlib.suppress(ValueError):
                out.append(json.loads(line))
    return out


def verify(path: str | Path) -> tuple[bool, str]:
    """(ok, message). The message names the first line that breaks the chain, or the lines a crash cut short."""
    path = Path(path)
    if not path.is_file():
        return True, "no audit log yet"
    prev, n, damaged = GENESIS, 0, []
    with path.open(encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f, 1):
            try:
                entry = json.loads(line)
            except ValueError:
                damaged.append(n)  # the next line must still follow the last whole one
                continue
            if entry.get("prev") != prev:
                return False, f"line {n} does not follow line {n - 1}: a line was removed, inserted or reordered"
            if entry.get("hash") != _digest(prev, entry):
                return False, f"line {n} was edited"
            prev = entry["hash"]
    if damaged:
        return False, (f"line {', '.join(map(str, damaged[:5]))} is not valid JSON (cut short by a crash, or damaged); "
                       f"the other {n - len(damaged)} lines chain intact")
    return True, f"{n} lines, chain intact"
