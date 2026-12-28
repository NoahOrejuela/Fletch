"""The state folder: where alerts wait, what a watcher must remember between passes, the approval queue, and the locks
that keep two writers apart. Files are written whole or not at all, so a crash leaves the old one."""

from __future__ import annotations

import contextlib
import datetime
import json
import os
import time
import uuid
from pathlib import Path

from .audit import Audit


def iso(t: float) -> str:
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).isoformat(timespec="seconds")


def recent(times: list[float], seconds: float) -> list[float]:
    t = time.time()
    return [x for x in times if t - x < seconds]


def write_json(path: Path, data) -> None:
    """Whole or not at all: a crash mid-write leaves the old file."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1, default=str)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


_HELD: set[str] = set()  # the locks this process holds


class Lock:
    """One holder at a time, the same on every OS: a file created exclusively, holding the holder's pid. A lock
    whose holder is gone is taken over; a file just created and not yet written is respected for a few seconds."""

    def __init__(self, path: Path):
        self.path, self.held = Path(path), False

    def acquire(self, wait: float = 0.0) -> bool:
        end = time.monotonic() + wait
        while True:
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                if self._stale():
                    with contextlib.suppress(OSError):
                        self.path.unlink()
                    continue
                if time.monotonic() >= end:
                    return False
                time.sleep(0.1)
                continue
            with os.fdopen(fd, "w") as f:
                f.write(f"{os.getpid()}\n")
            self.held = True
            _HELD.add(str(self.path))
            return True

    def _stale(self) -> bool:
        try:
            text, age = self.path.read_text().strip(), time.time() - self.path.stat().st_mtime
        except OSError:
            return False  # gone already: the next try creates it
        if not text.isdigit():
            return age > 5  # being written right now, or left half-written by a crash long ago
        if int(text) == os.getpid():  # ours, or left by an earlier process of this number: in a container, every time
            return str(self.path) not in _HELD
        from .lebel.hive import pid_alive  # here: it brings asyncio along. os.kill(pid, 0) would kill on Windows
        return not pid_alive(int(text))

    def release(self) -> None:
        if self.held:
            with contextlib.suppress(OSError):
                if self.path.read_text().strip() == str(os.getpid()):
                    self.path.unlink()
            _HELD.discard(str(self.path))
            self.held = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.release()


class State:
    """state/inbox/{,processing,done,failed}, state/queue/, state/unattended/{ledger.json,heartbeat.json,watch.lock},
    state/STOP, and the audit log."""

    def __init__(self, state: Path):
        self.root = Path(state)
        base = self.root / "unattended"
        self.inbox, self.queue = self.root / "inbox", self.root / "queue"
        self.processing, self.done, self.failed = (self.inbox / n for n in ("processing", "done", "failed"))
        for d in (base, self.inbox, self.processing, self.done, self.failed, self.queue):
            d.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(OSError):
                os.chmod(d, 0o700)
        self.ledger_path, self.heartbeat = base / "ledger.json", base / "heartbeat.json"
        self.lock = Lock(base / "watch.lock")
        self.stop = self.root / "STOP"
        self.audit = Audit(self.root / "audit.jsonl")

    @staticmethod
    def blank() -> dict:
        return {"runs": [], "auto": [], "seen": {}, "failures": 0, "paused_until": 0, "undo": [], "claims": {},
                "lebel": {}}

    def ledger(self) -> dict:
        try:
            led = json.loads(self.ledger_path.read_text(encoding="utf-8"))
            if not isinstance(led, dict):
                raise ValueError("not an object")
        except FileNotFoundError:
            return self.blank()
        except (OSError, ValueError) as exc:  # kept aside, never silently replaced: it holds pending undos
            aside = self.ledger_path.with_name(f"ledger.corrupt-{int(time.time())}.json")
            with contextlib.suppress(OSError):
                self.ledger_path.replace(aside)
            self.log("unattended_ledger_corrupt", error=str(exc)[:200], kept_as=aside.name)
            return self.blank()
        return {**self.blank(), **led}

    def save(self, led: dict) -> None:
        write_json(self.ledger_path, led)

    def log(self, kind: str, **fields) -> None:
        self.audit.write(kind, **fields)


# ---- the approval queue ---------------------------------------------------------------------------------------------

def queue_list(state: Path | State) -> list[dict]:
    folder = state.queue if isinstance(state, State) else Path(state) / "queue"
    out = []
    for p in sorted(folder.glob("*.json")):
        with contextlib.suppress(OSError, ValueError):
            out.append(json.loads(p.read_text(encoding="utf-8")))
    return out


def enqueue(st: State, rec: dict) -> str:
    t = time.time()
    qid = f"{time.strftime('%Y%m%dT%H%M%S', time.gmtime(t))}{int(t % 1 * 1e6):06d}-{uuid.uuid4().hex[:4]}"  # sorts in order
    rec = {"id": qid, "status": "pending", "created": iso(t), **rec}
    with os.fdopen(os.open(st.queue / f"{qid}.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        json.dump(rec, f, indent=1)
    return qid
