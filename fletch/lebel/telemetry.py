"""Telemetry: one JSON line per event, append-only, size-capped, written in batches.

Nothing legitimate reaches a decoy, so every request line is worth keeping. Lines are buffered and written together
at most FLUSH_AFTER seconds later (or once BATCH lines are waiting), which costs one open, one fstat and one write per
batch instead of per line. Anything an analyst must see at once is written at once: canary hits, autoscuttle and
lifecycle lines. The file is reopened for every batch, so an external rotator can move it away at any moment.

Past the cap, request lines stop being written one by one: one `telemetry_capped` line, then one `count` line per
minute. Lifecycle lines (and a scuttle that shuts a decoy down) are always written.

NOT_TOUCHES lists the lines that do not mean someone touched a decoy.
"""
from __future__ import annotations

import asyncio
import json
import os
import time

from . import TELEMETRY_SCHEMA

LIFECYCLE = ("up", "down", "rearm", "error")
BOOKKEEPING = ("telemetry_capped", "count")
NOT_TOUCHES = LIFECYCLE + BOOKKEEPING
URGENT = ("hit", "autoscuttle") + LIFECYCLE  # written without waiting for the batch
FLUSH_AFTER, BATCH = 0.2, 256

_second, _stamp_cache = -1, ""


def stamp() -> str:
    global _second, _stamp_cache
    t = time.time()
    s = int(t)
    if s != _second:  # strftime once per second, not once per line
        _second, _stamp_cache = s, time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(s))
    return f"{_stamp_cache}.{int(t * 1000) % 1000:03d}Z"


class Telemetry:
    """Single-threaded: call it from the hive's event loop (or from plain code, where it writes at once)."""

    def __init__(self, path: str, cap_bytes: int | None = None, *, hive: str = ""):
        self.path, self.cap, self.hive = str(path), cap_bytes, hive
        self.buf: list[tuple[dict, bool]] = []
        self.capped, self.minute, self.count = False, "", 0
        self._timer = None
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)

    def write(self, *, always: bool = False, **fields) -> None:
        self.buf.append(({"ts": stamp(), "v": TELEMETRY_SCHEMA, "hive": self.hive, **fields}, always))
        if always or fields.get("event") in URGENT or len(self.buf) >= BATCH:
            self.flush()
            return
        if self._timer is None:
            try:
                self._timer = asyncio.get_running_loop().call_later(FLUSH_AFTER, self.flush)
            except RuntimeError:  # no loop: write now
                self.flush()

    def flush(self, *, counts: bool = False) -> None:
        """Write what is waiting. counts: also close out a per-minute count (on stop, rearm, rotation)."""
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        if not self.buf and not (counts and self.count):
            return
        pending, self.buf = self.buf, []
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        try:
            size = os.fstat(fd).st_size
            out: list[str] = []

            def emit(rec: dict, line: str = "") -> None:
                nonlocal size
                line = line or json.dumps(rec, ensure_ascii=True) + "\n"
                out.append(line)
                size += len(line)

            def close_count() -> None:
                if self.count:
                    emit({"ts": self.minute, "v": TELEMETRY_SCHEMA, "hive": self.hive, "event": "count",
                          "requests": self.count})
                    self.count = 0

            for rec, always in pending:
                line = json.dumps(rec, ensure_ascii=True) + "\n"  # serialised once
                over = bool(self.cap) and size + len(line) > self.cap
                if over and not (always or rec.get("event") in LIFECYCLE):
                    if not self.capped:
                        self.capped = True
                        emit({"ts": rec["ts"], "v": TELEMETRY_SCHEMA, "hive": self.hive, "event": "telemetry_capped",
                              "cap_bytes": self.cap,
                              "note": "further requests are counted per minute, not logged one by one"})
                    minute = rec["ts"][:16]
                    if minute != self.minute:
                        close_count()
                    self.minute, self.count = minute, self.count + 1
                    continue
                if self.capped and not over:  # back under the cap: the file was rotated
                    close_count()
                    self.capped = False
                emit(rec, line)
            if counts:
                close_count()
            if out:
                os.write(fd, "".join(out).encode("ascii"))
        finally:
            os.close(fd)
