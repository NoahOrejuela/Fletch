"""Telemetry: one JSON line per event, append-only, size-capped, written in batches.

Nothing legitimate reaches a decoy, so every request line is worth keeping. Lines are buffered and written together
at most FLUSH_AFTER seconds later (or once BATCH lines are waiting), which costs one open, one fstat and one write per
batch instead of per line. Anything an analyst must see at once is written at once: canary hits, autoscuttle and
lifecycle lines. The file is reopened for every batch, so an external rotator can move it away at any moment.

Past the cap, request lines stop being written one by one: one `telemetry_capped` line, then one `count` line per
minute. Lifecycle lines (and a scuttle that shuts a decoy down) are always written.

Every line carries `prev`: the first 16 hex digits of the SHA-256 of the line before it, exactly as written (without
its newline). An edited, removed, inserted or reordered line breaks the chain there; `verify` finds it. The chain
continues across restarts (the last line is read back) and across rotation (the next file starts from the last line
of the one before). It cannot stop someone with write access from rewriting every line after the last point anyone
recorded the head: so the report prints the head (the full SHA-256 of the last line), and Fletch keeps that output as
evidence, which anchors the chain at every read.

NOT_TOUCHES lists the lines that do not mean someone touched a decoy. A `session` line (one connection's duration,
bytes and request gaps) is not a touch of its own, except when it is the only line for that connection (`requests`
is 0: someone connected and sent nothing a decoy could parse).
"""
from __future__ import annotations

import asyncio
import errno
import gzip
import hashlib
import json
import os
import time

from . import TELEMETRY_SCHEMA

LIFECYCLE = ("up", "down", "rearm", "error")
BOOKKEEPING = ("telemetry_capped", "count")
NOT_TOUCHES = LIFECYCLE + BOOKKEEPING
URGENT = ("hit", "autoscuttle") + LIFECYCLE  # written without waiting for the batch
FLUSH_AFTER, BATCH = 0.2, 256
KEEP = 4096  # lines kept while the disk refuses them
GENESIS = "0" * 16


def link(line: bytes | str) -> str:
    """The `prev` value the next line must carry."""
    return line_hash(line)[:16]


def line_hash(line: bytes | str) -> str:
    data = line.encode() if isinstance(line, str) else line
    return hashlib.sha256(data.rstrip(b"\r\n")).hexdigest()


def last_line(path: str) -> bytes:
    try:
        with open(path, "rb") as f:
            end = f.seek(0, os.SEEK_END)
            f.seek(max(0, end - 65536))
            lines = f.read().splitlines()
    except OSError:
        return b""
    return next((l for l in reversed(lines) if l.strip()), b"")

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
        self.urgent = False  # set by a caller to have the next write go out at once (e.g. an intel match)
        self.failed = False  # the last write did
        self.wrote = False  # once: a log that never could be written stops the hive at its start
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self._resume()

    def _resume(self) -> None:
        """Take the chain up from what the file really holds: at the start, and after a write that failed."""
        last = last_line(self.path)
        self.head, self.head_full = GENESIS, ""
        if last:  # continue the chain of a file written before; only an older, unchained file starts a new one
            try:
                rec = json.loads(last)
                chained = not isinstance(rec, dict) or "prev" in rec
            except ValueError:
                chained = True  # a line cut short by a crash: link to it as it is, so nothing goes unnoticed
            if chained:
                self.head, self.head_full = link(last), line_hash(last)
            with open(self.path, "rb+") as f:  # a crash can leave the last line without its newline
                f.seek(-1, os.SEEK_END)
                if f.read(1) != b"\n":
                    f.write(b"\n")

    def write(self, *, always: bool = False, **fields) -> None:
        self.buf.append(({"ts": stamp(), "v": TELEMETRY_SCHEMA, "hive": self.hive, **fields}, always))
        if always or self.urgent or fields.get("event") in URGENT or len(self.buf) >= BATCH:
            self.urgent = False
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
        try:
            self._write(pending, counts)
            self.wrote, self.failed = True, False
        except OSError:  # a full disk, say: the decoys go on, and these lines are tried again with the next
            if not self.wrote:
                raise
            self.buf, self.failed = pending[-KEEP:], True

    def _write(self, pending: list[tuple[dict, bool]], counts: bool) -> None:
        if self.failed:  # it may have left half a line
            self._resume()
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        try:
            size = os.fstat(fd).st_size
            out: list[str] = []

            def emit(rec: dict, line: str = "") -> None:
                nonlocal size
                if not line:
                    rec["prev"] = self.head
                    line = json.dumps(rec, ensure_ascii=True) + "\n"
                out.append(line)
                size += len(line)
                self.head_full = line_hash(line)
                self.head = self.head_full[:16]

            def close_count() -> None:
                if self.count:
                    emit({"ts": self.minute, "v": TELEMETRY_SCHEMA, "hive": self.hive, "event": "count",
                          "requests": self.count})
                    self.count = 0

            for rec, always in pending:
                rec["prev"] = self.head
                line = json.dumps(rec, ensure_ascii=True) + "\n"  # serialised once (twice only after a rotation)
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
                    if self.count:
                        close_count()
                        line = ""  # the count line moved the head: link this one to it
                    self.capped = False
                emit(rec, line)
            if counts:
                close_count()
            data = "".join(out).encode("ascii")
            if data and os.write(fd, data) != len(data):  # a disk that fills up takes part of it
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        finally:
            os.close(fd)


# ---- verification ---------------------------------------------------------------------------------------------------

def _raw_lines(path: str):
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rb") as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip(b"\r\n")
            if line.strip():
                yield n, line


def verify(paths) -> dict:
    """Check the chain over one or more files, given oldest first (rotated files, then the live one).

    Lines from before chaining began (no `prev`) are counted, not judged. The first chained line may continue an
    earlier file that was not given: its `prev` is reported as `starts_from`. A file whose first line has an
    all-zero `prev` starts a new chain (a hive started after its log was rotated away): counted as `restarts`,
    because lines removed just before one cannot be detected. Anywhere else an all-zero `prev` is a break. A line
    that is not JSON (cut short by a crash) is `damaged`: its own `prev` cannot be read, but the next line must
    still link to it. Returns {"ok", "lines", "chained", "unchained", "restarts", "damaged", "starts_from", "head",
    "break": {"file", "line", "why"} or None}."""
    res = {"ok": True, "lines": 0, "chained": 0, "unchained": 0, "restarts": 0, "damaged": 0, "starts_from": "",
           "head": "", "break": None}
    expect = None

    def broken(path, n, why):
        res["ok"], res["break"] = False, {"file": str(path), "line": n, "why": why}
        return res

    for path in paths:
        first_in_file = True
        for n, raw in _raw_lines(str(path)):
            res["lines"] += 1
            try:
                rec = json.loads(raw)
            except ValueError:
                rec = None
            if not isinstance(rec, dict):
                if expect is None:
                    res["unchained"] += 1
                    continue
                res["damaged"] += 1
            else:
                prev = rec.get("prev")
                if prev is None:
                    if expect is not None:
                        return broken(path, n, "the chain stops: this line has no `prev`")
                    res["unchained"] += 1
                    continue
                if expect is None:
                    res["starts_from"] = prev
                elif prev == GENESIS and first_in_file:
                    res["restarts"] += 1
                elif prev != expect:
                    why = ("a new chain starts inside a file: lines before it were replaced, or the writer lost "
                           "the file's last line" if prev == GENESIS else
                           "does not follow the line before it: a line before it was edited, removed or inserted, "
                           "or this one was")
                    return broken(path, n, why)
            first_in_file = False
            res["chained"] += 1
            res["head"] = line_hash(raw)
            expect = res["head"][:16]
    return res
