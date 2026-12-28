"""The case journal: what a pursuit planned, approved, started, finished, verified and undid, one line per event.

state/cases/<id>.journal.jsonl is appended and synced to disk before the step it records goes ahead, so a crash at any
point leaves a record of what may already have happened. A case's state is never stored on its own; it is worked out
by replaying the journal (`replay`), so there is nothing to drift out of step with it.

An action moves through: approved -> started -> done -> verified | unverified | failed -> undone | undo_failed.
`failed` means the tool failed and its check shows no effect; a tool that failed (or was killed, or timed out) and may
have worked all the same is `unverified`, so release still covers it. One that started and never finished (the watcher
was killed while the tool ran) is checked on recovery, never run again. A change found gone later is `lapsed`.
Others: refused (a check said no), queued (for a person), rehearsed.
"""

from __future__ import annotations

import contextlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from .cases import case_dir, check_id
from .state import iso

IN_EFFECT = ("started", "done", "verified", "unverified", "undo_failed")
OPEN = ("pursuing", "paused", "contained")  # a pursuit in one of these owns its host: a second alert attaches to it


def path(state: Path, case: str) -> Path:
    return case_dir(state) / f"{check_id(case)}.journal.jsonl"


def append(root: Path, case: str, event: str, /, **fields) -> dict:
    """One event, synced before returning: the caller acts only once its intent is on disk."""
    t = time.time()
    rec = {"t": iso(t), "ts": t, "event": event, **fields}
    p = path(root, case)
    with open(p, "a+b") as f:
        torn = f.seek(0, os.SEEK_END) and f.seek(-1, os.SEEK_END) >= 0 and f.read(1) != b"\n"  # a crash cut a line short:
        f.write((("\n" if torn else "") + json.dumps(rec, ensure_ascii=False, default=str) + "\n").encode())  # not this one too
        f.flush()
        os.fsync(f.fileno())
    return rec


def read(state: Path, case: str) -> list[dict]:
    """Every whole line; a line a crash cut short is skipped (its step never went ahead: the sync comes first)."""
    try:
        raw = path(state, case).read_bytes()
    except FileNotFoundError:
        return []
    out = []
    for line in raw.split(b"\n"):
        with contextlib.suppress(ValueError):
            if line.strip():
                out.append(json.loads(line))
    return out


@dataclass
class Action:
    id: str
    tool: str
    args: dict
    target: str = ""
    source: str = "pursuit"  # pursuit | rule (a rule's `auto` call during the run)
    state: str = "approved"
    disruptive: bool = False
    undo: str = ""
    provenance: dict = field(default_factory=dict)  # argument -> {"id", "quote"}
    temperament: str = ""
    t: float = 0  # when it reached its current state
    done_at: float = 0  # when it started to run (0: never ran)
    result: str = ""

    @property
    def in_effect(self) -> bool:
        """It ran, or may have, and has not been undone: release has something to reverse."""
        return self.state in IN_EFFECT


@dataclass
class Case:
    id: str
    state: str = ""  # '' (no pursuit) | pursuing | paused | contained | released | skipped | closed
    plan: dict = field(default_factory=dict)  # the open event: everything the pursuit needs, so it can resume
    phase: str = ""
    phases_done: set[str] = field(default_factory=set)  # since the case was opened or last resumed
    actions: dict[str, Action] = field(default_factory=dict)
    paused_why: str = ""
    refusals: int = 0  # second-key refusals
    since: float = 0  # when the pursuit started, or carried on after a resume: its time limit counts from here
    contained_at: float = 0
    rechecks: int = 0
    reminded: float = 0
    scope_counts: dict = field(default_factory=dict)  # search -> lines with its indicator, when scoped
    events: list[dict] = field(default_factory=list)

    @property
    def host(self) -> str:
        return str(self.plan.get("host", ""))

    def in_effect(self) -> list[Action]:
        return [a for a in self.actions.values() if a.in_effect]

    def standing(self, tool: str, target: str) -> Action | None:
        """The pursuit's own action with this tool on this target, if it is in effect: never done twice."""
        return next((a for a in self.in_effect() if a.source == "pursuit" and a.tool == tool
                     and a.target.lower() == target.lower()), None)


def replay(state: Path, case: str) -> Case:
    c = Case(case)
    for e in read(state, case):
        c.events.append(e)
        ev = e.get("event")
        if ev == "open":
            c.state, c.plan, c.since = "pursuing", e, e.get("ts", 0)
        elif ev == "skipped":
            c.state = c.state or "skipped"
        elif ev == "scoped":
            c.plan = {**c.plan, "targets": e.get("targets", c.plan.get("targets", []))}
            c.scope_counts = e.get("counts", {})
        elif ev == "phase":
            c.phase = e.get("phase", "")
            c.since = c.since or e.get("ts", 0)
            if e.get("status") == "done":
                c.phases_done.add(c.phase)
        elif ev == "action":
            a = c.actions.get(e["id"])
            if a is None:
                a = c.actions[e["id"]] = Action(e["id"], e.get("tool", ""), e.get("args", {}))
            for k in ("tool", "args", "target", "source", "disruptive", "undo", "provenance", "temperament"):
                if k in e:
                    setattr(a, k, e[k])
            a.state, a.t = e.get("state", a.state), e.get("ts", 0)
            if a.state == "started":
                a.done_at = e.get("ts", 0)
            a.result = e.get("result", a.result)
        elif ev == "key" and e.get("answer") == "refuse":
            c.refusals += 1
        elif ev == "paused":
            c.state, c.paused_why = "paused", e.get("why", "")
        elif ev == "resumed":
            c.state, c.paused_why, c.refusals = "pursuing", "", 0
            c.phases_done, c.since = set(), 0  # looked at afresh, with its time again, whatever happened meanwhile
            c.plan = {**c.plan, "fingerprint": ""}  # and on the settings as they are when it carries on (replanned)
        elif ev == "replanned":
            c.plan = {**c.plan, "fingerprint": e.get("fingerprint", ""), "pursue": e.get("pursue", {})}
        elif ev == "contained":
            c.state, c.contained_at, c.rechecks = "contained", e.get("ts", 0), 0
        elif ev == "recheck":
            c.rechecks += 1
            c.scope_counts = {**c.scope_counts, **e.get("counts", {})}
        elif ev == "reminder":
            c.reminded = e.get("ts", 0)
        elif ev == "released":
            c.state = "released" if not c.in_effect() else c.state
        elif ev == "closed":
            c.state = "closed"
    return c


def open_on(state: Path, host: str) -> Case | None:
    """The open pursuit that owns this host, if any."""
    if not host:
        return None
    for p in sorted(case_dir(state).glob("*.journal.jsonl")):
        c = replay(state, p.name[: -len(".journal.jsonl")])
        if c.state in OPEN and (c.host.lower() == host.lower()
                                or host.lower() in [t.lower() for t in c.plan.get("targets", [])]):
            return c
    return None


def queued_as(state: Path, case: str, qid: str) -> Action | None:
    """The case's action that waits for a person under this queue id."""
    return next((a for a in replay(state, case).actions.values() if a.state == "queued" and a.result == qid), None)


def every(state: Path) -> list[Case]:
    return [replay(state, p.name[: -len(".journal.jsonl")]) for p in sorted(case_dir(state).glob("*.journal.jsonl"))]

