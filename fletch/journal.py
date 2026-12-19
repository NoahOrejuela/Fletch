"""The case journal: what a pursuit planned, approved, started, finished, verified and undid, one line per event.

state/cases/<id>.journal.jsonl is appended and synced to disk before the step it records goes ahead, so a crash at any
point leaves a record of what may already have happened. A case's state is never stored on its own; it is worked out
by replaying the journal (`replay`), so there is nothing to drift out of step with it.

An action moves through: planned -> approved -> started -> done | failed -> verified | unverified -> undone. One that
started and never finished (the watcher was killed while the tool ran) is checked on recovery, never run again: its
verify check says whether it took effect, and when the check cannot tell, the case pauses as uncertain for a person.
"""

from __future__ import annotations

import contextlib
import datetime
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from .cases import case_dir, check_id

ACTION_STATES = ("planned", "approved", "started", "done", "failed", "verified", "unverified", "undone",
                 "undo_failed", "rehearsed", "refused", "queued")
OPEN = ("pursuing", "paused", "contained")  # a pursuit in one of these owns its host: a second alert attaches to it


def path(state: Path, case: str) -> Path:
    return case_dir(state) / f"{check_id(case)}.journal.jsonl"


def _iso(t: float) -> str:
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).isoformat(timespec="seconds")


def append(root: Path, case: str, event: str, /, **fields) -> dict:
    """One event, synced before returning: the caller acts only once its intent is on disk."""
    t = time.time()
    rec = {"t": _iso(t), "ts": t, "event": event, **fields}
    p = path(root, case)
    with open(p, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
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
    state: str = "planned"
    disruptive: bool = False
    undo: str = ""
    provenance: dict = field(default_factory=dict)  # argument -> {"id", "quote"}
    temperament: str = ""
    t: float = 0  # when it reached its current state
    done_at: float = 0  # when it ran (0: never ran)
    result: str = ""

    @property
    def in_effect(self) -> bool:
        """It ran and has not been undone: release has something to reverse."""
        return self.state in ("done", "verified", "unverified", "undo_failed")


@dataclass
class Case:
    id: str
    state: str = ""  # '' (no pursuit) | pursuing | paused | contained | released | skipped | closed
    plan: dict = field(default_factory=dict)  # the open event: everything the pursuit needs, so it can resume
    phase: str = ""
    actions: dict[str, Action] = field(default_factory=dict)
    paused_why: str = ""
    refusals: int = 0  # second-key refusals
    attached: list[str] = field(default_factory=list)
    opened: float = 0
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

    def done_like(self, tool: str, args: dict) -> Action | None:
        """The same call already ran (or is running): never twice."""
        return next((a for a in self.actions.values() if a.tool == tool and a.args == args
                     and a.state in ("started", "done", "verified", "unverified", "undo_failed")), None)


def replay(state: Path, case: str) -> Case:
    c = Case(case)
    for e in read(state, case):
        c.events.append(e)
        ev = e.get("event")
        if ev == "open":
            c.state, c.plan, c.opened = "pursuing", e, e.get("ts", 0)
        elif ev == "skipped":
            c.state = c.state or "skipped"
        elif ev == "scoped":
            c.plan = {**c.plan, "targets": e.get("targets", c.plan.get("targets", []))}
            c.scope_counts = e.get("counts", {})
        elif ev == "phase":
            c.phase = e.get("phase", "")
        elif ev == "action":
            a = c.actions.get(e["id"])
            if a is None:
                a = c.actions[e["id"]] = Action(e["id"], e.get("tool", ""), e.get("args", {}))
            for k in ("tool", "args", "target", "source", "disruptive", "undo", "provenance", "temperament"):
                if k in e:
                    setattr(a, k, e[k])
            a.state, a.t = e.get("state", a.state), e.get("ts", 0)
            if a.state in ("done", "failed"):
                a.done_at = e.get("ts", 0)
            a.result = e.get("result", a.result)
        elif ev == "key" and e.get("answer") == "refuse":
            c.refusals += 1
        elif ev == "paused":
            c.state, c.paused_why = "paused", e.get("why", "")
        elif ev == "resumed":
            c.state, c.paused_why, c.refusals = "pursuing", "", 0
        elif ev == "contained":
            c.state, c.contained_at = "contained", e.get("ts", 0)
        elif ev == "recheck":
            c.rechecks += 1
            c.scope_counts = {**c.scope_counts, **e.get("counts", {})}
        elif ev == "reminder":
            c.reminded = e.get("ts", 0)
        elif ev == "released":
            c.state = "released" if not c.in_effect() else c.state
        elif ev == "closed":
            c.state = "closed"
        elif ev == "attached":
            c.attached.append(e.get("alert", ""))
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


def every(state: Path) -> list[Case]:
    return [replay(state, p.name[: -len(".journal.jsonl")]) for p in sorted(case_dir(state).glob("*.journal.jsonl"))]


def iso(t: float) -> str:
    return _iso(t) if t else ""
