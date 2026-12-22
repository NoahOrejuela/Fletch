"""Telling the operator: the sink tool run for the events they asked to hear about, and the wait before an announced
action, during which they can stop it."""

from __future__ import annotations

import dataclasses
import time
import uuid
from pathlib import Path

from . import cases
from .rules import Config, Rule
from .scope import ScopeViolation
from .state import State, iso, write_json
from .tools import Registry, Tool, ToolError

clock, sleep = time.monotonic, time.sleep  # the notice wait; tests replace them


def sink(op, st: State, cfg: Config, rule: Rule | None, result_path: Path) -> None:
    """The operator's notifier: a tools.toml tool, so it is held to the same argument and program checks."""
    level = op.levels.get(rule.temperament if rule else "low") or next(v for k, v in op.levels.items() if k)
    level = dataclasses.replace(level, allow=frozenset(level.allow | {op.tools[cfg.sink].risk}))
    reg = Registry(op.tools, op.root, level, scope=op.scope, decide=lambda tool, args: True)
    try:
        status, text, _ = reg.call(cfg.sink, {"result": str(result_path)}, frozenset({cfg.sink}))
    except (ToolError, ScopeViolation) as exc:
        status, text = "failed", str(exc)
    st.log("unattended_sink", tool=cfg.sink, ok=status == "ok", result=text[:300])


def notify(op, st: State, cfg: Config, rule: Rule | None, event: str, body: dict) -> None:
    """Run the sink for an event the operator asked to hear about, with a small JSON file that says what happened."""
    if not cfg.sink or event not in cfg.notify or event == "result":
        return
    folder = st.root / "cases" / "notices"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{body.get('case', 'x')}-{event}-{int(time.time() * 1000)}-{uuid.uuid4().hex[:4]}.json"
    write_json(path, {"event": event, "at": iso(time.time()), **body})
    sink(op, st, cfg, rule, path)


def wait_out_notice(st: State, cfg: Config, op, rule: Rule, case: str, tool: Tool, args: dict) -> str:
    """Announce an autonomous call and wait out its notice. Returns '' to go ahead, or why it was held."""
    st.log("notice", case=case, tool=tool.name, args=args, seconds=tool.notice)
    notify(op, st, cfg, rule, "notice", {"case": case, "tool": tool.name, "args": args, "seconds": tool.notice,
                                          "hold": f"fletch case hold {case}"})
    end = clock() + tool.notice
    while True:
        if st.stop.exists():
            return "the kill switch (state/STOP) was set during its notice"
        if cases.held(st.root, case):
            return "the case was held during its notice"
        if clock() >= end:
            return ""
        sleep(min(0.5, max(0.0, end - clock())))
