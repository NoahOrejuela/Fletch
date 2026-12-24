"""`fletch doctor`: every check at once, each failure with its fix. Exit 0 when nothing failed, 1 otherwise."""
from __future__ import annotations

import json
import os
import shutil
import socket
import sys
import sysconfig
import time
from pathlib import Path

from . import __version__, config, preflight
from .model import Model
from .preflight import Check, set_var

MARK = {"ok": "ok  ", "warn": "warn", "fail": "FAIL", "info": "--  "}


def _path_check() -> Check:
    if shutil.which("fletch"):
        return Check("ok", f"`fletch` is on PATH ({shutil.which('fletch')})")
    dirs = {sysconfig.get_path("scripts")}
    try:
        dirs.add(sysconfig.get_path("scripts", f"{os.name}_user"))
    except KeyError:
        pass
    shown = " or ".join(sorted(d for d in dirs if d))
    return Check("warn", "`fletch` is not on PATH",
                 f"run `python -m fletch ...` instead (same commands), or add {shown} to PATH")


def _operator_checks(root: Path) -> tuple[list[Check], object]:
    try:
        op = config.load(root)
    except config.MissingOperator as exc:
        return [Check("fail", str(exc).split(". ")[0], str(exc).split(". ", 1)[-1], 2)], None
    except (ValueError, OSError) as exc:
        return [Check("fail", f"operator folder {root}: {exc}", "fix the file it names, then `fletch skills --lint`",
                      2)], None
    out = [Check("ok", f"operator folder {root} ({len(op.skills)} skills, {len(op.tools)} tools)")]
    problems = op.problems()
    out += [Check("fail", f"skills lint: {p}", "", 2) for p in problems] or [Check("ok", "skills lint: no problems")]
    return out, op


def _state_check(state: Path) -> Check:
    try:
        state.mkdir(parents=True, exist_ok=True)
        probe = state / ".doctor"
        probe.write_text("ok")
        probe.unlink()
        return Check("ok", f"state folder {state} is writable")
    except OSError as exc:
        return Check("fail", f"state folder {state} is not writable: {exc.strerror or exc}",
                     "pass --state PATH to a folder you can write", 2)


def _intel_check(root: Path) -> Check:
    from .fingerprint import Intel
    intel = Intel(root)
    if not intel:
        return Check("info", "intel: no framework indicator set (fingerprinting is off)",
                     "fletch intel import PATH-TO-agentic-attack-detections")
    return Check("ok", f"intel: {intel.pinned()}")


def _lebel_checks(root: Path) -> list[Check]:
    hive_dir = root / "lebel"
    if not hive_dir.is_dir():
        return []
    try:
        from .lebel.profile import load_hive
        hive = load_hive(hive_dir, canary="DOCTOR0")
    except Exception as exc:  # a broken profile is lint's to explain
        return [Check("warn", f"lebel: the hive in {hive_dir} does not load: {exc}",
                      "fletch lebel lint " + str(hive_dir))]
    busy = []
    for p in hive.profiles:
        if not p.port:
            continue
        with socket.socket() as s:
            try:
                s.bind((hive.bind, p.port))
            except OSError:
                busy.append(f"{p.name} :{p.port}")
    if busy:
        return [Check("warn", f"lebel: port(s) in use on {hive.bind}: {', '.join(busy)}",
                      "a hive may already be running (`fletch lebel status`), or set `port` in the profile")]
    return [Check("ok", f"lebel: ports {', '.join(str(p.port) for p in hive.profiles if p.port)} free on {hive.bind}")]


def _unattended_checks(root: Path, state: Path) -> list[Check]:
    """Only when unattended mode is set up: is the watcher alive, is anything stuck, is anything waiting on a person."""
    if not (root / "unattended.toml").is_file():
        return []
    from . import unattended as u
    out = []
    beat = u.heartbeat(state)
    if beat is None:
        out.append(Check("info", "unattended: the watcher has not run yet", "fletch watch (or fletch watch --once from "
                                                                          "cron or Task Scheduler)"))
    else:
        age, every = time.time() - float(beat.get("t", 0)), float(beat.get("every") or 0)
        late = every and age > max(3 * every, 120)
        out.append(Check("warn" if late else "ok",
                         f"unattended: last pass {age / 60:.0f} min ago" + (f" (it runs every {every:g}s)" if every else ""),
                         "the watcher may have stopped: check its terminal or service, then fletch watch" if late else ""))
    if (state / "STOP").exists():
        out.append(Check("warn", "unattended: state/STOP is set, so nothing runs, acts or expires",
                         f"delete {state / 'STOP'} to resume"))
    from . import cases
    holds = [r["id"] for r in cases.listing(state) if r.get("held")]
    if holds:
        out.append(Check("warn", f"unattended: case(s) on hold, their autonomous actions queued: {', '.join(holds[:5])}",
                         f"fletch case resume {holds[0]}"))
    pending = [q for q in u.queue_list(state) if q.get("status") == "pending" and q.get("expires", 0) > time.time()]
    if pending:
        out.append(Check("warn", f"unattended: {len(pending)} action(s) waiting for approval", "fletch queue list"))
    failed = sorted((state / "inbox" / "failed").glob("*.error.txt")) if (state / "inbox" / "failed").is_dir() else []
    if failed:
        out.append(Check("warn", f"unattended: {len(failed)} alert(s) parked in inbox/failed",
                         f"read {failed[-1]}, fix the cause, then move the alert back to the inbox"))
    try:
        led = json.loads((state / "unattended" / "ledger.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        led = {}
    stuck = [x for x in led.get("undo", []) if x.get("attempts", 0) > 0]
    if stuck:
        out.append(Check("warn", f"unattended: {len(stuck)} expiry undo(s) failing, e.g. {stuck[0]['tool']} "
                                 f"after {stuck[0]['after']} ({stuck[0]['attempts']} attempts)",
                         "the audit log's unattended_expired lines say why; it is retried every 10 minutes"))
    out += _pursuit_checks(root, state)
    return out


def _siem_checks(root: Path, state: Path) -> list[Check]:
    from . import siem
    out = []
    try:
        for d in siem.load(root):
            behind, last = siem.lag(state, d)
            if d.token_env and not os.environ.get(d.token_env):
                out.append(Check("warn", f"siem {d.name}: {d.token_env} is not set, so nothing can be sent",
                                 set_var(d.token_env, "its token")))
            elif last.get("error"):
                out.append(Check("warn", f"siem {d.name}: {behind} bytes of the audit log not delivered: {last['error']}",
                                 "fletch siem test"))
            elif not last:
                out.append(Check("info", f"siem {d.name}: nothing sent yet", "fletch siem test"))
            else:
                out.append(Check("ok", f"siem {d.name}: {last.get('sent', 0)} event(s) sent, last {last.get('last_sent') or 'never'}"))
    except siem.SiemError as exc:
        out.append(Check("fail", str(exc), "docs/siem.md"))
    return out


def _pursuit_checks(root: Path, state: Path) -> list[Check]:
    """Pursuits: is the second key a different model, and is anything paused or still contained."""
    from . import journal
    out = []
    try:
        pursuing = "pursue" in (root / "unattended.toml").read_text(encoding="utf-8")
    except OSError:
        pursuing = False
    if pursuing:
        main, key = os.environ.get("FLETCH_MODEL", ""), os.environ.get("FLETCH_VERIFY_MODEL", "")
        if not key:
            out.append(Check("warn", "pursuit: a rule has a pursue table but no second-key model is set, so nothing "
                                     "is pursued", "set FLETCH_VERIFY_MODEL (and FLETCH_VERIFY_BASE_URL) to a different "
                                                   "model from FLETCH_MODEL"))
        elif key == main:
            out.append(Check("warn", f"pursuit: the second key is the same model as the first ({key}), so nothing is "
                                     "pursued", "set FLETCH_VERIFY_MODEL to a different model"))
        else:
            out.append(Check("ok", f"pursuit: second key {key}, a different model from {main or '(FLETCH_MODEL)'}"))
    if not (state / "cases").is_dir():
        return out
    for c in journal.every(state):
        if c.plan.get("rehearsal"):
            continue
        if c.state == "paused":
            out.append(Check("warn", f"pursuit {c.id} on {c.host} is paused: {c.paused_why[:160]}",
                             f"fletch case show {c.id} --plan; then fletch case resume {c.id} or release {c.id}"))
        elif c.in_effect():
            hours = (time.time() - min(a.done_at or time.time() for a in c.in_effect())) / 3600
            out.append(Check("warn" if hours >= c.plan.get("pursue", {}).get("remind_after_hours", 8) else "info",
                             f"case {c.id}: {len(c.in_effect())} change(s) in effect for {hours:.1f} h "
                             f"({c.state or 'rule actions'})",
                             f"containment is not removal: once {c.host or 'the host'} is clean, "
                             f"fletch case release {c.id}"))
    return out


def _optional_models(context_chars: int) -> list[Check]:
    out = []
    for prefix, label in (("FLETCH_VERIFY", "second-opinion model"), ("FLETCH_REPORT", "report model"),
                          ("FLETCH_REFLECT", "improver's reflector")):
        if os.environ.get(prefix + "_MODEL"):
            m = Model(os.environ.get(prefix + "_BASE_URL", ""), os.environ[prefix + "_MODEL"],
                      os.environ.get(prefix + "_API_KEY", ""))
            out += preflight.server(m, label=label, var=prefix, context_chars=context_chars)
        else:
            out.append(Check("info", f"{label}: not set ({prefix}_MODEL); the main model is used where needed"))
    return out


def settings_lines() -> list[str]:
    m = Model()
    rows = [("FLETCH_BASE_URL", m.base_url), ("FLETCH_MODEL", m.name or "(unset)"),
            ("FLETCH_API_KEY", "(set)" if m.api_key else "(unset)")]
    return [f"  {k} = {v}{'' if os.environ.get(k) else '   (default)'}" for k, v in rows]


def run(operator: str, state: str, *, context_chars: int = 48_000, out=None) -> int:
    out = out or sys.stdout
    print(f"fletch {__version__} doctor", file=out)
    checks: list[Check] = []
    v = sys.version_info
    checks.append(Check("ok" if v >= (3, 11) else "fail", f"Python {v.major}.{v.minor}.{v.micro}",
                        "" if v >= (3, 11) else "Fletch needs Python 3.11 or newer", 2))
    checks.append(_path_check())
    op_checks, op = _operator_checks(Path(operator))
    checks += op_checks
    checks.append(_state_check(Path(state)))
    checks += preflight.server(Model(), label="model", var="FLETCH", context_chars=context_chars)
    checks += _optional_models(context_chars)
    if op is not None:
        checks.append(_intel_check(Path(operator)))
        checks += _lebel_checks(Path(operator))
        checks += _unattended_checks(Path(operator), Path(state))
        checks += _siem_checks(Path(operator), Path(state))
    for c in checks:
        print(f"  {MARK[c.level]}  {c.what}", file=out)
        if c.fix and c.level != "ok":
            print(f"        fix: {c.fix}", file=out)
    print("\nModel settings in use:", file=out)
    for line in settings_lines():
        print(line, file=out)
    print(f"  set one: {set_var('FLETCH_MODEL', 'NAME')}", file=out)
    failed = sum(c.level == "fail" for c in checks)
    print(f"\n{failed} problem(s)" if failed else "\nall checks passed", file=out)
    return 1 if failed else 0
