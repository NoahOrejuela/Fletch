"""Unattended mode: alerts become runs with nobody at the terminal, and the operator decides, tool by tool and argument
by argument, what the harness may do on its own while it investigates.

Alerts are JSON files dropped into state/inbox/ (a Wazuh integration, a Splunk alert action, cron), plus Lebel decoy
hits read from the hive's telemetry. Each is claimed by renaming it into processing/ and moved to done/ or failed/,
so a crash never loses an alert or handles it twice; one that keeps killing the watcher is parked with the reason.
Rules in operator/unattended.toml match alert fields and set the task, temperament and quiver for that kind of alert.

Autonomy is granted per rule, nowhere else: `auto` lists the change and probe tools that may run without a human,
optionally bounded per argument. In an unattended run every change or probe the temperament allows goes through the
rule (registry.decide), whatever the temperament's own approval setting says; anything the rule does not allow is
queued in state/queue/ for `fletch queue approve`, which runs it through every gate again and refuses it if the
operator's configuration changed since. Every normal gate still applies to an autonomous call: temperament, scope,
argument checks. Guards: budgets per run and per hour, expiry that undoes an autonomous change (retried until it
works), a run rate limit and de-duplication against alert storms, a pause after repeated model-server failures, a
heartbeat for `fletch doctor`, and a kill switch: with state/STOP present nothing starts, nothing runs on its own,
nothing expires and nothing is approved.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import cases
from . import journal as J
from .config import Operator
from .notify import notify, sink, wait_out_notice
from .policy import build_quiver
from .pursuit import Pursuit, gate
from .rules import Config, Rule, UnattendedError, build_task, field_of, fingerprint, fits, load_config, route
from .runner import Runner, save
from .scope import ScopeViolation
from .state import Lock, State, enqueue, iso, queue_list, recent, write_json
from .tools import PLACEHOLDER, Registry, Tool, ToolError

QUEUED = ("[queued for operator approval, not run] Recommend it under Next steps, with why; do not write that it "
          "was done.")
CRASHES_BEFORE_FAILED = 2  # an alert whose run killed the watcher this many times is parked, not retried again
LEBEL_ALERTS_PER_PASS = 50  # the rest wait for the next pass: a scan storm must not flood the inbox at once
UNDO_RETRY_SECONDS = 600


# ---- the approval queue ---------------------------------------------------------------------------------------------

def queue_decide(op: Operator, state: Path, qid: str, approve: bool, *, who: str = "") -> str:
    """Approve (run it now, through every gate again) or deny one queued action. Returns what happened."""
    st = State(state)
    if not re.fullmatch(r"[0-9T]{15}\d{6}-[0-9a-f]{4}", qid):
        raise UnattendedError(f"'{qid}' is not a queue id (see `fletch queue list`)")
    lock = Lock(st.queue / ".decide.lock")
    if not lock.acquire(wait=10):
        raise UnattendedError("another approval is running; try again")
    with lock:
        path = st.queue / f"{qid}.json"
        if not path.is_file():
            raise UnattendedError(f"no queued action '{qid}' (see `fletch queue list`)")
        rec = json.loads(path.read_text(encoding="utf-8"))
        if rec.get("status") != "pending":
            raise UnattendedError(f"'{qid}' is already {rec.get('status')}")
        who = who or os.environ.get("USER") or os.environ.get("USERNAME") or "operator"

        case = rec.get("alert", "")
        planned = J.queued_as(st.root, case, qid) if case else None  # a pursuit's own; a rule's is new to the journal

        def close(status: str, note: str) -> str:
            if planned is not None and status not in ("approved", "failed"):
                J.append(st.root, case, "action", id=planned.id, state="refused", result=f"{status}: {note[:200]}")
            rec.update(status=status, decided=iso(time.time()), decided_by=who, note=note[:2000])
            write_json(path, rec)
            st.log(f"queue_{status}", case=rec.get("alert", ""), id=qid, tool=rec["tool"], args=rec["args"], by=who,
                   note=note[:300])
            return note

        if not approve:
            return close("denied", "denied; nothing was run")
        if st.stop.exists():
            raise UnattendedError("state/STOP is set: remove it before approving actions")
        if time.time() > rec["expires"]:
            return close("expired", "expired before approval; nothing was run (the situation may have changed)")
        if fingerprint(op.root) != rec.get("fingerprint"):
            return close("refused", "the operator's tools, temperaments, scope or unattended rules changed since this "
                                    "was queued; nothing was run. Re-run the alert if it is still needed.")
        t = op.levels.get(rec.get("temperament", ""))
        if t is None:
            return close("refused", f"temperament '{rec.get('temperament')}' no longer exists; nothing was run")
        reg = Registry(op.tools, op.root, t, scope=op.scope, decide=lambda tool, args: True)
        reg.on_call = lambda call: st.log("tool", **call, approval_by=who, queue_id=qid, case=case)
        try:
            if (tool := op.tools.get(rec["tool"])) is None:
                raise ToolError(f"no tool named '{rec['tool']}'")
            tool.argv(rec["args"])
            reg.check_scope(tool, rec["args"])
        except (ToolError, ScopeViolation) as exc:
            return close("refused", f"refused before running: {exc}")
        aid = planned.id if planned is not None else "Q" + uuid.uuid4().hex[:8]
        if planned is None:
            J.append(st.root, case, "action", id=aid, tool=tool.name, args=rec["args"], source="person", state="approved",
                     disruptive=tool.disruptive, undo=tool.undo, temperament=rec["temperament"])
        busy = Lock(cases.case_dir(st.root) / f"{case}.lock")  # so the watcher does not take it for a run that died midway
        busy.acquire(wait=1)  # and when a pursuit holds it for minutes, a person's yes still goes ahead
        with busy:
            status, text, ok, check = Pursuit(op, st, None, None, case, None, None).carry_out(aid, tool, rec["args"], reg)
        if tool.verify and not ok:
            text += ("\nit could not be checked: " if ok is None else "\nits check does not show it in effect: ") + check
        return close("approved" if status == "ok" else "failed", text)


# ---- the rule decides, mid-run --------------------------------------------------------------------------------------

@dataclass
class Autonomy:
    """What one unattended run did on its own and what it queued."""
    done: list[dict] = field(default_factory=list)
    queued: list[str] = field(default_factory=list)
    pending: str = ""  # the journal id of the rule action about to run; its result closes it


def decider(st: State, led: dict, cfg: Config, rule: Rule, alert_id: str, op: Operator, act: Autonomy
            ) -> Callable[[Tool, dict], bool | str]:
    """registry.decide for one run: True for a call on the rule's auto list, inside its bounds and the budgets, with
    no STOP and no hold, once any notice has passed unheld; otherwise the call is queued (once) and the model is told
    so."""
    fp = fingerprint(op.root)
    case = alert_id

    def decide(tool: Tool, args: dict) -> bool | str:
        t = time.time()
        hourly = recent(led["auto"], 3600)
        bounds = rule.auto.get(tool.name)
        outside = [f"{k}={args.get(k)!r}" for k, want in (bounds or {}).items() if not fits(args.get(k), want)]
        why = ("the kill switch (state/STOP) is set" if st.stop.exists() else
               f"this case is on hold (fletch case resume {case})" if cases.held(st.root, case) else
               "not on this rule's auto list" if bounds is None else
               f"outside this rule's auto bounds ({', '.join(outside)})" if outside else
               f"this run's budget of {rule.max_auto_actions} autonomous action(s) is used"
               if len(act.done) >= rule.max_auto_actions else
               f"the hourly budget of {cfg.max_auto_actions_per_hour} autonomous action(s) is used"
               if len(hourly) >= cfg.max_auto_actions_per_hour else "")
        if not why and tool.notice > 0 and (why := wait_out_notice(st, cfg, op, rule, case, tool, args)):
            st.log("held", case=case, tool=tool.name, args=args, why=why)
            notify(op, st, cfg, rule, "held", {"case": case, "tool": tool.name, "args": args, "why": why})
        if not why:
            t = time.time()
            hourly = recent(led["auto"], 3600)
            act.done.append({"tool": tool.name, "args": args, "t": iso(t)})
            act.pending = "R" + uuid.uuid4().hex[:8]
            J.append(st.root, case, "action", id=act.pending, tool=tool.name, args=args, source="rule",
                     state="started", disruptive=tool.disruptive, undo=tool.undo, temperament=rule.temperament)
            led["auto"] = hourly + [t]
            if (exp := cfg.expire.get(tool.name)):
                undo = op.tools[exp["undo"]]
                led["undo"].append({"due": t + float(exp.get("after_hours", 24)) * 3600, "tool": undo.name,
                                    "args": {k: v for k, v in args.items() if k in undo.args}, "after": tool.name,
                                    "alert": alert_id, "temperament": rule.temperament, "attempts": 0,
                                    "action": act.pending})
            st.save(led)  # now, not after the run: a watcher killed mid-run must still count it and undo it
            st.log("unattended_auto", case=case, tool=tool.name, args=args, rule=rule.name, alert=alert_id)
            return True
        for q in queue_list(st):  # the same action already waiting: point at it, never ask twice
            if q.get("status") == "pending" and q.get("tool") == tool.name and q.get("args") == args \
                    and q.get("expires", 0) > t:
                return f"{QUEUED} (already queued as {q['id']}; {why})"
        qid = enqueue(st, {"expires": t + cfg.approval_ttl_minutes * 60, "tool": tool.name, "args": args,
                            "risk": tool.risk, "why_queued": why, "rule": rule.name, "alert": alert_id,
                            "temperament": rule.temperament, "fingerprint": fp})
        act.queued.append(qid)
        st.log("unattended_queued", case=case, id=qid, tool=tool.name, args=args, why=why, rule=rule.name,
               alert=alert_id)
        notify(op, st, cfg, rule, "queued", {"case": case, "id": qid, "tool": tool.name, "args": args, "why": why})
        return f"{QUEUED} (queue id {qid}; {why})"

    return decide


# ---- one pass of the watcher ----------------------------------------------------------------------------------------

@dataclass
class Pass:
    ran: list[str] = field(default_factory=list)  # alert files that produced a run
    skipped: list[str] = field(default_factory=list)  # no rule, duplicate, unreadable, failed
    waiting: list[str] = field(default_factory=list)  # left in the inbox: rate limit, pause or STOP
    undone: list[str] = field(default_factory=list)  # expired autonomous changes reversed (or retried)
    new_alerts: int = 0  # Lebel hits turned into alerts this pass
    notes: list[str] = field(default_factory=list)

    def counts(self) -> dict:
        return {"ran": len(self.ran), "skipped": len(self.skipped), "waiting": len(self.waiting),
                "undone": len(self.undone), "new_alerts": self.new_alerts}


def _undo_due(st: State, led: dict, op: Operator, out: Pass) -> None:
    """Reverse autonomous changes whose time is up. A failed undo is retried every 10 minutes, never dropped: a
    change left running silently is worse than a noisy log."""
    t, keep = time.time(), []
    for item in led.get("undo", []):
        if item["due"] > t:
            keep.append(item)
            continue
        if item.get("action") and item.get("alert"):
            with contextlib.suppress(cases.CaseError):
                a = J.replay(st.root, item["alert"]).actions.get(item["action"])
                if a is not None and a.state == "undone":  # anything less certain is undone again: that is harmless
                    st.log("unattended_expired", case=item["alert"], tool=item["tool"], after=item["after"], ok=True,
                           attempts=0, result="already released")
                    continue
        level = op.levels.get(item.get("temperament", ""))
        try:
            if level is None or item["tool"] not in op.tools:
                raise ToolError(f"temperament '{item.get('temperament')}' or tool '{item['tool']}' no longer exists")
            reg = Registry(op.tools, op.root, level, scope=op.scope, decide=lambda tool, args: True)
            reg.on_call = lambda call: st.log("tool", **call, approval_by="expiry", case=item.get("alert", ""))
            status, text, _ = reg.call(item["tool"], item.get("args", {}), frozenset({item["tool"]}))
            ok = status == "ok"
        except (ToolError, ScopeViolation, OSError) as exc:
            ok, text = False, str(exc)
        if ok and item.get("action") and item.get("alert"):
            with contextlib.suppress(cases.CaseError, OSError):
                J.append(st.root, item["alert"], "action", id=item["action"], state="undone", result="expired: " + text[:200])
        st.log("unattended_expired", case=item.get("alert", ""), tool=item["tool"], after=item["after"], ok=ok,
               attempts=item.get("attempts", 0) + 1, result=text[:300])
        out.undone.append(f"{item['tool']} (expiring {item['after']}): " + ("ok" if ok else "FAILED: " + text[:120]))
        if not ok:
            keep.append({**item, "due": t + UNDO_RETRY_SECONDS, "attempts": item.get("attempts", 0) + 1})
    led["undo"] = keep


def _recover(st: State, led: dict, out: Pass) -> None:
    """Alerts a crash left in processing/ go back to the inbox, except one that has now stopped the watcher
    CRASHES_BEFORE_FAILED times: retried on every restart it would stop it forever (and its autonomous actions would
    run again each time). That one waits in failed/ with the reason."""
    claims = led.setdefault("claims", {})
    stale = {p.name: p for p in sorted(st.processing.glob("*.json"))}
    for name in [n for n in claims if n not in stale]:
        del claims[name]  # it finished, one way or another
    for name, path in stale.items():
        crashes = claims.get(name, 1)
        if crashes >= CRASHES_BEFORE_FAILED:
            why = (f"its run stopped the watcher {crashes} times (a crash or kill mid-run), so it is not retried; look "
                   "at the alert and the audit log, then move it back to the inbox to try again")
            _park(st, path, why, out)
            st.log("unattended_crash_loop", alert=path.stem, crashes=crashes)
            claims.pop(name, None)
        else:
            path.replace(st.inbox / name)
    st.save(led)


def _park(st: State, claimed: Path, why: str, out: Pass) -> None:
    with contextlib.suppress(OSError):
        claimed.replace(st.failed / claimed.name)
    (st.failed / f"{claimed.stem}.error.txt").write_text(why, encoding="utf-8")
    out.skipped.append(f"{claimed.name}: failed ({why[:200]})")


def lebel_log(op: Operator, cfg: Config | None = None) -> Path | None:
    """The telemetry file decoys write: unattended.toml's lebel_log if set, else the --log that the lebel_deploy tool
    passes (what a deploy really writes), else the hive's own setting. Relative paths are inside the operator folder."""
    root = Path(op.root)
    if cfg is not None and cfg.lebel_log:
        return root / cfg.lebel_log
    deploy = op.tools.get("lebel_deploy")
    if deploy is not None and "--log" in deploy.command[:-1]:
        given = deploy.command[deploy.command.index("--log") + 1]
        if not PLACEHOLDER.search(given):
            return root / given
    if (root / "lebel" / "hive.toml").is_file():
        try:
            from .lebel.profile import load_hive
            return Path(load_hive(root / "lebel").log)
        except (ValueError, OSError):
            return None
    return None


HIT_FIELDS = ("canary_seen", "intel", "cross_decoy")  # a decoy line with any of these is attacker activity


def _lebel_alerts(op: Operator, cfg: Config, st: State, led: dict, out: Pass) -> None:
    """New decoy hits become inbox alerts: a canary used (with where it was taken from), a framework indicator, or
    bait taken at one decoy and used at another. Read from where the last pass stopped; the first pass only marks
    the end of the file, so old telemetry is never replayed. A rotated or truncated file is read from its start."""
    log = lebel_log(op, cfg)
    if log is None:
        return
    pos = led.setdefault("lebel", {})
    if not log.is_file():
        if pos.get("path") != str(log):  # no decoy has run yet: when one does, its first hit is news, not history
            led["lebel"] = {"path": str(log), "ident": "", "offset": 0}
        return
    stat = log.stat()
    ident = f"{stat.st_dev}:{stat.st_ino}"
    if pos.get("path") != str(log):
        led["lebel"] = {"path": str(log), "ident": ident, "offset": stat.st_size}
        st.log("unattended_lebel_start", log=str(log), offset=stat.st_size)
        return
    offset = pos.get("offset", 0) if pos.get("ident") == ident and stat.st_size >= pos.get("offset", 0) else 0
    made = 0
    with open(log, "rb") as f:
        f.seek(offset)
        while made < LEBEL_ALERTS_PER_PASS:
            line = f.readline()
            if not line.endswith(b"\n"):
                break  # a line being written now: read it whole next pass
            offset += len(line)
            rec = _record(line)
            if not isinstance(rec, dict) or not any(rec.get(k) for k in HIT_FIELDS):
                continue
            alert = {"source": "lebel", "decoy": rec.get("decoy"), "src": rec.get("src"),
                     "canary_seen": rec.get("canary_seen"), "leaked_from": rec.get("leaked_from"),
                     "cross_decoy": bool(rec.get("cross_decoy")), "intel": rec.get("intel"), "telemetry": rec}
            name = f"lebel-{int(time.time() * 1000)}-{uuid.uuid4().hex[:6]}.json"
            write_json(st.inbox / name, alert)
            made += 1
    led["lebel"] = {"path": str(log), "ident": ident, "offset": offset}
    out.new_alerts += made


def _record(line: bytes):
    """One telemetry line as JSON. A line a crash cut short and the next record glued onto it still yields that
    record: the first '{"' from which the rest parses."""
    try:
        return json.loads(line)
    except ValueError:
        pass
    at = line.find(b'{"', 1)
    for _ in range(64):
        if at < 0:
            return None
        try:
            return json.loads(line[at:])
        except ValueError:
            at = line.find(b'{"', at + 1)
    return None


def _rule_named(cfg: Config, name: str) -> Rule | None:
    return next((r for r in cfg.rules if r.name == name), None)


def _pursuits(op: Operator, st: State, cfg: Config, led: dict, out: Pass, make_model, make_verifier) -> None:
    """Each pass, before new alerts: an action a stop left half-done is checked (never run again); a resumed or
    interrupted pursuit carries on; a contained case is checked again and, while it stays contained, reminds."""
    for c in J.every(st.root):
        started = any(a.state == "started" for a in c.actions.values())
        if c.plan.get("rehearsal") or not (started or c.state == "pursuing" or (c.plan and c.in_effect())):
            continue
        lock = Lock(cases.case_dir(st.root) / f"{c.id}.lock")
        if not lock.acquire(wait=1):
            continue  # a person is releasing it right now: the next pass looks again
        with lock:
            rule = _rule_named(cfg, c.plan.get("rule", "")) if c.plan else None
            eng = Pursuit(op, st, cfg, rule, c.id, None, None)  # reads the case again, now that nobody else changes it
            try:
                if eng.c.state != "pursuing":
                    eng.recover()
                    if eng.c.state == "contained":
                        eng.recheck()
                    if eng.plan:
                        eng.remind()
                elif rule is None or rule.pursue is None:
                    eng.pause(f"rule '{c.plan.get('rule')}' or its pursue table is gone")
                else:
                    eng.model, eng.verifier = make_model(), make_verifier() if make_verifier else None
                    out.notes.append(f"pursuit {c.id}: {eng.run()}")
            except Exception as exc:  # noqa: BLE001 - one case must not stop the watcher
                why = f"pursuit error: {type(exc).__name__}: {exc}"[:300]
                st.log("problem", case=c.id, text=why, by="code")
                if eng.c.state == "pursuing":  # for a person, not to fail again on every pass
                    with contextlib.suppress(Exception):
                        eng.pause(why)


def rehearse(op: Operator, alert_file: Path, state: Path, make_model: Callable, make_verifier: Callable | None, *,
             context_chars: int = 48_000) -> tuple[str, Path]:
    """Run one alert as `fletch watch` would, in a state folder of its own, with every change and probe checked but
    not run: the rule, the run, the gate, the pursuit and the second key, so an operator sees what would happen."""
    folder = Path(state) / "rehearsals" / time.strftime("%Y%m%dT%H%M%S")
    st = State(folder)
    alert = json.loads(Path(alert_file).read_text(encoding="utf-8"))
    name = f"rehearsal-{Path(alert_file).stem}.json"
    write_json(st.inbox / name, alert)
    watch_once(op, folder, make_model, make_verifier, context_chars=context_chars, rehearse=True)
    return Path(name).stem, folder


def watch_once(op: Operator, state: Path, make_model: Callable, make_verifier: Callable | None = None, *,
               context_chars: int = 48_000, every: float = 0, rehearse: bool = False) -> Pass:
    """Handle every alert in the inbox once, within the guards. Returns what happened."""
    st, out = State(state), Pass()
    cfg = load_config(op)
    if not st.lock.acquire():
        out.notes.append("another watcher holds the lock; nothing done")
        return out
    try:
        led = st.ledger()
        _recover(st, led, out)
        if cfg.lebel_alerts:
            _lebel_alerts(op, cfg, st, led, out)
            st.save(led)
        if st.stop.exists():
            out.notes.append("state/STOP is set: nothing started, expiries held")
            out.waiting = [p.name for p in sorted(st.inbox.glob("*.json"))]
            return out
        _undo_due(st, led, op, out)
        st.save(led)
        if not rehearse:
            _pursuits(op, st, cfg, led, out, make_model, make_verifier)
            st.save(led)
        for alert_path in sorted(st.inbox.glob("*.json")):
            t = time.time()
            if st.stop.exists() or led.get("paused_until", 0) > t or \
                    len(recent(led["runs"], 3600)) >= cfg.max_runs_per_hour:
                out.waiting.append(alert_path.name)
                continue
            _handle(op, st, led, cfg, alert_path, out, make_model, make_verifier, context_chars, rehearse)
        return out
    finally:
        with contextlib.suppress(Exception):
            write_json(st.heartbeat, {"pid": os.getpid(), "t": time.time(), "at": iso(time.time()), "every": every,
                                      "stopped": st.stop.exists(), **out.counts()})
            st.log("unattended_heartbeat", **out.counts(), stopped=st.stop.exists())
        st.lock.release()


def _handle(op: Operator, st: State, led: dict, cfg: Config, alert_path: Path, out: Pass, make_model,
            make_verifier, context_chars: int, rehearse: bool = False) -> None:
    """One alert: claimed, routed to a rule, run, pursued if it calls for it, and its result written."""
    if (claim := _claim(st, led, alert_path, out)) is None:
        return
    claimed, alert = claim
    rule = route(cfg, alert)
    if rule is None:
        _skip(st, claimed, "no rule matched", out)
        return
    if _attach(op, st, cfg, rule, claimed, alert, out):
        return
    started = time.time()
    same = [field_of(alert, k) for k in rule.dedupe] if rule.dedupe else alert  # never merge alerts that differ
    key = rule.name + "|" + hashlib.sha256(json.dumps(same, sort_keys=True, default=str).encode()).hexdigest()[:16]
    if started - led["seen"].get(key, 0) < cfg.dedupe_minutes * 60:
        _skip(st, claimed, f"duplicate within {cfg.dedupe_minutes:g} min", out, rule=rule.name)
        return
    case, act = claimed.stem, Autonomy()
    cases.start(st.root, case, alert=claimed.name, rule=rule.name, temperament=rule.temperament)
    st.log("case_open", case=case, alert=claimed.name, rule=rule.name, temperament=rule.temperament)
    try:
        model, verifier = make_model(), (make_verifier() if make_verifier else None)
        run = _runner(op, st, led, cfg, rule, case, act, model, verifier, context_chars, rehearse).run(
            build_task(rule, alert))
        record = save(run, st.root, op.skills)
    except Exception as exc:  # noqa: BLE001 - one bad alert must not stop the watcher or loop forever
        why = f"{type(exc).__name__}: {exc}"
        _park(st, claimed, why, out)  # it waits in failed/ with the reason
        st.log("unattended_failed", case=case, alert=case, rule=rule.name, error=why[:300])
        cases.finish(st.root, case, status="failed", error=why[:300])
        st.save(led)  # autonomous actions it already took still count against the budgets and expiries
        return
    led["seen"] = {k: v for k, v in led["seen"].items() if started - v < cfg.dedupe_minutes * 60}
    led["seen"][key] = started  # only a handled alert suppresses its duplicates; a failed one can be retried
    led["runs"] = recent(led["runs"], 3600) + [started]
    _count_failures(st, led, cfg, bool(run.error) and not run.final, out)
    pursued = _pursue(op, st, cfg, rule, case, alert, run, model, verifier, led, rehearse) if rule.pursue else ""
    result_path = st.done / f"{case}.result.json"
    write_json(result_path, {
        "event": "result", "case": case, "pursuit": pursued, "alert": case, "rule": rule.name,
        "temperament": rule.temperament, "record": str(record), "finished": iso(time.time()), "verdict": run.verdict,
        "confidence": run.confidence, "needs_review": run.needs_review, "path": run.review.walk.as_dict(),
        "second_opinion": {"verdict": run.second_verdict, "agreement": run.agreement}, "gaps": run.review.gaps,
        "auto_actions": act.done, "queued": act.queued, "error": run.error, "scope_violations": run.scope_violations})
    claimed.replace(st.done / claimed.name)
    cases.finish(st.root, case, status="done", verdict=run.verdict, confidence=run.confidence,
                 needs_review=run.needs_review, auto=len(act.done), queued=len(act.queued), result=str(result_path),
                 pursuit=pursued)
    st.log("unattended_run", case=case, alert=case, rule=rule.name, verdict=run.verdict, confidence=run.confidence,
           auto=len(act.done), queued=len(act.queued), error=bool(run.error))
    out.ran.append(claimed.name)
    st.save(led)
    if cfg.sink and "result" in cfg.notify:
        sink(op, st, cfg, rule, result_path)


def _claim(st: State, led: dict, alert_path: Path, out: Pass) -> tuple[Path, dict] | None:
    """Take an alert out of the inbox and read it. The claim is counted and saved first, so a crash cannot lose it."""
    claimed = st.processing / alert_path.name
    try:
        alert_path.replace(claimed)
    except OSError:
        return None  # taken by someone else
    claims = led.setdefault("claims", {})
    claims[claimed.name] = claims.get(claimed.name, 0) + 1
    st.save(led)
    try:
        alert = json.loads(claimed.read_text(encoding="utf-8"))
        if not isinstance(alert, dict):
            raise ValueError("an alert must be a JSON object")
    except (OSError, ValueError) as exc:
        _park(st, claimed, f"unreadable: {exc}", out)
        return None
    return claimed, alert


def _skip(st: State, claimed: Path, why: str, out: Pass, **fields) -> None:
    claimed.replace(st.done / claimed.name)
    out.skipped.append(f"{claimed.name}: {why}")
    st.log("unattended_skipped", alert=claimed.stem, why=why, **fields)


def _attach(op: Operator, st: State, cfg: Config, rule: Rule, claimed: Path, alert: dict, out: Pass) -> bool:
    """One pursuit per host: a new alert on a host already pursued joins that case."""
    host = field_of(alert, rule.pursue.host_field) if rule.pursue else None
    owner = J.open_on(st.root, host) if isinstance(host, str) else None
    if owner is None:
        return False
    J.append(st.root, owner.id, "attached", alert=claimed.stem, rule=rule.name)
    st.log("case_attach", case=owner.id, alert=claimed.stem, host=host, rule=rule.name)
    notify(op, st, cfg, rule, "problem", {"case": owner.id, "text": f"a new alert {claimed.stem} on {host}, which "
                                                                 "this case is pursuing, was attached to it"})
    write_json(st.done / f"{claimed.stem}.result.json", {"event": "result", "case": owner.id, "attached_to": owner.id,
                                                         "alert": claimed.stem, "rule": rule.name})
    claimed.replace(st.done / claimed.name)
    out.skipped.append(f"{claimed.name}: attached to case {owner.id} (pursuing {host})")
    return True


def _runner(op: Operator, st: State, led: dict, cfg: Config, rule: Rule, case: str, act: Autonomy, model, verifier,
            context_chars: int, rehearse: bool) -> Runner:
    """A run for this alert, with the rule deciding what may happen on its own."""
    level = op.levels[rule.temperament]
    reg = Registry(op.tools, op.root, level, scope=op.scope, decide=decider(st, led, cfg, rule, case, op, act),
                   dry_run=rehearse)
    quiver = build_quiver(op.skills, level, op.levels, reg.base(), reg.risks(), rule.quiver or None, rule.start or None)
    runner = Runner(model=model, registry=reg, skills=op.skills, quiver=quiver, core=op.core, audit=st.audit,
                    reason=f"unattended: alert {case} (rule {rule.name})", verifier=verifier, context_chars=context_chars)
    runner.case = case
    runner.on_problem = lambda text: notify(op, st, cfg, rule, "problem", {"case": case, "text": text})
    runner.history = lambda value: cases.history(st.root, value, exclude=case)
    if rule.read_first[0]:
        runner.prefetch = [rule.read_first]
    logged = reg.on_call

    def on_call(rec: dict) -> None:
        """A rule's own action, journaled with its result so release can undo it. One whose tool failed may still
        have worked (it ran out of time, say): it stays on the books as unverified."""
        logged(rec)
        if rec.get("approval") == "rule" and act.pending and rec.get("status") in ("ok", "failed"):
            J.append(st.root, case, "action", id=act.pending, state="done" if rec["status"] == "ok" else "unverified")
            act.pending = ""
    reg.on_call = on_call
    return runner


def _count_failures(st: State, led: dict, cfg: Config, failed: bool, out: Pass) -> None:
    """After several runs in a row the model server failed, wait before trying more."""
    led["failures"] = led.get("failures", 0) + 1 if failed else 0
    if led["failures"] >= cfg.model_failures_before_pause:
        led["paused_until"] = time.time() + cfg.pause_minutes * 60
        out.notes.append(f"the model server failed {led['failures']} times in a row: paused {cfg.pause_minutes:g} min")
        st.log("unattended_paused", failures=led["failures"], minutes=cfg.pause_minutes)
        led["failures"] = 0


def _pursue(op: Operator, st: State, cfg: Config, rule: Rule, case: str, alert: dict, run, model, verifier, led: dict,
            rehearse: bool) -> str:
    """The gate, then the pursuit (pursuit.py). Returns the pursuit's state, or 'skipped'."""
    try:
        plan, why = gate(op, st, cfg, rule, case, alert, run, model, verifier, led)
        if plan is None:
            J.append(st.root, case, "skipped", why=why)
            st.log("pursue_skipped", case=case, why=why)
            return "skipped"
        eng = Pursuit(op, st, cfg, rule, case, model, verifier, rehearse=rehearse)
        eng.open(plan, led)
        st.save(led)
        lock = Lock(cases.case_dir(st.root) / f"{case}.lock")
        if not lock.acquire(wait=10):
            return eng.pause("the case is locked by a release")
        with lock:
            return eng.run()
    except Exception as exc:  # noqa: BLE001 - the run is done; a pursuit failure pauses the case, not the watcher
        why = f"{type(exc).__name__}: {exc}"[:300]
        with contextlib.suppress(Exception):
            J.append(st.root, case, "paused", why=f"pursuit error: {why}")
        st.log("pursue_paused", case=case, why=f"pursuit error: {why}")
        return "paused"


def heartbeat(state: Path) -> dict | None:
    try:
        return json.loads((Path(state) / "unattended" / "heartbeat.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
