"""Pursuit: a confident malicious verdict, carried out on its own, narrated as it happens.

When an unattended run ends malicious at high confidence, on an end node whose skill prescribes a response (`Respond:`),
and the rule that routed the alert has a `pursue` table, Fletch scopes, preserves, contains and verifies, in that
order, with nobody at the terminal. What may happen is decided by code at every step; the model only fills in the
arguments of the actions the skill prescribes, from the evidence, and code checks each value against the quoted lines.

    Scope     code    each indicator searched in the operator's sources; other hosts it reached are named (and, with
                      scope = "fleet", pursued too)
    Preserve  code    the operator's preservation tools on every target, before anything disruptive
    Contain   model   the prescribed actions, arguments by role; every call goes through the checks below
    Verify    code    each action's own verify check, after its settle time; again later, so a change that stops
                      holding, or an indicator that comes back, is caught (removal is not the same as staying out)

Every action, before it runs: the kill switch and holds; planned and not already done; the registry's checks (argument
rules, scope, temperament); the rule's bounds; provenance (each value appears as a whole token of its kind in a
verified quote); protected assets (and Fletch's own host and model servers); caps (changes, isolated hosts, minutes,
operator configuration unchanged since planning); a second key (a different model, which sees the action and the
lines it rests on, and must answer APPROVE); then the intent is journaled and synced, the action announced if the
tool has a notice, and run. Anything that cannot go ahead pauses the case with the reason; `fletch case resume`
continues it, `fletch case release` undoes what it did, newest first, each undo checked.

Lessons this follows. Responders can break the very signal that says they succeeded, so success is read only from
read-only checks code runs, never from the model, and the model is not told what the checks look for. Removing an
attacker is not keeping them out, so containment is checked again later. Structure that patches a model's gaps is
kept out of the prompt: the model gets the goal, the completion criteria, the real time and change budget left, and a
way to report a problem; order, retries and refusals are enforced in code.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from . import cases
from . import journal as J
from .model import ModelError, split_thinking
from .provenance import find, tokens
from .review import CORE_SECTIONS, split_sections
from .scope import ScopeViolation, protected, self_assets
from .skills import NODE, responses
from .tools import Registry, ToolError

KEYS = {"host_field", "auto", "preserve", "order", "scope", "sources", "second_key", "max_changes",
        "max_hosts_isolated", "max_minutes", "remind_after_hours", "recheck_minutes", "rechecks", "bounds"}
REFUSALS_BEFORE_PAUSE = 2
INDICATOR_KINDS = ("ip", "domain", "hash")
MAX_INDICATORS = 8
MAX_TARGETS = 5
OUTPUT_CHARS = 1500
PROBLEM_TOOL = {"type": "function", "function": {
    "name": "report_problem",
    "description": "Tell the operator about something that stops you or looks wrong: a missing file, a failing tool, "
                   "evidence that contradicts the plan. It is read by a person; it changes nothing.",
    "parameters": {"type": "object", "properties": {"problem": {"type": "string", "description": "what is wrong"}},
                   "required": ["problem"]}}}


class PursuitError(ValueError):
    """A case that cannot be released or resumed. Written for the operator."""


@dataclass
class Pursue:
    host_field: str
    auto: bool = True  # false: every action is planned and checked, then queued for a person instead of run
    preserve: list[str] = field(default_factory=list)  # read or probe tools taking `host`, run on every target first
    order: str = "preserve-first"  # or contain-first: non-disruptive containment, then preserve, then disruptive
    scope: str = "host"  # or fleet: other in-scope hosts an indicator reached are pursued too
    sources: list[dict] = field(default_factory=list)  # {tool, args, value}: where indicators are searched
    second_key: str = "every"  # or disruptive: only disruptive actions need the second model's APPROVE
    max_changes: int = 5
    max_hosts_isolated: int = 1
    max_minutes: float = 30
    remind_after_hours: float = 8
    recheck_minutes: float = 15
    rechecks: int = 2
    bounds: dict = field(default_factory=dict)  # tool -> {argument: bound}, as a rule's auto bounds (fits())


def parse(op, where: str, raw, temperament: str) -> tuple[Pursue | None, list[str]]:
    if not isinstance(raw, dict):
        return None, [f"{where}: pursue is a table, e.g. pursue = {{ host_field = \"agent.name\" }}"]
    out = [f"{where}: unknown setting(s) {sorted(set(raw) - KEYS)}"] if set(raw) - KEYS else []
    if not isinstance(raw.get("host_field"), str) or not raw.get("host_field"):
        out.append(f"{where}: host_field names the alert field holding the host, e.g. \"agent.name\"")
    p = Pursue(str(raw.get("host_field", "")))
    for k in ("max_changes", "max_hosts_isolated", "rechecks"):
        v = raw.get(k, getattr(p, k))
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            out.append(f"{where}: {k} must be a whole number, 0 or more")
        else:
            setattr(p, k, v)
    for k in ("max_minutes", "remind_after_hours", "recheck_minutes"):
        v = raw.get(k, getattr(p, k))
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v <= 0:
            out.append(f"{where}: {k} must be a number above zero")
        else:
            setattr(p, k, float(v))
    for k, allowed in (("order", ("preserve-first", "contain-first")), ("scope", ("host", "fleet")),
                       ("second_key", ("every", "disruptive"))):
        v = raw.get(k, getattr(p, k))
        if v not in allowed:
            out.append(f"{where}: {k} is one of {list(allowed)}")
        else:
            setattr(p, k, v)
    if not isinstance(raw.get("auto", True), bool):
        out.append(f"{where}: auto must be true or false")
    p.auto = bool(raw.get("auto", True))
    level = op.levels.get(temperament)
    for name in raw.get("preserve", []) if isinstance(raw.get("preserve", []), list) else [None]:
        tool = op.tools.get(name) if isinstance(name, str) else None
        if tool is None:
            out.append(f"{where}: preserve lists tools in tools.toml; '{name}' is not one")
        elif tool.risk == "change" or "host" not in tool.args:
            out.append(f"{where}: preserve tool '{name}' must be read or probe and take a `host` argument")
        elif level is not None and tool.risk not in level.allow:
            out.append(f"{where}: preserve tool '{name}' ({tool.risk}) is not allowed at temperament {temperament}")
        else:
            p.preserve.append(name)
    for s in raw.get("sources", []) if isinstance(raw.get("sources", []), list) else [None]:
        tool = op.tools.get(s.get("tool")) if isinstance(s, dict) else None
        if tool is None or tool.risk != "read" or set(s) - {"tool", "args", "value"} \
                or s.get("value") not in tool.args or not isinstance(s.get("args", {}), dict) \
                or set(s.get("args", {})) - set(tool.args):
            out.append(f"{where}: each source is {{ tool = \"<read tool>\", args = {{...}}, value = \"<the argument "
                       "that gets the indicator>\" }}")
        else:
            p.sources.append({"tool": tool.name, "args": dict(s.get("args", {})), "value": s["value"]})
    from .unattended import _bound_problems
    bounds = raw.get("bounds", {})
    for tool_name, args in bounds.items() if isinstance(bounds, dict) else [(None, None)]:
        tool = op.tools.get(tool_name) if isinstance(tool_name, str) else None
        if tool is None or not isinstance(args, dict):
            out.append(f"{where}: bounds is {{ <tool> = {{ <argument> = <bound> }} }}; '{tool_name}' is not a tool")
            continue
        for arg, want in args.items():
            if arg not in tool.args:
                out.append(f"{where}: bounds.{tool_name}: {tool_name} has no argument '{arg}'")
            out += _bound_problems(f"{where}: bounds.{tool_name}.{arg}", want)
        p.bounds[tool_name] = dict(args)
    if level is not None and "change" not in level.allow:
        out.append(f"{where}: temperament {temperament} allows no changes, so a pursuit could never contain anything")
    return (None if out else p), out


# ---- the gate --------------------------------------------------------------------------------------------------------

def _name(model) -> str:
    return str(getattr(model, "name", "") or "")


def node_text(body: str, node: str) -> str:
    """The end node's own words, without its Respond line."""
    lines = body.splitlines()
    for i, ln in enumerate(lines):
        m = NODE.match(ln)
        if m and m.group(1) == node:
            out = [ln.strip()]
            for nxt in lines[i + 1:]:
                if NODE.match(nxt) or not nxt.startswith((" ", "\t")):
                    break
                if not nxt.strip().startswith("Respond:"):
                    out.append(nxt.strip())
            return " ".join(out)
    return node


def gate(op, st, cfg, rule, case: str, alert: dict, run, model, verifier, led) -> tuple[dict | None, str]:
    """(plan, '') when the pursuit may start, else (None, why). Six conditions, in order."""
    from .unattended import field_of, fingerprint, _recent, now
    p: Pursue | None = rule.pursue
    if p is None:
        return None, "the rule has no pursue table"
    if run.error:
        return None, f"the run ended with an error: {run.error[:120]}"
    if run.verdict != "malicious" or run.confidence != "high":
        return None, f"the verdict is {run.verdict or 'none'} at {run.confidence} confidence; pursuit needs malicious at high"
    if not run.stages:
        return None, "the run had no stages"
    skill = op.skills.get(run.stages[-1].skill)
    end = run.review.walk.end
    plan_lines = responses(skill.body)[0].get(end, []) if skill else []
    if not plan_lines:
        return None, f"end node {end or '(none)'} of {run.stages[-1].skill} prescribes no response (Respond:)"
    if verifier is None:
        return None, "no second-key model is set (FLETCH_VERIFY_MODEL)"
    if _name(verifier) and _name(verifier) == _name(model):
        return None, f"the second key must be a different model from the one that reached the verdict ({_name(model)})"
    if st.stop.exists():
        return None, "the kill switch (state/STOP) is set"
    if cases.held(st.root, case):
        return None, "the case is held"
    if run.scope_violations:
        return None, "the run named an asset outside the scope"
    if len(_recent(led.get("pursuits", []), 3600, now())) >= cfg.max_pursuits_per_hour:
        return None, f"the hourly budget of {cfg.max_pursuits_per_hour} pursuit(s) is used"
    host = field_of(alert, p.host_field)
    if not isinstance(host, str) or not host.strip():
        return None, f"the alert has no host in {p.host_field}"
    host = host.strip()
    if op.scope is None or not op.scope.allows(host):
        return None, f"host {host} is not in scope"
    if (why := protected(op.scope, host, self_assets())):
        return None, f"host {host}: {why}"
    if (other := J.open_on(st.root, host)) is not None and other.id != case:
        return None, f"host {host} is already pursued in case {other.id}"
    quotes = [(c["id"], c["quote"]) for c in run.review.cited if c.get("quote")]
    level = op.levels[rule.temperament]
    actions, dropped = [], []
    for tool_name, roles in plan_lines:
        tool = op.tools.get(tool_name)
        if tool is None or tool.risk not in level.allow:
            dropped.append(f"{tool_name} (not allowed at temperament {rule.temperament})")
            continue
        actions.append({"tool": tool_name, "roles": roles, "disruptive": tool.disruptive})
    if not actions:
        return None, "no prescribed action is allowed: " + "; ".join(dropped)
    return {"rule": rule.name, "temperament": rule.temperament, "skill": skill.name, "version": skill.version,
            "end": end, "end_text": node_text(skill.body, end), "host": host, "targets": [host], "quotes": quotes,
            "actions": actions, "dropped": dropped, "fingerprint": fingerprint(op.root),
            "model": _name(model), "second_key_model": _name(verifier), "pursue": dataclasses.asdict(p),
            "verdict": run.verdict, "summary": _summary(run.final)}, ""


def _summary(report: str) -> str:
    """The report's Summary section, on one line."""
    text = next((t for n, t in split_sections(report, CORE_SECTIONS + ("Path",)) if n == "Summary"), report)
    return re.sub(r"^\W*summary\W*", "", " ".join(text.split()), flags=re.I)[:600]


# ---- the engine -------------------------------------------------------------------------------------------------------

class Pursuit:
    """One case's pursuit, driven from its journal so that it can stop at any point and carry on."""

    def __init__(self, op, st, cfg, rule, case: str, model, verifier, *, rehearse: bool = False):
        self.op, self.st, self.cfg, self.rule, self.case = op, st, cfg, rule, case
        self.model, self.verifier, self.rehearse = model, verifier, rehearse
        self.own = self_assets()
        self.c = J.replay(st.root, case)

    # -- record -------------------------------------------------------------------------------------------------
    def note(self, kind: str, **fields) -> None:
        self.st.log(kind, case=self.case, **fields)

    def j(self, event: str, **fields) -> dict:
        rec = J.append(self.st.root, self.case, event, **fields)
        self.c = J.replay(self.st.root, self.case)
        return rec

    @property
    def plan(self) -> dict:
        return self.c.plan

    @property
    def p(self) -> Pursue:
        return Pursue(**self.plan["pursue"])

    def notify(self, event: str, body: dict) -> None:
        from .unattended import notify
        notify(self.op, self.st, self.cfg, self.rule, event, {"case": self.case, **body})

    def pause(self, why: str) -> str:
        self.j("paused", why=why)
        self.note("pursue_paused", why=why)
        self.notify("paused", {"why": why, "resume": f"fletch case resume {self.case}",
                               "release": f"fletch case release {self.case}"})
        return "paused"

    def registry(self, *, dry: bool = False) -> Registry:
        level = self.op.levels[self.plan["temperament"]]
        reg = Registry(self.op.tools, self.op.root, level, scope=self.op.scope, decide=lambda tool, args: True,
                       dry_run=dry)
        reg.on_call = lambda rec: self.st.log("tool", **rec, approval_by="pursuit", case=self.case)
        return reg

    # -- start, resume ---------------------------------------------------------------------------------------------
    def open(self, plan: dict, led: dict) -> None:
        from .unattended import now, _recent
        led["pursuits"] = _recent(led.get("pursuits", []), 3600, now()) + [now()]
        self.j("open", **plan, rehearsal=self.rehearse)
        self.note("pursue_open", host=plan["host"], skill=plan["skill"], end=plan["end"],
                  actions=[a["tool"] for a in plan["actions"]], auto=plan["pursue"]["auto"],
                  second_key=plan["second_key_model"], rehearsal=self.rehearse)
        for d in plan.get("dropped", []):
            self.note("pursue_check", what=d, ok=False, why="left out")

    def run(self) -> str:
        """Carry on from wherever the journal says the pursuit is. Returns its state."""
        if self.c.state != "pursuing":
            return self.c.state
        if self.recover() == "paused":
            return "paused"
        p = self.p
        steps = (["scope", "preserve", "contain"] if p.order == "preserve-first"
                 else ["scope", "contain-light", "preserve", "contain"])
        for phase in steps:
            if phase in self.c.phases_done:
                continue
            self.j("phase", phase=phase, status="start")
            self.note("pursue_phase", phase=phase.replace("contain-light", "contain (least disruptive first)"))
            outcome = getattr(self, phase.replace("-", "_"))()
            if outcome == "paused" or self.c.state != "pursuing":
                return self.c.state
            self.j("phase", phase=phase, status="done")
        return self.finish()

    def recover(self) -> str:
        """An action that started and never finished: checked, never run again. When the check cannot tell, it is kept
        as unverified, so release covers it and the operator is told once."""
        for a in list(self.c.actions.values()):
            if a.state not in ("started", "approved"):
                continue
            if a.state == "approved":
                self.j("action", id=a.id, state="refused", result="the watcher stopped before it started")
                continue
            ok, text = self.check(a.tool, a.args)
            if ok is None:
                why = (f"{a.tool} {cases._args(a.args)} may or may not have run (the watcher stopped while it ran) and "
                       f"its check could not tell: {text[:160]}")
                self.j("action", id=a.id, state="unverified", result=why)
                if self.c.state == "pursuing":
                    return self.pause(why)
                self.note("problem", text=why, by="code")
                self.notify("problem", {"text": why, "release": f"fletch case release {self.case}"})
                continue
            self.j("action", id=a.id, state="verified" if ok else "failed", result=f"recovered after a stop: {text[:300]}")
            self.note("pursue_verify", tool=a.tool, args=a.args, ok=ok, recovered=True)
        return ""

    # -- phases ----------------------------------------------------------------------------------------------------
    def indicators(self) -> list[tuple[str, str]]:
        out, targets = [], {t.lower() for t in self.plan["targets"]}
        for kind in INDICATOR_KINDS:
            for _, quote in self.plan["quotes"]:
                for tok in sorted(tokens(quote, kind)):
                    if not _indicator_shaped(tok, kind, quote) or tok.lower() in targets \
                            or protected(self.op.scope, tok, self.own) \
                            or (self.op.scope is not None and self.op.scope.allows(tok)) \
                            or (tok, kind) in out:
                        continue  # your own assets are not indicators of the attacker
                    out.append((tok, kind))
        return out[:MAX_INDICATORS]

    def scope(self) -> str:
        p, reg = self.p, self.registry()
        counts, found = {}, {}
        for value, kind in self.indicators():
            for src in p.sources:
                args = {**src["args"], src["value"]: value}
                try:
                    status, text, _ = reg.call(src["tool"], args, frozenset({src["tool"]}))
                except (ToolError, ScopeViolation) as exc:
                    self.note("problem", text=f"scope search {src['tool']} for {value} refused: {exc}"[:300], by="code")
                    continue
                if status != "ok":
                    continue
                hits = [ln for ln in text.splitlines() if find(value, kind, [("x", ln)])]
                counts[f"{src['tool']}:{json.dumps(args, sort_keys=True)}"] = len(hits)
                for ln in hits:
                    for h in tokens(ln, "host"):
                        if self.op.scope is not None and self.op.scope.allows(h) and not _ipish(h) \
                                and h.lower() not in {t.lower() for t in self.plan["targets"]} \
                                and not protected(self.op.scope, h, self.own):
                            found.setdefault(h.lower(), (value, ln.strip()[:200]))
        targets = list(self.plan["targets"])
        for host, (value, ln) in found.items():
            pursued = p.scope == "fleet" and len(targets) < MAX_TARGETS and J.open_on(self.st.root, host) is None
            if pursued:
                targets.append(host)
            self.note("pursue_found", host=host, indicator=value, line=ln, pursued=pursued)
        if not found:
            self.note("pursue_found", host="", indicator=", ".join(v for v, _ in self.indicators()) or "none",
                      line="", pursued=False)
        self.j("scoped", targets=targets, counts=counts)
        return ""

    @property
    def targets(self) -> list[str]:
        return self.plan["targets"]

    @property
    def counts(self) -> dict:
        return self.c.scope_counts

    def preserve(self) -> str:
        p, reg = self.p, self.registry(dry=self.rehearse)
        folder = cases.case_dir(self.st.root) / f"{self.case}.preserved"
        for target in self.targets:
            for name in p.preserve:
                if any(e.get("event") == "preserved" and e.get("tool") == name and e.get("host") == target
                       for e in self.c.events):
                    continue
                try:
                    status, text, _ = reg.call(name, {"host": target}, frozenset({name}))
                except (ToolError, ScopeViolation) as exc:
                    status, text = "failed", str(exc)
                if status not in ("ok", "dry_run"):
                    return self.pause(f"could not preserve evidence on {target} with {name}: {text[:200]}; "
                                      "nothing disruptive runs before it is preserved")
                folder.mkdir(parents=True, exist_ok=True)
                out = folder / f"{name}-{re.sub(r'[^A-Za-z0-9._-]', '_', target)}.txt"
                out.write_text(text, encoding="utf-8")
                digest = hashlib.sha256(text.encode()).hexdigest()
                self.j("preserved", tool=name, host=target, file=str(out), sha256=digest)
                self.note("pursue_preserved", tool=name, host=target, sha256=digest[:16], file=out.name)
        return ""

    def contain_light(self) -> str:
        return self.contain(disruptive=False)

    def contain(self, disruptive: bool | None = None) -> str:
        """The prescribed actions on every target, least disruptive first. Those whose only role is the target are
        filled in by code; the rest go to the model, which sees the evidence lines and the candidates for each role.
        What an earlier pass did is looked at first: a change that is gone is done again, one that holds is not."""
        for a in [a for a in self.c.in_effect() if a.source == "pursuit"]:
            ok, text = self.check(a.tool, a.args)
            if ok is not None:
                self.j("action", id=a.id, state="verified" if ok else "lapsed", result=text[:OUTPUT_CHARS])
                self.note("pursue_verify", tool=a.tool, args=a.args, ok=ok)
        wanted = []
        for target in self.targets:
            for a in self.plan["actions"]:
                if disruptive is False and a["disruptive"]:
                    continue
                wanted.append({**a, "target": target})
        wanted.sort(key=lambda a: a["disruptive"])  # least disruptive first, whatever order the skill wrote
        for w in wanted:
            if self.c.standing(w["tool"], w["target"]):
                continue
            if set(w["roles"].values()) <= {"target"}:
                self.pipeline(w, {arg: w["target"] for arg in w["roles"]})
            else:
                self.model_fill(w)
            if self.c.state != "pursuing":
                return "paused"
        return ""

    def model_fill(self, w: dict) -> bool:
        """Ask the model for one action's arguments; checks failing go back to it with the reason, twice at most."""
        tool = self.op.tools[w["tool"]]
        roles = {arg: role for arg, role in w["roles"].items() if role != "target"}
        from .unattended import fits
        bounded = dict(self.bounds(tool.name))
        cand = {arg: sorted(tok for tok in {tok for _, q in self.plan["quotes"]
                                            for tok in tokens(q, tool.args[arg].get("kind", ""))} - set(self.targets)
                            if arg not in bounded or fits(tok, bounded[arg]))  # never offer what code would refuse
                for arg in roles}
        left = self.p.max_minutes - (time.time() - self.c.since) / 60
        changes_left = self.p.max_changes - self.changes()
        evidence = "\n".join(f"[{rid}] {q}" for rid, q in self.plan["quotes"])
        system = (
            "You carry out one containment action that a skill prescribes for a malicious verdict. Fill in its "
            "arguments from the evidence lines below and call the tool once. Code checks every value against these "
            "lines, so copy each value exactly as it appears in them. If the evidence does not support the action, "
            "call report_problem instead and say why.")
        user = (f"Verdict: malicious. Skill {self.plan['skill']}, end node: {self.plan['end_text']}\n"
                f"Summary: {self.plan.get('summary', '')}\n\nEvidence (verified lines):\n{evidence}\n\n"
                f"Action: {w['tool']} on target host {w['target']}.\n"
                + "".join(f"- argument {arg} is the {role} ({tool.args[arg].get('kind')}); values of that kind in the "
                          f"evidence: {', '.join(cand[arg]) or 'none'}\n" for arg, role in roles.items())
                + f"\nTime left: {left:.0f} min. Changes left in this case: {changes_left}.")
        messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        schema = tool.schema()
        for attempt in range(3):
            try:
                reply = self.model.chat(messages, [schema, PROBLEM_TOOL])
            except ModelError as exc:
                self.pause(f"the model failed while filling in {w['tool']}: {str(exc)[:200]}")
                return False
            messages.append(reply.message())
            if reply.text.strip() and reply.calls:
                self.note("intent", text=reply.text.strip()[:500])
            call = next((c for c in reply.calls if c.name in (w["tool"], "report_problem")), None)
            if call is None:
                messages.append({"role": "user", "content": f"[harness] Call {w['tool']} with its arguments, or "
                                                            "report_problem."})
                continue
            for other in reply.calls:
                if other is not call:
                    messages.append({"role": "tool", "tool_call_id": other.id, "content": "[not run: one call at a time]"})
            if call.name == "report_problem":
                text = str((call.args or {}).get("problem", ""))[:500]
                self.note("problem", text=text, by="model")
                self.notify("problem", {"text": text})
                self.j("action", id=_aid(), tool=w["tool"], args={}, target=w["target"], state="refused",
                       result=f"the model reported a problem instead: {text[:200]}")
                return True
            args = dict(call.args or {})
            for arg, role in w["roles"].items():
                if role == "target":
                    args[arg] = w["target"]  # the target is the case's host, never the model's choice
            status, text = self.pipeline(w, args)
            if status != "refused" or self.c.state != "pursuing":
                return status != "paused"
            messages.append({"role": "tool", "tool_call_id": call.id, "content": f"[refused] {text}"})
        self.j("action", id=_aid(), tool=w["tool"], args={}, target=w["target"], state="refused",
               result="no acceptable arguments after three tries")
        self.note("pursue_check", what=w["tool"], ok=False, why="no acceptable arguments after three tries")
        return True

    # -- one action ------------------------------------------------------------------------------------------------
    def changes(self) -> int:
        return sum(1 for a in self.c.actions.values() if a.source == "pursuit" and self.counted(a))

    def isolated(self) -> set[str]:
        return {a.target.lower() for a in self.c.actions.values() if a.disruptive and self.counted(a)}

    @staticmethod
    def counted(a) -> bool:
        """It uses up the case's budget: in effect, or as good as (queued for a person, or rehearsed)."""
        return a.in_effect or a.state in ("rehearsed", "queued")

    def bounds(self, tool: str) -> list[tuple[str, object]]:
        rule = self.rule.auto.get(tool, {}) if self.rule else {}
        return list(self.p.bounds.get(tool, {}).items()) + list(rule.items())

    def refuse(self, w: dict, args: dict, why: str) -> tuple[str, str]:
        self.j("action", id=_aid(), tool=w["tool"], args=args, target=w["target"], state="refused", result=why)
        self.note("pursue_check", what=f"{w['tool']} {cases._args(args)}", ok=False, why=why)
        return "refused", why

    def pipeline(self, w: dict, args: dict) -> tuple[str, str]:
        """The eleven checks, then the action, then its verify check. Returns (status, text)."""
        from .unattended import fingerprint, fits, _notice, _enqueue, now
        tool, p, st = self.op.tools[w["tool"]], self.p, self.st
        # 1. the kill switch and holds
        if st.stop.exists():
            return "paused", self.pause("the kill switch (state/STOP) is set")
        if cases.held(st.root, self.case):
            return "paused", self.pause("the case is held (fletch case resume to continue)")
        # 2. planned (contain() has already left out what is in effect)
        if not any(a["tool"] == w["tool"] for a in self.plan["actions"]):
            return self.refuse(w, args, f"{w['tool']} is not an action the skill prescribes")
        # 3. the registry's own checks: argument rules, scope, temperament
        try:
            tool.argv(args)
            self.registry().check_scope(tool, args)
        except ToolError as exc:
            return self.refuse(w, args, str(exc))
        except ScopeViolation as exc:
            return "paused", self.pause(f"scope: {exc}")
        if tool.risk not in self.op.levels[self.plan["temperament"]].allow:
            return self.refuse(w, args, f"temperament {self.plan['temperament']} does not allow {tool.risk}")
        # 4. bounds: the pursue table's for this tool, and the rule's own auto bounds for it
        outside = [f"{k}={args.get(k)!r}" for k, want in self.bounds(tool.name) if not fits(args.get(k), want)]
        if outside:
            return self.refuse(w, args, f"outside the operator's bounds ({', '.join(outside)})")
        # 5. provenance: every value but the target appears, whole, in a verified line
        prov = {}
        for arg, role in w["roles"].items():
            kind = tool.args[arg].get("kind", "")
            if role == "target":
                if str(args.get(arg, "")).lower() not in {t.lower() for t in self.targets}:
                    return self.refuse(w, args, f"{arg}={args.get(arg)!r} is not a target of this case")
                continue
            hit = find(str(args.get(arg, "")), kind, self.plan["quotes"])
            if hit is None:
                return self.refuse(w, args, f"{arg}={args.get(arg)!r} is not a whole {kind} in any verified evidence "
                                            "line; copy a value exactly as it appears in one")
            prov[arg] = {"id": hit[0], "quote": hit[1]}
        # 6. protected assets, Fletch's own included
        for arg, spec in tool.args.items():
            if spec.get("kind") in ("ip", "cidr", "host", "domain") and \
                    (why := protected(self.op.scope, str(args.get(arg, "")), self.own)):
                return self.refuse(w, args, f"{arg}={args.get(arg)!r}: {why}")
        # 7. caps and drift
        if self.changes() >= p.max_changes:
            return "paused", self.pause(f"the case's cap of {p.max_changes} change(s) is reached")
        if tool.disruptive and w["target"].lower() not in self.isolated() and len(self.isolated()) >= p.max_hosts_isolated:
            return "paused", self.pause(f"the cap of {p.max_hosts_isolated} disrupted host(s) is reached")
        if (time.time() - self.c.since) / 60 > p.max_minutes:
            return "paused", self.pause(f"the pursuit's time limit of {p.max_minutes:g} min is reached")
        if fingerprint(self.op.root) != self.plan["fingerprint"]:
            return "paused", self.pause("the operator's tools, temperaments, scope or rules changed since the plan")
        # 8. the second key
        if p.second_key == "every" or tool.disruptive:
            ok, why = self.second_key(w, args, prov)
            self.j("key", tool=tool.name, args=args, answer="approve" if ok else "refuse", why=why)
            self.note("pursue_key", tool=tool.name, args=args, ok=ok, why=why, model=self.plan["second_key_model"])
            if not ok:
                if self.c.refusals >= REFUSALS_BEFORE_PAUSE:
                    return "paused", self.pause(f"the second key refused {self.c.refusals} times: {why}")
                return self.refuse(w, args, f"the second key refused: {why}")
        aid = _aid()
        base = {"id": aid, "tool": tool.name, "args": args, "target": w["target"], "disruptive": tool.disruptive,
                "undo": tool.undo, "provenance": prov, "temperament": self.plan["temperament"]}
        self.note("pursue_check", what=f"{tool.name} {cases._args(args)}", ok=True, why="every check passed")
        if not p.auto and not self.rehearse:  # planned and checked; a person runs it
            qid = _enqueue(st, {"expires": now() + self.cfg.approval_ttl_minutes * 60, "tool": tool.name, "args": args,
                                "risk": tool.risk, "why_queued": "pursue auto = false", "rule": self.plan["rule"],
                                "alert": self.case, "temperament": self.plan["temperament"],
                                "fingerprint": self.plan["fingerprint"]})
            self.j("action", **base, state="queued", result=qid)
            st.log("unattended_queued", case=self.case, id=qid, tool=tool.name, args=args, why="pursue auto = false",
                   rule=self.plan["rule"], alert=self.case)
            return "queued", f"queued as {qid}"
        # 9. intent on disk before anything happens
        self.j("action", **base, state="approved")
        # 10. announced, with time to hold it
        if tool.notice > 0 and not self.rehearse:
            if (why := _notice(st, self.cfg, self.op, self.rule, self.case, tool, args)):
                self.j("action", id=aid, state="refused", result=f"held during its notice: {why}")
                st.log("held", case=self.case, tool=tool.name, args=args, why=why)
                return "paused", self.pause(why)
        if self.rehearse:
            self.j("action", id=aid, state="rehearsed", result="rehearsal: every check passed; not run")
            self.note("pursue_action", tool=tool.name, args=args, status="rehearsed")
            return "rehearsed", "rehearsal: not run"
        # 11. run it
        self.j("action", id=aid, state="started")
        try:
            status, text, _ = self.registry().call(tool.name, args, frozenset({tool.name}))
        except (ToolError, ScopeViolation) as exc:
            status, text = "failed", str(exc)
        self.j("action", id=aid, state="done", result=text[:OUTPUT_CHARS])
        self.note("pursue_action", tool=tool.name, args=args, status=status)
        time_left = tool.settle
        while time_left > 0:  # settle, still listening for STOP: a person stopping it now should not wait
            if st.stop.exists():
                break
            from .unattended import _sleep
            _sleep(min(0.5, time_left))
            time_left -= 0.5
        ran, (ok, text) = text, self.check(tool.name, args)  # checked even when the tool failed: a script that ran
        state = ("verified" if ok and status == "ok" else      # out of time may still have done its work
                 "failed" if ok is False and status != "ok" else "unverified")
        self.j("action", id=aid, state=state, result=text[:OUTPUT_CHARS])
        self.note("pursue_verify", tool=tool.name, args=args, ok=bool(ok))
        if status != "ok":
            effect = {True: "yet its check shows it in effect", False: "and its check shows no effect"}.get(
                ok, "and its check could not tell whether it took effect")
            return "paused", self.pause(f"{tool.name} {cases._args(args)} failed ({ran[:160]}), {effect}")
        if not ok:
            return "paused", self.pause(f"{tool.name} {cases._args(args)} ran but its check does not show it in "
                                        f"effect: {text[:160]}")
        return "verified", "done and verified"

    def check(self, tool_name: str, args: dict, *, absent: bool = False) -> tuple[bool | None, str]:
        """Run a tool's verify check. (True/False, output), or (None, why) when the check itself could not run.
        With absent, the check is that the change is gone (after an undo)."""
        tool = self.op.tools.get(tool_name)
        if tool is None or not tool.verify:
            return None, f"{tool_name} has no verify check"
        vtool, vargs, pattern, flip = tool.verify_call(args)
        reg = Registry(self.op.tools, self.op.root, self.op.levels[self.plan.get("temperament") or "low"],
                       scope=self.op.scope)
        reg.on_call = lambda rec: self.st.log("tool", **rec, approval_by="pursuit-check", case=self.case)
        try:
            status, text, _ = reg.call(vtool, vargs, frozenset({vtool}))
        except (ToolError, ScopeViolation) as exc:
            return None, str(exc)
        if status != "ok":
            return None, text
        seen = re.search(pattern, text) is not None
        return (seen != flip) != absent, text

    def second_key(self, w: dict, args: dict, prov: dict) -> tuple[bool, str]:
        lines = "\n".join(f"- {arg} = {args.get(arg)}: [{q['id']}] {q['quote']}" for arg, q in prov.items()) \
            or "- the target is the alerting host"
        context = "\n".join(f"[{rid}] {q}" for rid, q in self.plan["quotes"])
        prompt = (
            "You are the second key on an automated containment action. Another model concluded the host is "
            "compromised; code checked that every value comes from a verified log line. Your job: does this action "
            "follow from these lines, against these values? Refuse if the value is the wrong one (for example a "
            "legitimate admin's address instead of the attacker's), if the lines do not show the attack, or if the "
            "action would cut off something the lines show is legitimate.\n\n"
            f"Skill end node: {self.plan['end_text']}\nTarget host: {w['target']}\n"
            f"Action: {w['tool']}({', '.join(f'{k}={v}' for k, v in args.items())})\n"
            f"Values and the lines they come from:\n{lines}\n\nAll verified evidence lines:\n{context}\n\n"
            "Answer with exactly one line: APPROVE, or REFUSE: <reason>.")
        try:
            reply = self.verifier.chat([{"role": "user", "content": prompt}], None)
        except ModelError as exc:
            return False, f"the second-key model failed: {str(exc)[:160]}"
        text = split_thinking(reply.text or "")[0]  # (content, reasoning): a <think> block is not the answer
        first = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
        if re.fullmatch(r"[\W_]*APPROVE[\W_]*", first):
            return True, "APPROVE"
        m = re.match(r"[\W_]*REFUSE[\W_]*:?\s*(.*)", first)
        return False, (m.group(1).strip() if m and m.group(1).strip() else
                       f"not an APPROVE: {first[:120] or '(empty)'}")

    def finish(self) -> str:
        acts = [a for a in self.c.actions.values() if a.source == "pursuit"]
        ran = [a for a in acts if a.state in ("verified", "rehearsed", "queued")]
        bad = [a for a in acts if a.state == "unverified"]
        if bad:
            return self.pause(f"{len(bad)} action(s) could not be checked: " + ", ".join(a.tool for a in bad))
        if not ran:
            return self.pause("no prescribed action could be carried out; see the refusals")
        if self.rehearse or all(a.state == "queued" for a in ran):
            self.j("closed", why="rehearsal" if self.rehearse else "every action queued for a person")
            self.note("pursue_contained", actions=len(ran), targets=self.targets, rehearsal=self.rehearse,
                      queued=not self.rehearse)
            return "closed"
        self.j("contained", targets=self.targets, counts=self.counts)
        self.note("pursue_contained", actions=len(ran), targets=self.targets)
        self.notify("contained", {"targets": self.targets, "actions": [{"tool": a.tool, "args": a.args} for a in ran],
                                  "release": f"fletch case release {self.case}",
                                  "next": "containment is not removal: find and remove the foothold, then release"})
        return "contained"

    # -- later passes ------------------------------------------------------------------------------------------------
    def recheck(self) -> None:
        """A contained case, checked again: each change still in effect, and no new activity from its indicators."""
        p = self.p
        if self.c.rechecks >= p.rechecks or time.time() - self.c.contained_at < p.recheck_minutes * 60 * (self.c.rechecks + 1):
            return
        drifted = []
        for a in self.c.in_effect():
            ok, text = self.check(a.tool, a.args)
            if not ok:
                drifted.append(f"{a.tool} {cases._args(a.args)} " + (
                    "no longer shows in effect" if ok is False else f"could not be checked: {text[:80]}"))
        counts, reg = {}, self.registry()
        for key, before in self.counts.items():
            name, args = key.split(":", 1)
            with contextlib.suppress(ToolError, ScopeViolation, ValueError):
                args = json.loads(args)
                status, text, _ = reg.call(name, args, frozenset({name}))
                value = next((args[s["value"]] for s in p.sources if s["tool"] == name and s["value"] in args), "")
                kind = next((k for v, k in self.indicators() if v == value), "ip")
                n = sum(1 for ln in text.splitlines() if find(value, kind, [("x", ln)])) if status == "ok" else before
                counts[key] = n
                if n > before:
                    drifted.append(f"{value} has {n - before} new line(s) in {name} {args}")
        self.j("recheck", ok=not drifted, problems=drifted, counts=counts)
        if drifted:
            self.note("pursue_returned", problems=drifted)
            self.notify("returned", {"problems": drifted, "release": f"fletch case release {self.case}"})
            self.j("paused", why="returned: " + "; ".join(drifted)[:300])
        else:
            self.note("pursue_verify", tool="recheck", args={}, ok=True, recheck=self.c.rechecks)

    def remind(self) -> None:
        """Changes left in effect are never forgotten, contained or paused: one that nobody is told about stays."""
        hours, left = self.p.remind_after_hours, self.c.in_effect()
        since = max([self.c.contained_at, self.c.reminded] + [a.done_at for a in left])
        if left and time.time() - since >= hours * 3600:
            self.j("reminder")
            self.note("pursue_reminder", hours=hours, actions=len(left), state=self.c.state)
            self.notify("reminder", {"hours": hours, "in_effect": [{"tool": a.tool, "args": a.args}
                                                                   for a in self.c.in_effect()],
                                     "release": f"fletch case release {self.case}"})


def _indicator_shaped(tok: str, kind: str, quote: str) -> bool:
    """Worth searching for as the attacker's: not code that looks like a domain ($c.GetStream, Net.Sockets.TCPClient(,
    [text.encoding]::ASCII), and not an IPv6 address read out of '::' in code. Provenance is not loosened by this;
    it only keeps the scope search to things an attacker uses."""
    if kind == "ip" and ":" in tok and len([g for g in tok.split(":") if g]) < 2:
        return False
    if kind != "domain":
        return True
    if re.search(r"\.(?:exe|dll|sys|ps1|psm1|bat|cmd|vbs|js|sh|py|log|txt|json|zip|tmp)$", tok, re.I):
        return False  # a file name, not a domain
    for m in re.finditer(re.escape(tok), quote, re.I):
        before = quote[m.start() - 1] if m.start() else " "
        after = quote[m.end()] if m.end() < len(quote) else " "
        if before not in "$[.:" and after not in "(]":
            return True
    return False


def _ipish(h: str) -> bool:
    return re.fullmatch(r"[\d.]+", h) is not None


def _aid() -> str:
    return "A" + uuid.uuid4().hex[:8]


# ---- release -----------------------------------------------------------------------------------------------------------

def release(op, state: Path, case: str, *, only: str = "", who: str = "operator", cfg=None) -> list[str]:
    """Undo what a case did, newest first, each undo checked. Rule `auto` actions of the run are included."""
    from .unattended import Lock, State
    st = State(state)
    c = J.replay(st.root, case)
    todo = sorted((a for a in c.in_effect() if not only or a.id == only), key=lambda a: a.done_at, reverse=True)
    if only and not todo:
        raise PursuitError(f"case {case} has no action {only} in effect (see `fletch case show {case} --plan`)")
    if st.stop.exists():
        raise PursuitError("state/STOP is set: remove it before releasing (release runs tools too)")
    lock = Lock(cases.case_dir(st.root) / f"{case}.lock")
    if not lock.acquire(wait=10):
        raise PursuitError(f"case {case} is busy (a pursuit or another release is running); try again")
    out = []
    with lock:
        eng = Pursuit(op, st, cfg, None, case, None, None)
        for a in todo:
            undo = op.tools.get(a.undo or getattr(op.tools.get(a.tool), "undo", ""))
            level = op.levels.get(eng.plan.get("temperament") or a.temperament or "high") \
                or op.levels.get("high")
            if undo is None or level is None:
                out.append(f"{a.id} {a.tool}: no undo tool; reverse it by hand")
                J.append(st.root, case, "action", id=a.id, state="undo_failed", result="no undo tool")
                continue
            level = dataclasses.replace(level, allow=frozenset(level.allow | {undo.risk}))
            reg = Registry(op.tools, op.root, level, scope=op.scope, decide=lambda tool, args: True)
            reg.on_call = lambda rec: st.log("tool", **rec, approval_by=f"release by {who}", case=case)
            args = {k: v for k, v in a.args.items() if k in undo.args}
            try:
                status, text, _ = reg.call(undo.name, args, frozenset({undo.name}))
            except (ToolError, ScopeViolation) as exc:
                status, text = "failed", str(exc)
            ok = status == "ok"
            gone, check = (eng.check(a.tool, a.args, absent=True) if ok else (False, text))
            if ok and gone is None:
                gone, check = True, "undone; no check available"
            state_ = "undone" if ok and gone else "undo_failed"
            J.append(st.root, case, "action", id=a.id, state=state_, result=f"{undo.name}: {text[:300]} | {check[:200]}")
            st.log("pursue_undo", case=case, tool=undo.name, args=args, after=a.tool, ok=state_ == "undone", by=who)
            out.append(f"{a.id} {a.tool} {cases._args(a.args)}: " + ("undone and checked" if state_ == "undone"
                                                                     else f"undo FAILED: {text[:120]}"))
        J.append(st.root, case, "released", by=who, only=only)
        st.log("pursue_released", case=case, by=who, actions=len(todo),
               left=len(J.replay(st.root, case).in_effect()))
    return out
