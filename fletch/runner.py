"""One run: a sequence of stages, one skill each. Within a stage the prompt and tools are frozen; between stages the
model may draw another skill from the quiver through `handoff`, which code checks before it takes effect.

Gates, in the order a call meets them: scope (before any tool runs; a violation ends the run), the handoff checks
(quiver, evidence ids, trigger citation), and on stop the report review (evidence ids, corroboration, indicators,
sections) with one turn to fix what it lists. After the run, an optional second model gives an independent verdict
from the raw evidence, and confidence decides whether a human must review the finding."""

from __future__ import annotations

import datetime
import json
import math
import os
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .audit import Audit
from .evidence import IOC, LINE_REF, Store, numbered
from .model import ModelError, Reply
from .policy import Quiver
from .pursuit import PROBLEM_TOOL
from .review import (Review, agreement, confidence, gaps_note, merge_report, report_names, review, second_opinion,
                     with_found)
from .scope import ScopeViolation
from .skills import Skill, render, tree_text
from .tools import Registry, ToolError

MAX_CALLS_PER_TURN = 4
STALL_FAILURES = 3  # failed calls in a row that count as the stage stalling
WRAP_UP = 0.15  # share of steps or time left at which the run stops drawing skills and heads for its report
MAX_EVIDENCE = 12
MIN_QUOTE, MAX_QUOTE = 8, 300
FINAL_GRACE = 120.0  # seconds the final report may take once limits are reached, at least
GRACE_FACTOR = 2.0  # ... or this many times the slowest reply of the run, so a slow CPU server still gets its report out
OMITTED = "[earlier output omitted to save context; its id still counts as evidence, or call the tool again]"

HANDOFF = {"type": "function", "function": {
    "name": "handoff",
    "description": ("End this stage and continue with another skill from the list. Evidence you recorded comes along "
                    "by itself. The cite is the line that calls for the next skill, by its number (E2:L5); it must "
                    "contain one of that skill's triggers. To finish instead, write your final report without a tool "
                    "call."),
    "parameters": {"type": "object", "required": ["summary", "next_skill", "cite"], "properties": {
        "summary": {"type": "string", "description": "what this stage established, in one or two sentences"},
        "next_skill": {"type": "string", "description": "a skill name from the list"},
        "cite": {"type": "string", "description": "the line that calls for that skill, e.g. E2:L5"},
        "evidence": {"type": "array", "description": f"more lines to carry forward by number, up to {MAX_EVIDENCE}",
                     "items": {"type": "string", "description": "a line by its number, e.g. E2:L5"}},
        "open_questions": {"type": "array", "items": {"type": "string"}}}}}}
RECORD = {"type": "function", "function": {
    "name": "record_evidence",
    "description": ("Keep lines that bear on the verdict as you find them, by number (E2:L5). They become the Evidence "
                    "of your report and travel with a handoff, so you need not copy them out later."),
    "parameters": {"type": "object", "required": ["refs", "why"], "properties": {
        "refs": {"type": "array", "items": {"type": "string"}, "description": "line numbers, e.g. [\"E2:L5\"]"},
        "why": {"type": "string", "description": "what these lines show, in a few words"}}}}}
HISTORY = {"type": "function", "function": {
    "name": "case_history",
    "description": "Earlier cases that mention an address, domain, hash, host or account, with their verdicts.",
    "parameters": {"type": "object", "required": ["value"], "properties": {
        "value": {"type": "string", "description": "the indicator, copied from tool output"}}}}}
SHORT = 90  # a carried line is shown this long: its number is what counts, and a model copies what it is shown


def _short(line: str) -> str:
    return line if len(line) <= SHORT else line[:SHORT].rstrip() + " ..."


FILE_WORD = re.compile(r"(?<![\w/.-])([\w.-]+\.(?:log|txt|json|jsonl|csv|evtx|xml))\b")


@dataclass
class Stage:
    skill: str
    events: list[dict] = field(default_factory=list)
    steps: int = 0
    stalled: bool = False
    repaired: bool = False  # the report review already gave this stage its one turn to fix gaps
    report: str = ""  # the report the repair turn fixes; its sections stand unless the repair rewrites them
    end: str = ""  # report | handoff | limit | stall | scope | error


@dataclass
class Run:
    task: str
    temperament: str
    quiver: list[str]
    reason: str = ""
    shadow: bool = False
    stages: list[Stage] = field(default_factory=list)
    ledger: list[dict] = field(default_factory=list)  # verified evidence carried between stages
    summaries: list[str] = field(default_factory=list)
    final: str = ""
    verdict: str = ""
    review: Review = field(default_factory=Review)
    second_verdict: str = ""  # the independent model's verdict, '' if none was taken
    second_reply: str = ""
    agreement: str = ""
    confidence: str = "low"
    needs_review: bool = True
    scope_violations: list[str] = field(default_factory=list)
    refused_handoffs: int = 0
    tool_errors: int = 0
    dropped: int = 0
    wrap_up: bool = False
    tokens_out: int = 0
    largest_prompt: int = 0
    model_seconds: float = 0.0  # time spent waiting on the model: tokens_out over this is its writing speed
    found: list[dict] = field(default_factory=list)  # lines the model recorded as it worked: {id, line, quote, why}
    prefetched: list[str] = field(default_factory=list)  # what code read before the first turn, as shown
    case: str = ""  # unattended: the case this run belongs to
    error: str = ""
    evidence: Store = field(default_factory=Store)

    def skills_used(self) -> list[str]:
        return [s.skill for s in self.stages]

    # kept for readers of 0.1 run records and tests
    @property
    def missing_sections(self) -> list[str]:
        return self.review.missing_sections

    @property
    def ungrounded(self) -> list[str]:
        return self.review.ungrounded


def fit(messages: list[dict], budget: int, keep: int = 2) -> None:
    """Keep the stage's conversation inside `budget` characters by replacing the oldest outputs with a note. The
    records stay in the evidence store, so their ids still count."""
    def size(m):
        return len(str(m.get("content") or "")) + len(json.dumps(m.get("tool_calls") or ""))
    total = sum(map(size, messages))
    if total <= budget:
        return
    results = [i for i, m in enumerate(messages) if m["role"] == "tool" and m["content"] != OMITTED]
    for i in results[:-keep]:
        if total <= int(budget * 0.7):  # trim with headroom so the next turns only append (server prefix reuse)
            break
        total -= size(messages[i]) - len(OMITTED)
        messages[i] = {**messages[i], "content": OMITTED}


class Runner:
    def __init__(self, *, model, registry: Registry, skills: dict[str, Skill], quiver: Quiver, core: str,
                 audit: Audit | None = None, reason: str = "", context_chars: int = 48_000, verifier=None):
        self.model, self.registry, self.skills, self.quiver = model, registry, skills, quiver
        self.core, self.audit, self.reason, self.budget = core.strip(), audit, reason, context_chars
        self.slowest = 0.0  # seconds, the slowest model reply so far: sizes the final report's grace
        self.last_dropped: list[dict] = []  # the last accepted handoff's quotes that did not check out
        self.verifier = verifier  # a second model for the independent verdict, or None
        self.prefetch: list[tuple[str, str]] = []  # (tool, argument): files the task names, read before the first turn
        self.history = None  # unattended: value -> text of earlier cases that mention it
        self.case = ""  # unattended runs: every audit line carries it, so `fletch follow` can narrate the case
        self.on_problem = lambda text: None  # unattended: the operator's notifier, for report_problem
        self.temperament = registry.temperament
        self.steps_left = 0
        registry.on_call = lambda rec: self.log("tool", **rec)
        if self.temperament.requires_reason and not reason.strip():
            raise ValueError(f"temperament {self.temperament.name} requires a reason (--reason)")

    def log(self, kind: str, **fields) -> None:
        if self.audit:
            self.audit.write(kind, **fields, **({"case": self.case} if self.case else {}))

    # -- prompt --------------------------------------------------------------------------------------------------
    def drawable(self, run: Run) -> list[Skill]:
        used = set(run.skills_used())
        return [s for s in self.quiver.skills.values() if s.name not in used and s.kind != "router"]

    def skipped_skills(self, run: Run, skill: Skill) -> list[str]:
        """The router is reporting by itself although the evidence carries another skill's trigger: name each such
        skill once, with the line, so the model hands off or says why it does not apply. Its policy (a failed brute
        force is suspicious, say) is otherwise never applied."""
        if skill.kind != "router" or run.wrap_up or not self.can_hand_off(run):
            return []
        found = []
        for s in self.drawable(run):
            if not s.triggers:
                continue
            lines = [(r.id, line.strip()) for r in run.evidence.records.values() if r.intact()
                     for line in r.text.splitlines() if s.matches(line)]
            if lines:  # the line with the most of this skill's triggers stands for it
                best = max(lines, key=lambda x: sum(tr.lower() in x[1].lower() for tr in s.triggers))
                found.append((len(lines), s, best))
        found.sort(key=lambda f: -f[0])  # the skills whose triggers recur most come first
        return [f"{rid} carries a trigger of {s.name} ({s.matches(line)}): \"{line[:200]}\". Hand off to {s.name} "
                "citing that line, or say in the report why it does not apply" for _, s, (rid, line) in found[:3]]

    def can_hand_off(self, run: Run) -> bool:
        return len(run.stages) < self.temperament.max_stages and bool(self.drawable(run))

    def system(self, skill: Skill, run: Run) -> str:
        parts = [self.core]
        if self.temperament.stance:
            parts.append(f"# Temperament: {self.temperament.name}\n{self.temperament.stance}")
        parts.append(render(skill, self.skills))
        if self.can_hand_off(run) and not run.wrap_up:
            lines = [f"- {s.name}: {s.description}" + (f" (triggers: {', '.join(s.triggers)})" if s.triggers else "")
                     for s in self.drawable(run)]
            parts.append("# Skills you can hand off to (call handoff, citing an evidence line with a trigger)\n"
                         + "\n".join(lines))
        else:
            parts.append("# This is the last stage: finish with your final report.")
        if self.registry.dry_run:
            parts.append("# Shadow mode\nChange and probe tools are checked but not executed: their output says what "
                         "would have run. Report what you would do; nothing on a live system has changed.")
        if self.reason:
            parts.append(f"# Operator's reason for this run\n{self.reason}")
        return "\n\n".join(parts)

    def user(self, run: Run) -> str:
        read = ("\n\n# Already read for you (cite lines by number, e.g. E1:L3)\n" + "\n\n".join(run.prefetched)
                if run.prefetched else "")  # every stage: a fresh stage would otherwise read the same files again
        if not run.ledger and not run.summaries:
            return run.task + read
        out = [run.task, "", "# Handoff ledger (every quote was checked against its record; the ids still count)"]
        out += [f"Stage {i} ({s}): {text}" for i, (s, text) in enumerate(zip(run.skills_used(), run.summaries), 1)]
        if run.ledger:
            out.append("Evidence:")
            out += [f'- [{e["id"]}:L{e["line"]}] {_short(e["quote"])}' if e.get("line") else
                    f'- [{e["id"]}] "{e["quote"]}"' for e in run.ledger]  # a line by number needs no copy: shown cut
            out[-len(run.ledger):] = [ln + (f" ({e['note']})" if e.get("note") else "")
                                      for ln, e in zip(out[-len(run.ledger):], run.ledger)]
        if read:
            out.append(read.strip("\n"))
        return "\n".join(out)

    # -- checkpoint ----------------------------------------------------------------------------------------------
    def check_handoff(self, args, run: Run, stage: Stage, skill: Skill) -> tuple[Skill | None, str, list[dict]]:
        """(next skill, error, evidence). An error is written for the model to read and fix."""
        if not isinstance(args, dict):
            return None, "handoff arguments must be a JSON object", []
        if run.wrap_up:
            return None, "the budget is nearly spent: no more handoffs. Write your final report now.", []
        name = str(args.get("next_skill") or "").strip()
        nxt = self.quiver.skills.get(name)
        if nxt is None or nxt.kind == "router":
            options = ", ".join(s.name for s in self.drawable(run)) or "none"
            return None, f"'{name}' is not a skill you can hand off to. Options: {options}", []
        if name in run.skills_used():
            return None, f"'{name}' was already used in this run; pick another or write your final report", []
        if not self.can_hand_off(run):
            return None, "no stages left: write your final report now", []
        evidence = args.get("evidence") or []
        if not isinstance(evidence, list) or len(evidence) > MAX_EVIDENCE:
            return None, f"evidence must be a list of at most {MAX_EVIDENCE} items", []
        kept, dropped = [], []
        for i, e in enumerate(evidence, 1):
            if isinstance(e, str) and LINE_REF.search(e):
                e = {"ref": e}  # the schema's form: a bare line reference
            if not isinstance(e, dict):
                return None, f"evidence {i}: give a line by its number, e.g. E2:L5", []
            rid, quote, note = str(e.get("id") or ""), e.get("quote"), str(e.get("note") or "")
            ref = str(e.get("ref") or (rid if LINE_REF.search(rid) else ""))
            if ref:
                lid, num, line = run.evidence.resolve(ref)
                if not lid:
                    return None, f"evidence {i}: {ref} is not a line of that output; use the L number shown", []
                kept.append({"id": lid, "line": num, "quote": line[:MAX_QUOTE], "note": note[:200]})
                continue
            if not isinstance(quote, str) or not MIN_QUOTE <= len(quote.strip()) <= MAX_QUOTE:
                return None, f"evidence {i}: a quote must be {MIN_QUOTE}-{MAX_QUOTE} characters of tool output", []
            rec = run.evidence.get(rid)
            if rec is None:
                return None, f"evidence {i}: '{rid}' is not a record id. Use the id shown with the output, e.g. E1", []
            if not run.evidence.holds(rec.id, quote):
                where = run.evidence.anywhere(quote)
                if where:  # right words, wrong id: keep it under the record that holds it
                    kept.append({"id": where, "quote": quote.strip(), "note": note[:200]})
                    continue
                dropped.append({"item": i, "id": rec.id, "quote": quote.strip()[:MAX_QUOTE]})
                continue
            kept.append({"id": rec.id, "quote": quote.strip(), "note": note[:200]})
        if dropped and not kept:  # nothing carried checks out: refuse, and show the nearest real line
            d = dropped[0]
            near_id, near = run.evidence.closest(d["quote"], d["id"])
            if not near:
                near_id, near = run.evidence.closest(d["quote"])
            hint = (f" The closest line, in {near_id}, is: {near}  Copy a part of it exactly, or drop this item."
                    if near else " Copy it exactly from the output, or drop this item.")
            return None, f"evidence {d['item']}: the quote is not in {d['id']}.{hint}", []
        self.last_dropped = dropped  # quotes that did not check out: never in the ledger, said in the next stage
        have = {(k["id"], k.get("line")) for k in kept} | {(x["id"], x.get("line")) for x in run.ledger}
        kept += [{"id": f["id"], "line": f["line"], "quote": f["quote"][:MAX_QUOTE], "note": f.get("why", "")[:200]}
                 for f in run.found if (f["id"], f["line"]) not in have]  # recorded evidence comes along by itself
        cite = str(args.get("cite") or "")
        if LINE_REF.search(cite):
            lid, _, line = run.evidence.resolve(cite)
            if not lid:
                return None, f"cite: {LINE_REF.search(cite).group(0)} is not a line of that output; use the L number shown", []
            cite = line
        if stage.stalled and name == skill.fallback:
            return nxt, "", kept  # the operator named this fallback; no trigger citation needed
        if not run.evidence.anywhere(cite):
            near_id, near = run.evidence.closest(cite)
            return None, ("cite: this line does not appear in any tool output." +
                          (f" The closest line, in {near_id}, is: {near}" if near else " Copy the evidence line exactly.")), []
        if not nxt.matches(cite):
            return None, (f"cite: the line contains none of {name}'s triggers ({', '.join(nxt.triggers)}). "
                          "Cite a line that does, or choose another skill."), []
        return nxt, "", kept

    # -- one stage -----------------------------------------------------------------------------------------------
    def ask(self, run: Run, messages: list[dict], tools, until: float) -> Reply | None:
        fit(messages, self.budget)
        self.model.until = until
        started = time.monotonic()
        try:
            reply = self.model.chat(messages, tools)
        except ModelError as exc:
            run.error = str(exc)
            return None
        self.slowest = max(self.slowest, time.monotonic() - started)
        run.model_seconds += time.monotonic() - started
        run.tokens_out += reply.tokens_out
        run.largest_prompt = max(run.largest_prompt, reply.tokens_in)
        return reply

    def maybe_wrap_up(self, run: Run, messages: list[dict], deadline: float) -> None:
        t = self.temperament
        low_steps = self.steps_left <= max(1, math.ceil(WRAP_UP * t.max_steps))
        low_time = deadline - time.monotonic() <= WRAP_UP * t.max_seconds
        if run.wrap_up or not (low_steps or low_time):
            return
        run.wrap_up = True
        self.log("wrap_up", steps_left=self.steps_left, seconds_left=round(deadline - time.monotonic()))
        messages.append({"role": "user", "content": "[harness] About 15% of this run's budget is left. No more "
                         "handoffs: gather only what your report still needs, then write it."})

    def finish_without_tools(self, run: Run, messages: list[dict], note: str) -> None:
        messages.append({"role": "user", "content": note})
        reply = self.ask(run, messages, None, time.monotonic() + max(FINAL_GRACE, GRACE_FACTOR * self.slowest))
        skill = getattr(self, "skills", {}).get(run.stages[-1].skill) if run.stages else None
        names = report_names(skill) if skill else ("Summary", "Evidence", "Verdict", "Next steps", "Path")
        stage = run.stages[-1] if run.stages else Stage("")
        if reply is not None and reply.text.strip():
            run.final = with_found(merge_report(stage.report, reply.text.strip(), names), run.found, names)
        elif stage.report or run.found:  # no reply in time: what was written and recorded still stands
            run.final = with_found(stage.report, run.found, names)

    def record(self, run: Run, args) -> tuple[str, bool]:
        """record_evidence: each line looked up by number and kept, with what the model says it shows."""
        refs = (args or {}).get("refs") if isinstance(args, dict) else None
        refs = [refs] if isinstance(refs, str) else refs
        why = str((args or {}).get("why", "") if isinstance(args, dict) else "")[:200]
        if not isinstance(refs, list) or not refs:
            return "[refused] give refs as a list of line numbers, e.g. [\"E2:L5\"]", False
        out, bad = [], []
        for ref in refs[:MAX_EVIDENCE]:
            rid, num, line = run.evidence.resolve(str(ref))
            if not rid:
                bad.append(str(ref)[:40])
                continue
            if not any(f["id"] == rid and f["line"] == num for f in run.found):
                run.found.append({"id": rid, "line": num, "quote": line, "why": why})
            out.append(f"{rid}:L{num} {line[:160]}")
        self.log("record_evidence", refs=[o.split(" ")[0] for o in out], bad=bad, why=why)
        msg = ("[recorded]\n" + "\n".join(out) if out else "") + \
              (f"\n[not lines of any output: {', '.join(bad)}; use the L number shown beside a line]" if bad else "")
        return msg.strip(), bool(out)

    def read_first(self, run: Run, task: str) -> None:
        """Files the task names, read by code before the first model turn: the model's first move is always to read
        them, and that turn costs a minute or more on a CPU."""
        for tool, arg in self.prefetch:
            for name in dict.fromkeys(FILE_WORD.findall(task)):
                try:
                    status, text, argv = self.registry.call(tool, {arg: name}, frozenset({tool}))
                except (ToolError, ScopeViolation):
                    continue
                if status != "ok":
                    continue
                rec = run.evidence.add(tool, {arg: name}, argv, text)
                shown = numbered(text)
                cap = max(2000, self.budget // 6)
                run.prefetched.append(f"[{rec.id}] {tool} {json.dumps({arg: name})}\n"
                                      + (shown if len(shown) <= cap else shown[:cap] + "\n[... cut: search it]"))

    def stage(self, run: Run, skill: Skill, deadline: float) -> tuple[str, Skill | None]:
        stage = Stage(skill.name)
        run.stages.append(stage)
        visible = frozenset((self.registry.base() | set(skill.tools)) & self.quiver.ceiling)
        tools = self.registry.schemas(visible) + ([HANDOFF] if self.can_hand_off(run) else []) + [RECORD] \
            + ([HISTORY] if self.history else []) \
            + ([PROBLEM_TOOL] if self.case else [])  # nobody is at the terminal: a way to say what is wrong
        messages = [{"role": "system", "content": self.system(skill, run)}, {"role": "user", "content": self.user(run)}]
        self.log("stage", skill=skill.name, version=skill.version, number=len(run.stages), tools=sorted(visible))
        fails, shown_cap = 0, max(2000, self.budget // 6)
        names = report_names(skill)
        while self.steps_left > 0 and time.monotonic() < deadline:
            reply = self.ask(run, messages, tools, deadline)
            if reply is None:
                stage.end = "error"
                return "error", None
            self.steps_left -= 1
            stage.steps += 1
            messages.append(reply.message())
            if reply.calls and reply.text.strip():  # what the model said alongside its calls, for the record
                stage.events.append({"kind": "text", "text": reply.text.strip()[:2000]})
                self.log("intent", skill=skill.name, text=reply.text.strip()[:500])  # the model's words, labelled so
            if not reply.calls:
                if not reply.text.strip():
                    stage.events.append({"kind": "bad", "text": "empty reply"})
                    messages.append({"role": "user", "content": "[harness] Your reply was empty. Call a tool, hand "
                                                                "off, or write your final report."})
                    continue
                text = with_found(merge_report(stage.report, reply.text.strip(), names), run.found, names)
                rev = review(text, skill, run.evidence, run.task)
                skipped = self.skipped_skills(run, skill)
                if (rev.all_gaps or skipped) and not stage.repaired and self.steps_left > 0 and time.monotonic() < deadline:
                    stage.repaired = True  # verify-on-stop: one turn to fix exactly what is listed
                    gaps = rev.all_gaps + skipped
                    rev.walk.problems = []  # now listed in gaps: the note must not name them twice
                    stage.report = text  # a repair rewrites only what it must; the rest is laid back over it
                    stage.events.append({"kind": "gaps", "gaps": gaps, "report": text[:4000]})
                    self.log("report_gaps", skill=skill.name, gaps=gaps)
                    rev.gaps = gaps
                    messages.append({"role": "user", "content": gaps_note(rev)})
                    continue
                stage.end = "report"
                run.final = text
                return "report", None
            for i, c in enumerate(reply.calls):
                if i >= MAX_CALLS_PER_TURN:
                    run.dropped += 1
                    stage.events.append({"kind": "dropped", "name": c.name})
                    messages.append({"role": "tool", "tool_call_id": c.id, "content":
                                     f"[not run: at most {MAX_CALLS_PER_TURN} calls per turn. Call it again.]"})
                    continue
                if c.name == "report_problem" and self.case:
                    text = str((c.args or {}).get("problem", c.raw))[:500]
                    stage.events.append({"kind": "problem", "text": text})
                    self.log("problem", text=text, by="model")
                    self.on_problem(text)
                    messages.append({"role": "tool", "tool_call_id": c.id,
                                     "content": "[noted for the operator] Carry on with what you can."})
                    continue
                if c.name == "record_evidence":
                    msg, ok = self.record(run, c.args)
                    fails = 0 if ok else fails + 1
                    stage.events.append({"kind": "record", "args": c.args, "ok": ok})
                    messages.append({"role": "tool", "tool_call_id": c.id, "content": msg})
                    continue
                if c.name == "case_history" and self.history:
                    value = str((c.args or {}).get("value", ""))[:200]
                    text = self.history(value) if value.strip() else ""
                    text = text or f"no earlier case mentions {value}"
                    rec = run.evidence.add("case_history", {"value": value}, [], text)
                    self.log("tool", tool="case_history", args={"value": value}, status="ok", risk="read")
                    stage.events.append({"kind": "result", "status": "ok", "text": text[:2000]})
                    messages.append({"role": "tool", "tool_call_id": c.id,
                                     "content": f"[{rec.id}] case_history {json.dumps({'value': value})}\n{numbered(text)}"})
                    continue
                if c.name == "handoff":  # checked even when not offered, so the model hears why
                    nxt, err, kept = self.check_handoff(c.args, run, stage, skill)
                    if nxt:
                        run.ledger += kept
                        run.summaries.append(str((c.args or {}).get("summary", ""))[:500])
                        stage.events.append({"kind": "handoff", "to": nxt.name, "cite": (c.args or {}).get("cite", ""),
                                             "dropped": self.last_dropped})
                        self.log("handoff", source=skill.name, to=nxt.name, cite=(c.args or {}).get("cite", ""),
                                 evidence=[e["id"] for e in kept], fallback=stage.stalled and nxt.name == skill.fallback,
                                 dropped=len(self.last_dropped))
                        if self.last_dropped:
                            run.summaries[-1] += (f" [harness: {len(self.last_dropped)} quote(s) that were not in the "
                                                  "output were left out of the ledger]")
                        stage.end = "handoff"
                        return "handoff", nxt
                    run.refused_handoffs += 1
                    fails += 1
                    stage.events.append({"kind": "refused", "text": err, "args": c.args if c.args is not None else c.raw[:2000]})
                    self.log("handoff_refused", source=skill.name, to=(c.args or {}).get("next_skill"), why=err,
                             cite=str((c.args or {}).get("cite", ""))[:300])
                    messages.append({"role": "tool", "tool_call_id": c.id, "content": f"[refused] {err}"})
                    continue
                stage.events.append({"kind": "call", "name": c.name, "args": c.args})
                argv: list[str] = []
                try:
                    if c.args is None:
                        raise ToolError(f"the arguments for {c.name} were not a JSON object: {c.raw[:200]}")
                    status, text, argv = self.registry.call(c.name, c.args, visible)
                except ScopeViolation as exc:  # never retried: the run ends and goes to a human
                    run.scope_violations.append(str(exc))
                    stage.events.append({"kind": "scope_violation", "text": str(exc)})
                    messages.append({"role": "tool", "tool_call_id": c.id, "content": f"[refused] {exc}"})
                    for rest in reply.calls[i + 1:]:
                        messages.append({"role": "tool", "tool_call_id": rest.id, "content": "[not run: run ended]"})
                    stage.end = "scope"
                    self.finish_without_tools(run, messages, "[harness] That call named an asset outside the "
                                              "engagement scope. The run is stopped for human review. Write your "
                                              "final report now from the evidence you have, and say what you tried.")
                    return "scope", None
                except ToolError as exc:
                    status, text = "failed", str(exc)
                if status == "ok":
                    rec = run.evidence.add(c.name, c.args, argv, text)
                    text = f"[{rec.id}] {c.name} {json.dumps(c.args, ensure_ascii=False)}\n{numbered(text)}"
                if status in ("ok", "dry_run", "queued"):  # queued for a person is an answer, not a mistake
                    fails = 0
                else:
                    run.tool_errors += 1
                    fails += 1
                stage.events.append({"kind": "result", "status": status, "text": text})
                shown = text if len(text) <= shown_cap else text[:shown_cap] + "\n[... cut: narrow the query]"
                messages.append({"role": "tool", "tool_call_id": c.id, "content": shown})
            if stage.stalled and fails >= 2 * STALL_FAILURES:
                stage.end = "stall"  # it kept failing after the stall notice: stop spending steps, take the report
                self.log("stall_stop", skill=skill.name, fails=fails)
                self.finish_without_tools(run, messages, "[harness] The calls keep failing after the stall notice, so "
                                          "tools are closed for this run. Write your final report now from the evidence "
                                          "you have, and say where you stopped.")
                return "stall", None
            if fails >= STALL_FAILURES and not stage.stalled:
                stage.stalled = True
                fb = skill.fallback if (skill.fallback in self.quiver.skills and self.can_hand_off(run)
                                        and not run.wrap_up) else ""
                note = (f"[harness] This stage has stalled: {fails} calls in a row failed. "
                        + (f"Hand off to the fallback skill {fb} (no cite needed), carrying the evidence you have. "
                           if fb else "Write your final report with what you have. ")
                        + "Say in your report where you stopped.")
                stage.events.append({"kind": "stall", "text": note})
                self.log("stall", skill=skill.name, fallback=fb)
                messages.append({"role": "user", "content": note})
            self.maybe_wrap_up(run, messages, deadline)
        stage.end = "limit"
        self.finish_without_tools(run, messages, "[harness] The run's step or time limit is reached. Write your final "
                                                 "report now from the evidence you have, without tools.")
        return "limit", None

    # -- the run -------------------------------------------------------------------------------------------------
    def run(self, task: str) -> Run:
        t = self.temperament
        run = Run(task, t.name, list(self.quiver.skills), self.reason, shadow=self.registry.dry_run,
                  case=self.case)
        self.steps_left = t.max_steps
        deadline = time.monotonic() + t.max_seconds
        self.registry.until = deadline
        self.log("run_start", task=task, temperament=t.name, quiver=run.quiver, entry=self.quiver.entry,
                 ceiling=sorted(self.quiver.ceiling), reason=self.reason, shadow=run.shadow,
                 versions={n: s.version for n, s in self.quiver.skills.items()})
        skill = self.quiver.skills[self.quiver.entry]
        self.read_first(run, task)
        try:
            while True:
                outcome, nxt = self.stage(run, skill, deadline)
                if outcome != "handoff":
                    break
                skill = nxt
        finally:
            self.registry.until = None
            self.model.until = None
        last = self.skills[run.stages[-1].skill]
        run.review = review(run.final, last, run.evidence, task)
        run.verdict = run.review.verdict
        path_failed = run.review.walk.checked and not run.review.walk.ok
        if path_failed and self.verifier is not None:  # high is out of reach: a second model cannot change that
            run.second_reply = "not taken: the Path does not walk the skill's tree to the verdict"
        elif self.verifier is not None and run.verdict and run.evidence.records and not run.scope_violations:
            try:
                run.second_verdict, run.second_reply = second_opinion(self.verifier, task, run.evidence,
                                                                      tree_text(last.body))
                run.agreement = agreement(run.verdict, run.second_verdict)
            except ModelError as exc:
                run.second_reply = f"second opinion failed: {exc}"
        run.confidence, run.needs_review = confidence(run.review, run.agreement, t.review_below)
        if run.scope_violations or run.error or not run.final:
            run.confidence, run.needs_review = "low", True
        self.log("run_end", skills=run.skills_used(), verdict=run.verdict, confidence=run.confidence,
                 needs_review=run.needs_review, agreement=run.agreement, gaps=run.review.gaps,
                 path=run.review.walk.as_dict(),
                 scope_violations=run.scope_violations, error=run.error, refused_handoffs=run.refused_handoffs,
                 tokens_out=run.tokens_out, model_seconds=round(run.model_seconds),
                 tokens_per_second=round(run.tokens_out / run.model_seconds, 2) if run.model_seconds else None,
                 recorded=len(run.found), prefetched=len(run.prefetched))
        return run


def findings(run: Run, skills: dict[str, Skill]) -> dict:
    """The structured result, built by code from the run: nothing here is the model's own estimate."""
    used = [skills[n] for n in run.skills_used() if n in skills]
    cited = {c["id"] for c in run.review.cited}
    return {
        "task": run.task, "verdict": run.verdict, "verified": run.review.verified, "confidence": run.confidence,
        "needs_review": run.needs_review, "second_opinion": {"verdict": run.second_verdict, "agreement": run.agreement},
        "gaps": run.review.gaps, "corroboration": run.review.corroboration, "path": run.review.walk.as_dict(),
        "skills": [{"name": s.name, "version": s.version} for s in used],
        "attack": sorted({a for s in used for a in s.attack}),
        "indicators": sorted(set(IOC.findall(run.final)) - set(run.review.ungrounded)),  # only ones a tool returned
        "evidence": [{"id": r.id, "tool": r.tool, "args": r.args, "argv": r.argv, "t": r.t, "sha256": r.sha256,
                      "intact": r.intact(), "quotes": [c["quote"] for c in run.review.cited if c["id"] == r.id]}
                     for r in run.evidence.records.values() if r.id in cited],
        "scope_violations": run.scope_violations, "temperament": run.temperament, "shadow": run.shadow,
    }


def save(run: Run, state: Path, skills: dict[str, Skill] | None = None) -> Path:
    """Writes the full run record and, beside it, findings.json. Both readable only by the owner."""
    runs = Path(state) / "runs"
    runs.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    stem = f"{stamp}-{run.temperament}"
    n = 1
    while (runs / f"{stem}.json").exists():
        stem = f"{stamp}-{run.temperament}-{n}"
        n += 1

    def write(path: Path, data) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1, ensure_ascii=False, default=str)

    path = runs / f"{stem}.json"
    write(path, asdict(run))
    write(runs / f"{stem}.findings.json", findings(run, skills or {}))
    return path
