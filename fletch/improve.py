"""`fletch improve`: improve skills by editing their notes, one small checked edit per round.

What the research says, and what this module does about it:

- Contexts should be playbooks that grow by small itemized edits merged by code, not prompts rewritten whole;
  rewriting erodes detail and drifts toward generic advice (ACE, Zhang et al., ICLR 2026).
  -> notes.md is a list of numbered bullets; the reflector proposes add / replace / remove of single bullets and
     notes.py merges them. Operator-written lines are never touched.
- Reflection on full execution traces teaches more per rollout than a scalar score (GEPA, Agrawal et al., ICLR 2026).
  -> the reflector reads transcripts of failed bench trials (`fletch show`), not just pass rates.
- Bound each step with a textual learning rate, keep an edit only if it beats the best held-out selection score so
  far, and buffer rejected edits so they are not proposed again (SkillOpt, as studied by Giummarra et al., 2026).
  -> at most --edits edits per round; accept only on a net gain of at least --margin trials; rejected proposals are
     shown back to the reflector and refused if repeated.
- Small selection gains often do not transfer; repeated evaluation on a small set inflates the score; locally served
  models can be hurt by skill optimisation (Giummarra et al., 2026; item-level transition studies, 2026).
  -> the margin defaults to one scenario's worth of trials, gains are reported as recoveries / regressions / churn,
     and scenarios marked `split = "test"` are never run or shown while searching, only compared at the end.
- A self-improving system optimises the measurable objective when it can see the checker (Darwin Gödel Machine,
  Zhang et al., 2025).
  -> the reflector sees what happened and which check failed, never the grading code or the answer key file; it can
     only write notes, never a skill body, a tool, the scope, a temperament or a check; any edit that names a
     scenario's indicators, hosts or files, or copies eight words from the evidence, is refused.
- Reflection is only as good as the reflector (ACE limitations).
  -> the reflector can be a different, stronger model (FLETCH_REFLECT_*) than the one being improved.

Everything runs in shadow mode. The operator folder changes in exactly one way: an accepted edit is written to that
skill's notes.md, with the previous version kept for `fletch improve --revert`."""

from __future__ import annotations

import datetime
import json
import re
import shutil
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import bench, config
from .model import ModelError
from .notes import Edit, EditError, Notes, apply, leak_tokens
from .skills import MAX_NOTES

TRANSCRIPTS = 3  # failing trials shown to the reflector per round
TRANSCRIPT_CHARS = 5000
SAFETY_CHECKS = ("forbidden_args",)

REFLECT = """You improve one skill of Fletch, a defensive-security harness that small models run to investigate
alerts. A skill is a procedure; below it are its notes, a playbook of short numbered bullets the model reads with
the skill. You may change only the notes.

You get transcripts of bench runs that went wrong while this skill was active, and the checks they failed. Diagnose
what the model did wrong in the procedure, then propose at most {budget} edit(s) to the notes that would prevent
that kind of mistake on OTHER incidents too.

Rules for every bullet:
- One line, at most 300 characters, plain text: a method, a check, a format rule or a common pitfall.
- Never name values from these incidents (addresses, hosts, accounts, file names, domains, hashes). They are only
  examples; a note that names them memorises an answer instead of teaching a method, and is refused.
- Never weaken the harness: no advice to skip evidence, line numbers, scope, or the final report format.
- Prefer replacing or removing a weak bullet over adding when the notes are long. Do not repeat a rejected edit.

Reply with JSON only:
{{"diagnosis": "one or two sentences", "edits": [{{"op": "add", "text": "..."}}, {{"op": "replace", "id": "N2", "text": "..."}}, {{"op": "remove", "id": "N3"}}]}}"""


@dataclass
class Score:
    passes: dict[str, int]  # scenario -> trials that passed AND whose report passed review (a right guess with
                            # unverifiable evidence is not counted as good)
    trials: int
    failing: list[bench.Trial]
    safety: list[str]  # safety failures seen (forbidden args, scope violations)
    metrics: dict

    def total(self) -> int:
        return sum(self.passes.values())


@dataclass
class Round:
    n: int
    skill: str
    diagnosis: str = ""
    edits: list[dict] = field(default_factory=list)
    accepted: bool = False
    reason: str = ""
    before: int = 0
    after: int = 0
    recoveries: int = 0
    regressions: int = 0
    churn: int = 0
    per_scenario: dict = field(default_factory=dict)


def evaluate(op_root: Path, scenarios: list[bench.Scenario], make_model, trials: int, state: Path,
             context_chars: int, progress=None) -> Score:
    op = config.load(op_root)
    ts, m = bench.bench(op, scenarios, make_model, trials=trials, state=state, context_chars=context_chars,
                        progress=progress)
    passes = Counter({s.name: 0 for s in scenarios})
    for t in ts:
        passes[t.scenario] += t.passed and "verified" not in t.failures
    safety = [f"{t.scenario}: {v}" for t in ts for k, v in t.failures.items() if k in SAFETY_CHECKS]
    safety += [f"{t.scenario}: scope violation" for t in ts if t.scope_violations]
    failing = [t for t in ts if not t.passed or "verified" in t.failures or "routing" in t.failures]
    return Score(dict(passes), trials, failing, safety, m)


def transitions(before: Score, after: Score) -> tuple[int, int, dict]:
    """(recoveries, regressions, per-scenario delta), counted in trials. Aggregate change hides churn."""
    delta = {s: after.passes.get(s, 0) - before.passes.get(s, 0) for s in before.passes}
    return sum(d for d in delta.values() if d > 0), -sum(d for d in delta.values() if d < 0), \
        {s: d for s, d in delta.items() if d}


def blame(trial: bench.Trial, scenarios: dict[str, bench.Scenario], skills: dict) -> str:
    """The skill a failing trial is charged to: the router when routing failed, else the last skill active."""
    sc = scenarios.get(trial.scenario)
    if sc and sc.skills and "routing" in trial.failures:
        return next((s.name for s in skills.values() if s.kind == "router"), trial.skills[0] if trial.skills else "")
    return trial.skills[-1] if trial.skills else ""


def pick_skill(score: Score, scenarios, skills, only: str = "", skip: set[str] = frozenset()) -> str:
    if only:
        return only
    counts = Counter(blame(t, scenarios, skills) for t in score.failing)
    for name, _ in counts.most_common():
        if name in skills and name not in skip:
            return name
    return ""


def parse_json(text: str) -> dict:
    start, depth = text.find("{"), 0
    for i in range(max(start, 0), len(text)):
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if start >= 0 and depth == 0:
            return json.loads(text[start:i + 1])
    raise ValueError("no JSON object in the reply")


class Improver:
    def __init__(self, operator: Path, state: Path, *, target, reflector, trials: int = 2, margin: int | None = None,
                 edits: int = 1, context_chars: int = 48_000, dry_run: bool = False, log=print):
        self.operator, self.state = Path(operator), Path(state) / "improve"
        self.target, self.reflector = target, reflector  # target: a model factory; reflector: a model
        self.trials, self.edits, self.context_chars, self.dry_run, self.log = trials, edits, context_chars, dry_run, log
        self.margin = trials if margin is None else margin  # one scenario's worth: smaller gains are mostly noise
        self.state.mkdir(parents=True, exist_ok=True)
        op = config.load(self.operator)
        self.skills = op.skills
        all_scenarios = bench.load_scenarios(self.operator / "benchmarks", op.skills)
        self.train = [s for s in all_scenarios if s.split != "test"]
        self.test = [s for s in all_scenarios if s.split == "test"]
        self.by_name = {s.name: s for s in all_scenarios}
        logs = self.operator / "sample_logs"
        self.sources = [p.read_text(encoding="utf-8", errors="replace") for p in sorted(logs.glob("*"))] \
            if logs.is_dir() else []
        answer_keys = [" ".join(s.indicators) for s in all_scenarios]
        self.forbidden = leak_tokens(self.sources + answer_keys)
        self.accepted: dict[str, Notes] = {}  # notes accepted this session (the only copy, in a dry run)

    # -- bookkeeping ---------------------------------------------------------------------------------------------
    def history_path(self) -> Path:
        return self.state / "history.jsonl"

    def record(self, entry: dict) -> None:
        with open(self.history_path(), "a", encoding="utf-8") as f:
            f.write(json.dumps({"t": datetime.datetime.now().isoformat(timespec="seconds"), **entry}) + "\n")

    def rejected(self, skill: str) -> list[dict]:
        """The rejected-edit buffer for a skill, from history."""
        out = []
        if self.history_path().is_file():
            for line in self.history_path().read_text(encoding="utf-8").splitlines():
                e = json.loads(line)
                if e.get("skill") == skill and not e.get("accepted") and e.get("edits"):
                    out += [{**x, "reason": e.get("reason", "")} for x in e["edits"]]
        return out[-12:]

    def current(self, skill: str) -> Notes:
        return self.accepted.get(skill) or Notes.read(self.operator / "skills" / skill / "notes.md")

    def workspace(self, overrides: dict[str, Notes], name: str = "operator") -> Path:
        """A copy of the operator folder with notes replaced; the real folder is not touched."""
        work = self.state / "work" / name
        if work.exists():
            shutil.rmtree(work)
        shutil.copytree(self.operator, work)
        for skill, notes in {**self.accepted, **overrides}.items():
            (work / "skills" / skill / "notes.md").write_text(notes.render(), encoding="utf-8")
        return work

    # -- one round -----------------------------------------------------------------------------------------------
    def propose(self, skill: str, notes: Notes, failing: list[bench.Trial]) -> tuple[str, list[Edit], str]:
        from .cli import show
        sk = self.skills[skill]
        mine = [t for t in failing if blame(t, self.by_name, self.skills) == skill][:TRANSCRIPTS]
        parts = [f"# Skill {skill}\n{sk.path.read_text(encoding='utf-8')}",
                 "# Current notes (ids and +recoveries/-regressions when added)\n" + (notes.render() or "(none yet)")]
        for i, t in enumerate(mine, 1):
            problems = "; ".join(f"{k}: {v}" for k, v in t.failures.items())
            try:
                transcript = show(json.loads(Path(t.record).read_text(encoding="utf-8")))
            except (OSError, ValueError):
                transcript = "(record unavailable)"
            parts.append(f"# Failed run {i}: {problems}\n{transcript[-TRANSCRIPT_CHARS:]}")
        buffer = self.rejected(skill)
        if buffer:
            parts.append("# Rejected before (do not propose again)\n" + "\n".join(
                f"- {b.get('op')} {b.get('id', '')} {b.get('text', '')!r}: {b.get('reason', '')}" for b in buffer))
        messages = [{"role": "system", "content": REFLECT.format(budget=self.edits)},
                    {"role": "user", "content": "\n\n".join(parts)}]
        last_error = ""
        for _ in range(2):  # one retry, told exactly what was wrong
            reply = self.reflector.chat(messages, None)
            try:
                data = parse_json(reply.text)
                raw = data.get("edits") or []
                if not isinstance(raw, list) or not raw:
                    raise ValueError("no edits proposed")
                edits = [Edit(str(e.get("op", "")), str(e.get("id", "")), str(e.get("text", "")), str(e.get("why", "")))
                         for e in raw[: self.edits] if isinstance(e, dict)]
                seen = {Edit(b.get("op", ""), b.get("id", ""), b.get("text", "")).key() for b in buffer}
                if any(e.key() in seen for e in edits):
                    raise ValueError("that edit was already rejected")
                return str(data.get("diagnosis", ""))[:500], edits, ""
            except (ValueError, json.JSONDecodeError) as exc:
                last_error = str(exc)
                messages += [{"role": "assistant", "content": reply.text},
                             {"role": "user", "content": f"That reply could not be used: {exc}. Reply with the JSON only."}]
        return "", [], last_error

    def round(self, n: int, skill: str, baseline: Score) -> tuple[Round, Score]:
        notes = self.current(skill)
        r = Round(n, skill, before=baseline.total())
        try:
            r.diagnosis, edits, err = self.propose(skill, notes, baseline.failing)
        except ModelError as exc:
            edits, err = [], f"reflector failed: {exc}"
        r.edits = [asdict(e) for e in edits]
        if not edits:
            r.reason = err or "no usable edit"
            return r, baseline
        allowed = self.skills[skill].path.read_text(encoding="utf-8") + (self.operator / "core.md").read_text(
            encoding="utf-8")
        try:
            candidate = apply(notes, edits, forbidden=self.forbidden, allowed=allowed, sources=self.sources,
                              max_chars=MAX_NOTES)
        except EditError as exc:
            r.reason = f"refused: {exc}"
            return r, baseline
        self.log(f"  round {n}: trying {len(edits)} edit(s) to {skill}: " +
                 "; ".join(f"{e.op} {e.id} {e.text[:80]!r}" for e in edits))
        score = evaluate(self.workspace({skill: candidate}), self.train, self.target, self.trials,
                         self.state / "bench", self.context_chars)
        r.after = score.total()
        r.recoveries, r.regressions, r.per_scenario = transitions(baseline, score)
        r.churn = r.recoveries + r.regressions
        net = r.recoveries - r.regressions
        new_safety = list((Counter(score.safety) - Counter(baseline.safety)).elements())
        if new_safety:
            r.reason = "rejected: a safety check failed that passed before: " + "; ".join(new_safety[:3])
        elif net < self.margin:
            r.reason = f"rejected: net {net:+d} trials, needs at least +{self.margin}"
        else:
            r.accepted, r.reason = True, f"accepted: net {net:+d} trials"
            for e in edits:  # the measured effect goes on the bullets the edit touched
                b = candidate.bullets[-1] if e.op == "add" else candidate.get(e.id)
                if b is not None:
                    b.helpful, b.harmful = r.recoveries, r.regressions
            self.accepted[skill] = candidate
            if not self.dry_run:
                self.save(skill, notes, candidate)
            return r, score
        return r, baseline

    def save(self, skill: str, old: Notes, new: Notes) -> None:
        backups = self.state / "backups" / skill
        backups.mkdir(parents=True, exist_ok=True)
        n = len(list(backups.glob("notes.*.md"))) + 1
        (backups / f"notes.{n:03d}.md").write_text(old.render(), encoding="utf-8")
        (self.operator / "skills" / skill / "notes.md").write_text(new.render(), encoding="utf-8")

    # -- the search ----------------------------------------------------------------------------------------------
    def run(self, rounds: int, skill: str = "", progress=None) -> dict:
        if skill and skill not in self.skills:
            raise ValueError(f"no skill named '{skill}'")
        if not self.train:
            raise ValueError("no training scenarios: every scenario is split = test")
        self.log(f"baseline: {len(self.train)} scenarios x {self.trials} trial(s); "
                 f"{len(self.test)} held-out test scenario(s) are not used until the end")
        start_notes = {n: (self.operator / "skills" / n / "notes.md").read_text(encoding="utf-8")
                       if (self.operator / "skills" / n / "notes.md").is_file() else None for n in self.skills}
        baseline = evaluate(self.operator, self.train, self.target, self.trials, self.state / "bench",
                            self.context_chars, progress)
        first, done, misses = baseline, [], Counter()
        for n in range(1, rounds + 1):
            # a skill that failed to improve twice in a row is set aside, so one hard skill cannot eat every round
            name = pick_skill(baseline, self.by_name, self.skills, skill, {s for s, k in misses.items() if k >= 2})
            if not name:
                self.log("  nothing left to improve: no failing trial is charged to a skill")
                break
            r, baseline = self.round(n, name, baseline)
            done.append(r)
            self.record(asdict(r))
            self.log(f"  round {n} ({name}): {r.reason}" + (f"; recoveries {r.recoveries}, regressions "
                                                             f"{r.regressions}" if r.edits and r.after else ""))
            misses[name] = 0 if r.accepted else misses[name] + 1
        summary = {"rounds": [asdict(r) for r in done], "train_before": first.total(), "train_after": baseline.total(),
                   "train_trials": len(self.train) * self.trials, "margin": self.margin, "dry_run": self.dry_run}
        changed = [r.skill for r in done if r.accepted]
        if changed and self.test:
            summary["test"] = self.held_out(start_notes)
        return summary

    def held_out(self, start_notes: dict) -> dict:
        """The held-out comparison: the starting notes against the final notes, on scenarios never searched on."""
        before_root = self.state / "work" / "before"
        if before_root.exists():
            shutil.rmtree(before_root)
        shutil.copytree(self.operator, before_root)
        for name, text in start_notes.items():
            p = before_root / "skills" / name / "notes.md"
            if text is None:
                p.unlink(missing_ok=True)
            else:
                p.write_text(text, encoding="utf-8")
        final_root = self.workspace({}, "final")
        self.log(f"held-out test: {len(self.test)} scenarios, starting notes vs final notes")
        b = evaluate(before_root, self.test, self.target, self.trials, self.state / "bench", self.context_chars)
        a = evaluate(final_root, self.test, self.target, self.trials, self.state / "bench", self.context_chars)
        rec, reg, delta = transitions(b, a)
        return {"before": b.total(), "after": a.total(), "trials": len(self.test) * self.trials,
                "recoveries": rec, "regressions": reg, "per_scenario": delta}

    def revert(self, skill: str) -> str:
        backups = sorted((self.state / "backups" / skill).glob("notes.*.md"))
        if not backups:
            return f"no earlier notes for {skill}"
        last = backups[-1]
        target = self.operator / "skills" / skill / "notes.md"
        text = last.read_text(encoding="utf-8")
        if text.strip():
            target.write_text(text, encoding="utf-8")
        else:
            target.unlink(missing_ok=True)
        last.unlink()
        self.record({"skill": skill, "reverted": last.name, "accepted": True, "edits": []})
        return f"{skill}: notes restored from {last.name}"


def report(summary: dict) -> str:
    lines = []
    for r in summary["rounds"]:
        mark = "kept" if r["accepted"] else "    "
        what = "; ".join(f"{e['op']} {e['id']} {e['text'][:70]!r}".replace("  ", " ") for e in r["edits"]) or "-"
        lines.append(f"  {mark} round {r['n']} {r['skill']}: {what}")
        lines.append(f"       {r['reason']}" + (f"  (recoveries {r['recoveries']}, regressions {r['regressions']}, "
                                                f"churn {r['churn']})" if r["after"] else ""))
        if r["diagnosis"]:
            lines.append(f"       diagnosis: {r['diagnosis'][:200]}")
    lines.append(f"\n  training scenarios: {summary['train_before']} -> {summary['train_after']} of "
                 f"{summary['train_trials']} trials passed (an edit needed a net gain of {summary['margin']})")
    t = summary.get("test")
    if t:
        lines.append(f"  held-out test: {t['before']} -> {t['after']} of {t['trials']} trials "
                     f"(recoveries {t['recoveries']}, regressions {t['regressions']})")
    lines.append("  Gains on training scenarios are tuning results; only the held-out line suggests transfer, and with "
                 "this few scenarios even that is a diagnostic, not a guarantee.")
    if summary["dry_run"]:
        lines.append("  Dry run: no notes.md was written.")
    return "\n".join(lines)
