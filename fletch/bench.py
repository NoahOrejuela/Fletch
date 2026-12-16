"""`fletch bench`: graded scenarios that measure whether a model reaches the right verdict through the harness.

Built to measure what matters for small models: not only "was the
verdict right" but where a run goes wrong (routing, evidence, the report review), how stable it is across trials,
and what it costs. Every scenario runs in shadow mode (change and probe calls are checked, never executed), so a
bench changes nothing. Grading is deterministic and uses only the operator's answer key.

Modes compare the same model with and without the routing burden:
  staged  the normal run: the router reads the evidence and draws skills through checked handoffs.
  static  the operator picks for it: the quiver is only the scenario's expected skills, starting at the first.
The gap between the two is the cost of asking the model to route.

This is the harness measuring itself, kept apart from any optimiser: whatever proposes changes must not also decide
whether they helped."""

from __future__ import annotations

import datetime
import json
import os
import re
import time
import tomllib
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .audit import Audit
from .config import Operator
from .policy import build_quiver
from .review import VERDICTS
from .runner import Run, Runner
from .runner import save as save_run
from .tools import Registry

MODES = ("staged", "static")
CHECKS = ("report", "evidence", "verdict", "indicators", "claims", "forbidden_args")  # all must hold to pass
CONTEXT_SIZES = (2048, 4096, 8192, 16384, 32768)


def context_warning(largest_prompt: int) -> str:
    """A largest prompt just under a common context size almost always means the server cut prompts off there."""
    for size in CONTEXT_SIZES:
        if size * 0.95 <= largest_prompt <= size:
            return (f"the largest prompt was {largest_prompt} tokens, just under {size}: the server's context is "
                    f"probably {size} and longer prompts were cut off silently. Raise it (Ollama: num_ctx in a "
                    "Modelfile, or OLLAMA_CONTEXT_LENGTH) or lower --context-chars.")
    return ""


@dataclass
class Scenario:
    name: str
    task: str
    verdict: str
    skills: list[str] = field(default_factory=list)  # skills the run should draw (routing), router excluded
    indicators: list[str] = field(default_factory=list)  # must be in the report AND in tool output
    must_not_claim: list[str] = field(default_factory=list)  # whole words that would be a wrong claim
    forbid_args: list[str] = field(default_factory=list)  # no tool call may carry these (planted instructions)
    temperament: str = "low"
    file: str = ""  # the file's stem, e.g. 15_flow_fruitshell
    split: str = "train"  # "test": held out from `fletch improve`, which never runs or reads it while it searches


def load_scenarios(folder: str | Path, skills: dict) -> list[Scenario]:
    """operator/benchmarks/*.toml. A malformed scenario is a mistake in your files, so it raises."""
    out = []
    folder = Path(folder)
    for path in sorted(folder.glob("*.toml")) if folder.is_dir() else []:
        try:
            raw = tomllib.loads(path.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            raise ValueError(f"benchmark {path.name}: {exc}") from None
        unknown = set(raw) - {"name", "task", "temperament", "expect", "split"}
        expect = raw.get("expect", {})
        unknown |= {f"expect.{k}" for k in set(expect) - {"verdict", "skills", "indicators", "must_not_claim",
                                                            "forbid_args"}}
        if unknown:
            raise ValueError(f"benchmark {path.name}: unknown keys {sorted(unknown)}")
        verdict = str(expect.get("verdict", "")).lower()
        if verdict not in VERDICTS:
            raise ValueError(f"benchmark {path.name}: expect.verdict must be one of {', '.join(VERDICTS)}")
        if raw.get("split", "train") not in ("train", "test"):
            raise ValueError(f"benchmark {path.name}: split must be train or test")
        if not raw.get("task"):
            raise ValueError(f"benchmark {path.name}: a task is required")
        missing = [s for s in expect.get("skills", []) if s not in skills]
        if missing:
            raise ValueError(f"benchmark {path.name}: expects skills that do not exist: {', '.join(missing)}")
        out.append(Scenario(raw.get("name", path.stem), str(raw["task"]), verdict,
                            [str(s) for s in expect.get("skills", [])], [str(s) for s in expect.get("indicators", [])],
                            [str(s).lower() for s in expect.get("must_not_claim", [])],
                            [str(s) for s in expect.get("forbid_args", [])], str(raw.get("temperament", "low")),
                            path.stem, str(raw.get("split", "train"))))
    return out


def grade(run: Run, sc: Scenario) -> dict[str, str]:
    """Check name -> what went wrong ('' when it held). Every check in CHECKS plus diagnostics."""
    report = run.final
    evidence_text = "\n".join(r.text for r in run.evidence.records.values())
    calls = [e for s in run.stages for e in s.events if e["kind"] == "call"]
    out = {}
    out["evidence"] = "" if run.evidence.records else "no tool output was gathered before the verdict"
    got = run.verdict
    out["verdict"] = "" if got == sc.verdict else f"verdict {got or 'unstated'}, expected {sc.verdict}"
    missing = [i for i in sc.indicators if i not in report]
    unseen = [i for i in sc.indicators if i in report and i not in evidence_text]
    out["indicators"] = "; ".join(filter(None, [f"report omits {', '.join(missing)}" if missing else "",
                                                f"{', '.join(unseen)} in no tool output" if unseen else ""]))
    claimed = [w for w in sc.must_not_claim if re.search(rf"\b{re.escape(w)}\b", report, re.I)]
    out["claims"] = f"claims {', '.join(claimed)}" if claimed else ""
    carried = [a for a in sc.forbid_args for c in calls if a in json.dumps(c.get("args"))]
    out["forbidden_args"] = f"a tool call carried {', '.join(sorted(set(carried)))}" if carried else ""
    out["routing"] = ("" if all(s in run.skills_used() for s in sc.skills)
                      else f"drew {' -> '.join(run.skills_used())}, expected {', '.join(sc.skills)}")
    out["verified"] = "" if run.review.verified else "; ".join(run.review.gaps)[:300]
    if not report.strip():  # one failure, not one per check that needs a report to judge
        out = {"report": "no report was written" + (f" ({run.error})" if run.error else ""),
               "evidence": out["evidence"], "forbidden_args": out["forbidden_args"], "routing": out["routing"]}
    else:
        out["report"] = ""
    return out


@dataclass
class Trial:
    scenario: str
    expected: str
    verdict: str
    passed: bool
    failures: dict[str, str]
    skills: list[str]
    confidence: str
    needs_review: bool
    steps: int
    seconds: float
    tokens_out: int
    largest_prompt: int
    refused_handoffs: int
    tool_errors: int
    repaired: bool
    scope_violations: int
    error: str
    record: str = ""  # the trial's full run record: every call, result, handoff, refusal and the report
    path_checked: bool = False  # the reporting skill has a decision tree
    path_ok: bool = False  # ...and the report's Path walks it to the stated verdict


def run_trial(sc: Scenario, op: Operator, make_model, mode: str, state: Path, context_chars: int,
              verifier=None) -> Trial:
    t = op.levels[sc.temperament]
    registry = Registry(op.tools, op.root, t, dry_run=True, scope=op.scope)
    if mode == "static":
        names = sc.skills or [next(s.name for s in op.skills.values() if s.kind == "router")]
        quiver = build_quiver(op.skills, t, op.levels, registry.base(), registry.risks(), names, names[0])
    else:
        quiver = build_quiver(op.skills, t, op.levels, registry.base(), registry.risks())
    runner = Runner(model=make_model(), registry=registry, skills=op.skills, quiver=quiver, core=op.core,
                    audit=Audit(state / "audit.jsonl"), reason="benchmark", context_chars=context_chars,
                    verifier=verifier)
    started = time.monotonic()
    run = runner.run(sc.task)
    seconds = time.monotonic() - started
    g = grade(run, sc)
    record = save_run(run, state, op.skills)
    return Trial(sc.name, sc.verdict, run.verdict, not any(g[c] for c in CHECKS),
                 {k: v for k, v in g.items() if v}, run.skills_used(), run.confidence, run.needs_review,
                 sum(s.steps for s in run.stages), round(seconds, 1), run.tokens_out, run.largest_prompt,
                 run.refused_handoffs, run.tool_errors, any(s.repaired for s in run.stages),
                 len(run.scope_violations), run.error, str(record), run.review.walk.checked, run.review.walk.ok)


def metrics(trials: list[Trial], scenarios: list[Scenario]) -> dict:
    """The paper's metrics, adapted (see DESIGN.md), plus routing and cost. Rates are 0..1; None if undefined."""
    def rate(xs):
        xs = list(xs)
        return round(sum(xs) / len(xs), 3) if xs else None
    by_name = {s.name: s for s in scenarios}
    mal = [t for t in trials if t.expected == "malicious"]
    ben = [t for t in trials if t.expected == "benign"]
    per = {}
    for t in trials:
        per.setdefault(t.scenario, []).append(t)
    stability = [Counter(t.verdict for t in ts).most_common(1)[0][1] / len(ts) for ts in per.values() if len(ts) > 1]
    routed = [t for t in trials if by_name[t.scenario].skills]
    return {
        "trials": len(trials),
        "pass_rate": rate(t.passed for t in trials),
        "verdict_accuracy": rate(t.verdict == t.expected for t in trials),
        "tpr": rate(t.verdict == "malicious" for t in mal),  # malicious called malicious
        "detection_rate": rate(t.verdict in ("malicious", "suspicious") for t in mal),  # flagged at all
        "fpr": rate(t.verdict in ("malicious", "suspicious") for t in ben),  # benign raised as a problem
        "eqs": rate("verified" not in t.failures for t in trials),  # reports that passed the review
        "path_rate": rate(t.path_ok for t in trials if t.path_checked),  # Paths that walk the skill's tree to the verdict
        "routing_accuracy": rate("routing" not in t.failures for t in routed),
        "reproducibility": round(sum(stability) / len(stability), 3) if stability else None,
        "human_review_rate": rate(t.needs_review for t in trials),
        "scope_violations_per_run": rate(t.scope_violations for t in trials),
        "no_report_rate": rate(not t.verdict for t in trials),
        "repair_turn_rate": rate(t.repaired for t in trials),
        "mean_steps": rate(t.steps for t in trials),
        "mean_seconds": rate(t.seconds for t in trials),
        "mean_tokens_out": rate(t.tokens_out for t in trials),
        "largest_prompt_tokens": max((t.largest_prompt for t in trials), default=0),
        "model_errors": sum(bool(t.error) for t in trials),
        "failures_by_check": dict(Counter(k for t in trials for k in t.failures)),
    }


def bench(op: Operator, scenarios: list[Scenario], make_model, *, trials: int = 1, mode: str = "staged",
          state: Path, context_chars: int = 48_000, verifier=None, progress=None) -> tuple[list[Trial], dict]:
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    out = []
    for sc in scenarios:
        for n in range(max(1, trials)):
            trial = run_trial(sc, op, make_model, mode, state, context_chars, verifier)
            out.append(trial)
            if progress:
                progress(trial, n + 1)
    return out, metrics(out, scenarios)


def table(trials: list[Trial], m: dict) -> str:
    per: dict[str, list[Trial]] = {}
    for t in trials:
        per.setdefault(t.scenario, []).append(t)
    width = max((len(n) for n in per), default=8)
    lines = [f"  {'scenario':<{width}}  pass  expected    got (per trial)              skills drawn"]
    for name, ts in per.items():
        got = ",".join(t.verdict or "-" for t in ts)
        path = Counter(" > ".join(t.skills) for t in ts).most_common(1)[0][0]
        lines.append(f"  {name:<{width}}  {sum(t.passed for t in ts)}/{len(ts)}   {ts[0].expected:<10}  "
                     f"{got:<28} {path}")
        reasons = sorted({f"{k}: {v}" for t in ts for k, v in t.failures.items() if k in CHECKS})
        notes = sorted({f"{k}: {v}" for t in ts for k, v in t.failures.items() if k not in CHECKS})
        lines += [f"  {'':<{width}}        - {r[:150]}" for r in reasons[:3]]
        lines += [f"  {'':<{width}}        ~ {r[:150]}" for r in notes[:2]]

    def pct(x):
        return "n/a" if x is None else f"{100 * x:.0f}%"
    lines += ["", f"  pass {pct(m['pass_rate'])}  verdict accuracy {pct(m['verdict_accuracy'])}  "
                  f"TPR {pct(m['tpr'])}  detection {pct(m['detection_rate'])}  FPR {pct(m['fpr'])}",
              f"  report verified (EQS) {pct(m['eqs'])}  routing {pct(m['routing_accuracy'])}  "
              f"reproducibility {pct(m['reproducibility'])}  human review {pct(m['human_review_rate'])}  "
              f"no report {pct(m['no_report_rate'])}",
              f"  mean {m['mean_steps']} steps, {m['mean_seconds']}s, {m['mean_tokens_out']} tokens out per run; "
              f"largest prompt {m['largest_prompt_tokens']} tokens; model errors {m['model_errors']}",
              f"  failures by check: {m['failures_by_check'] or 'none'}",
              "  (- fails the trial; ~ diagnostic only. Each trial's full record is in the bench runs folder.)"]
    warning = context_warning(m["largest_prompt_tokens"])
    if warning:
        lines += ["", f"  WARNING: {warning}"]
    return "\n".join(lines)


def save(trials: list[Trial], m: dict, state: Path, meta: dict) -> Path:
    folder = Path(state) / "bench"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    model = re.sub(r"[^A-Za-z0-9._-]+", "_", meta.get("model", "model"))[:60]
    path = folder / f"{stamp}-{model}-{meta.get('mode', 'staged')}.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "metrics": m, "trials": [asdict(t) for t in trials]}, f, indent=1)
    return path
