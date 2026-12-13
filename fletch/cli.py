"""fletch: init, skills, tools, run, audit verify.
Exit codes: 0 done, 1 not done (or problems found), 2 a mistake in what you gave it or in a config file, 3 a failure
while running, 4 done but the finding needs human review, 130 interrupted."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

from . import __version__, audit, config
from .model import Model
from .policy import PolicyError, build_quiver
from .runner import Runner, save
from .skills import SkillError
from .tools import ConfigError, Registry, Tool

DATA = Path(__file__).parent / "data"


def _approver(tool: Tool, args: dict) -> bool:
    if not sys.stdin.isatty():
        return False  # no terminal: an "ask" is a no
    answer = input(f"\nApprove {tool.risk} tool {tool.name} with {args}? [y/N] ")
    return answer.strip().lower() in ("y", "yes")


def cmd_init(a) -> int:
    dest = Path(a.dir) / "operator"
    if dest.exists():
        print(f"{dest} already exists; nothing copied", file=sys.stderr)
        return 2
    shutil.copytree(DATA / "operator", dest)
    (Path(a.dir) / "state").mkdir(exist_ok=True, mode=0o700)
    print(f"Copied a starter operator folder to {dest}. Review tools.toml and temperament.toml, then "
          "`fletch skills --lint`.")
    return 0


def cmd_skills(a) -> int:
    op = config.load(a.operator)
    for name, t in ((n, op.levels[n]) for n in op.level_names()):
        try:
            q = build_quiver(op.skills, t, op.levels, {n for n, x in op.tools.items() if x.base},
                             {n: x.risk for n, x in op.tools.items()})
            print(f"[{name}] entry {q.entry}; quiver: {', '.join(q.skills)}; tools: {', '.join(sorted(q.ceiling))}")
        except PolicyError as exc:
            print(f"[{name}] {exc}")
    for s in op.skills.values():
        extra = f" triggers: {', '.join(s.triggers)}" if s.triggers else ""
        print(f"  {s.name} ({s.kind}{', from ' + s.min_temperament if s.min_temperament else ''}): {s.description}{extra}")
    problems = op.problems()
    for p in problems:
        print(f"problem: {p}")
    if a.lint and not problems:
        print("lint: no problems")
    return 1 if problems else 0


def cmd_tools(a) -> int:
    op = config.load(a.operator)
    if op.scope is None:
        print("scope: none (scope.toml missing): every scope-checked argument is refused")
    else:
        print(f"scope: {', '.join(op.scope.names + tuple(str(n) for n in op.scope.nets))}")
    for name in op.level_names():
        t = op.levels[name]
        print(f"[{name}] allows {', '.join(sorted(t.allow))}; {t.max_steps} steps, {t.max_seconds:.0f}s, "
              f"{t.max_stages} stages")
        for tool in op.tools.values():
            how = t.approval_for(tool.risk)
            if how != "deny":
                scoped = [n for n, s in tool.args.items() if s.get("scope")]
                print(f"  {tool.name:20} {tool.risk:7} {how}{'  (every stage)' if tool.base else ''}"
                      f"{'  scope-checked: ' + ', '.join(scoped) if scoped else ''}")
    return 0


def cmd_run(a) -> int:
    op = config.load(a.operator)
    if op.problems():
        for p in op.problems():
            print(f"problem: {p}", file=sys.stderr)
        return 2
    if a.temperament not in op.levels:
        print(f"no temperament '{a.temperament}'. Levels: {', '.join(op.level_names())}", file=sys.stderr)
        return 2
    t = op.levels[a.temperament]
    names = [n.strip() for n in a.quiver.split(",") if n.strip()] if a.quiver else None
    registry = Registry(op.tools, op.root, t, approve=_approver, dry_run=a.shadow, scope=op.scope)
    quiver = build_quiver(op.skills, t, op.levels, registry.base(), registry.risks(), names, a.start)
    state = Path(a.state)
    runner = Runner(model=Model(), registry=registry, skills=op.skills, quiver=quiver, core=op.core,
                    audit=audit.Audit(state / "audit.jsonl"), reason=a.reason, verifier=_verifier(),
                    context_chars=a.context_chars)
    run = runner.run(" ".join(a.task))
    path = save(run, state, op.skills)
    print(run.final or "(no report)")
    second = f"; second opinion: {run.second_verdict or 'none'} ({run.agreement})" if run.agreement else ""
    print(f"\n[skills: {' -> '.join(run.skills_used())}; verdict: {run.verdict or 'none'}; confidence: "
          f"{run.confidence}{second}{'; shadow' if run.shadow else ''}; record: {path}]", file=sys.stderr)
    for gap in run.review.gaps:
        print(f"[unverified: {gap}]", file=sys.stderr)
    from .bench import context_warning
    if context_warning(run.largest_prompt):
        print(f"[warning: {context_warning(run.largest_prompt)}]", file=sys.stderr)
    for v in run.scope_violations:
        print(f"[scope violation, run stopped: {v}]", file=sys.stderr)
    if run.error:
        print(f"[model server failed: {run.error}]", file=sys.stderr)
        return 3
    if not run.final:
        return 1
    if run.needs_review:
        print("[needs human review]", file=sys.stderr)
        return 4
    return 0


def _verifier():
    if not os.environ.get("FLETCH_VERIFY_MODEL"):  # a second model for the independent verdict
        return None
    return Model(os.environ.get("FLETCH_VERIFY_BASE_URL", ""), os.environ["FLETCH_VERIFY_MODEL"],
                 os.environ.get("FLETCH_VERIFY_API_KEY", ""))


def cmd_bench(a) -> int:
    from . import bench
    op = config.load(a.operator)
    if op.problems():
        for p in op.problems():
            print(f"problem: {p}", file=sys.stderr)
        return 2
    scenarios = bench.load_scenarios(op.root / "benchmarks", op.skills)
    if a.only:
        wanted = {n.strip() for n in a.only.split(",")}
        scenarios = [s for s in scenarios if s.name in wanted or s.file in wanted or s.file.split("_")[0] in wanted]
    if not scenarios:
        print("no scenarios (operator/benchmarks/*.toml)", file=sys.stderr)
        return 2
    model_name = Model().name or "(server default)"
    print(f"bench: {len(scenarios)} scenarios x {a.trials} trial(s), mode {a.mode}, model {model_name}, "
          f"context {a.context_chars} chars, shadow (nothing executes)", file=sys.stderr)

    def progress(t, n):
        mark = "pass" if t.passed else "FAIL"
        print(f"  {mark} {t.scenario} #{n}: {t.verdict or 'no verdict'} via {' > '.join(t.skills)} "
              f"({t.steps} steps, {t.seconds}s)  record: {t.record}", file=sys.stderr)
    trials, m = bench.bench(op, scenarios, Model, trials=a.trials, mode=a.mode, state=Path(a.state) / "bench",
                            context_chars=a.context_chars, verifier=_verifier(), progress=progress)
    print(bench.table(trials, m))
    path = bench.save(trials, m, a.state, {"model": model_name, "mode": a.mode, "trials": a.trials,
                                           "context_chars": a.context_chars, "base_url": Model().base_url,
                                           "version": __version__})
    print(f"\n[results: {path}]", file=sys.stderr)
    return 0


def show(record: dict) -> str:
    """A run record as a readable transcript: what each stage called, saw, said and decided."""
    out = [f"task: {record['task']}", f"temperament: {record['temperament']}  quiver: {', '.join(record['quiver'])}"]
    for n, st in enumerate(record["stages"], 1):
        out.append(f"\n== stage {n}: {st['skill']} ({st['steps']} steps, ended by {st['end'] or '?'})")
        for e in st["events"]:
            k = e["kind"]
            if k == "call":
                out.append(f"  call   {e['name']} {json.dumps(e.get('args'), ensure_ascii=False)}")
            elif k == "result":
                first = (e["text"].strip().splitlines() or [""])
                more = f"  (+{len(first) - 1} lines)" if len(first) > 1 else ""
                out.append(f"    -> {e['status']}: {first[0][:140]}{more}")
            elif k == "text":
                out.append(f"  said   {e['text'][:300]}")
            elif k == "handoff":
                out.append(f"  HANDOFF to {e['to']}, citing: {str(e.get('cite'))[:140]}")
            elif k == "refused":
                out.append(f"  refused handoff: {e['text']}")
            elif k == "gaps":
                out.append("  report rejected by review:\n" + "\n".join(f"    - {g}" for g in e["gaps"]))
                out.append("    first report was:\n" + "\n".join(f"      | {x}" for x in e.get("report", "").splitlines()))
            elif k in ("stall", "scope_violation", "bad", "dropped"):
                out.append(f"  {k}: {e.get('text') or e.get('name', '')}")
    out.append("\n== final report\n" + (record.get("final") or "(none)"))
    review = record.get("review") or {}
    out.append(f"\nverdict: {record.get('verdict') or 'none'}  confidence: {record.get('confidence')}  "
               f"needs review: {record.get('needs_review')}")
    out += [f"  review gap: {g}" for g in review.get("gaps", [])]
    if record.get("error"):
        out.append(f"  model error: {record['error']}")
    return "\n".join(out)


def cmd_show(a) -> int:
    with open(a.record, encoding="utf-8") as f:
        print(show(json.load(f)))
    return 0


def cmd_improve(a) -> int:
    from . import improve
    op = config.load(a.operator)
    if op.problems():
        for p in op.problems():
            print(f"problem: {p}", file=sys.stderr)
        return 2
    reflector = Model()
    if os.environ.get("FLETCH_REFLECT_MODEL"):  # a stronger model to diagnose runs and write notes
        reflector = Model(os.environ.get("FLETCH_REFLECT_BASE_URL", ""), os.environ["FLETCH_REFLECT_MODEL"],
                          os.environ.get("FLETCH_REFLECT_API_KEY", ""))
    imp = improve.Improver(op.root, Path(a.state), target=Model, reflector=reflector, trials=a.trials,
                           margin=a.margin, edits=a.edits, context_chars=a.context_chars, dry_run=a.dry_run,
                           log=lambda s: print(s, file=sys.stderr))
    if a.revert:
        print(imp.revert(a.revert))
        return 0
    print(f"improve: target {Model().name or '(server default)'}, reflector {reflector.name or '(server default)'}, "
          f"{a.rounds} round(s), {a.edits} edit(s) per round, {a.trials} trial(s) per scenario, shadow mode"
          + ("; dry run" if a.dry_run else ""), file=sys.stderr)
    summary = imp.run(a.rounds, a.skill)
    print(improve.report(summary))
    return 0


def cmd_report(a) -> int:
    from . import report
    if a.action == "init":
        out = Path(a.out or "case.toml")
        if out.exists():
            print(f"{out} already exists; nothing written", file=sys.stderr)
            return 2
        missing = [r for r in a.inputs if not Path(r).is_file()]
        if missing:
            print(f"no such run record: {', '.join(missing)}", file=sys.stderr)
            return 2
        out.write_text(report.init_case(a.inputs), encoding="utf-8")
        print(f"Wrote {out}. Fill in what you know, then: fletch report build {out}")
        return 0
    if len(a.inputs) != 1:
        print("report build takes one case file", file=sys.stderr)
        return 2
    op = config.load(a.operator)
    model = None
    if not a.no_model:
        model = Model(os.environ.get("FLETCH_REPORT_BASE_URL", ""), os.environ.get("FLETCH_REPORT_MODEL", ""),
                      os.environ.get("FLETCH_REPORT_API_KEY", ""))  # empty: falls back to FLETCH_BASE_URL / _MODEL
    md, record = report.build(a.inputs[0], op, model=model, interactive=a.interactive, state=Path(a.state))
    out = Path(a.out or Path(a.inputs[0]).with_suffix(".report.md"))
    out.write_text(md, encoding="utf-8")
    out.with_suffix(".json").write_text(json.dumps(record, indent=1, ensure_ascii=False), encoding="utf-8")
    unverified = [report.SECTIONS[k][0] for k, d in record["drafts"].items() if d["gaps"]]
    print(f"Wrote {out} and {out.with_suffix('.json')}.")
    if unverified:
        print(f"UNVERIFIED sections (see the report): {', '.join(unverified)}", file=sys.stderr)
    return 4 if unverified else 0


def cmd_intel(a) -> int:
    from .fingerprint import Intel, import_checkout
    if a.action == "import":
        if not a.path:
            print("intel import needs the path of a local agentic-attack-detections checkout", file=sys.stderr)
            return 2
        print(import_checkout(Path(a.path), Path(a.operator)))
        return 0
    intel = Intel(Path(a.operator))
    if not intel:
        print("no indicator set installed (fletch intel import PATH)")
        return 1
    print(f"{len(intel.indicators)} indicators for {len({i.framework for i in intel.indicators})} frameworks, "
          f"{intel.pinned()}, imported {intel.source.get('imported', '?')}")
    stale = sum(1 for i in intel.indicators if i.review_by and i.review_by < intel.today)
    if stale:
        print(f"{stale} indicators are past their source's review date: they count at one lower confidence")
    return 0


def cmd_fingerprint(a) -> int:
    """Framework attribution for run records, without building a report."""
    from .fingerprint import Intel
    from .evidence import digest
    intel = Intel(Path(a.operator))
    if not intel:
        print("no indicator set installed (fletch intel import PATH)", file=sys.stderr)
        return 2
    matches = []
    for n, path in enumerate(a.records, 1):
        run = json.loads(Path(path).read_text(encoding="utf-8"))
        for rid, rec in (run.get("evidence") or {}).get("records", {}).items():
            if digest(rec.get("text", "")) == rec.get("sha256"):
                matches += intel.scan(rec.get("text", ""), f"R{n}:{rid}")
    found = intel.attribute(matches)
    if not found:
        print("no indicator of a known agentic attack framework matched")
        return 0
    for at in found:
        print(f"{at.name}: {at.level} (score {at.score})" + (f"  [{at.note}]" if at.note else ""))
        for m in at.matches[:10]:
            print(f"  {m.where}  {m.indicator.type} {m.indicator.value[:70]!r}  {m.confidence}"
                  f"{' stale' if m.stale else ''}  {m.indicator.source_url}")
    return 0


def cmd_lebel(a) -> int:
    from .lebel.cli import main as lebel_main
    return lebel_main(a.args)


def cmd_audit(a) -> int:
    ok, msg = audit.verify(Path(a.state) / "audit.jsonl")
    print(msg)
    return 0 if ok else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="fletch", description="Skill-based defensive-security harness.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--operator", default="operator", help="operator folder (default ./operator)")
    p.add_argument("--state", default="state", help="state folder (default ./state)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init", help="copy a starter operator folder here")
    s.add_argument("dir", nargs="?", default=".")
    s.set_defaults(fn=cmd_init)
    s = sub.add_parser("skills", help="list skills and each temperament's quiver; --lint for problems only")
    s.add_argument("--lint", action="store_true")
    s.set_defaults(fn=cmd_skills)
    sub.add_parser("tools", help="what each temperament lets a run use").set_defaults(fn=cmd_tools)
    s = sub.add_parser("run", help="run one task")
    s.add_argument("task", nargs="+")
    s.add_argument("--temperament", default="")
    s.add_argument("--quiver", default="", help="comma-separated skills (default: every skill the temperament allows)")
    s.add_argument("--start", default="", help="the first stage's skill (default: the router)")
    s.add_argument("--reason", default="", help="why this run; required at some temperaments; audited")
    s.add_argument("--shadow", action="store_true", help="check change and probe calls but never execute them")
    s.add_argument("--context-chars", type=int, default=48_000, help="conversation budget per stage (default 48000)")
    s.set_defaults(fn=cmd_run)
    s = sub.add_parser("bench", help="run the graded scenarios in operator/benchmarks (shadow mode)")
    s.add_argument("--trials", type=int, default=1, help="runs per scenario; 3+ measures reproducibility")
    s.add_argument("--mode", choices=["staged", "static"], default="staged",
                   help="staged: the model routes; static: the expected skills are given (default staged)")
    s.add_argument("--only", default="", help="comma-separated scenario names or numbers (01,flow_webshell)")
    s.add_argument("--context-chars", type=int, default=48_000, help="conversation budget per stage")
    s.set_defaults(fn=cmd_bench)
    s = sub.add_parser("improve", help="improve skills by editing their notes, one checked edit per round")
    s.add_argument("--rounds", type=int, default=3)
    s.add_argument("--skill", default="", help="improve only this skill (default: the one charged with most failures)")
    s.add_argument("--trials", type=int, default=2, help="trials per scenario per evaluation (default 2)")
    s.add_argument("--margin", type=int, default=None, help="net trials an edit must gain (default: --trials)")
    s.add_argument("--edits", type=int, default=1, help="edits the reflector may propose per round (default 1)")
    s.add_argument("--context-chars", type=int, default=48_000)
    s.add_argument("--dry-run", action="store_true", help="search and report, but write no notes.md")
    s.add_argument("--revert", default="", metavar="SKILL", help="restore a skill's notes before its last accepted edit")
    s.set_defaults(fn=cmd_improve)
    s = sub.add_parser("report", help="build an incident report from run records: report init RUN..., report build CASE")
    s.add_argument("action", choices=["init", "build"])
    s.add_argument("inputs", nargs="+", help="init: run records (state/runs/*.json); build: the case file")
    s.add_argument("--out", default="", help="init: case file (default case.toml); build: report (default CASE.report.md)")
    s.add_argument("--no-model", action="store_true", help="no drafting: narrative sections are left for the analyst")
    s.add_argument("--interactive", action="store_true", help="accept, redraft with guidance, or write each section")
    s.set_defaults(fn=cmd_report)
    s = sub.add_parser("intel", help="the pinned agentic attack framework indicator set: intel status | intel import PATH")
    s.add_argument("action", choices=["status", "import"])
    s.add_argument("path", nargs="?", default="", help="import: a local agentic-attack-detections checkout")
    s.set_defaults(fn=cmd_intel)
    s = sub.add_parser("fingerprint", help="which agentic attack frameworks the evidence of run records points to")
    s.add_argument("records", nargs="+")
    s.set_defaults(fn=cmd_fingerprint)
    s = sub.add_parser("lebel", add_help=False, help="decoy services: fletch lebel --help")
    s.add_argument("args", nargs=argparse.REMAINDER)
    s.set_defaults(fn=cmd_lebel)
    s = sub.add_parser("show", help="print a run record (state/runs or state/bench/runs) as a readable transcript")
    s.add_argument("record")
    s.set_defaults(fn=cmd_show)
    s = sub.add_parser("audit", help="audit verify: check the audit log's chain")
    s.add_argument("action", choices=["verify"])
    s.set_defaults(fn=cmd_audit)
    a = p.parse_args(argv)
    try:
        return a.fn(a)
    except (SkillError, PolicyError, ConfigError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
