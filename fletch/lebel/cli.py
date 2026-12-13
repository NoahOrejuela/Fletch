"""Lebel's command line: `python -m fletch.lebel ...` or `fletch lebel ...`.

    lebel new TEMPLATE [-o FILE] [--name N] [--port P]   write a profile from a bundled template (--list to see them)
    lebel lint HIVE [--json] [--strict]                  check a hive before deploying it
    lebel run HIVE [options]                             run the hive in the foreground until Ctrl-C / SIGTERM
    lebel start HIVE --control FILE [options]            run it detached; returns once every decoy is up
    lebel status --control FILE [--json]
    lebel stop --control FILE
    lebel report LOG [LOG...] [--json] [--since TS] [--top N]
    lebel verify LOG [LOG...] [--json]                   check the telemetry hash chain (rotated files first)
    lebel version

HIVE is a folder of profile *.toml files with an optional hive.toml, or one profile file.
Exit codes: 0 done, 1 findings (lint errors; lint warnings with --strict; a broken chain), 2 a mistake in what you
gave it, 3 a failure while running.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

from . import TELEMETRY_SCHEMA, __version__
from .hive import Supervisor, launch, read_state, stop_hive
from .lint import format_findings, lint
from .profile import Hive, ProfileError, load_hive
from .report import format_report, summarize
from .telemetry import verify

TEMPLATES = Path(__file__).resolve().parent / "templates"


def _templates() -> dict[str, Path]:
    return {p.stem: p for p in sorted(TEMPLATES.glob("*.toml"))}


def _hive_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("hive", nargs="?", help="folder of profiles (with optional hive.toml), or one profile")
    p.add_argument("--bind")
    p.add_argument("--log", help="telemetry file (default: hive.toml `log`, else HIVE/lebel.jsonl)")
    p.add_argument("--canary", help="id filled into {canary} (6-64 letters/digits); default: hive.toml, else minted")
    p.add_argument("--no-scuttle", action="store_true", help="log fingerprinting but never act on it")
    p.add_argument("--telemetry-cap-mb", type=float)
    p.add_argument("--intel", help="Fletch operator folder with intel/agentic-attack-detections/: tag lines with "
                                   "framework indicators as they are written")


def _load(args) -> Hive:
    if not args.hive:
        raise ProfileError("name a hive folder (or a profile file)")
    hive = load_hive(args.hive, bind=args.bind, log=args.log, canary=args.canary,
                     scuttle=False if args.no_scuttle else None, intel=args.intel)
    if args.telemetry_cap_mb:
        hive.telemetry_cap_mb = args.telemetry_cap_mb
    return hive


def _retarget(text: str, name: str | None, port: int | None) -> str:
    if name:
        text = re.sub(r'(?m)^name\s*=\s*".*?"', f'name = "{name}"', text, count=1)
    if port is not None:
        text = re.sub(r"(?m)^port\s*=\s*\d+", f"port = {port}", text, count=1)
    return text


# ---- verbs -------------------------------------------------------------------------------------------------------

def cmd_new(args) -> int:
    tpl = _templates()
    if args.list or not args.template:
        width = max(map(len, tpl))
        for name, path in tpl.items():
            first = next((l[2:].strip() for l in path.read_text(encoding="utf-8").splitlines() if l.startswith("# ")), "")
            first = first.removeprefix("Lebel template: ").removeprefix("Lebel ").split(". ")[0].rstrip(".")
            print(f"  {name:<{width}}  {first}")
        return 0 if args.list else 2
    if args.template not in tpl:
        print(f"lebel new: no template {args.template!r}; `lebel new --list` shows them", file=sys.stderr)
        return 2
    text = _retarget(tpl[args.template].read_text(encoding="utf-8"), args.name, args.port)
    if not args.output or args.output == "-":
        sys.stdout.write(text)
        return 0
    out = Path(args.output)
    if out.is_dir():
        out = out / (f"{args.name or args.template}.toml")
    if out.exists() and not args.force:
        print(f"lebel new: {out} exists (use --force to overwrite)", file=sys.stderr)
        return 2
    out.write_text(text, encoding="utf-8")
    print(f"wrote {out}")
    return 0


def cmd_lint(args) -> int:
    hive = _load(args)
    findings = lint(hive)
    if args.json:
        print(json.dumps({"hive": hive.name, "decoys": [{"name": p.name, "kind": p.kind, "port": p.port,
                                                          "file": p.source} for p in hive.profiles],
                          "findings": [f.as_dict() for f in findings]}, indent=1))
    else:
        print(format_findings(findings, hive))
    levels = {f.level for f in findings}
    return 1 if "error" in levels or (args.strict and "warn" in levels) else 0


def _refuse_errors(hive: Hive) -> bool:
    errors = [f for f in lint(hive) if f.level == "error"]
    for f in errors:
        print(f"refused: {f.decoy}: {f.message}", file=sys.stderr)
    return bool(errors)


def cmd_run(args) -> int:
    hive = _load(args)
    if _refuse_errors(hive):
        return 1
    sup = Supervisor(hive, args.state)
    if args.ready:  # `start` waits for this one line, then stdout is closed
        def ready(states):
            sys.stdout.write(json.dumps(states) + "\n")
            sys.stdout.flush()
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
            os.close(devnull)
        sup.ready = ready
    if not args.state:  # interactive: say what is happening
        print(f"lebel {__version__}: hive {hive.name!r}, canary {hive.canary}, telemetry -> {hive.log}",
              file=sys.stderr)
    code = sup.run()
    if code and not args.state:
        for name, d in sup.state["decoys"].items():
            if d["state"] == "error":
                print(f"  {name}: {d['reason']}", file=sys.stderr)
    return code


def cmd_start(args) -> int:
    hive = _load(args)  # validate here, where the operator sees the error, before anything detaches
    if _refuse_errors(hive):
        return 1
    control = args.control or (hive.log + ".control")
    argv = ["run", str(Path(hive.folder).resolve()) if not (args.hive and Path(args.hive).is_file())
            else str(Path(args.hive).resolve()),
            "--bind", hive.bind, "--log", str(Path(hive.log).resolve()), "--canary", hive.canary,
            "--telemetry-cap-mb", str(hive.telemetry_cap_mb)]
    if args.no_scuttle:
        argv.append("--no-scuttle")
    if hive.intel:
        argv += ["--intel", str(Path(hive.intel).resolve())]
    code, state = launch(argv, str(Path(control).resolve()))
    if args.json:
        print(json.dumps({"ok": code == 0, "control": control, **state}, indent=1))
        return code
    if code:
        print(f"lebel start: {state.get('error', 'a decoy failed to start')}", file=sys.stderr)
        for name, d in state.get("decoys", {}).items():
            if d.get("state") == "error":
                print(f"  {name}: {d['reason']}", file=sys.stderr)
        return code
    decoys = state["decoys"]
    print(f"started {len(decoys)} decoy(s): "
          + ", ".join(f"{n}@{d.get('bound_port', d['port'])}/{d['kind']}" for n, d in decoys.items())
          + f"; canary {hive.canary}; telemetry -> {hive.log}; control -> {control}")
    return 0


def cmd_status(args) -> int:
    try:
        state = read_state(args.control)
    except FileNotFoundError:
        print(f"lebel status: no control file {args.control} (nothing started)", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(state, indent=1))
        return 0
    print(f"hive {state.get('hive')!r}  pid {state.get('pid')}  {'running' if state['running'] else 'not running'}"
          f"  canary {state.get('canary')}  telemetry {state.get('log')}")
    for name, d in state.get("decoys", {}).items():
        why = f"  ({d['reason']})" if d.get("reason") else ""
        print(f"  {name:<24} {d['kind']:<5} port {d.get('bound_port', d['port']):<6} {d['state']}{why}")
    return 0


def cmd_stop(args) -> int:
    try:
        stopped, state = stop_hive(args.control)
    except FileNotFoundError:
        print(f"lebel stop: no control file {args.control} (nothing started)", file=sys.stderr)
        return 2
    n = len(state.get("decoys", {}))
    print(f"stopped {n if stopped else 0} of {n} decoy(s)" + ("" if stopped else " (the hive was not running)"))
    return 0


def cmd_report(args) -> int:
    paths = [p for p in args.logs if Path(p).is_file()]
    missing = [p for p in args.logs if not Path(p).is_file()]
    if missing and not paths:
        print(f"lebel report: no such file: {', '.join(missing)}", file=sys.stderr)
        return 2
    summary = summarize(paths, since=args.since or "", top=args.top)
    print(json.dumps(summary, indent=1) if args.json else format_report(summary))
    return 0


def cmd_verify(args) -> int:
    missing = [p for p in args.logs if not Path(p).is_file()]
    if missing:
        print(f"lebel verify: no such file: {', '.join(missing)}", file=sys.stderr)
        return 2
    res = verify(args.logs)
    if args.json:
        print(json.dumps(res, indent=1))
    elif res["ok"]:
        note = f" (continues an earlier file, from {res['starts_from']})" if res["starts_from"].strip("0") else ""
        older = f"; {res['unchained']} older line(s) carry no chain" if res["unchained"] else ""
        restarts = (f"; the chain restarted {res['restarts']} time(s): lines removed just before a restart cannot "
                    "be detected") if res["restarts"] else ""
        print(f"chain intact: {res['chained']} line(s){note}{older}{restarts}\nhead sha256 {res['head']}")
    else:
        b = res["break"]
        print(f"chain BROKEN at {b['file']} line {b['line']}: {b['why']}")
    return 0 if res["ok"] else 1


def cmd_version(_args) -> int:
    print(f"lebel {__version__} (telemetry schema {TELEMETRY_SCHEMA})")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="fletch lebel", description="Inert, profile-driven decoy services that report "
                                 "every touch and autoscuttle when fingerprinted.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("new", help="write a profile from a bundled template")
    p.add_argument("template", nargs="?")
    p.add_argument("-o", "--output", help="file or folder to write (default: stdout)")
    p.add_argument("--name")
    p.add_argument("--port", type=int)
    p.add_argument("--list", action="store_true")
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_new)

    p = sub.add_parser("lint", help="check a hive for unsafe or giveaway bait")
    _hive_args(p)
    p.add_argument("--json", action="store_true")
    p.add_argument("--strict", action="store_true", help="exit 1 on warnings too")
    p.set_defaults(fn=cmd_lint)

    p = sub.add_parser("run", help="run a hive in the foreground")
    _hive_args(p)
    p.add_argument("--state", help="write decoy state here (what `start` and `status` use)")
    p.add_argument("--ready", action="store_true", help=argparse.SUPPRESS)  # used by `start`
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("start", help="run a hive detached")
    _hive_args(p)
    p.add_argument("--control", help="state/control file (default: LOG.control)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_start)

    for name, fn in (("status", cmd_status), ("stop", cmd_stop)):
        p = sub.add_parser(name, help=f"{name} a detached hive")
        p.add_argument("--control", required=True)
        if name == "status":
            p.add_argument("--json", action="store_true")
        p.set_defaults(fn=fn)

    p = sub.add_parser("report", help="summarise telemetry")
    p.add_argument("logs", nargs="+", help="telemetry files (.jsonl, or rotated .gz)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--since", help="only lines at or after this ISO timestamp (e.g. 2026-12-01T00:00)")
    p.add_argument("--top", type=int, default=10)
    p.set_defaults(fn=cmd_report)

    p = sub.add_parser("verify", help="check the telemetry hash chain")
    p.add_argument("logs", nargs="+", help="telemetry files, oldest first (.jsonl, or rotated .gz)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_verify)

    sub.add_parser("version").set_defaults(fn=cmd_version)
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except ProfileError as exc:
        print(f"lebel {args.cmd}: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
