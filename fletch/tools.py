"""The operator's tools: fixed commands with {placeholders}, run without a shell. The model fills in arguments; it
never names a program, a path outside the operator folder, or a flag the operator did not write."""

from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .policy import RISKS, Temperament
from .provenance import KINDS
from .scope import Scope, ScopeViolation

PYTHON = frozenset({"python", "python3", "py"})  # always run as the interpreter running Fletch (sys.executable)
BUILTIN = frozenset({"tail", "head", "grep", "cat", "wc", "dig", "sort", "uniq"})  # read-only utilities
PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]*)\}")
MAX_OUTPUT = 4_000_000  # bytes read from a tool before it is stopped
DEFAULT_TIMEOUT = 60.0


class ToolError(ValueError):
    """A bad call. The message is written for the model to read and fix."""


class ConfigError(ValueError):
    """A mistake in tools.toml."""


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    risk: str
    command: tuple[str, ...]
    args: dict
    timeout: float = DEFAULT_TIMEOUT
    base: bool = False  # offered in every stage (evidence reading), not only by the skills that list it
    env: tuple[str, ...] = ()  # names of environment variables passed through (secrets go here, never in args)
    notice: float = 0  # unattended: seconds an autonomous call is announced before it runs, so a person can hold it
    undo: str = ""  # the tool that reverses this one, given the arguments the two share
    verify: dict | None = None  # {tool, args, expect | expect_absent}: a read tool whose output shows this took effect
    settle: float = 0  # seconds to wait after this runs before its verify check means anything
    disruptive: bool = False  # cuts a host or account off (isolation, disabling): runs only after evidence is preserved

    def kinds(self) -> dict[str, str]:
        """Argument -> kind (ip, host, ...) for the arguments that declare one."""
        return {a: spec["kind"] for a, spec in self.args.items() if spec.get("kind")}

    def verify_call(self, given: dict) -> tuple[str, dict, str, bool]:
        """(read tool, its arguments, pattern, absent) checking that a call with these arguments took effect.
        `absent` flips the check: the pattern must not appear (an undo is checked that way)."""
        if not self.verify:
            raise ToolError(f"{self.name} has no verify check")
        args = {k: PLACEHOLDER.sub(lambda m: str(given.get(m.group(1), "")), str(v)) if isinstance(v, str) else v
                for k, v in self.verify.get("args", {}).items()}
        absent = "expect_absent" in self.verify
        return self.verify["tool"], args, self.verify["expect_absent" if absent else "expect"], absent

    def schema(self) -> dict:
        props, required = {}, []
        for name, spec in self.args.items():
            props[name] = {"type": spec["type"], "description": spec.get("description", "")}
            if "default" not in spec:
                required.append(name)
        return {"type": "function", "function": {"name": self.name, "description": f"[{self.risk}] {self.description}",
                                                 "parameters": {"type": "object", "properties": props,
                                                                "required": required}}}

    def argv(self, given: dict) -> list[str]:
        if not isinstance(given, dict):
            raise ToolError(f"{self.name}: arguments must be an object")
        unknown = set(given) - set(self.args)
        if unknown:
            raise ToolError(f"{self.name}: unknown arguments {sorted(unknown)}; it takes {sorted(self.args)}")
        values = {}
        for name, spec in self.args.items():
            v = given.get(name)
            if v is None:  # small models send null for "not given"
                if "default" not in spec:
                    raise ToolError(f"{self.name}: '{name}' is required")
                v = spec["default"]
            if spec["type"] == "integer":
                if isinstance(v, bool) or not isinstance(v, (int, str)) or not str(v).strip().lstrip("-").isdigit():
                    raise ToolError(f"{self.name}: '{name}' must be a whole number")
                v = int(v)
                lo, hi = spec.get("min", 1), spec.get("max", 10_000)
                if not lo <= v <= hi:
                    raise ToolError(f"{self.name}: '{name}' must be between {lo} and {hi}")
                values[name] = str(v)
            else:
                if not isinstance(v, str) or not v or "\x00" in v or "\n" in v:
                    raise ToolError(f"{self.name}: '{name}' must be a non-empty single-line string")
                if v.startswith("-"):
                    raise ToolError(f"{self.name}: '{name}' may not start with '-'")
                if "pattern" in spec and not re.fullmatch(spec["pattern"], v):
                    raise ToolError(f"{self.name}: '{name}' must match {spec['pattern']}")
                values[name] = v
        return [PLACEHOLDER.sub(lambda m: values[m.group(1)], part) for part in self.command]


Approver = Callable[[Tool, dict], bool]
Decider = Callable[[Tool, dict], "bool | str"]  # unattended: True runs the call; a string queues it, and says why


def deny_all(tool: Tool, args: dict) -> bool:
    return False


def _inside(path: str, base: Path) -> bool:
    try:
        return (base / path).resolve().is_relative_to(base.resolve())
    except (OSError, ValueError):
        return False


def parse_tool(raw: dict, allowed: frozenset[str], base: Path) -> Tool:
    name = raw.get("name", "")
    where = f"tools.toml tool '{name}'"
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,47}", str(name)):
        raise ConfigError(f"{where}: name must be lowercase letters, digits and '_'")
    unknown = set(raw) - {"name", "description", "risk", "command", "args", "timeout", "base", "env", "notice_seconds",
                          "undo", "verify", "settle_seconds", "disruptive"}
    if unknown:
        raise ConfigError(f"{where}: unknown keys {sorted(unknown)}")
    if raw.get("risk") not in RISKS:
        raise ConfigError(f"{where}: risk must be one of {list(RISKS)}")
    notice = raw.get("notice_seconds", 0)
    if isinstance(notice, bool) or not isinstance(notice, (int, float)) or not 0 <= notice <= 3600:
        raise ConfigError(f"{where}: notice_seconds must be a number from 0 to 3600")
    if notice and raw["risk"] == "read":
        raise ConfigError(f"{where}: a read tool is never announced; notice_seconds is for changes and probes")
    for key in ("undo", "verify", "settle_seconds", "disruptive"):
        if key in raw and raw["risk"] == "read":
            raise ConfigError(f"{where}: {key} is for changes and probes; a read tool changes nothing")
    undo = raw.get("undo", "")
    if not isinstance(undo, str) or (undo and not re.fullmatch(r"[a-z][a-z0-9_]{0,47}", undo)):
        raise ConfigError(f"{where}: undo must name a tool")
    settle = raw.get("settle_seconds", 0)
    if isinstance(settle, bool) or not isinstance(settle, (int, float)) or not 0 <= settle <= 3600:
        raise ConfigError(f"{where}: settle_seconds must be a number from 0 to 3600")
    if not isinstance(raw.get("disruptive", False), bool):
        raise ConfigError(f"{where}: disruptive must be true or false")
    verify = raw.get("verify")
    if verify is not None:
        if not isinstance(verify, dict) or set(verify) - {"tool", "args", "expect", "expect_absent"} \
                or not isinstance(verify.get("tool"), str) or ("expect" in verify) == ("expect_absent" in verify) \
                or not isinstance(verify.get("args", {}), dict):
            raise ConfigError(f"{where}: verify is {{ tool = \"<read tool>\", args = {{...}}, expect = \"<regex>\" }} "
                              "(or expect_absent)")
        try:
            re.compile(verify.get("expect", verify.get("expect_absent", "")))
        except re.error as exc:
            raise ConfigError(f"{where}: verify pattern: {exc}") from None
    cmd = raw.get("command")
    if not isinstance(cmd, list) or not cmd or not all(isinstance(c, str) for c in cmd):
        raise ConfigError(f"{where}: command must be a list of strings")
    args = raw.get("args", {})
    for a, spec in args.items():
        if spec.get("type") not in ("string", "integer"):
            raise ConfigError(f"{where}: argument '{a}' type must be string or integer")
        if spec.get("scope") and spec["type"] != "string":
            raise ConfigError(f"{where}: only a string argument can be scope-checked")
        if set(spec) - {"type", "description", "pattern", "default", "min", "max", "scope", "kind"}:
            raise ConfigError(f"{where}: argument '{a}' has unknown keys")
        if "kind" in spec and (spec["kind"] not in KINDS or (spec["kind"] != "port" and spec["type"] != "string")):
            raise ConfigError(f"{where}: argument '{a}' kind must be one of {list(KINDS)} (port may be an integer; "
                              "the others are strings)")
    used = {m for part in cmd for m in PLACEHOLDER.findall(part)}
    if used - set(args):
        raise ConfigError(f"{where}: placeholders without an argument: {sorted(used - set(args))}")
    if PLACEHOLDER.search(cmd[0]):
        raise ConfigError(f"{where}: the program cannot be a placeholder")
    prog = cmd[0]
    if prog in allowed:
        if len(cmd) < 2 or PLACEHOLDER.search(cmd[1]) or not _inside(cmd[1], base) or not (base / cmd[1]).is_file():
            raise ConfigError(f"{where}: an interpreter may only run a script inside the operator folder")
    elif "/" in prog:
        if not _inside(prog, base) or not (base / prog).is_file():
            raise ConfigError(f"{where}: {prog} is not a script inside the operator folder")
    elif prog not in BUILTIN:
        raise ConfigError(f"{where}: program '{prog}' is not a built-in read-only utility or in allowed_programs")
    if prog in BUILTIN and raw["risk"] != "read":
        raise ConfigError(f"{where}: built-in utilities are read-only; risk must be 'read'")
    return Tool(name, str(raw.get("description", "")), raw["risk"], tuple(cmd), dict(args),
                float(raw.get("timeout", DEFAULT_TIMEOUT)), bool(raw.get("base", False)), tuple(raw.get("env", ())),
                float(notice), undo, dict(verify) if verify else None, float(settle), bool(raw.get("disruptive", False)))


def load_tools(path: str | Path) -> dict[str, Tool]:
    path = Path(path)
    with open(path, "rb") as f:
        data = tomllib.load(f)
    allowed = frozenset(data.get("allowed_programs", []))
    out: dict[str, Tool] = {}
    for raw in data.get("tool", []):
        t = parse_tool(raw, allowed, path.parent)
        if t.name in out:
            raise ConfigError(f"tools.toml: '{t.name}' is defined twice")
        out[t.name] = t
    problems = links(out)
    if problems:
        raise ConfigError("\n".join(problems))
    return out


def _required(tool: Tool) -> set[str]:
    return {a for a, spec in tool.args.items() if "default" not in spec}


def links(tools: dict[str, Tool]) -> list[str]:
    """undo and verify name other tools: each must exist and be able to take what it is given."""
    out = []
    for t in tools.values():
        where = f"tools.toml tool '{t.name}'"
        if t.undo:
            u = tools.get(t.undo)
            if u is None:
                out.append(f"{where}: undo '{t.undo}' is not a tool")
            elif u.risk == "read" or u.name == t.name:
                out.append(f"{where}: undo '{t.undo}' must be another change or probe tool")
            elif _required(u) - set(t.args):
                out.append(f"{where}: undo '{t.undo}' needs {sorted(_required(u) - set(t.args))}, which {t.name} "
                           "does not take")
        if t.verify:
            v = tools.get(t.verify["tool"])
            given = t.verify.get("args", {})
            used = {m for x in given.values() if isinstance(x, str) for m in PLACEHOLDER.findall(x)}
            if v is None:
                out.append(f"{where}: verify tool '{t.verify['tool']}' is not a tool")
            elif v.risk != "read":
                out.append(f"{where}: verify tool '{v.name}' must be read-only")
            elif set(given) - set(v.args) or _required(v) - set(given):
                out.append(f"{where}: verify arguments must match what '{v.name}' takes ({sorted(v.args)})")
            if used - set(t.args):
                out.append(f"{where}: verify uses {sorted(used - set(t.args))}, which {t.name} does not take")
    return out


def run_command(argv: list[str], *, cwd: Path, env: dict, timeout: float) -> tuple[str, bool]:
    """Returns (output, ok). The whole process group is stopped on timeout or oversize output."""
    try:
        proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, start_new_session=True)
    except OSError as exc:
        return f"could not start {argv[0]}: {exc.strerror}", False
    try:
        out, _ = proc.communicate(timeout=max(0.1, timeout))
    except subprocess.TimeoutExpired:
        _kill(proc)
        proc.communicate()  # collect what is left so the pipe closes
        return f"stopped after {timeout:.0f}s", False
    text = out[:MAX_OUTPUT].decode("utf-8", errors="replace")
    if len(out) > MAX_OUTPUT:
        text += "\n[output cut]"
    if argv[0] == "grep" and proc.returncode == 1:  # grep's "no match" is an answer, not a failure
        return text or "no matching lines", True
    return text, proc.returncode == 0


def redact(text: str, secrets: dict[str, str]) -> str:
    """A secret a tool echoes never reaches the model, the run record or the audit log: it becomes $SECRET_n."""
    for n, value in enumerate(sorted(secrets.values(), key=len, reverse=True), 1):
        if len(value) >= 4:
            text = text.replace(value, f"$SECRET_{n}")
    return text


def _kill(proc: subprocess.Popen) -> None:
    try:
        if hasattr(os, "killpg"):
            os.killpg(proc.pid, signal.SIGKILL)  # the tool and everything it started
        else:  # Windows: taskkill /T stops the tool's child processes too
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True, timeout=10)
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError, subprocess.SubprocessError):
        pass
    proc.wait()


@dataclass
class Registry:
    """The tools of one run: the temperament's view of the operator's tools."""
    tools: dict[str, Tool]
    root: Path
    temperament: Temperament
    approve: Approver = deny_all
    dry_run: bool = False  # change and probe calls are checked but not executed (improve, bench)
    until: float | None = None  # monotonic deadline; no tool runs past it
    on_call: Callable[[dict], None] = field(default=lambda rec: None)
    # Unattended runs: every change or probe the temperament allows goes to this, whatever the temperament's own
    # approval setting, so autonomy is granted by an unattended rule and nowhere else.
    decide: Decider | None = None

    scope: Scope | None = None  # None: every scope-checked argument is refused (fail-closed)

    def scoped(self) -> dict[str, list[str]]:
        """Tool name -> its scope-checked arguments."""
        return {n: [a for a, s in t.args.items() if s.get("scope")] for n, t in self.tools.items()
                if any(s.get("scope") for s in t.args.values())}

    def check_scope(self, tool: Tool, args: dict) -> None:
        for a, spec in tool.args.items():
            if not spec.get("scope"):
                continue
            value = args.get(a) if args.get(a) is not None else spec.get("default", "")
            if self.scope is None:
                raise ScopeViolation(f"{tool.name}: {a}={value!r} refused: there is no scope.toml, so no asset is in scope")
            if not self.scope.allows(str(value)):
                raise ScopeViolation(f"{tool.name}: {a}={value!r} is outside the engagement scope")

    def base(self) -> set[str]:
        return {n for n, t in self.tools.items() if t.base}

    def risks(self) -> dict[str, str]:
        return {n: t.risk for n, t in self.tools.items()}

    def schemas(self, names) -> list[dict]:
        return [self.tools[n].schema() for n in sorted(names) if n in self.tools]

    def call(self, name: str, args: dict, visible: frozenset[str]) -> tuple[str, str, list[str]]:
        """Returns (status, text, argv). status: ok | failed | denied | dry_run | queued.
        Raises ToolError for a bad call and ScopeViolation for an asset outside the scope, before anything runs."""
        if name not in visible or name not in self.tools:
            raise ToolError(f"no tool named '{name}' in this stage. Available: {', '.join(sorted(visible))}")
        tool = self.tools[name]
        argv = tool.argv(args)
        try:
            self.check_scope(tool, args)  # synchronous, before approval and execution, every risk class
        except ScopeViolation as exc:
            self.on_call({"tool": name, "args": args, "risk": tool.risk, "status": "scope_violation", "why": str(exc)})
            raise
        how = self.temperament.approval_for(tool.risk)
        if how != "deny" and tool.risk != "read" and self.decide is not None and not self.dry_run:
            decision = self.decide(tool, args)
            if decision is not True:  # queued for a person: the model must not take it as done
                self.on_call({"tool": name, "args": args, "risk": tool.risk, "approval": "queued", "dry_run": False,
                              "status": "queued", "why": str(decision)})
                return "queued", str(decision), argv
            how = "rule"  # an unattended rule allowed it: no person said yes
        elif how == "ask" and not self.dry_run:
            how = "auto" if self.approve(tool, args) else "deny"
        record = {"tool": name, "args": args, "risk": tool.risk, "approval": how, "dry_run": self.dry_run}
        if how == "deny":
            self.on_call({**record, "status": "denied"})
            return "denied", f"{name} was not approved. Recommend it under Next steps instead.", argv
        if self.dry_run and tool.risk != "read":
            self.on_call({**record, "status": "dry_run"})
            return "dry_run", f"[dry run] {name} passed every check and would have run: {' '.join(argv)}", argv
        left = tool.timeout if self.until is None else min(tool.timeout, self.until - time.monotonic())
        if left <= 0:
            self.on_call({**record, "status": "failed"})
            return "failed", "no time left in this run to start a tool", argv
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
               "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
        if os.name == "nt":  # Windows programs, Python included, fail to start without these
            env.update({k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "COMSPEC", "PATHEXT")
                        if k in os.environ})
        if argv[0] in PYTHON:  # the interpreter and the fletch package running now (scripts may import fletch)
            argv = [sys.executable, *argv[1:]]
            env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent)
        secrets = {k: os.environ[k] for k in tool.env if k in os.environ}
        env.update(secrets)
        text, ok = run_command(argv, cwd=self.root, env=env, timeout=left)
        text = redact(text, secrets)
        self.on_call({**record, "status": "ok" if ok else "failed"})
        return ("ok" if ok else "failed"), text, argv
