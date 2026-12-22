"""Loading an operator folder into what a run needs, with every mistake reported before a run starts."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from . import skills as sk
from .policy import Temperament, load_temperaments
from .rules import config_problems
from .scope import Scope, load_scope
from .tools import Tool, load_tools


@dataclass
class Operator:
    root: Path
    core: str
    tools: dict[str, Tool]
    levels: dict[str, Temperament]  # includes "" for the default level
    skills: dict[str, sk.Skill]
    scope: Scope | None = None  # None: no scope.toml, so every scope-checked argument is refused

    def level_names(self) -> list[str]:
        return [n for n in self.levels if n]

    def problems(self) -> list[str]:
        out = sk.lint(self.skills, self.tools, self.level_names())
        out += config_problems(self)
        if not self.core.strip():
            out.append("core.md is missing or empty")
        if "record_evidence" in self.core:
            out.append("core.md: record_evidence was removed in 0.15; take the Evidence and Final report sections from "
                       "the starter core.md")
        if not any(t.base for t in self.tools.values()):
            out.append("tools.toml: no tool has base = true, so a first stage cannot read any evidence")
        scoped = sorted(n for n, t in self.tools.items() if any(a.get("scope") for a in t.args.values()))
        if scoped and self.scope is None:
            out.append(f"no scope.toml: {', '.join(scoped)} name assets and would always be refused")
        from .bench import load_scenarios  # here, not at the top: bench imports this module
        try:
            load_scenarios(self.root / "benchmarks", self.skills)
        except ValueError as exc:
            out.append(str(exc))
        return out


class MissingOperator(ValueError):
    """No operator folder where one was expected; the message says what to do."""


def is_operator(path: Path) -> bool:
    return (path / "tools.toml").is_file()


def find_operator(start: Path | None = None, levels: int = 4) -> Path | None:
    """An operator/ folder here or in a parent (as git finds .git), for running from a subfolder."""
    here = (start or Path.cwd()).resolve()
    for d in [here, *here.parents][: levels + 1]:
        if is_operator(d / "operator"):
            return d / "operator"
    return None


def nearby(start: Path | None = None) -> list[Path]:
    """operator/ folders one level down: the usual result of unpacking a download into its own folder."""
    here = start or Path.cwd()
    try:
        return sorted(d / "operator" for d in here.iterdir() if d.is_dir() and is_operator(d / "operator"))[:3]
    except OSError:
        return []


def load(root: str | Path) -> Operator:
    root = Path(root)
    if not is_operator(root):
        where = "nothing there" if not root.exists() else "it has no tools.toml"
        hint = ""
        found = nearby()
        if found:
            hint = " Found one at " + ", ".join(str(f) for f in found) + ": pass --operator PATH or cd into its folder."
        raise MissingOperator(f"no operator folder at {root} ({where}). Run `fletch init` to create one here, or "
                              f"pass --operator PATH.{hint}")
    core = root / "core.md"
    return Operator(root=root, core=core.read_text(encoding="utf-8") if core.is_file() else "",
                    tools=load_tools(root / "tools.toml"), levels=load_temperaments(root / "temperament.toml"),
                    skills=sk.load(root / "skills"), scope=load_scope(root / "scope.toml"))
