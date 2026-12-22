"""Skills: one folder, one procedure. Parsing is strict on purpose: anything outside the small frontmatter subset is
refused, never interpreted, so no YAML parser is needed and none can be tricked."""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass
from pathlib import Path

from .tree import Tree, respond_problems
from .tree import parse as parse_tree

KINDS = ("procedure", "router")
LISTS = ("triggers", "tools", "report_sections", "attack")
SCALARS = ("name", "description", "kind", "min_temperament", "version", "min_evidence")
REMOVED = {"fallback": "delete the line: a stage that stalls writes its report",
           "uses": "delete the line: what every skill needs is in core.md"}  # keys up to 0.14, for a clear message
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,47}")
LINE = re.compile(r"([a-z_]+):(?:[ \t]+(.*))?")
ITEM = re.compile(r'[ \t]*(?:"([^"\n]*)"|([^,"\[\]{}\n]*[^,"\[\]{}\s][ \t]*))[ \t]*,')  # one list item and its comma
MAX_DESCRIPTION = 200
MAX_BODY = 6000  # characters: a stage carries one skill, and quantized models lose accuracy on long prompts
MAX_NOTES = 2500  # characters of notes.md, ids and counters included (about 1,500 of advice)
MIN_TRIGGER = 4  # a shorter one ("ps", "ip") is in nearly every line, which would make the citation check empty
ATTACK_ID = re.compile(r"T\d{4}(?:\.\d{3})?")
VERSION = re.compile(r"\d+(?:\.\d+){0,2}")

class SkillError(ValueError):
    pass


@dataclass(frozen=True)
class Skill:
    name: str
    description: str
    body: str
    path: Path
    kind: str = "procedure"
    triggers: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()
    min_temperament: str = ""
    report_sections: tuple[str, ...] = ()
    notes: str = ""
    version: str = ""
    min_evidence: int = 2  # independent evidence lines a malicious verdict needs
    attack: tuple[str, ...] = ()  # ATT&CK technique ids, copied into findings as declared, never inferred

    @functools.cached_property
    def tree(self) -> Tree:
        """The decision tree in the body; false when it has none."""
        return parse_tree(self.body)

    def matches(self, line: str) -> str:
        """The first trigger the line contains (case-insensitive), or ''."""
        low = line.lower()
        return next((t for t in self.triggers if t.lower() in low), "")


def _value(where: str, raw: str) -> str | list[str]:
    raw = raw.strip()
    if raw.startswith("["):
        if not raw.endswith("]"):
            raise SkillError(f"{where}: a list must close on the same line")
        inner = raw[1:-1].strip()
        if not inner:
            return []
        items = []
        for part in ITEM.finditer(inner + ","):
            if part.start() != sum(len(p.group(0)) for p in items):
                break
            items.append(part)
        if sum(len(p.group(0)) for p in items) != len(inner) + 1:
            raise SkillError(f"{where}: list items must be plain words or \"quoted strings\", separated by commas")
        return [(p.group(1) if p.group(1) is not None else p.group(2)).strip() for p in items]
    if raw.startswith('"'):
        if len(raw) < 2 or not raw.endswith('"') or '"' in raw[1:-1]:
            raise SkillError(f"{where}: a quoted value must be one \"string\"")
        return raw[1:-1]
    if any(c in raw for c in "{}[]&*!|>%@`"):
        raise SkillError(f"{where}: quote values that contain YAML punctuation")
    return raw


def parse(text: str, path: Path) -> Skill:
    where = str(path)
    lines = text.replace("\r\n", "\n").split("\n")
    if not lines or lines[0].strip() != "---":
        raise SkillError(f"{where}: must start with a '---' frontmatter line")
    try:
        end = next(i for i in range(1, len(lines)) if lines[i].strip() == "---")
    except StopIteration:
        raise SkillError(f"{where}: frontmatter is not closed with '---'") from None
    meta: dict = {}
    removed: list[str] = []
    for n, line in enumerate(lines[1:end], 2):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = LINE.fullmatch(line.rstrip())
        if not m or line[0].isspace():
            raise SkillError(f"{where}:{n}: expected 'key: value' with no indentation")
        key, raw = m.group(1), m.group(2) or ""
        if key in REMOVED:
            removed.append(f"{where}:{n}: '{key}' was removed in 0.15; {REMOVED[key]}")
            continue
        if key not in SCALARS + LISTS:
            raise SkillError(f"{where}:{n}: unknown key '{key}'")
        if key in meta:
            raise SkillError(f"{where}:{n}: '{key}' appears twice")
        value = _value(f"{where}:{n}", raw)
        if key in LISTS and not isinstance(value, list):
            raise SkillError(f"{where}:{n}: '{key}' must be a [list]")
        if key in SCALARS and isinstance(value, list):
            raise SkillError(f"{where}:{n}: '{key}' must be a single value")
        meta[key] = value
    if meta.get("kind") == "method":
        removed.append(f"{where}: kind = method was removed in 0.15; put what every skill needs in core.md and delete "
                       "this skill")
    if removed:
        raise SkillError("\n".join(removed))
    body = "\n".join(lines[end + 1:]).strip()
    for key in ("name", "description"):
        if not meta.get(key):
            raise SkillError(f"{where}: '{key}' is required")
    if not NAME.fullmatch(meta["name"]):
        raise SkillError(f"{where}: name must be lowercase letters, digits and '-', at most 48 characters")
    if len(meta["description"]) > MAX_DESCRIPTION:
        raise SkillError(f"{where}: description over {MAX_DESCRIPTION} characters")
    kind = meta.get("kind", "procedure")
    if kind not in KINDS:
        raise SkillError(f"{where}: kind must be one of {', '.join(KINDS)}")
    if not body:
        raise SkillError(f"{where}: the skill has no body")
    if len(body) > MAX_BODY:
        raise SkillError(f"{where}: body is {len(body)} characters; the limit is {MAX_BODY}")
    version = meta.get("version", "")
    if version and not VERSION.fullmatch(version):
        raise SkillError(f"{where}: version must look like 1, 1.2 or 1.2.3")
    min_evidence = meta.get("min_evidence", "2")
    if not str(min_evidence).isdigit() or not 1 <= int(min_evidence) <= 5:
        raise SkillError(f"{where}: min_evidence must be a whole number from 1 to 5")
    bad = [a for a in meta.get("attack", []) if not ATTACK_ID.fullmatch(a)]
    if bad:
        raise SkillError(f"{where}: not ATT&CK technique ids: {', '.join(bad)} (expected T1059 or T1059.001)")
    notes_path = path.parent / "notes.md"
    notes = notes_path.read_text(encoding="utf-8").strip() if notes_path.is_file() else ""
    if len(notes) > MAX_NOTES:
        raise SkillError(f"{notes_path}: {len(notes)} characters; the limit is {MAX_NOTES}")
    return Skill(name=meta["name"], description=meta["description"], body=body, path=path, kind=kind,
                 triggers=tuple(meta.get("triggers", ())), tools=tuple(meta.get("tools", ())),
                 min_temperament=meta.get("min_temperament", ""), report_sections=tuple(meta.get("report_sections", ())),
                 notes=notes, version=version, min_evidence=int(min_evidence), attack=tuple(meta.get("attack", ())))


def load(directory: str | Path) -> dict[str, Skill]:
    """Every skills/<name>/SKILL.md. A broken skill stops the load, with every broken one named: a run must not start
    with a silently missing one."""
    out: dict[str, Skill] = {}
    broken: list[str] = []
    d = Path(directory)
    if not d.is_dir():
        return out
    for sub in sorted(p for p in d.iterdir() if p.is_dir() and not p.is_symlink()):
        f = sub / "SKILL.md"
        if not f.is_file() or f.is_symlink():
            broken.append(f"{sub}: no SKILL.md")
            continue
        try:
            skill = parse(f.read_text(encoding="utf-8"), f)
        except SkillError as exc:
            broken.append(str(exc))
            continue
        if skill.name != sub.name:
            broken.append(f"{f}: name '{skill.name}' does not match its folder '{sub.name}'")
        out[skill.name] = skill
    if broken:
        raise SkillError("\n".join(broken))
    return out


def render(skill: Skill) -> str:
    """The text a stage carries: the skill, then its notes."""
    parts = [f"# Active skill: {skill.name}\n{skill.body}"]
    if skill.notes:
        from .notes import for_prompt  # ids and counters are bookkeeping; the model sees only the advice
        parts.append(f"# Notes for {skill.name}\n{for_prompt(skill.notes)}")
    if skill.report_sections:
        parts.append("Your final report must have these sections: " + ", ".join(skill.report_sections) + ".")
    if skill.tree:
        parts.append(PATH_NOTE)
    return "\n\n".join(parts)


PATH_NOTE = ("End your report with one Path line naming every node you passed and the answer at each question, then "
             "the end node, e.g. `Path: Q1 yes [E2] -> Q2 no -> S1`. After each yes, name the record that shows it; "
             "your Evidence must cite a line of that record. Your Verdict must be the end node's verdict.")


def lint(skills: dict[str, Skill], tools: dict, levels: list[str]) -> list[str]:
    """tools: tools.toml's, by name."""
    out = []
    for s in skills.values():
        at = f"skills/{s.name}"
        out += [f"{at}: unknown tool '{t}'" for t in s.tools if t not in tools]
        if s.min_temperament and s.min_temperament not in levels:
            out.append(f"{at}: unknown min_temperament '{s.min_temperament}'")
        if s.kind == "procedure" and not s.triggers:
            out.append(f"{at}: a procedure needs triggers, or no checkpoint can ever draw it")
        out += [f"{at}: trigger '{t}' is shorter than {MIN_TRIGGER} characters" for t in s.triggers
                if len(t.strip()) < MIN_TRIGGER]
        out += [f"{at}: {p}" for p in s.tree.lint() + respond_problems(s.tree, s.tools, tools)]
    if sum(s.kind == "router" for s in skills.values()) > 1:
        out.append("more than one router skill: the first stage would be ambiguous")
    return out
