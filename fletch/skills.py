"""Skills: one folder, one procedure. Parsing is strict on purpose: anything outside the small frontmatter subset is
refused, never interpreted, so no YAML parser is needed and none can be tricked."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

KINDS = ("procedure", "router", "method")
LISTS = ("triggers", "tools", "uses", "report_sections", "attack")
SCALARS = ("name", "description", "kind", "min_temperament", "fallback", "version", "min_evidence")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,47}")
LINE = re.compile(r"([a-z_]+):(?:[ \t]+(.*))?")
ITEM = re.compile(r'[ \t]*(?:"([^"\n]*)"|([^,"\[\]{}\n]*[^,"\[\]{}\s][ \t]*))[ \t]*,')  # one list item and its comma
MAX_DESCRIPTION = 200
MAX_BODY = 6000  # characters: a stage carries one skill, and quantized models lose accuracy on long prompts
MAX_NOTES = 2500  # characters of notes.md, ids and counters included (about 1,500 of advice)
MIN_TRIGGER = 4
ATTACK_ID = re.compile(r"T\d{4}(?:\.\d{3})?")
VERSION = re.compile(r"\d+(?:\.\d+){0,2}")  # a shorter trigger ("ps", "ip") matches nearly any line and would make the citation check empty

# Decision-flow nodes: "Q1  question ..." and end nodes "M1  malicious: ...", branches "yes -> Q2".
NODE = re.compile(r"^([QMSBU]\d+)\s", re.M)
BRANCH = re.compile(r"->\s*([QMSBU]\d+)\b")
# The checked walk: any "<letter><digits>" node at a line start (Q questions, D/W steps), end nodes M/S/B/U, and
# edges "<answer> -> <node>" where the answer is yes, no, missing or a few words ("canary seen -> M1").
FLOW_NODE = re.compile(r"^([A-Z]\d+)\s")
EDGE = re.compile(r"([a-z][a-z' ]{0,30}?)\s*->\s*([A-Z]\d+)\b", re.I)
END_VERDICT = {"M": "malicious", "S": "suspicious", "B": "benign", "U": "unknown"}  # an end node's letter is its verdict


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
    fallback: str = ""
    uses: tuple[str, ...] = ()
    report_sections: tuple[str, ...] = ()
    notes: str = ""
    version: str = ""
    min_evidence: int = 2  # independent evidence lines a malicious verdict needs
    attack: tuple[str, ...] = ()  # ATT&CK technique ids, copied into findings as declared, never inferred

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
    for n, line in enumerate(lines[1:end], 2):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = LINE.fullmatch(line.rstrip())
        if not m or line[0].isspace():
            raise SkillError(f"{where}:{n}: expected 'key: value' with no indentation")
        key, raw = m.group(1), m.group(2) or ""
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
                 min_temperament=meta.get("min_temperament", ""), fallback=meta.get("fallback", ""),
                 uses=tuple(meta.get("uses", ())), report_sections=tuple(meta.get("report_sections", ())),
                 notes=notes, version=version, min_evidence=int(min_evidence), attack=tuple(meta.get("attack", ())))


def load(directory: str | Path) -> dict[str, Skill]:
    """Every skills/<name>/SKILL.md. A broken skill stops the load: a run must not start with a silently missing one."""
    out: dict[str, Skill] = {}
    d = Path(directory)
    if not d.is_dir():
        return out
    for sub in sorted(p for p in d.iterdir() if p.is_dir() and not p.is_symlink()):
        f = sub / "SKILL.md"
        if not f.is_file() or f.is_symlink():
            raise SkillError(f"{sub}: no SKILL.md")
        skill = parse(f.read_text(encoding="utf-8"), f)
        if skill.name != sub.name:
            raise SkillError(f"{f}: name '{skill.name}' does not match its folder '{sub.name}'")
        out[skill.name] = skill
    return out


def render(skill: Skill, skills: dict[str, Skill]) -> str:
    """The text a stage carries: the skill, the methods it uses, then its notes."""
    parts = [f"# Active skill: {skill.name}\n{skill.body}"]
    parts += [f"# Method: {skills[u].name}\n{skills[u].body}" for u in skill.uses if u in skills]
    if skill.notes:
        from .notes import for_prompt  # ids and counters are bookkeeping; the model sees only the advice
        parts.append(f"# Notes for {skill.name}\n{for_prompt(skill.notes)}")
    if skill.report_sections:
        parts.append("Your final report must have these sections: " + ", ".join(skill.report_sections) + ".")
    if flow(skill.body):
        parts.append(PATH_NOTE)
    return "\n\n".join(parts)


PATH_NOTE = ("End your report with one Path line naming every node you passed and the answer at each question, then "
             "the end node, e.g. `Path: Q1 yes [E2] -> Q2 no -> S1`. After each yes, name the record that shows it; "
             "that record must be quoted in your Evidence. Your Verdict must be the end node's verdict.")


def flow(body: str) -> dict[str, dict[str, str]]:
    """The decision tree in a skill body: node -> {answer: next node}; an end node (M, S, B, U) -> {}. Empty when the
    skill has no tree. A node's branches are on its own line and the indented lines under it."""
    tree: dict[str, dict[str, str]] = {}
    node = ""
    for line in body.splitlines():
        m = FLOW_NODE.match(line)
        if m:
            node = m.group(1)
            tree.setdefault(node, {})
        elif line.strip() and not line[:1].isspace():
            node = ""  # unindented prose ends the node
        if node and node[0] not in END_VERDICT:
            for answer, target in EDGE.findall(line):
                tree[node].setdefault(" ".join(answer.lower().split()), target)
    return tree if any(n[0] == "Q" for n in tree) else {}


CHECK = re.compile(r"^\s+Check:\s*(.*?)\s*$")


def checks(body: str) -> tuple[dict[str, re.Pattern], list[str]]:
    """({question node: pattern}, problems). `Check: <regex>` under a question says what an evidence line looks like
    when the answer is yes. Code reads every line the tools returned: a yes with no such line, or a no with one, is a
    path problem, so two models agreeing on a wrong reading is caught by something that is not a model."""
    out, problems, node = {}, [], ""
    for line in body.splitlines():
        m = NODE.match(line)
        if m:
            node = m.group(1)
            continue
        if line.strip() and not line[:1].isspace():
            node = ""
        c = CHECK.match(line)
        if not c:
            continue
        if not node or node[0] != "Q":
            problems.append(f"a Check line belongs under a question node (Q), not {node or 'prose'}")
        elif node in out:
            problems.append(f"{node} has two Check lines")
        else:
            try:
                out[node] = re.compile(c.group(1), re.I)
            except re.error as exc:
                problems.append(f"{node} Check is not a valid pattern: {exc}")
    return out, problems


def tree_text(body: str) -> str:
    """The decision tree's own lines (nodes and the lines under them), without Respond or Check: what a second model
    needs to judge by the same standard."""
    out, inside = [], False
    for line in body.splitlines():
        if NODE.match(line):
            inside = True
        elif line.strip() and not line[:1].isspace():
            inside = False
        if inside and not RESPOND.match(line) and not CHECK.match(line) and line.strip():
            out.append(line.rstrip())
    return "\n".join(out)


def flow_start(tree: dict[str, dict[str, str]]) -> str:
    """The first question node in the order written, where every walk starts."""
    return next((n for n in tree if n[0] == "Q"), "")


def flow_problems(body: str) -> list[str]:
    """Branches to missing nodes strand a model mid-flow; a question without both a yes and a no branch, a step with
    no branch at all, or a node nothing leads to, cannot be walked or checked."""
    tree = flow(body)
    if not tree:
        return checks(body)[1]
    out = checks(body)[1] + [f"branch to missing node {t}" for t in sorted({t for e in tree.values() for t in e.values()} - set(tree))]
    for n, edges in tree.items():
        if n[0] == "Q" and not {"yes", "no"} <= set(edges):
            out.append(f"question {n} needs both a yes and a no branch")
        elif n[0] not in END_VERDICT and n[0] != "Q" and not edges:
            out.append(f"step {n} has no branch to follow")
    reached = {t for edges in tree.values() for t in edges.values()} | {flow_start(tree)}
    out += [f"node {n} is never reached from any question" for n in tree if n not in reached]
    return out


# What a malicious end node prescribes, for code to plan from: `Respond: block_destination(host=target,
# address=destination), isolate_host(host=target)`. Each name on the right is a role the model fills from evidence,
# and the role decides which kinds of value it may take.
RESPOND = re.compile(r"^\s+Respond:\s*(.*?)\s*$")
RESPOND_CALL = re.compile(r"([a-z][a-z0-9_]*)\s*\(([^()]*)\)")
ROLES = {"target": ("host",), "source": ("ip", "cidr", "domain", "host"),
         "destination": ("ip", "cidr", "domain", "host"), "account": ("account",), "hash": ("hash",)}


def responses(body: str) -> tuple[dict[str, list[tuple[str, dict[str, str]]]], list[str]]:
    """({end node: [(tool, {argument: role})]}, problems) from the Respond lines under end nodes."""
    out: dict[str, list[tuple[str, dict[str, str]]]] = {}
    problems, node = [], ""
    for line in body.splitlines():
        if (m := FLOW_NODE.match(line)):
            node = m.group(1)
            continue
        if not (r := RESPOND.match(line)):
            if line.strip() and not line[:1].isspace():
                node = ""
            continue
        if not node:
            problems.append("a Respond line must sit under an end node")
            continue
        text = r.group(1)
        calls = list(RESPOND_CALL.finditer(text))
        if not calls or RESPOND_CALL.sub("", text).strip(" ,"):
            problems.append(f"{node}: Respond must be tool(argument=role, ...), separated by commas: '{text[:80]}'")
            continue
        for c in calls:
            mapping = {}
            for pair in (x.strip() for x in c.group(2).split(",") if x.strip()):
                arg, _, role = (s.strip() for s in pair.partition("="))
                if not arg or not role:
                    problems.append(f"{node}: '{pair}' in {c.group(1)}(...) must be argument=role")
                    continue
                mapping[arg] = role
            out.setdefault(node, []).append((c.group(1), mapping))
    return out, problems


def respond_problems(skills: dict[str, Skill], tools: dict) -> list[str]:
    """A Respond line is a plan code will carry out on its own: every name in it must resolve, every argument must
    be typed so provenance can check it, and every tool must be undoable and checkable."""
    out = []
    for s in skills.values():
        at = f"skills/{s.name}"
        plan, problems = responses(s.body)
        out += [f"{at}: {p}" for p in problems]
        tree = flow(s.body)
        for node, calls in plan.items():
            if node not in tree or tree[node] or node[0] != "M":
                out.append(f"{at}: Respond under {node}: only malicious end nodes (M) prescribe a response")
                continue
            seen = set()
            for name, mapping in calls:
                where = f"{at}: {node} Respond {name}"
                if name in seen:
                    out.append(f"{where}: listed twice")
                seen.add(name)
                tool = tools.get(name)
                if name not in s.tools:
                    out.append(f"{where}: not in this skill's tools")
                if tool is None:
                    out.append(f"{where}: no such tool in tools.toml")
                    continue
                if tool.risk == "read":
                    out.append(f"{where}: a read tool changes nothing; Respond lists changes and probes")
                if not tool.undo or not tool.verify:
                    out.append(f"{where}: needs undo and verify in tools.toml, so it can be checked and released")
                kinds = tool.kinds()
                for arg, role in mapping.items():
                    if arg not in tool.args:
                        out.append(f"{where}: {name} has no argument '{arg}'")
                    elif role not in ROLES:
                        out.append(f"{where}: '{role}' is not a role (roles: {', '.join(ROLES)})")
                    elif arg not in kinds:
                        out.append(f"{where}: argument '{arg}' needs a kind in tools.toml, so its value can be traced")
                    elif kinds[arg] not in ROLES[role]:
                        out.append(f"{where}: {arg} is a {kinds[arg]}, which a {role} cannot be "
                                   f"(a {role} is {' or '.join(ROLES[role])})")
                missing = sorted(a for a, spec in tool.args.items() if "default" not in spec and a not in mapping)
                if missing:
                    out.append(f"{where}: every required argument needs a role; missing {missing}")
    return out


def lint(skills: dict[str, Skill], tool_names: set[str], levels: list[str]) -> list[str]:
    out = []
    for s in skills.values():
        at = f"skills/{s.name}"
        out += [f"{at}: unknown tool '{t}'" for t in s.tools if t not in tool_names]
        if s.min_temperament and s.min_temperament not in levels:
            out.append(f"{at}: unknown min_temperament '{s.min_temperament}'")
        if s.fallback:
            fb = skills.get(s.fallback)
            if fb is None:
                out.append(f"{at}: fallback '{s.fallback}' does not exist")
            elif fb.kind == "method" or fb.name == s.name:
                out.append(f"{at}: fallback '{s.fallback}' must be another procedure")
        for u in s.uses:
            if u not in skills:
                out.append(f"{at}: uses '{u}', which does not exist")
            elif skills[u].kind != "method":
                out.append(f"{at}: uses '{u}', which is not a method")
        if s.kind == "method" and (s.triggers or s.tools or s.fallback or s.uses):
            out.append(f"{at}: a method has only a body; no triggers, tools, fallback or uses")
        if s.kind == "procedure" and not s.triggers:
            out.append(f"{at}: a procedure needs triggers, or no checkpoint can ever draw it")
        out += [f"{at}: trigger '{t}' is shorter than {MIN_TRIGGER} characters" for t in s.triggers
                if len(t.strip()) < MIN_TRIGGER]
        out += [f"{at}: {p}" for p in flow_problems(s.body)]
    if sum(s.kind == "router" for s in skills.values()) > 1:
        out.append("more than one router skill: the first stage would be ambiguous")
    return out
