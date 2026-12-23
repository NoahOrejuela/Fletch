"""The decision tree in a skill's body, read once. Everything that needs it uses the same reading: the path check, the
second opinion, the response a pursuit carries out, and lint.

    Q1  Did powershell hold a long-lived outbound connection?   source: ...
        yes -> Q2    no -> Q3    missing -> U1
        Check: Sysmon EventID=3 .*powershell          an evidence line that shows a yes (a regular expression)
    M1  malicious: interactive reverse shell.
        Respond: block_destination(host=target, address=destination), isolate_host(host=target)

A node is a capital letter and digits at the start of a line; the indented lines under it are its own, and unindented
prose ends it. Q nodes are questions, M/S/B/U nodes end the walk with the verdict of their letter, any other letter is a
step. Each name on the right of a Respond argument is a role: the model fills it in from the evidence, and the role
decides which kinds of value it may take."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

NODE = re.compile(r"^([A-Z]\d+)\s")
EDGE = re.compile(r"([a-z][a-z' ]{0,30}?)\s*->\s*([A-Z]\d+)\b", re.I)
KEYED = re.compile(r"^\s+(Check|Respond):\s*(.*?)\s*$")
CALL = re.compile(r"([a-z][a-z0-9_]*)\s*\(([^()]*)\)")
END_VERDICT = {"M": "malicious", "S": "suspicious", "B": "benign", "U": "unknown"}
ROLES = {"target": ("host",), "source": ("ip", "cidr", "domain", "host"),
         "destination": ("ip", "cidr", "domain", "host"), "account": ("account",), "hash": ("hash",)}


@dataclass
class Node:
    name: str
    lines: list[str] = field(default_factory=list)  # its own words, without Check and Respond
    edges: dict[str, str] = field(default_factory=dict)  # answer -> next node
    check: re.Pattern | None = None
    respond: list[tuple[str, dict[str, str]]] = field(default_factory=list)  # (tool, {argument: role})

    @property
    def verdict(self) -> str:
        return END_VERDICT.get(self.name[0], "")

    @property
    def text(self) -> str:
        return " ".join(ln.strip() for ln in self.lines)


@dataclass
class Tree:
    nodes: dict[str, Node] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)  # lines that could not be read

    def __bool__(self) -> bool:
        return bool(self.start)

    @property
    def start(self) -> str:
        """The first question in the order written, where every walk begins; '' when there is no tree."""
        return next((n for n in self.nodes if n[0] == "Q"), "")

    @property
    def text(self) -> str:
        """The tree in its author's words, for a second model that must judge by the same standard."""
        return "\n".join(ln for n in self.nodes.values() for ln in n.lines) if self else ""

    def lint(self) -> list[str]:
        """What cannot be walked or checked: a branch to a missing node strands a model mid-flow; so does a question
        without both a yes and a no, a step with no branch, or a node nothing leads to."""
        out = list(self.problems)
        if not self:
            return out
        targets = {t for n in self.nodes.values() for t in n.edges.values()}
        out += [f"branch to missing node {t}" for t in sorted(targets - set(self.nodes))]
        for n in self.nodes.values():
            if n.name[0] == "Q" and not {"yes", "no"} <= set(n.edges):
                out.append(f"question {n.name} needs both a yes and a no branch")
            elif n.verdict and not n.text[len(n.name):].strip().lower().startswith(n.verdict):
                # "B1  no sign of this family" cleared a real attack: a skill that rules itself out has cleared nothing
                out.append(f"end node {n.name} must begin with its verdict, '{n.verdict}:'" + (
                    ", and say what explains the activity; 'not this family' is unknown (U)" if n.name[0] == "B" else ""))
            elif not n.verdict and n.name[0] != "Q" and not n.edges:
                out.append(f"step {n.name} has no branch to follow")
        return out + [f"node {n} is never reached from any question" for n in self.nodes
                      if n not in targets | {self.start}]


def parse(body: str) -> Tree:
    tree, node = Tree(), None
    for line in body.splitlines():
        keyed = KEYED.match(line)
        if (m := NODE.match(line)):
            node = tree.nodes.setdefault(m.group(1), Node(m.group(1)))
        elif line.strip() and not line[:1].isspace():
            node = None
        if keyed:
            key, text = keyed.groups()
            problem = _check(node, text) if key == "Check" else _respond(node, text)
            tree.problems += problem
        elif node is not None and line.strip():
            node.lines.append(line.rstrip())
            if not node.verdict:
                for answer, target in EDGE.findall(line):
                    node.edges.setdefault(" ".join(answer.lower().split()), target)
    return tree


def _check(node: Node | None, text: str) -> list[str]:
    if node is None or node.name[0] != "Q":
        return [f"a Check line belongs under a question node (Q), not {node.name if node else 'prose'}"]
    if node.check is not None:
        return [f"{node.name} has two Check lines"]
    try:
        node.check = re.compile(text, re.I)
    except re.error as exc:
        return [f"{node.name} Check is not a valid pattern: {exc}"]
    return []


def _respond(node: Node | None, text: str) -> list[str]:
    if node is None:
        return ["a Respond line must sit under an end node"]
    calls = CALL.findall(text)
    if not calls or CALL.sub("", text).strip(" ,"):
        return [f"{node.name}: Respond must be tool(argument=role, ...), separated by commas: '{text[:80]}'"]
    problems = []
    for tool, given in calls:
        roles = {}
        for pair in (p.strip() for p in given.split(",") if p.strip()):
            arg, _, role = (s.strip() for s in pair.partition("="))
            if arg and role:
                roles[arg] = role
            else:
                problems.append(f"{node.name}: '{pair}' in {tool}(...) must be argument=role")
        node.respond.append((tool, roles))
    return problems


def respond_problems(tree: Tree, skill_tools: tuple[str, ...], tools: dict) -> list[str]:
    """A Respond line is a plan code will carry out on its own: every name in it must resolve, every argument must
    be typed so provenance can check it, and every tool must be undoable and checkable."""
    out = []
    for node in tree.nodes.values():
        if node.respond and node.verdict != "malicious":
            out.append(f"Respond under {node.name}: only malicious end nodes (M) prescribe a response")
            continue
        names = [name for name, _ in node.respond]
        out += [f"{node.name} Respond {name}: listed twice" for name in sorted(set(names)) if names.count(name) > 1]
        for name, roles in node.respond:
            where, tool = f"{node.name} Respond {name}", tools.get(name)
            if name not in skill_tools:
                out.append(f"{where}: not in this skill's tools")
            if tool is None:
                out.append(f"{where}: no such tool in tools.toml")
                continue
            if tool.risk == "read":
                out.append(f"{where}: a read tool changes nothing; Respond lists changes and probes")
            if not tool.undo or not tool.verify:
                out.append(f"{where}: needs undo and verify in tools.toml, so it can be checked and released")
            kinds = tool.kinds()
            for arg, role in roles.items():
                if arg not in tool.args:
                    out.append(f"{where}: {name} has no argument '{arg}'")
                elif role not in ROLES:
                    out.append(f"{where}: '{role}' is not a role (roles: {', '.join(ROLES)})")
                elif arg not in kinds:
                    out.append(f"{where}: argument '{arg}' needs a kind in tools.toml, so its value can be traced")
                elif kinds[arg] not in ROLES[role]:
                    out.append(f"{where}: {arg} is a {kinds[arg]}, which a {role} cannot be "
                               f"(a {role} is {' or '.join(ROLES[role])})")
            missing = sorted(a for a, spec in tool.args.items() if "default" not in spec and a not in roles)
            if missing:
                out.append(f"{where}: every required argument needs a role; missing {missing}")
    return out
