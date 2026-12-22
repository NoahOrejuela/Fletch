"""What a run may do, fixed before it starts: the temperament (how aggressive) and the quiver (which skills, and so
which tools). Nothing the model says during a run changes either."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

from .skills import Skill

RISKS = ("read", "change", "probe")
CONFIDENCE = ("low", "medium", "high")
APPROVALS = ("auto", "ask", "deny")


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Temperament:
    name: str
    rank: int
    allow: frozenset[str]
    approval: dict
    max_steps: int
    max_seconds: float
    max_stages: int
    stance: str
    requires_reason: bool
    review_below: str = "medium"  # findings with lower confidence are flagged for human review

    def approval_for(self, risk: str) -> str:
        if risk not in self.allow:
            return "deny"
        return "auto" if risk == "read" else self.approval.get(risk, "ask")


def load_temperaments(path: str | Path) -> dict[str, Temperament]:
    """Sections in file order are levels, lowest first. `default` names the level used when none is given."""
    with open(path, "rb") as f:
        data = tomllib.load(f)
    out: dict[str, Temperament] = {}
    for rank, (name, t) in enumerate((k, v) for k, v in data.items() if isinstance(v, dict)):
        where = f"{path} [{name}]"
        allow = t.get("allow", ["read"])
        if not set(allow) <= set(RISKS):
            raise PolicyError(f"{where}: allow must be a subset of {list(RISKS)}")
        approval = t.get("approval", {})
        for risk, how in approval.items():
            if risk not in RISKS or how not in APPROVALS:
                raise PolicyError(f"{where}: approval {risk} = {how!r} is not valid")
        unknown = set(t) - {"allow", "approval", "max_steps", "max_seconds", "max_stages", "stance", "requires_reason",
                                "review_below"}
        if unknown:
            raise PolicyError(f"{where}: unknown keys {sorted(unknown)}")
        if t.get("review_below", "medium") not in CONFIDENCE:
            raise PolicyError(f"{where}: review_below must be one of {list(CONFIDENCE)}")
        out[name] = Temperament(name, rank, frozenset(allow), dict(approval), int(t.get("max_steps", 20)),
                                float(t.get("max_seconds", 600)), int(t.get("max_stages", 4)),
                                str(t.get("stance", "")).strip(), bool(t.get("requires_reason", False)),
                                t.get("review_below", "medium"))
    if not out:
        raise PolicyError(f"{path}: no temperament sections")
    default = data.get("default", next(iter(out)))
    if default not in out:
        raise PolicyError(f"{path}: default '{default}' is not a section")
    out[""] = out[default]  # the level used when none is named
    return out


@dataclass(frozen=True)
class Quiver:
    skills: dict[str, Skill]  # drawable skills of this run
    entry: str  # the first stage's skill
    ceiling: frozenset[str]  # every tool this run can ever see


def build_quiver(skills: dict[str, Skill], temperament: Temperament, levels: dict[str, Temperament],
                 base_tools: set[str], tool_risk: dict[str, str], names: list[str] | None = None,
                 start: str = "") -> Quiver:
    """`names` None means every skill the temperament allows. A named skill the temperament does not allow is the
    operator's mistake and is refused, not dropped: a run must not start with less than was asked for."""
    def allowed(s: Skill) -> bool:
        return not s.min_temperament or levels[s.min_temperament].rank <= temperament.rank

    if names is None:
        chosen = [s for s in skills.values() if allowed(s)]
    else:
        chosen = []
        for n in names:
            if n not in skills:
                raise PolicyError(f"no skill named '{n}'")
            if not allowed(skills[n]):
                raise PolicyError(f"'{n}' needs temperament {skills[n].min_temperament} or higher")
            chosen.append(skills[n])
    if not chosen:
        raise PolicyError("the quiver is empty")
    drawable = {s.name: s for s in chosen}
    if start:
        if start not in drawable:
            raise PolicyError(f"starting skill '{start}' is not in the quiver")
        entry = start
    else:
        entry = next((s.name for s in chosen if s.kind == "router"), chosen[0].name)
    wanted = set(base_tools).union(*(s.tools for s in chosen))
    ceiling = frozenset(t for t in wanted if tool_risk.get(t) in temperament.allow)
    return Quiver(drawable, entry, ceiling)
