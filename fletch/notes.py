"""A skill's notes.md as a playbook of small numbered bullets (after ACE: Zhang et al., ICLR 2026).

    - [N3] (+2/-0) Quote the whole log line, including any text inside double quotes.

[N#] is the bullet's id; (+recoveries/-regressions) is what the bench measured when the improver added or last
changed it. Lines without an id are the operator's: they are kept as written and the improver never edits them.

The improver changes notes only through small, itemized edits (add one bullet, replace one, remove one), merged by
code. It never rewrites the file: whole-file rewrites lose detail a little more each round ("context collapse") and
drift toward short, generic advice ("brevity bias")."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .evidence import IOC

BULLET = re.compile(r"^- \[N(\d+)\](?: \(\+(\d+)/-(\d+)\))? (.+)$")
HEADER = ("<!-- Playbook bullets [N#] are managed by `fletch improve`. Lines without an id are yours and never "
          "touched. next: N{next} -->")
HEADER_RE = re.compile(r"^<!-- Playbook bullets .* next: N(\d+) -->$")
MAX_BULLET = 300  # characters of text per bullet: keeps each improver edit small enough to review
OPS = ("add", "replace", "remove")


@dataclass
class Bullet:
    id: int
    text: str
    helpful: int = 0
    harmful: int = 0

    def line(self) -> str:
        return f"- [N{self.id}] (+{self.helpful}/-{self.harmful}) {self.text}"


@dataclass
class Notes:
    bullets: list[Bullet] = field(default_factory=list)
    operator_lines: list[str] = field(default_factory=list)  # anything without an id, in order
    high: int = 0  # the highest id ever given out: ids are never reused, so history stays unambiguous

    @classmethod
    def parse(cls, text: str) -> "Notes":
        n = cls()
        for line in text.splitlines():
            m, h = BULLET.match(line.strip()), HEADER_RE.match(line.strip())
            if m:
                n.bullets.append(Bullet(int(m.group(1)), m.group(4).strip(), int(m.group(2) or 0), int(m.group(3) or 0)))
            elif h:
                n.high = int(h.group(1)) - 1
            elif line.strip():
                n.operator_lines.append(line.rstrip())
        n.high = max([n.high, *(b.id for b in n.bullets)])
        return n

    @classmethod
    def read(cls, path: Path) -> "Notes":
        return cls.parse(path.read_text(encoding="utf-8")) if path.is_file() else cls()

    def render(self) -> str:
        out = [*self.operator_lines]
        if self.bullets or self.high:
            out = [HEADER.format(next=self.high + 1), *out, *(b.line() for b in self.bullets)]
        return "\n".join(out) + ("\n" if out else "")

    def get(self, bid) -> Bullet | None:
        try:
            n = int(str(bid).strip().upper().lstrip("N"))
        except ValueError:
            return None
        return next((b for b in self.bullets if b.id == n), None)

    def next_id(self) -> int:
        self.high += 1
        return self.high


def for_prompt(text: str) -> str:
    """What the model sees: bullet text without ids and counters, operator lines as written."""
    out = []
    for line in text.splitlines():
        m = BULLET.match(line.strip())
        if m:
            out.append(f"- {m.group(4).strip()}")
        elif line.strip() and not HEADER_RE.match(line.strip()):
            out.append(line)
    return "\n".join(out)


@dataclass
class Edit:
    op: str
    id: str = ""
    text: str = ""
    why: str = ""

    def key(self) -> str:
        """Identity for the rejected-edit buffer: the same proposal, however it is spaced or cased."""
        return f"{self.op}|{self.id.upper()}|{' '.join(self.text.lower().split())}"


class EditError(ValueError):
    pass


def leak_tokens(texts: list[str]) -> set[str]:
    """Scenario-specific values an edit must not carry: indicators, host names, file names, accounts. A note that
    names them teaches the answer to one scenario instead of a method (and would leak the bench into the skill)."""
    out: set[str] = set()
    for t in texts:
        out |= {m.lower() for m in IOC.findall(t)}
        out |= {m.lower() for m in re.findall(r"\b[A-Za-z][A-Za-z-]*\d{1,3}\b", t)}  # wks07, fs01, app03
        out |= {m.lower() for m in re.findall(r"\b[\w.-]+\.(?:exe|dll|aspx|ashx|lua|zip|ps1|sh|log|vbk|docx?|xlsx|csv|pdf|lockd|config)\b", t, re.I)}
        out |= {m.lower() for m in re.findall(r"\b(?:[a-z0-9-]+\.)+(?:com|org|net|test|io|example)\b", t, re.I)}
    common = {"sha256", "sha1", "md5", "base64", "utf8", "utf-8", "x64", "win32", "ipv4", "ipv6", "http2", "tls12",
              "tls13", "ssh2", "smb2", "smb3", "sysmon", "4624", "4104"}
    return {x for x in out if len(x) >= 4 and x not in common}


def overlaps(text: str, sources: list[str], n: int = 8) -> bool:
    """Eight words in a row copied from a source (the verbatim-leak check of item-level prompt-optimization audits)."""
    words = re.findall(r"\w+", text.lower())
    grams = {" ".join(words[i:i + n]) for i in range(len(words) - n + 1)}
    if not grams:
        return False
    src = " ".join(" ".join(re.findall(r"\w+", s.lower())) for s in sources)
    return any(g in src for g in grams)


def check_text(text: str, *, forbidden: set[str], allowed: str, sources: list[str]) -> None:
    if not text.strip():
        raise EditError("the bullet text is empty")
    if len(text) > MAX_BULLET:
        raise EditError(f"the bullet is {len(text)} characters; the limit is {MAX_BULLET}")
    if "\n" in text or text.lstrip().startswith(("#", "-", "[")):
        raise EditError("a bullet is one line of plain text")
    if re.search(r"https?://|`", text):
        raise EditError("no links or code in a bullet")
    low, ok = text.lower(), allowed.lower()
    leaked = sorted(t for t in forbidden if t in low and t not in ok)
    if leaked:
        raise EditError(f"names scenario-specific values ({', '.join(leaked[:4])}): write the method, not the answer")
    if overlaps(text, sources):
        raise EditError("copies eight or more words verbatim from the evidence")


def apply(notes: Notes, edits: list[Edit], *, forbidden: set[str], allowed: str, sources: list[str],
          max_chars: int) -> Notes:
    """A new Notes with the edits merged by code, or EditError. The input is not changed."""
    out = Notes([Bullet(b.id, b.text, b.helpful, b.harmful) for b in notes.bullets], list(notes.operator_lines),
                notes.high)
    for e in edits:
        if e.op not in OPS:
            raise EditError(f"op must be one of {', '.join(OPS)}")
        if e.op == "add":
            check_text(e.text, forbidden=forbidden, allowed=allowed, sources=sources)
            out.bullets.append(Bullet(out.next_id(), e.text.strip()))
            continue
        b = out.get(e.id)
        if b is None:
            raise EditError(f"no bullet {e.id}; ids are " + (", ".join(f"N{x.id}" for x in out.bullets) or "none yet"))
        if e.op == "remove":
            out.bullets.remove(b)
        else:
            check_text(e.text, forbidden=forbidden, allowed=allowed, sources=sources)
            b.text, b.helpful, b.harmful = e.text.strip(), 0, 0
    if len(out.render()) > max_chars:
        raise EditError(f"the notes would exceed {max_chars} characters: replace or remove a weak bullet instead")
    return out
