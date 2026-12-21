"""The evidence store: every successful tool output, with an id the model cites (E1, E2...) and a hash taken when it
was recorded. A claim counts only if its quote is inside the record it names and the record is unchanged."""

from __future__ import annotations

import datetime
import difflib
import hashlib
import re
from dataclasses import dataclass, field

MAX_LINE = 300  # a closest-line hint is cut here, like a quote
REF = re.compile(r"\bE(\d{1,4})\b")
LINE_REF = re.compile(r"\bE(\d{1,4})\s*[:.]?\s*L(\d{1,5})\b", re.I)  # E3:L12, a line of a record, cited by number
NUMBERED = re.compile(r"^\s*L\d{1,5}[:|]\s?")  # the number prefix a model may copy along with a line
IOC = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")


QUOTE_MARKS = str.maketrans({c: '"' for c in "'`\u2018\u2019\u201c\u201d"})


def numbered(text: str) -> str:
    """Tool output as the model sees it: each line with its number, so it can cite `E3:L12` instead of copying the
    line out. Reading is cheap and writing is not (a CPU-served model reads ten times faster than it writes)."""
    return "\n".join(f"L{i}: {ln}" for i, ln in enumerate(text.splitlines(), 1))


def norm(text: str) -> str:
    """Whitespace collapsed, case folded and quote marks made one: small models re-space and re-case quotes, and turn
    a log's double quotes into single ones so they need no escaping inside a JSON string."""
    return " ".join(NUMBERED.sub("", str(text)).split()).lower().translate(QUOTE_MARKS)


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


@dataclass
class Record:
    id: str
    tool: str
    args: dict
    argv: list[str]
    t: str
    sha256: str
    text: str

    def intact(self) -> bool:
        return digest(self.text) == self.sha256

    def line(self, n: int) -> str:
        """Line n of the output, counted from 1 as the model was shown it; '' when there is none."""
        lines = self.text.splitlines()
        return lines[n - 1].strip() if 1 <= n <= len(lines) else ""

    def line_of(self, quote: str) -> int:
        """Index of the first line containing the quote, -1 if it spans lines (or is absent)."""
        q = norm(quote)
        return next((i for i, line in enumerate(self.text.splitlines()) if q in norm(line)), -1)


@dataclass
class Store:
    records: dict[str, Record] = field(default_factory=dict)

    def add(self, tool: str, args: dict, argv: list[str], text: str) -> Record:
        rid = f"E{len(self.records) + 1}"
        rec = Record(rid, tool, dict(args), list(argv),
                     datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), digest(text), text)
        self.records[rid] = rec
        return rec

    def get(self, rid: str) -> Record | None:
        rid = str(rid or "").strip().upper()
        return self.records.get(rid if rid.startswith("E") else f"E{rid}")

    def resolve(self, ref: str) -> tuple[str, int, str]:
        """(record id, line number, line) for a reference like E3:L12, or ('', 0, '') when it names nothing real."""
        m = LINE_REF.search(str(ref or ""))
        if not m:
            return "", 0, ""
        rec = self.get(f"E{m.group(1)}")
        n = int(m.group(2))
        if rec is None or not rec.intact() or not rec.line(n):
            return "", 0, ""
        return rec.id, n, rec.line(n)

    def holds(self, rid: str, quote: str) -> bool:
        """The quote is inside record `rid`, and that record has not changed since it was recorded."""
        rec = self.get(rid)
        q = norm(quote)
        return bool(rec and q and rec.intact() and q in norm(rec.text))

    def closest(self, quote: str, rid: str = "") -> tuple[str, str]:
        """(record id, line) of the output line nearest to a quote that matched nowhere, or ('', '') when nothing is
        close. Shown in a refusal so a small model can copy the real line instead of retrying its own version."""
        q = norm(quote)
        rec = self.get(rid) if rid else None
        recs = [r for r in ([rec] if rec else self.records.values()) if r.intact()]
        best, where, line = (0.0, 0.0), "", ""
        for r in recs:
            for raw in r.text.splitlines()[1:]:  # line 0 is the [E1] header the harness wrote
                n = norm(raw)
                if not n or not q:
                    continue
                m = difflib.SequenceMatcher(None, q, n, autojunk=False)
                covered = sum(b.size for b in m.get_matching_blocks()) / len(q)  # how much of the quote this line has
                score = (covered, m.ratio())
                if score > best:
                    best, where, line = score, r.id, raw.strip()
        return (where, line[:MAX_LINE]) if best[0] >= 0.75 else ("", "")

    def anywhere(self, quote: str) -> str:
        """The id of the first intact record holding the quote, or ''."""
        return next((r.id for r in self.records.values() if self.holds(r.id, quote)), "")

    def indicators(self) -> set[str]:
        return {i.lower() for r in self.records.values() if r.intact() for i in IOC.findall(r.text)}
