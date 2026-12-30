"""The evidence store: every successful tool output, with an id (E1, E2...) and a hash taken when it was recorded. A
claim counts only if it names a line of a record (E2:L5) that exists and is unchanged; code looks the line up."""

from __future__ import annotations

import datetime
import hashlib
import re
from dataclasses import dataclass, field

REF = re.compile(r"\bE(\d{1,4})\b")
LINE_REF = re.compile(r"\bE(\d{1,4})\]?\s*[:.,]?\s*\[?L(\d{1,5})\b", re.I)  # E3:L12, a line of a record, by number
IOC = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")


QUOTE_MARKS = str.maketrans({c: '"' for c in "'`\u2018\u2019\u201c\u201d"})


def split_lines(text: str) -> list[str]:
    """The lines of a tool's output, ended by a newline and by nothing else. str.splitlines() also breaks at U+2028, form
    feeds and others: whoever chose a user name in a log could have made part of it look like a log line of its own."""
    out = [ln.rstrip("\r") for ln in text.split("\n")]
    return out[:-1] if out[-1] == "" else out


def numbered(text: str) -> str:
    """Tool output as the model sees it: each line with its number, so it can cite `E3:L12` instead of copying the
    line out. Reading is cheap and writing is not (a CPU-served model reads ten times faster than it writes)."""
    return "\n".join(f"L{i}: {ln}" for i, ln in enumerate(split_lines(text), 1))


def norm(text: str) -> str:
    """Whitespace collapsed, case folded and quote marks made one, to compare lines and the quotes in a report draft."""
    return " ".join(str(text).split()).lower().translate(QUOTE_MARKS)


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
        lines = split_lines(self.text)
        return lines[n - 1].strip() if 1 <= n <= len(lines) else ""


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

    def refs(self, text: str) -> list[str]:
        """The lines a text cites, as it names them. With none named, a record of one line stands for that line: [E5]."""
        named = [m.group(0) for m in LINE_REF.finditer(text)]
        return named or [f"{r.id}:L1" for n in dict.fromkeys(REF.findall(text))
                         if (r := self.get(f"E{n}")) and len(split_lines(r.text)) == 1]

    def resolve(self, ref: str) -> tuple[str, int, str]:
        """(record id, line number, line) for a reference like E3:L12, or ('', 0, '') when it names nothing real."""
        m = LINE_REF.search(next(iter(self.refs(str(ref or ""))), ""))
        if not m:
            return "", 0, ""
        rec = self.get(f"E{m.group(1)}")
        n = int(m.group(2))
        if rec is None or not rec.intact() or not rec.line(n):
            return "", 0, ""
        return rec.id, n, rec.line(n)

    def ranges(self) -> str:
        """What there is to cite, for a refusal: an example line would be copied, whether it exists or not."""
        return ", ".join(f"{r.id}:L1 to {r.id}:L{len(split_lines(r.text))}" for r in self.records.values()
                         if r.text.strip()) or "nothing yet: read the evidence first"

    def indicators(self) -> set[str]:
        return {i.lower() for r in self.records.values() if r.intact() for i in IOC.findall(r.text)}
