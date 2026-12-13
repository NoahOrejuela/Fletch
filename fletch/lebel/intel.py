"""Live framework tagging: the pinned agentic-attack-detections indicators (the same set `fletch fingerprint` and the
IR report use), matched as each telemetry line is written, so a known framework is an alert at once rather than a
finding at report time.

Only the indicator types a decoy can see are used: user agents, HTTP header names, URI strings, account names, and
addresses, domains and URLs (the source address, and those found in what a client sent). Strings, file names,
images and hashes stay with the report-time scan, which reads whole records.

A match is a lead, not attribution: it carries the indicator's confidence (one level lower once past its review
date) and how many other frameworks list the same value. `fletch fingerprint` and the report decide "likely".
"""
from __future__ import annotations

from pathlib import Path

from ..fingerprint import ADDRESS_TYPES, LOWER, WEIGHT, Intel, _pattern

LIVE_TYPES = {"user_agent", "http_header", "uri_string", "account_name", "ipv4", "ipv6", "domain", "url"}
MAX_MATCHES = 5


def _parents(domain: str) -> list[str]:
    """cdn.evil.example -> [cdn.evil.example, evil.example]: an indicator domain matches its subdomains too."""
    labels = domain.lower().rstrip(".").split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


class LiveIntel:
    def __init__(self, root: str | Path):
        """root: a Fletch operator folder (holding intel/agentic-attack-detections/), or that folder itself."""
        root = Path(root)
        base = root.parent.parent if (root / "indicators.csv").is_file() else root
        intel = Intel(base)
        self.pinned = intel.pinned() if intel else ""
        self.today = intel.today
        self.owners = intel.owners
        self.exact: dict[tuple[str, str], list] = {}  # (kind, value): addresses, domains, accounts, header names
        self.text: dict[str, list] = {"user_agent": [], "uri_string": [], "url": []}
        for i in intel.indicators:
            if i.type not in LIVE_TYPES:
                continue
            v = i.value.lower()
            if i.type in ("user_agent", "uri_string", "url"):
                self.text[i.type].append((i, v, _pattern(i.value) if len(i.value) < 10 else None))
            else:
                kind = "address" if i.type in ADDRESS_TYPES else i.type
                self.exact.setdefault((kind, v.rstrip(".")), []).append(i)
        self.count = sum(len(v) for v in self.exact.values()) + sum(len(v) for v in self.text.values())

    def __bool__(self) -> bool:
        return self.count > 0

    def _hit(self, out: list, seen: set, i, where: str) -> None:
        key = (i.framework, i.value.lower())
        if key in seen or len(out) >= MAX_MATCHES:
            return
        seen.add(key)
        stale = bool(i.review_by) and i.review_by < self.today
        conf = LOWER.get(i.confidence, "low") if stale else (i.confidence if i.confidence in WEIGHT else "low")
        m = {"fw": i.framework, "type": i.type, "value": i.value[:80], "conf": conf, "in": where}
        shared = len(self.owners.get(i.value.lower(), ())) - 1
        if shared:
            m["shared"] = shared
        if stale:
            m["stale"] = True
        out.append(m)

    def match(self, *, src: str = "", ua: str = "", header_names=(), path: str = "", account: str = "",
              iocs: dict | None = None) -> list[dict]:
        out: list[dict] = []
        seen: set = set()
        for i in self.exact.get(("address", src.lower()), []):
            self._hit(out, seen, i, "src")
        for kind, values, where in (("http_header", [h.lower() for h in header_names], "header"),
                                    ("account_name", [account.lower()] if account else [], "auth"),
                                    ("address", (iocs or {}).get("ips", []), "payload"),
                                    ("domain", [p for d in (iocs or {}).get("domains", []) for p in _parents(d)],
                                     "payload")):
            for v in values:
                for i in self.exact.get((kind, v), []):
                    self._hit(out, seen, i, where)
        for kind, text, where in (("user_agent", ua, "ua"), ("uri_string", path, "path"),
                                  ("url", " ".join((iocs or {}).get("urls", [])), "payload")):
            if not text:
                continue
            low = text.lower()
            for i, v, pat in self.text[kind]:
                if v in low and (pat is None or pat.search(text)):
                    self._hit(out, seen, i, where)
        return out
