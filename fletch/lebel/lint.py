"""Lint a hive before deploying it: catch bait that is unsafe, unattributable, or a giveaway.

Levels: error (do not deploy: `start` refuses), warn (deployable, probably a mistake), info (a choice worth knowing).
Loading a hive already rejects malformed files; lint judges the content.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path

from .profile import Hive, Profile

_PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRIVATE KEY-----")
_REAL_SECRETS = [  # shapes of live credentials; a decoy should carry {canary}-derived fakes instead
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "an AWS access key id"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"), "a GitHub token"),
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"), "a Slack token"),
    (re.compile(r"\bsk-[A-Za-z0-9]{32,}\b"), "an API secret key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "a JWT"),
]
_HOST = re.compile(r"(?<![\w.-])[a-z0-9-]+(?:\.[a-z0-9-]+)+(?![\w-])", re.I)
_TLDS = {"com", "net", "org", "io", "dev", "app", "cloud", "co", "us", "uk", "de", "corp", "local", "internal", "lan",
         "home", "intra", "ad", "gov", "edu", "mil"}
_SAFE_HOSTS = ("example.com", "example.net", "example.org", "kubernetes.io", "k8s.io", "openssh.com", "libssh.org")
_ERROR_REPLY = re.compile(r"^(?:-|[45]\d\d[ -])")  # a RESP error or an FTP/SMTP-style 4xx/5xx: refuses, gives nothing
_GIVEAWAYS = ("python", "basehttp", "simplehttp", "werkzeug", "lebel", "fletch", "honeypot", "decoy")


@dataclass
class Finding:
    level: str      # error | warn | info
    decoy: str
    message: str

    def as_dict(self) -> dict:
        return asdict(self)


def _bodies(p: Profile) -> list[tuple[str, str, bool]]:
    """(where, text, gives_bait) for everything the decoy can send. gives_bait: an alert-worthy ("hit") answer that
    succeeds, so it hands the client something; refusals (403, -ERR, 425 ...) give nothing to trace."""
    if p.kind == "http":
        out = [(f"route {r.path}", r.body + "\n" + "\n".join(r.headers.values()),
                r.event == "hit" and 200 <= r.status < 300) for r in p.routes]
        return out + [("banner", p.banner, False)]
    if p.kind == "tcp":
        return [("greeting", p.greeting, False)] + [
            (f"reply {r.match}", r.send, r.event == "hit" and not _ERROR_REPLY.match(r.send)) for r in p.replies]
    return [("version", p.version, False)]


def lint_profile(p: Profile, hive: Hive) -> list[Finding]:
    out: list[Finding] = []
    raw = p.raw_text
    for where, text, bait in _bodies(p):
        if _PRIVATE_KEY.search(text):
            out.append(Finding("error", p.name, f"{where}: contains a PRIVATE KEY block; serve only fake material"))
        for rx, what in _REAL_SECRETS:
            for m in rx.finditer(text):
                if p.canary and p.canary.upper() in m.group(0).upper():
                    continue  # derived from the canary: fake and attributable
                out.append(Finding("error", p.name, f"{where}: {m.group(0)[:12]}... looks like {what} that is not "
                                                    "built from {canary}; never put a live credential in bait"))
        for m in _HOST.finditer(text):
            host = m.group(0).lower().rstrip(".")
            if host.rsplit(".", 1)[-1] in _TLDS and not host.endswith(_SAFE_HOSTS):
                out.append(Finding("warn", p.name, f"{where}: hostname {host!r} resolves (or could); bait hosts "
                                                   "should end in .invalid so a stolen value leads nowhere"))
        if bait and p.canary and p.canary not in text:
            out.append(Finding("warn", p.name, f"{where}: serves bait (event = \"hit\") without the canary id; a "
                                               "value stolen from here cannot be traced back. Use {canary}"))
    if p.kind == "http":
        low = p.banner.lower()
        if any(g in low for g in _GIVEAWAYS):
            out.append(Finding("warn", p.name, f"banner {p.banner!r} gives the decoy away"))
        if not any(r.event == "hit" for r in p.routes):
            out.append(Finding("info", p.name, "no route is marked event = \"hit\"; only recon will be logged"))
        if not any(r.path == "/" for r in p.routes):
            out.append(Finding("warn", p.name, "no route for '/'; the first request most scanners make gets a 404"))
    if p.kind == "tcp" and not any(r.match == "*" for r in p.replies):
        out.append(Finding("info", p.name, "no catch-all reply (match = \"*\"); unknown commands get silence"))
    if "{canary}" not in raw and "{trace}" not in raw:
        out.append(Finding("info", p.name, "the profile never uses {canary} or {trace}; hits are attributed by the "
                                           "decoy only"))
    untraced = [w for w, text, bait in _bodies(p) if bait and p.canary in text and not any(t in text for t in p.traces)]
    if untraced:
        out.append(Finding("info", p.name, f"{len(untraced)} bait answer(s) use {{canary}} but not {{trace}} "
                                           f"({', '.join(untraced[:3])}): a value that comes back will name the hive, "
                                           "not the bait it was taken from"))
    if p.capture.raw_bytes and p.capture.secrets != "plain":
        out.append(Finding("error", p.name, "capture.raw_bytes keeps what clients send verbatim, passwords included; "
                                            "set capture.secrets = \"plain\" to accept that, or raw_bytes = 0"))
    elif p.capture.raw_bytes:
        out.append(Finding("info", p.name, f"capture.raw_bytes = {p.capture.raw_bytes}: the first bytes of every "
                                           "connection are kept verbatim in the .raw sidecar; protect it like the "
                                           "log"))
    if not p.scuttle.enabled:
        out.append(Finding("info", p.name, "autoscuttle is off: fingerprinting will be logged, not acted on"))
    if p.capture.secrets == "plain":
        out.append(Finding("info", p.name, "capture.secrets = plain: attempted passwords are written verbatim to "
                                           "telemetry; protect the log accordingly"))
    if 0 < p.port < 1024:
        out.append(Finding("info", p.name, f"port {p.port} is privileged: run with CAP_NET_BIND_SERVICE or as root"))
    return out


def lint(hive: Hive) -> list[Finding]:
    out: list[Finding] = []
    if hive.bind in ("0.0.0.0", "::"):
        out.append(Finding("info", "*", f"bind {hive.bind}: decoys listen on every interface"))
    if hive.intel and not (Path(hive.intel) / "intel" / "agentic-attack-detections" / "indicators.csv").is_file() \
            and not (Path(hive.intel) / "indicators.csv").is_file():
        out.append(Finding("warn", "*", f"intel {hive.intel}: no indicator set there (fletch intel import PATH); "
                                        "lines will not be tagged"))
    if hive.minted_canary:
        out.append(Finding("info", "*", f"no canary id given; minted {hive.canary} for this run (pass --canary or set "
                                        "`canary` in hive.toml to keep one id across restarts)"))
    for p in hive.profiles:
        out.extend(lint_profile(p, hive))
    order = {"error": 0, "warn": 1, "info": 2}
    return sorted(out, key=lambda f: (order[f.level], f.decoy))


def format_findings(findings: list[Finding], hive: Hive) -> str:
    lines = [f"hive {hive.name!r}: {len(hive.profiles)} decoy(s) from {Path(hive.folder)}"]
    for p in hive.profiles:
        lines.append(f"  {p.name:<24} {p.kind:<5} port {p.port:<5} {Path(p.source).name}")
    if not findings:
        lines.append("no findings")
    for f in findings:
        lines.append(f"{f.level:>5}  {f.decoy}: {f.message}")
    return "\n".join(lines)
