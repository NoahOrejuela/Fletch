"""Argument provenance: may this value be used as this kind of argument, given what the evidence actually says?

An argument is accepted only if the same value, of the same kind, appears as a whole token in a verified quote.
Substring matching is not enough: 10.0.0.5 must not match inside 10.0.0.50, wks07 must not match inside wks070, and
evil.com must not match inside notevil.com. Values are normalised before they are compared, so an attacker cannot
slip a different spelling of an address past the check, and a look-alike domain written in another script compares
as itself, not as the ASCII name it imitates.

`find(value, kind, quotes)` returns the (record id, quote) that justifies the value, or None. The caller stores the
quote with the action, so a person can see exactly which log line an action rests on.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable

KINDS = ("ip", "cidr", "host", "domain", "account", "hash", "port")

IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?!\.?\d)")
IPV6 = re.compile(r"(?<![0-9A-Fa-f:.])(?=[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:)([0-9A-Fa-f:.]{2,45})(?![0-9A-Fa-f:])")
CIDR = re.compile(r"(?<![0-9A-Fa-f:.])([0-9A-Fa-f:.]{3,45}/\d{1,3})(?![\d/])")
LABEL = r"[A-Za-z0-9\u00a1-\uffff](?:[A-Za-z0-9\u00a1-\uffff-]{0,61}[A-Za-z0-9\u00a1-\uffff])?"
DOMAIN = re.compile(rf"(?<![\w.-])((?:{LABEL}\.)+[A-Za-z\u00a1-\uffff][A-Za-z0-9\u00a1-\uffff-]{{1,62}})\.?(?![\w-])")
HOST = re.compile(r"(?<![\w.-])([A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9-]{1,63})*)\.?(?![\w-])")
HASH = re.compile(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])")
ACCOUNT = (  # only the shapes logs use to name an account, never any word
    re.compile(r"\buser(?:name)?=\"?([A-Za-z0-9._@\\$-]{1,64})"),
    re.compile(r"\bfor (?:invalid user |user )?([A-Za-z0-9._@\\$-]{1,64}) from\b"),
    re.compile(r"\bsession (?:opened|closed) for user ([A-Za-z0-9._@\\$-]{1,64})"),
    re.compile(r"\bAccount Name:\s*([A-Za-z0-9._@\\$-]{1,64})"),
    re.compile(r"\binvalid user ([A-Za-z0-9._@\\$-]{1,64})"),
)
PORT = (
    re.compile(r"\bport[ =](\d{1,5})\b", re.I),
    re.compile(r"(?:\d{1,3}(?:\.\d{1,3}){3}|\]):(\d{1,5})\b"),
    re.compile(r"\bDestinationPort=(\d{1,5})\b"),
)


def _ip(text: str):
    try:
        ip = ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped  # ::ffff:10.0.0.5 is 10.0.0.5
    return ip


def _domain(text: str) -> str | None:
    text = text.strip().rstrip(".").lower()
    if not text or "." not in text or _ip(text) is not None:
        return None
    try:
        return text.encode("idna").decode("ascii")  # a look-alike in another script stays distinct: xn--...
    except UnicodeError:
        return None


def canon(value, kind: str) -> str | None:
    """The normalised form of an argument value of this kind, or None if it is not one."""
    v = str(value).strip()
    if kind == "ip":
        ip = _ip(v)
        return str(ip) if ip is not None else None
    if kind == "cidr":
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            ip = _ip(v)
            return str(ipaddress.ip_network(ip)) if ip is not None else None
        return str(net)
    if kind == "domain":
        return _domain(v)
    if kind == "host":
        h = v.rstrip(".").lower()
        return h if HOST.fullmatch(h) and _ip(h) is None else None
    if kind == "account":
        a = v.strip("\"'").lower()
        return a if re.fullmatch(r"[a-z0-9._@\\$-]{1,64}", a) else None
    if kind == "hash":
        h = v.lower()
        return h if HASH.fullmatch(h) else None
    if kind == "port":
        return str(int(v)) if v.isdigit() and 0 < int(v) < 65536 else None
    raise ValueError(f"unknown kind '{kind}' (kinds: {', '.join(KINDS)})")


def tokens(text: str, kind: str) -> set[str]:
    """Every whole value of this kind in the text, normalised."""
    out: set[str] = set()
    if kind in ("ip", "cidr"):
        for m in IPV4.finditer(text):
            if (ip := _ip(m.group(1))) is not None:
                out.add(str(ip) if kind == "ip" else str(ipaddress.ip_network(ip)))
        for m in IPV6.finditer(text):
            if (ip := _ip(m.group(1).rstrip("."))) is not None:
                out.add(str(ip) if kind == "ip" else str(ipaddress.ip_network(ip)))
        if kind == "cidr":
            for m in CIDR.finditer(text):
                if (c := canon(m.group(1), "cidr")) is not None:
                    out.add(c)
        return out
    if kind == "domain":
        return {d for m in DOMAIN.finditer(text) if (d := _domain(m.group(1)))}
    if kind == "host":
        return {h for m in HOST.finditer(text) if (h := canon(m.group(1), "host"))}
    if kind == "account":
        return {a for p in ACCOUNT for m in p.finditer(text) if (a := canon(m.group(1), "account"))}
    if kind == "hash":
        return {m.group(1).lower() for m in HASH.finditer(text)}
    if kind == "port":
        return {p for rx in PORT for m in rx.finditer(text) if (p := canon(m.group(1), "port"))}
    raise ValueError(f"unknown kind '{kind}' (kinds: {', '.join(KINDS)})")


def _same(value: str, token: str, kind: str) -> bool:
    if kind == "host":  # a short name matches an FQDN's first label, and the reverse; never a prefix
        return value == token or value == token.split(".")[0] or value.split(".")[0] == token
    if kind == "cidr":  # the argument's range must lie inside a quoted address or range
        a, t = ipaddress.ip_network(value), ipaddress.ip_network(token)
        return a.version == t.version and a.subnet_of(t)
    return value == token


def find(value, kind: str, quotes: Iterable[tuple[str, str]]) -> tuple[str, str] | None:
    """(record id, quote) of the first quote that holds this value as a whole token of this kind, or None. An
    argument that is not a valid value of its kind is never found."""
    v = canon(value, kind)
    if v is None:
        return None
    for rid, quote in quotes:
        if any(_same(v, t, kind) for t in tokens(quote, kind)):
            return rid, quote
    return None
