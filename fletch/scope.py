"""Scope as a code invariant: the assets a run may act on, checked before every tool call that names one.
Fail-closed: with no scope.toml, any tool argument marked `scope = true` is refused.

`protect` lists assets no autonomous action may name, in the same syntax: domain controllers, DNS, the jump host,
backup targets. Provenance proves a value was in the logs, not that it is the attacker's; an attacker who can write
a log line can name your DNS server. self_assets() adds what Fletch itself depends on, whatever the list says."""

from __future__ import annotations

import contextlib
import fnmatch
import ipaddress
import os
import re
import socket
import threading
import tomllib
from urllib.parse import urlsplit
from dataclasses import dataclass
from pathlib import Path

NAME_GLOB = re.compile(r"[A-Za-z0-9*?.\-]+")


class ScopeViolation(Exception):
    """A call named an asset outside the scope. Never retried: the run ends and a human reviews it."""


def _hit(value: str, names: tuple[str, ...], nets: tuple) -> bool:
    try:
        ip = ipaddress.ip_address(str(value).strip("[]"))
    except ValueError:
        v = str(value).lower().rstrip(".")
        return any(fnmatch.fnmatchcase(v, g) for g in names)
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == n.version and ip in n for n in nets)


@dataclass(frozen=True)
class Scope:
    names: tuple[str, ...]  # host-name globs, compared case-insensitively
    nets: tuple  # ipaddress networks
    protect_names: tuple[str, ...] = ()
    protect_nets: tuple = ()

    def allows(self, value: str) -> bool:
        return _hit(value, self.names, self.nets)

    def protects(self, value: str) -> bool:
        """Never named by an autonomous action: the operator's list, plus loopback and link-local addresses. A range is
        protected when any part of it is: blocking 10.0.0.0/24 blocks the DNS server in it."""
        net = _network(value)
        if net is None:
            return _hit(value, self.protect_names, ())
        return any(net.version == n.version and net.overlaps(n) for n in (*NEVER, *self.protect_nets))


NEVER = tuple(map(ipaddress.ip_network, ("127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/32", "::1/128", "fe80::/10", "::/128")))


def _network(value: str):
    """An address or a range as a network (an IPv4 address written as IPv6 is its IPv4 one); None for a name."""
    try:
        net = ipaddress.ip_network(str(value).strip().strip("[]"), strict=False)
    except ValueError:
        return None
    mapped = net.network_address.ipv4_mapped if net.version == 6 and net.prefixlen >= 96 else None
    return ipaddress.ip_network((mapped, net.prefixlen - 96), strict=False) if mapped is not None else net


def _entries(path: Path, key: str, values) -> tuple[list[str], list]:
    names, nets = [], []
    for entry in values:
        entry = str(entry).strip()
        try:
            nets.append(ipaddress.ip_network(entry, strict=False))
            continue
        except ValueError:
            pass
        if not NAME_GLOB.fullmatch(entry) or not entry.strip("*?."):
            raise ValueError(f"{path}: {key} '{entry}' is neither a network nor a host-name pattern (a bare '*' is refused)")
        names.append(entry.lower())
    return names, nets


OWN_NAME_SECONDS = 3


def self_assets(env=None, extra=()) -> frozenset[str]:
    """What Fletch itself depends on, so no autonomous action may cut it off: this host (its names and addresses),
    the model and verifier servers, and any extra names the caller adds (decoy binds, the notifier's host).
    Resolved once, by the caller, at the start of a pursuit: a DNS change midway cannot move a server off the list."""
    env = os.environ if env is None else env
    out: set[str] = set()

    def add(name: str, out: set[str] = out) -> None:
        name = str(name).strip().strip("[]").lower().rstrip(".")
        if not name:
            return
        out.add(name)
        try:
            ipaddress.ip_address(name)
            return
        except ValueError:
            out.add(name.split(".")[0])
        try:
            for info in socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP):
                out.add(str(info[4][0]).split("%")[0])
        except (OSError, UnicodeError):
            pass

    # This host's own name often has no DNS entry (a Mac's NAME.local), and looking it up then took 35 s and more. Its
    # name and the addresses it talks from are known without DNS; what DNS adds is waited for briefly.
    me = socket.gethostname().lower()
    out |= {me, me.split(".")[0]}
    for family, far in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        with contextlib.suppress(OSError), socket.socket(family, socket.SOCK_DGRAM) as s:
            s.connect((far, 9))  # a datagram socket sends nothing here: it only picks the address it would use
            out.add(str(s.getsockname()[0]).split("%")[0])
    looked_up: set[str] = set()
    t = threading.Thread(target=lambda: (add(me, looked_up), add(socket.getfqdn(), looked_up)), daemon=True,
                         name="own-name-lookup")
    t.start()
    t.join(OWN_NAME_SECONDS)
    out |= looked_up.copy()
    for var in ("FLETCH_BASE_URL", "FLETCH_VERIFY_BASE_URL", "FLETCH_REPORT_BASE_URL", "FLETCH_REFLECT_BASE_URL"):
        if env.get(var):
            with contextlib.suppress(ValueError):
                add(urlsplit(env[var]).hostname or "")
    for e in extra:
        add(e)
    return frozenset(out)


def load_scope(path: str | Path) -> Scope | None:
    path = Path(path)
    if not path.is_file():
        return None
    with open(path, "rb") as f:
        data = tomllib.load(f)
    unknown = set(data) - {"assets", "protect"}
    if unknown:
        raise ValueError(f"{path}: unknown keys {sorted(unknown)}")
    names, nets = _entries(path, "asset", data.get("assets", []))
    pnames, pnets = _entries(path, "protect", data.get("protect", []))
    return Scope(tuple(names), tuple(nets), tuple(pnames), tuple(pnets))


def protected(scope: Scope | None, value: str, own: frozenset[str] = frozenset()) -> str:
    """Why an autonomous action may not name this value, or '' if it may. `own` is self_assets()."""
    v = str(value).strip().strip("[]").lower().rstrip(".")
    if scope is not None and scope.protects(v):
        return "it is protected (scope.toml protect, or a loopback or link-local address)"
    if scope is None and Scope((), ()).protects(v):
        return "it is a loopback or link-local address"
    net = _network(v)
    if v in own or v.split(".")[0] in own or (net is not None and any(
            o is not None and o.version == net.version and o.subnet_of(net) for o in map(_network, own))):
        return "Fletch itself depends on it (this host, a model server, a decoy or the notifier)"
    return ""
