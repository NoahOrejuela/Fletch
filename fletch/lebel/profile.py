"""Profiles (one decoy each) and the hive (a folder of profiles plus an optional hive.toml).

A profile is a build file a defender shapes to their own estate. Three kinds:

    http   banner + routes; each route returns a static body.
    tcp    a greeting + replies keyed on the first word of each command (line framing, or Redis RESP framing).
    ssh    an SSH version string and algorithm lists; records the client's ident and HASSH, then hangs up.

Everything a decoy can send is written in its profile. Request input is never reflected into a response and nothing is
executed or read from disk per request. Two substitutions exist, both filled once, at load:

    {canary}   the hive's canary id (or the profile's own), the same everywhere
    {trace}    the canary id plus five letters/digits derived from the decoy and the place it appears (a route, a reply,
               a header), the same on every restart: a value that comes back says which bait was taken, and from
               which decoy. Use it in the values an intruder would steal and reuse (tokens, keys, passwords).

Unknown keys are errors, so a typo (`stauts = 404`) fails loudly instead of silently serving a 200.
Profiles without `schema` are schema 1 (HTTP only) and read as kind = "http".
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets as _secrets
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

KINDS = ("http", "tcp", "ssh")
ACTIONS = ("shutdown", "ignore-source", "log-only")
SECRET_MODES = ("hash", "plain")
CANARY_RE = re.compile(r"[A-Za-z0-9]{6,64}")
DEFAULT_SCANNERS = ("nuclei", "zgrab", "masscan", "nmap", "shodan", "censys", "honeypot", "honeyscore", "detectify",
                    "zmap", "netsystemsresearch", "internet-measurement", "expanse", "onyphe", "leakix")
HTTP_BANNER = "Apache/2.2.14 (Ubuntu) mod_ssl/2.2.14"  # deliberately ancient: bait, not a real service
SSH_VERSION = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"
SSH_ALGORITHMS = {
    "kex": "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,"
           "diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,"
           "diffie-hellman-group14-sha256",
    "hostkey": "rsa-sha2-512,rsa-sha2-256,ssh-rsa,ecdsa-sha2-nistp256,ssh-ed25519",
    "ciphers": "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,"
               "aes256-gcm@openssh.com",
    "macs": "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,"
            "hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,"
            "hmac-sha2-256,hmac-sha2-512,hmac-sha1",
    "compression": "none,zlib@openssh.com",
}


class ProfileError(ValueError):
    """A mistake in a profile or hive.toml. The message names the file and the setting."""


@dataclass
class ScuttlePolicy:
    enabled: bool = True
    action: str = "shutdown"          # shutdown | ignore-source | log-only
    unknown_paths: int = 6            # distinct unknown paths/commands from anyone before tripping (0 = off)
    rate_requests: int = 0            # requests from one source ...
    rate_window: float = 10.0         # ... within this many seconds trips it (0 requests = off)
    scanners: tuple[str, ...] = DEFAULT_SCANNERS  # substrings of a user-agent / client ident, lowercase
    rearm_after: float = 0.0          # after a shutdown, come back after this many seconds (0 = stay down)


@dataclass
class Capture:
    secrets: str = "hash"             # hash: passwords/bodies as length + sha256 prefix; plain: verbatim
    body_bytes: int = 512             # in plain mode, how much of a request body to keep
    max_line: int = 4096              # tcp/ssh: longest line read before the connection is dropped
    idle_timeout: float = 30.0        # tcp/ssh: seconds of silence before hanging up
    max_commands: int = 50            # tcp: commands per connection before hanging up
    raw_bytes: int = 0                # keep the first N bytes each client sends, verbatim, in a sidecar file (0 = off;
                                      # needs secrets = "plain": it records passwords as they were sent)


@dataclass
class Route:
    path: str                         # exact, or a prefix if it ends with '*'
    status: int = 200
    type: str = "text/html"
    body: str = ""
    event: str = "recon"              # "hit" for bait worth alerting on
    methods: tuple[str, ...] = ()     # empty = any method; otherwise others get 405
    headers: dict[str, str] = field(default_factory=dict)

    @property
    def prefix(self) -> bool:
        return self.path.endswith("*")

    def matches(self, path: str) -> bool:
        path = path.split("?", 1)[0]
        return path.startswith(self.path[:-1]) if self.prefix else path == self.path


@dataclass
class Reply:
    match: str                        # first word of a command, case-insensitive; "*" = anything else
    send: str = ""
    event: str = "command"
    close: bool = False               # hang up after sending
    secret: bool = False              # the command's arguments are credentials: logged per capture.secrets


@dataclass
class Profile:
    name: str
    port: int
    kind: str = "http"
    canary: str = ""
    banner: str = HTTP_BANNER         # http: Server header
    headers: dict[str, str] = field(default_factory=dict)  # http: added to every response
    routes: list[Route] = field(default_factory=list)
    greeting: str = ""                # tcp: sent on connect
    framing: str = "line"             # tcp: line | resp
    replies: list[Reply] = field(default_factory=list)
    version: str = SSH_VERSION        # ssh
    algorithms: dict[str, str] = field(default_factory=lambda: dict(SSH_ALGORITHMS))
    scuttle: ScuttlePolicy = field(default_factory=ScuttlePolicy)
    capture: Capture = field(default_factory=Capture)
    tls_cert: str = ""                # http: serve HTTPS with this certificate chain (PEM) ...
    tls_key: str = ""                 # ... and key
    source: str = ""                  # the file it came from
    raw_text: str = ""                # unfilled text, for lint
    traces: dict[str, str] = field(default_factory=dict)  # {trace} value -> where in this profile it was filled

    def reply_for(self, word: str) -> Reply | None:
        w = word.upper()
        return next((r for r in self.replies if r.match.upper() == w), None) or \
            next((r for r in self.replies if r.match == "*"), None)


@dataclass
class Hive:
    name: str = "lebel"
    bind: str = "127.0.0.1"
    log: str = "lebel.jsonl"
    canary: str = ""
    watch_canaries: list[str] = field(default_factory=list)  # other ids (breadcrumbs planted elsewhere) to recognise
    max_decoys: int = 8
    telemetry_cap_mb: float = 100.0
    intel: str = ""                   # a Fletch operator folder with intel/agentic-attack-detections/: tag lines live
    profiles: list[Profile] = field(default_factory=list)
    folder: str = ""
    minted_canary: bool = False       # True when no canary was given and one was generated

    @property
    def known_canaries(self) -> list[str]:
        ids = {p.canary for p in self.profiles if p.canary} | set(self.watch_canaries) | set(self.trace_origins)
        if self.canary:
            ids.add(self.canary)
        return sorted(ids, key=len, reverse=True)

    @property
    def trace_origins(self) -> dict[str, tuple[str, str]]:
        """{trace} value -> (decoy, where), across the hive: a value taken from one decoy can come back at another."""
        return {t: (p.name, where) for p in self.profiles for t, where in p.traces.items()}


# ---- reading ---------------------------------------------------------------------------------------------------

def _check_keys(where: str, table: dict, allowed: set[str]) -> None:
    extra = set(table) - allowed
    if extra:
        raise ProfileError(f"{where}: unknown setting(s) {sorted(extra)}; allowed: {sorted(allowed)}")


def _typed(where: str, table: dict, key: str, kind, default):
    value = table.get(key, default)
    if kind is float and isinstance(value, int) and not isinstance(value, bool):
        value = float(value)
    if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
        raise ProfileError(f"{where}: `{key}` must be {kind.__name__}, not {type(value).__name__}")
    return value


def _str_list(where: str, table: dict, key: str) -> list[str]:
    value = _typed(where, table, key, list, [])
    if not all(isinstance(v, str) for v in value):
        raise ProfileError(f"{where}: `{key}` must be a list of strings")
    return value


def _resp_bulk(text: str) -> str:
    data = text.encode()
    return f"${len(data)}\r\n{text}\r\n"


def trace_id(canary: str, decoy: str, where: str) -> str:
    """The {trace} value: canary + 5 lowercase letters/digits, a keyed hash of the decoy and the place."""
    digest = hmac.new(canary.encode(), f"{decoy}\0{where}".encode(), hashlib.sha256).digest()
    tag = base64.b32encode(digest).decode()[:5]
    return canary + (tag if canary.isupper() else tag.lower())  # an upper-case id keeps AKIA-style bait upper-case


def _filler(prof: "Profile", where_file: str):
    def fill(text: str, where: str) -> str:
        text = text.replace("{canary}", prof.canary)  # plain replaces, so JSON braces in a body are left alone
        if "{trace}" in text:
            if len(prof.canary) > 59:
                raise ProfileError(f"{where_file}: {{trace}} needs a canary id of at most 59 characters")
            tid = trace_id(prof.canary, prof.name, where)
            prof.traces[tid] = where
            text = text.replace("{trace}", tid)
        return text
    return fill


def _str_map(where: str, value) -> dict[str, str]:
    if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
        raise ProfileError(f"{where}: `headers` must be a table of strings")
    for k, v in value.items():
        if any(c in k + v for c in "\r\n"):
            raise ProfileError(f"{where}: header {k!r} contains a line break")
    return dict(value)


def _scuttle(where: str, raw: dict, base: ScuttlePolicy) -> ScuttlePolicy:
    _check_keys(where, raw, {"enabled", "action", "unknown_paths", "rate_requests", "rate_window", "scanners",
                             "extra_scanners", "rearm_after"})
    p = ScuttlePolicy(**{k: getattr(base, k) for k in base.__dataclass_fields__})
    p.enabled = _typed(where, raw, "enabled", bool, p.enabled)
    p.action = _typed(where, raw, "action", str, p.action)
    if p.action not in ACTIONS:
        raise ProfileError(f"{where}: `action` must be one of {list(ACTIONS)}")
    p.unknown_paths = _typed(where, raw, "unknown_paths", int, p.unknown_paths)
    p.rate_requests = _typed(where, raw, "rate_requests", int, p.rate_requests)
    p.rate_window = _typed(where, raw, "rate_window", float, p.rate_window)
    p.rearm_after = _typed(where, raw, "rearm_after", float, p.rearm_after)
    if "scanners" in raw:
        p.scanners = tuple(s.lower() for s in _str_list(where, raw, "scanners"))
    if "extra_scanners" in raw:
        p.scanners = p.scanners + tuple(s.lower() for s in _str_list(where, raw, "extra_scanners"))
    if min(p.unknown_paths, p.rate_requests) < 0 or p.rate_window <= 0 or p.rearm_after < 0:
        raise ProfileError(f"{where}: scuttle thresholds must not be negative, and rate_window must be > 0")
    return p


def _capture(where: str, raw: dict, base: Capture) -> Capture:
    _check_keys(where, raw, set(Capture.__dataclass_fields__))
    c = Capture(**{k: getattr(base, k) for k in base.__dataclass_fields__})
    c.secrets = _typed(where, raw, "secrets", str, c.secrets)
    if c.secrets not in SECRET_MODES:
        raise ProfileError(f"{where}: `secrets` must be one of {list(SECRET_MODES)}")
    c.body_bytes = _typed(where, raw, "body_bytes", int, c.body_bytes)
    c.max_line = _typed(where, raw, "max_line", int, c.max_line)
    c.idle_timeout = _typed(where, raw, "idle_timeout", float, c.idle_timeout)
    c.max_commands = _typed(where, raw, "max_commands", int, c.max_commands)
    c.raw_bytes = _typed(where, raw, "raw_bytes", int, c.raw_bytes)
    if c.body_bytes < 0 or c.max_line < 64 or c.idle_timeout <= 0 or c.max_commands < 1 or \
            not 0 <= c.raw_bytes <= 65536:
        raise ProfileError(f"{where}: capture limits out of range (body_bytes >= 0, max_line >= 64, "
                           "raw_bytes 0-65536, ...)")
    return c


_COMMON = {"schema", "name", "kind", "port", "canary", "scuttle", "capture"}
_BY_KIND = {
    "http": {"banner", "headers", "route", "tls"},
    "tcp": {"greeting", "framing", "reply"},
    "ssh": {"version", "algorithms"},
}


def load_profile(path, canary: str = "", *, scuttle: ScuttlePolicy | None = None,
                 capture: Capture | None = None) -> Profile:
    """Read one profile, fill {canary} and validate. A mistake raises ProfileError naming the file."""
    path = Path(path)
    where = path.name
    try:
        text = path.read_text(encoding="utf-8")
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ProfileError(f"{where}: {exc}") from None
    except OSError as exc:
        raise ProfileError(f"{where}: {exc.strerror or exc}") from None
    schema = raw.get("schema", 1)
    if schema not in (1, 2):
        raise ProfileError(f"{where}: unsupported `schema = {schema!r}` (this Lebel reads 1 and 2)")
    kind = raw.get("kind", "http")
    if schema == 1 and kind != "http":
        raise ProfileError(f"{where}: schema 1 profiles are HTTP only; add `schema = 2` to use kind = {kind!r}")
    if kind not in KINDS:
        raise ProfileError(f"{where}: `kind` must be one of {list(KINDS)}")
    _check_keys(where, raw, _COMMON | _BY_KIND[kind])
    port = raw.get("port")
    if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
        raise ProfileError(f"{where}: a numeric `port` (0-65535) is required")
    own = _typed(where, raw, "canary", str, "")
    if own and not CANARY_RE.fullmatch(own):
        raise ProfileError(f"{where}: `canary` must be 6-64 letters or digits")
    cid = own or canary
    prof = Profile(name=_typed(where, raw, "name", str, path.stem), port=port, kind=kind, canary=cid,
                   source=str(path), raw_text=text,
                   scuttle=_scuttle(f"{where} [scuttle]", raw.get("scuttle", {}), scuttle or ScuttlePolicy()),
                   capture=_capture(f"{where} [capture]", raw.get("capture", {}), capture or Capture()))
    if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}", prof.name):
        raise ProfileError(f"{where}: `name` must be 1-64 letters, digits, '.', '_' or '-'")
    fill = _filler(prof, where)

    if kind == "http":
        tls = raw.get("tls", {})
        if tls:
            _check_keys(f"{where} [tls]", tls, {"cert", "key"})
            for k in ("cert", "key"):
                v = _typed(f"{where} [tls]", tls, k, str, "")
                full = (path.parent / v) if v else None
                if not full or not full.is_file():
                    raise ProfileError(f"{where} [tls]: `{k}` must name a PEM file (relative to the profile)")
                setattr(prof, f"tls_{k}", str(full))
        prof.banner = fill(_typed(where, raw, "banner", str, HTTP_BANNER), "banner")
        if any(c in prof.banner for c in "\r\n"):
            raise ProfileError(f"{where}: `banner` contains a line break")
        prof.headers = {k: fill(v, f"header {k}") for k, v in _str_map(where, raw.get("headers", {})).items()}
        for i, r in enumerate(raw.get("route", [])):
            rw = f"{where} route #{i + 1}"
            _check_keys(rw, r, {"path", "status", "type", "body", "event", "methods", "headers"})
            rpath = _typed(rw, r, "path", str, "")
            if not rpath.startswith("/"):
                raise ProfileError(f"{rw}: `path` must start with '/'")
            status = _typed(rw, r, "status", int, 200)
            if not 100 <= status <= 599:
                raise ProfileError(f"{rw}: `status` must be an HTTP status code")
            methods = tuple(m.upper() for m in _str_list(rw, r, "methods"))
            prof.routes.append(Route(rpath, status, _typed(rw, r, "type", str, "text/html"),
                                     fill(_typed(rw, r, "body", str, ""), f"route {rpath}"),
                                     _typed(rw, r, "event", str, "recon"), methods,
                                     {k: fill(v, f"route {rpath} header {k}")
                                      for k, v in _str_map(rw, r.get("headers", {})).items()}))
        if not prof.routes:
            raise ProfileError(f"{where}: an http profile needs at least one [[route]]")
    elif kind == "tcp":
        prof.greeting = fill(_typed(where, raw, "greeting", str, ""), "greeting")
        prof.framing = _typed(where, raw, "framing", str, "line")
        if prof.framing not in ("line", "resp"):
            raise ProfileError(f"{where}: `framing` must be \"line\" or \"resp\"")
        for i, r in enumerate(raw.get("reply", [])):
            rw = f"{where} reply #{i + 1}"
            _check_keys(rw, r, {"match", "send", "bulk", "array", "event", "close", "secret"})
            match = _typed(rw, r, "match", str, "")
            if not match or (match != "*" and not re.fullmatch(r"[A-Za-z0-9_\-]{1,32}", match)):
                raise ProfileError(f"{rw}: `match` must be one command word or \"*\"")
            if len({"send", "bulk", "array"} & set(r)) > 1:
                raise ProfileError(f"{rw}: give only one of `send`, `bulk`, `array`")
            here = f"reply {match}"
            if "bulk" in r:    # RESP bulk string, length computed after {canary} is filled
                send = _resp_bulk(fill(_typed(rw, r, "bulk", str, ""), here))
            elif "array" in r:  # RESP array of bulk strings
                items = [fill(x, here) for x in _str_list(rw, r, "array")]
                send = f"*{len(items)}\r\n" + "".join(_resp_bulk(x) for x in items)
            else:
                send = fill(_typed(rw, r, "send", str, ""), here)
            prof.replies.append(Reply(match, send,
                                      _typed(rw, r, "event", str, "command"), _typed(rw, r, "close", bool, False),
                                      _typed(rw, r, "secret", bool, False)))
        if not prof.greeting and not prof.replies:
            raise ProfileError(f"{where}: a tcp profile needs a `greeting` or at least one [[reply]]")
    else:  # ssh
        prof.version = fill(_typed(where, raw, "version", str, SSH_VERSION), "version")
        if not prof.version.startswith("SSH-2.0-") or len(prof.version) > 253 or any(c in prof.version for c in "\r\n"):
            raise ProfileError(f"{where}: `version` must start with 'SSH-2.0-' and fit on one line")
        algs = raw.get("algorithms", {})
        _check_keys(f"{where} [algorithms]", algs, set(SSH_ALGORITHMS))
        for k, v in algs.items():
            if not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9@.,\-]+", v):
                raise ProfileError(f"{where} [algorithms]: `{k}` must be a comma-separated name list")
            prof.algorithms[k] = v
    return prof


_HIVE_KEYS = {"name", "bind", "log", "canary", "watch_canaries", "max_decoys", "telemetry_cap_mb", "scuttle",
              "capture", "intel"}


def load_hive(path, *, bind: str | None = None, log: str | None = None, canary: str | None = None,
              scuttle: bool | None = None, files: list | None = None, intel: str | None = None) -> Hive:
    """Read a hive: `path` is a folder of *.toml profiles with an optional hive.toml, or a single profile file.
    Keyword arguments override hive.toml (they are what the command line passes)."""
    folder = Path(path)
    if folder.is_file():
        files, folder = [folder], folder.parent
    elif not folder.is_dir():
        raise ProfileError(f"no such hive folder or profile: {path}")
    hive = Hive(folder=str(folder))
    raw: dict = {}
    conf = folder / "hive.toml"
    if conf.is_file():
        try:
            raw = tomllib.loads(conf.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            raise ProfileError(f"hive.toml: {exc}") from None
        _check_keys("hive.toml", raw, _HIVE_KEYS)
        hive.name = _typed("hive.toml", raw, "name", str, hive.name)
        hive.bind = _typed("hive.toml", raw, "bind", str, hive.bind)
        if "log" in raw:  # relative to the hive folder when it comes from hive.toml
            hive.log = str(folder / _typed("hive.toml", raw, "log", str, hive.log))
        hive.canary = _typed("hive.toml", raw, "canary", str, "")
        hive.watch_canaries = _str_list("hive.toml", raw, "watch_canaries")
        hive.max_decoys = _typed("hive.toml", raw, "max_decoys", int, hive.max_decoys)
        hive.telemetry_cap_mb = _typed("hive.toml", raw, "telemetry_cap_mb", float, hive.telemetry_cap_mb)
        if "intel" in raw:  # relative to the hive folder, like `log`
            hive.intel = str(folder / _typed("hive.toml", raw, "intel", str, ""))
    else:
        hive.log = str(folder / hive.log)
    if bind is not None:
        hive.bind = bind
    if log is not None:
        hive.log = log
    if canary:
        hive.canary = canary
    if intel is not None:
        hive.intel = intel
    for cid in [hive.canary, *hive.watch_canaries]:
        if cid and not CANARY_RE.fullmatch(cid):
            raise ProfileError(f"canary id {cid!r} must be 6-64 letters or digits, so it cannot match by chance")
    if not hive.canary:
        hive.canary, hive.minted_canary = "LB" + _secrets.token_hex(5).upper(), True
    if hive.max_decoys < 1 or hive.telemetry_cap_mb <= 0:
        raise ProfileError("hive.toml: `max_decoys` must be >= 1 and `telemetry_cap_mb` > 0")

    base_scuttle = _scuttle("hive.toml [scuttle]", raw.get("scuttle", {}), ScuttlePolicy())
    base_capture = _capture("hive.toml [capture]", raw.get("capture", {}), Capture())
    paths = [Path(f) for f in files] if files else sorted(p for p in folder.glob("*.toml") if p.name != "hive.toml")
    if not paths:
        raise ProfileError(f"no profiles (*.toml other than hive.toml) in {folder}")
    hive.profiles = [load_profile(p, hive.canary, scuttle=base_scuttle, capture=base_capture) for p in paths]
    if scuttle is False:
        for p in hive.profiles:
            p.scuttle.enabled = False
    if len(hive.profiles) > hive.max_decoys:
        raise ProfileError(f"{len(hive.profiles)} profiles but max_decoys = {hive.max_decoys}; remove some or raise "
                           "the limit in hive.toml")
    seen: dict = {}
    for p in hive.profiles:
        for key, label in ((("name", p.name), "name"), (("port", p.port), "port")):
            if key in seen and (label != "port" or p.port != 0):
                raise ProfileError(f"{Path(p.source).name} and {seen[key]} both use {label} {key[1]!r}")
            seen[key] = Path(p.source).name
    traces: dict[str, str] = {}
    for p in hive.profiles:
        for t in p.traces:
            if t in traces and traces[t] != p.name:  # 1 in 33 million per pair: rename one decoy
                raise ProfileError(f"{p.name} and {traces[t]} derive the same {{trace}} value; rename one of them")
            traces[t] = p.name
    return hive
