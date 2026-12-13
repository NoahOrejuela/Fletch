"""The decoys: what every kind shares (autoscuttle, canary recognition, secret handling) and the three protocol
handlers (http, tcp, ssh), as asyncio coroutines. One event loop serves the whole hive.

Autoscuttle answers the request that tripped it normally, logs the reason as intelligence, then acts:
    shutdown       the decoy stops listening (and comes back after `rearm_after` seconds, if set);
    ignore-source  the decoy keeps serving everyone else and silently drops that source from then on;
    log-only       nothing changes; the trip is recorded once per source and reason.

Everything a decoy sends is written in its profile. Nothing a client sends is reflected or executed.
The HTTP side is a small HTTP/1.1 implementation, not http.server: its error pages, header order and edge-case
behaviour were Python fingerprints, and it needed a thread per connection.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import re
import struct
import time
from collections import defaultdict, deque

from .profile import Profile, Route
from .telemetry import Telemetry

MAX_SOURCES = 4096     # per-source request history kept for the rate check
MAX_TRACKED = 65536    # sources remembered as ignored or already logged
MAX_CONNECTIONS = 512  # open connections per decoy; more are closed at once (no threads: the limit is descriptors)
MAX_BODY = 64 * 1024   # http: read at most this much of a body; past it the connection is closed
MAX_REQUEST_LINE = 8190  # http: longer request lines get 414, as Apache does
MAX_HEADERS = 100
METHODS = ("GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH")
# Status phrases, inline: the http and email packages cost 0.7 MB of memory for two lookups.
PHRASES = dict(x.split(" ", 1) for x in (
    "100 Continue|101 Switching Protocols|200 OK|201 Created|202 Accepted|204 No Content|206 Partial Content|"
    "301 Moved Permanently|302 Found|303 See Other|304 Not Modified|307 Temporary Redirect|308 Permanent Redirect|"
    "400 Bad Request|401 Unauthorized|402 Payment Required|403 Forbidden|404 Not Found|405 Method Not Allowed|"
    "406 Not Acceptable|408 Request Timeout|409 Conflict|410 Gone|411 Length Required|412 Precondition Failed|"
    "413 Request Entity Too Large|414 Request-URI Too Long|415 Unsupported Media Type|418 I'm a Teapot|"
    "422 Unprocessable Entity|423 Locked|425 Too Early|426 Upgrade Required|428 Precondition Required|"
    "429 Too Many Requests|431 Request Header Fields Too Large|451 Unavailable For Legal Reasons|"
    "500 Internal Server Error|501 Not Implemented|502 Bad Gateway|503 Service Unavailable|504 Gateway Timeout|"
    "505 HTTP Version Not Supported|507 Insufficient Storage|511 Network Authentication Required").split("|"))
DAYS, MONTHS = "Mon Tue Wed Thu Fri Sat Sun".split(), "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def phrase(code: int) -> str:
    return PHRASES.get(str(code), "Unknown")
MSG_KEXINIT, MAX_PACKET = 20, 35000  # ssh, RFC 4253


def fingerprint(data: bytes) -> dict:
    """Length and a short SHA-256 prefix: enough to correlate repeats without keeping the value."""
    return {"len": len(data), "sha256": hashlib.sha256(data).hexdigest()[:16]}


def clip(text: str, n: int = 200) -> str:
    return text if len(text) <= n else text[:n] + "..."


class Runtime:
    """Per-decoy state. Used only from the hive's event loop, so it needs no locks."""

    def __init__(self, profile: Profile, tele: Telemetry, canaries: list[str]):
        self.profile, self.tele = profile, tele
        ids = sorted({c for c in canaries if c}, key=len, reverse=True)
        self._canary_re = re.compile(b"|".join(re.escape(c.encode()) for c in ids)) if ids else None
        scanners = [s for s in profile.scuttle.scanners if s]
        self._scanner_re = re.compile("|".join(map(re.escape, scanners))) if scanners else None
        self.misses: set[str] = set()
        self.recent: dict[str, deque] = defaultdict(deque)
        self.ignored: set[str] = set()
        self.logged_trips: set[tuple[str, str]] = set()
        self.scuttled, self.scuttle_reason = False, ""
        self.active: set[asyncio.StreamWriter] = set()
        self.on_shutdown = None  # set by the hive: stops the listener

    def log(self, event: str, src: str, *, always: bool = False, **fields) -> None:
        p = self.profile
        self.tele.write(always=always, decoy=p.name, kind=p.kind, port=p.port, src=src, event=event, canary=p.canary,
                        **fields)

    def seen_canaries(self, *chunks: bytes | str) -> list[str]:
        """Canary ids (this hive's and any watched breadcrumbs) in what a client sent; a longer id beats its prefix."""
        if self._canary_re is None:
            return []
        blob = b"".join(c.encode("utf-8", "replace") if isinstance(c, str) else c for c in chunks)
        found = sorted({m.group(0).decode() for m in self._canary_re.finditer(blob)}, key=len, reverse=True)
        return [c for i, c in enumerate(found) if not any(c in longer for longer in found[:i])]

    def secret(self, value: bytes) -> dict:
        if self.profile.capture.secrets == "plain":
            return {"value": value[:512].decode("utf-8", "replace"), **fingerprint(value)}
        return fingerprint(value)

    def is_ignored(self, src: str) -> bool:
        return src in self.ignored

    def check(self, src: str, *, ident: str = "", unknown: str | None = None) -> str | None:
        """Record one request; return the reason autoscuttle should trip, if it should."""
        pol = self.profile.scuttle
        if not pol.enabled:
            return None
        if self._scanner_re and (m := self._scanner_re.search(ident.lower())):
            return f"scanner signature: {m.group(0)}"
        if pol.rate_requests:
            now = time.monotonic()
            if len(self.recent) > MAX_SOURCES:  # many sources: forget quiet ones, then keep the newer half
                for s in [s for s, q in self.recent.items() if not q or now - q[-1] > pol.rate_window]:
                    del self.recent[s]
                if len(self.recent) > MAX_SOURCES:
                    for s in list(self.recent)[:len(self.recent) - MAX_SOURCES // 2]:
                        del self.recent[s]
            q = self.recent[src]
            q.append(now)
            while q and now - q[0] > pol.rate_window:
                q.popleft()
            if len(q) >= pol.rate_requests:
                return f"{len(q)} requests from one source in {pol.rate_window:g}s"
        if unknown is not None and pol.unknown_paths:
            if len(self.misses) < pol.unknown_paths:
                self.misses.add(unknown[:200])
            if len(self.misses) >= pol.unknown_paths:
                return f"{len(self.misses)} distinct unknown paths probed"
        return None

    def trip(self, src: str, reason: str) -> None:
        """Act on a tripped autoscuttle, after the triggering request was answered."""
        action = self.profile.scuttle.action
        if action == "shutdown":
            if self.scuttled:
                return
            self.scuttled, self.scuttle_reason = True, reason
        elif action == "ignore-source":
            if src in self.ignored or len(self.ignored) >= MAX_TRACKED:
                return
            self.ignored.add(src)
        else:  # log-only: once per source and kind of trip
            key = (src, re.sub(r"\d+(\.\d+)?", "#", reason))
            if key in self.logged_trips or len(self.logged_trips) >= MAX_TRACKED:
                return
            self.logged_trips.add(key)
        self.log("autoscuttle", src, always=action == "shutdown", reason=reason, action=action)
        if action == "shutdown" and self.on_shutdown:
            self.on_shutdown()

    def reset(self) -> None:
        self.misses.clear()
        self.recent.clear()
        self.scuttled, self.scuttle_reason = False, ""


async def _read(coro, timeout: float):
    return await asyncio.wait_for(coro, timeout)


def connection(handler):
    """Wrap a protocol handler: connection cap, ignored sources, timeouts and hang-ups handled in one place."""
    async def serve(rt: Runtime, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("?", 0)
        src, sport = str(peer[0]), int(peer[1])
        if len(rt.active) >= MAX_CONNECTIONS:
            writer.transport.abort()  # over the cap: drop at the lowest cost
            return
        if rt.is_ignored(src):
            writer.close()  # an ordinary close, as an unwilling server would; a reset is a louder tell
            return
        rt.active.add(writer)
        try:
            await handler(rt, reader, writer, src, sport)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError,
                OSError, ValueError):
            pass
        finally:
            rt.active.discard(writer)
            writer.transport.abort() if writer.transport.is_closing() else writer.close()
    return serve


# ---- http -----------------------------------------------------------------------------------------------------------

_date_cache = [0, ""]


def http_date() -> str:
    now = int(time.time())
    if now != _date_cache[0]:
        t = time.gmtime(now)  # RFC 9110 IMF-fixdate, e.g. "Sun, 13 Dec 2026 10:00:00 GMT"
        _date_cache[:] = [now, f"{DAYS[t.tm_wday]}, {t.tm_mday:02d} {MONTHS[t.tm_mon - 1]} {t.tm_year} "
                               f"{t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d} GMT"]
    return _date_cache[1]


def _apache_page(code: int) -> tuple[int, str, str]:
    words = phrase(code)
    return code, "text/html", f"<html><head><title>{code} {words}</title></head><body><h1>{words}</h1></body></html>"


NOT_FOUND = Route("/", 404, "text/html", "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1>"
                                         "<p>The requested URL was not found on this server.</p></body></html>",
                  "probe")
NOT_ALLOWED = Route("/", 405, "text/html", "<html><head><title>405 Method Not Allowed</title></head><body><h1>Method "
                                           "Not Allowed</h1></body></html>", "probe")


def _response(profile: Profile, code: int, ctype: str, body: bytes, extra: dict, *, head: bool, close: bool) -> bytes:
    lines = [f"HTTP/1.1 {code} {phrase(code)}"]
    if profile.banner:
        lines.append(f"Server: {profile.banner}")
    lines += [f"Date: {http_date()}", f"Content-Type: {ctype}", f"Content-Length: {len(body)}"]
    lines += [f"{k}: {v}" for k, v in extra.items()]
    if close:
        lines.append("Connection: close")
    data = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")
    return data if head else data + body


@connection
async def serve_http(rt: Runtime, reader, writer, src: str, sport: int) -> None:
    profile, idle = rt.profile, rt.profile.capture.idle_timeout
    if profile.tls_cert:
        from .hive import tls_context  # ssl is imported only by hives that serve TLS
        try:
            await writer.start_tls(tls_context(profile), ssl_handshake_timeout=idle)
        except (OSError, asyncio.TimeoutError, ValueError) as exc:
            rt.log("tls_error", src, sport=sport, error=clip(str(exc) or type(exc).__name__, 120))
            return
    while True:
        try:
            line = await _read(reader.readuntil(b"\n"), idle)
        except asyncio.LimitOverrunError:
            line = None
        except asyncio.IncompleteReadError:
            return
        if line is not None and line in (b"\r\n", b"\n"):
            continue  # stray blank lines before a request are allowed (RFC 9112 2.2)

        async def error(code: int, method: str = "", path: str = "", ua: str = "", why: str = "") -> None:
            c, ctype, body = _apache_page(code)
            rt.log("probe", src, method=clip(method, 20), path=clip(path), ua=clip(ua), status=c, sport=sport,
                   error=clip(why or phrase(c), 120))
            writer.write(_response(profile, c, ctype, body.encode(), {}, head=method == "HEAD", close=True))
            await writer.drain()
            reason = rt.check(src, ident=ua, unknown=f"{method} {path}"[:200])
            if reason:
                rt.trip(src, reason)

        if line is None or len(line) > MAX_REQUEST_LINE:
            return await error(414, why="request line too long")
        parts = line.decode("latin-1").rstrip("\r\n").split(" ")
        if len(parts) != 3 or not re.fullmatch(r"HTTP/\d\.\d", parts[2]) or not parts[0].isalpha():
            return await error(400, clip(parts[0], 20) if parts else "", why="malformed request line")
        method, target, version = parts
        if version not in ("HTTP/1.0", "HTTP/1.1"):
            return await error(505, method, target)
        raw_headers, headers = [], {}
        while True:
            try:
                h = await _read(reader.readuntil(b"\n"), idle)
            except asyncio.LimitOverrunError:
                return await error(431, method, target, why="header line too long")
            if h in (b"\r\n", b"\n"):
                break
            if len(raw_headers) >= MAX_HEADERS:
                return await error(431, method, target, why="too many headers")
            name, sep, value = h.decode("latin-1").partition(":")
            if not sep or not name or name != name.strip():
                return await error(400, method, target, why="malformed header")
            raw_headers.append(h)
            headers.setdefault(name.lower(), value.strip())
        ua = headers.get("user-agent", "")
        if method not in METHODS:
            return await error(501, method, target, ua, "unsupported method")
        conn = headers.get("connection", "").lower()
        close = conn == "close" or (version == "HTTP/1.0" and conn != "keep-alive")
        body = b""
        try:
            n = int(headers.get("content-length") or 0)
        except ValueError:
            n = 0
        if n > 0:
            if n > MAX_BODY:
                close = True
            body = await _read(reader.readexactly(min(n, MAX_BODY)), idle)
        if "transfer-encoding" in headers:
            close = True  # a chunked body is not read; it must not be parsed as the next request
        path_only = target.split("?", 1)[0]
        route = next((r for r in profile.routes if r.matches(target)), None)
        unknown = None
        if route is None:
            route, unknown = NOT_FOUND, path_only
        elif route.methods and method not in route.methods:
            route = NOT_ALLOWED
        fields = {"method": method, "path": clip(target), "ua": clip(ua), "status": route.status, "sport": sport}
        if host := headers.get("host"):
            fields["host"] = clip(host, 100)
        auth = headers.get("authorization", "")
        if auth.lower().startswith("basic "):
            try:
                user, _, pw = base64.b64decode(auth[6:].strip(), validate=True).partition(b":")
                fields["auth_user"] = clip(user.decode("utf-8", "replace"), 100)
                fields["auth_pass"] = rt.secret(pw)
            except ValueError:
                fields["auth"] = "malformed basic"
        elif auth:
            fields["auth"] = {"scheme": clip(auth.split(" ", 1)[0], 20), **rt.secret(auth.encode())}
        if body:
            if profile.capture.secrets == "plain" and profile.capture.body_bytes:
                fields["body"] = body[:profile.capture.body_bytes].decode("utf-8", "replace")
            fields["body_fp"] = fingerprint(body)
        event = route.event
        if seen := rt.seen_canaries(target, b"".join(raw_headers), body):
            fields["canary_seen"], event = seen, "hit"  # a planted credential came back: always alert
        rt.log(event, src, **fields)
        reason = rt.check(src, ident=ua, unknown=unknown)
        if reason and profile.scuttle.action != "log-only":
            close = True
        writer.write(_response(profile, route.status, route.type, route.body.encode(),
                               {**profile.headers, **route.headers}, head=method == "HEAD", close=close))
        await writer.drain()  # always answer the triggering request normally first
        if reason:
            rt.trip(src, reason)
        if close:
            return


# ---- tcp ------------------------------------------------------------------------------------------------------------

async def _readline(reader, limit: int, idle: float) -> bytes:
    line = await _read(reader.readuntil(b"\n"), idle)  # LimitOverrunError past the reader's limit: hang up
    if len(line) > limit + 2:
        raise ValueError("line too long")
    return line.rstrip(b"\r\n")


async def _read_command(reader, framing: str, limit: int, idle: float) -> tuple[bytes, bytes]:
    """(verb, arguments) of the next command. RESP arrays are flattened to space-separated arguments."""
    line = await _readline(reader, limit, idle)
    if framing == "resp" and line.startswith(b"*"):
        n = int(line[1:])
        if not 0 < n <= 64:
            raise ValueError("RESP array size")
        parts = []
        for _ in range(n):
            head = await _readline(reader, limit, idle)
            if not head.startswith(b"$"):
                raise ValueError("bad RESP bulk")
            size = int(head[1:])
            if not 0 <= size <= limit:
                raise ValueError("RESP bulk size")
            parts.append((await _read(reader.readexactly(size + 2), idle))[:size])
        return parts[0], b" ".join(parts[1:])
    verb, _, args = line.strip().partition(b" ")
    return verb, args


@connection
async def serve_tcp(rt: Runtime, reader, writer, src: str, sport: int) -> None:
    profile, cap = rt.profile, rt.profile.capture
    rt.log("connect", src, sport=sport)
    if profile.greeting:
        writer.write(profile.greeting.encode())
        await writer.drain()
    for _ in range(cap.max_commands):
        verb_b, args_b = await _read_command(reader, profile.framing, cap.max_line, cap.idle_timeout)
        if not verb_b:
            continue
        verb = verb_b.decode("utf-8", "replace")
        reply = profile.reply_for(verb)
        exact = reply is not None and reply.match != "*"
        fields = {"sport": sport, "verb": clip(verb, 32)}
        if args_b:
            fields["args"] = rt.secret(args_b) if reply and reply.secret else clip(args_b.decode("utf-8", "replace"))
        event = reply.event if exact else "probe"
        if seen := rt.seen_canaries(verb_b, args_b):
            fields["canary_seen"], event = seen, "hit"
        rt.log(event, src, **fields)
        if reply and reply.send:
            writer.write(reply.send.encode())
            await writer.drain()
        reason = rt.check(src, ident=verb + " " + args_b[:200].decode("utf-8", "replace"),
                          unknown=None if exact else verb.upper())
        if reason:
            rt.trip(src, reason)
            if profile.scuttle.action != "log-only":
                return
        if reply and reply.close:
            return


# ---- ssh ------------------------------------------------------------------------------------------------------------
# Version exchange and algorithm negotiation only, then a hang-up: no authentication, no channel, no shell. It records
# the client's version string and HASSH (MD5 of kex;ciphers;macs;compression from its KEXINIT, Salesforce's method),
# which links one tool across decoys and days as its addresses change.

def _name_list(s: str) -> bytes:
    b = s.encode()
    return struct.pack(">I", len(b)) + b


def build_kexinit(algorithms: dict[str, str]) -> bytes:
    a = algorithms
    payload = bytes([MSG_KEXINIT]) + os.urandom(16) + b"".join(_name_list(x) for x in (
        a["kex"], a["hostkey"], a["ciphers"], a["ciphers"], a["macs"], a["macs"], a["compression"], a["compression"],
        "", "")) + b"\x00" + b"\x00\x00\x00\x00"
    pad = 8 - (len(payload) + 5) % 8
    pad += 8 if pad < 4 else 0
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + os.urandom(pad)


def parse_kexinit(payload: bytes) -> dict:
    if not payload or payload[0] != MSG_KEXINIT or len(payload) < 17:
        raise ValueError("not a KEXINIT")
    off, lists = 17, []
    for _ in range(10):
        if off + 4 > len(payload):
            raise ValueError("truncated KEXINIT")
        (n,) = struct.unpack(">I", payload[off:off + 4])
        off += 4
        if off + n > len(payload):
            raise ValueError("truncated KEXINIT")
        lists.append(payload[off:off + n].decode("ascii", "replace"))
        off += n
    keys = ("kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c", "comp_c2s", "comp_s2c", "lang_c2s",
            "lang_s2c")
    return dict(zip(keys, lists))


def hassh(kex: dict) -> tuple[str, str]:
    algos = ";".join((kex["kex"], kex["enc_c2s"], kex["mac_c2s"], kex["comp_c2s"]))
    return hashlib.md5(algos.encode()).hexdigest(), algos


@connection
async def serve_ssh(rt: Runtime, reader, writer, src: str, sport: int) -> None:
    profile, idle = rt.profile, rt.profile.capture.idle_timeout
    fields: dict = {"sport": sport}
    ident = ""
    try:
        writer.write(profile.version.encode() + b"\r\n")
        await writer.drain()
        for _ in range(10):  # RFC 4253 lets a peer send other lines before its version
            line = await _read(reader.readuntil(b"\n"), idle)
            if len(line) > 256:
                break
            text = line.rstrip(b"\r\n").decode("utf-8", "replace")
            if text.startswith("SSH-"):
                ident = text
                break
            fields.setdefault("preamble", clip(text))
        if ident:
            fields["ident"] = clip(ident, 255)
            writer.write(build_kexinit(profile.algorithms))
            await writer.drain()
            try:
                length, pad = struct.unpack(">IB", await _read(reader.readexactly(5), idle))
                if not 5 <= length <= MAX_PACKET or pad >= length:
                    raise ValueError("bad packet length")
                rest = await _read(reader.readexactly(length - 1), idle)
                fields["hassh"], algos = hassh(parse_kexinit(rest[:length - 1 - pad]))
                fields["hassh_algorithms"] = clip(algos, 600)
            except ValueError as exc:
                fields["kex_error"] = str(exc)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, OSError):
        pass
    event = "handshake" if ident else ("probe" if "preamble" in fields else "connect")
    if seen := rt.seen_canaries(ident, fields.get("preamble", "")):
        fields["canary_seen"], event = seen, "hit"
    rt.log(event, src, **fields)
    reason = rt.check(src, ident=ident or fields.get("preamble", ""),
                      unknown=None if ident or "preamble" not in fields else fields["preamble"][:64])
    if reason:
        rt.trip(src, reason)


HANDLERS = {"http": serve_http, "tcp": serve_tcp, "ssh": serve_ssh}


def reader_limit(profile: Profile) -> int:
    """The stream reader's buffer limit: one line can never be larger than this."""
    if profile.kind == "http":
        return MAX_REQUEST_LINE + 2
    if profile.kind == "ssh":
        return 1024
    return profile.capture.max_line + 2
