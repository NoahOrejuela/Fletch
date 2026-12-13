"""The decoys: what every kind shares (autoscuttle, canary recognition, secret handling) and the three protocol
handlers (http, tcp, ssh), as asyncio coroutines. One event loop serves the whole hive.

Autoscuttle answers the request that tripped it normally, logs the reason as intelligence, then acts:
    shutdown       the decoy stops listening (and comes back after `rearm_after` seconds, if set);
    ignore-source  the decoy keeps serving everyone else and silently drops that source from then on;
    log-only       nothing changes; the trip is recorded once per source and reason.

Everything a decoy sends is written in its profile. Nothing a client sends is reflected or executed.
The HTTP side is a small HTTP/1.1 implementation, not http.server: its error pages, header order and edge-case
behaviour were Python fingerprints, and it needed a thread per connection.

Every connection is a `Conn`: an id (`cid`) on each of its lines, its byte counts and timing, the TCP traits the
kernel saw (Linux), and a TLS ClientHello's JA4 if one arrives, on any decoy. TLS decoys do the handshake themselves
over memory buffers (ssl.MemoryBIO), so the ClientHello can be read before it is answered. A `session` line closes
a connection when there is something its other lines do not say (see Conn.finish).
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import itertools
import os
import re
import struct
import time
from collections import defaultdict, deque

from . import forensics
from .profile import Profile, Route
from .telemetry import Telemetry

MAX_SOURCES = 4096     # per-source request history kept for the rate check
MAX_TRACKED = 65536    # sources remembered as ignored or already logged
MAX_CONNECTIONS = 512  # open connections per decoy; more are closed at once (no threads: the limit is descriptors)
MAX_BODY = 64 * 1024   # http: read at most this much of a body; past it the connection is closed
MAX_REQUEST_LINE = 8190  # http: longer request lines get 414, as Apache does
MAX_HEADERS = 100
MAX_GAPS = 32          # request gaps kept per connection for the session line
SESSION_AFTER = 1.0    # a connection that lasted this long gets a session line even with one request
_RUN = os.urandom(2).hex()  # connection ids are unique within a run and unlikely to repeat across runs
_NEXT = itertools.count(1)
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

    def __init__(self, profile: Profile, tele: Telemetry, canaries: list[str], *,
                 origins: dict[str, tuple[str, str]] | None = None, intel=None, raw: Telemetry | None = None):
        self.profile, self.tele = profile, tele
        self.origins = origins or {}   # {trace} value -> (decoy, where), hive-wide
        self.intel = intel             # LiveIntel, or None
        self.raw = raw if profile.capture.raw_bytes else None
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

    def mark_canaries(self, fields: dict, *chunks: bytes | str) -> bool:
        """Put canary_seen (and where each {trace} value was planted) into fields; True if any came back."""
        seen = self.seen_canaries(*chunks)
        if not seen:
            return False
        fields["canary_seen"] = seen
        origin = [self.origins[c] for c in seen if c in self.origins]
        if origin:
            fields["leaked_from"] = [f"{d}: {w}" for d, w in origin]
            if any(d != self.profile.name for d, _ in origin):
                fields["cross_decoy"] = True  # taken from one decoy, used at another
        return True

    def tag(self, fields: dict, **seen) -> None:
        """Live framework indicators (see intel.py): a match is written at once."""
        if self.intel and (found := self.intel.match(**seen)):
            fields["intel"] = found
            self.tele.urgent = True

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


class Conn:
    """One client connection: its id, byte counts, timing, TCP traits, and fields for its first line."""

    def __init__(self, rt: Runtime, writer, src: str, sport: int):
        self.rt, self.writer, self.src, self.sport = rt, writer, src, sport
        self.cid = f"{_RUN}{next(_NEXT):x}"
        self.t0 = self.last = time.monotonic()
        self.n_in = self.n_out = self.requests = self.logged = 0
        self.gaps: list[int] = []
        self.end = "server"
        self.first: dict = {}  # added to the first line (and the session line): tcp, tls
        tcp = forensics.tcp_info(writer.get_extra_info("socket"))
        if tcp:
            self.first["tcp"] = tcp
        cap = rt.profile.capture.raw_bytes
        self.raw = bytearray() if cap and rt.raw is not None else None
        self.raw_cap = cap

    async def read(self, coro, timeout: float) -> bytes:
        data = await asyncio.wait_for(coro, timeout)
        self.n_in += len(data)
        if self.raw is not None and len(self.raw) < self.raw_cap:
            self.raw += data[:self.raw_cap - len(self.raw)]
        return data

    def exact(self, reader, idle: float):
        return lambda n: self.read(reader.readexactly(n), idle)

    def send(self, data: bytes) -> None:
        self.writer.write(data)
        self.n_out += len(data)

    def log(self, event: str, *, always: bool = False, **fields) -> None:
        now = time.monotonic()
        if event != "connect":
            if self.requests and len(self.gaps) < MAX_GAPS:
                self.gaps.append(int((now - self.last) * 1000))
            self.requests += 1
            self.last = now
        if not self.logged and self.first:
            fields = {**fields, **self.first}
        self.logged += 1
        self.rt.log(event, self.src, always=always, cid=self.cid, sport=self.sport, **fields)

    def finish(self) -> None:
        """Write a session line when it adds something: nothing else was logged (a connection that sent nothing a
        decoy could parse), more than one request (the gaps between them), a long connection, or raw capture."""
        dur = time.monotonic() - self.t0
        raw_ref = {}
        if self.raw:
            data = bytes(self.raw)
            raw_ref = {"raw_sha256": hashlib.sha256(data).hexdigest(), "raw_bytes": len(data)}
            p = self.rt.profile
            self.rt.raw.write(decoy=p.name, kind=p.kind, port=p.port, src=self.src, cid=self.cid, event="raw",
                              data_b64=base64.b64encode(data).decode(), **raw_ref)
        if self.logged and self.requests < 2 and dur < SESSION_AFTER and not raw_ref:
            return
        fields = {"cid": self.cid, "sport": self.sport, "dur_ms": int(dur * 1000), "requests": self.requests,
                  "bytes_in": self.n_in, "bytes_out": self.n_out, "end": self.end, **raw_ref}
        if self.gaps:
            fields["gaps_ms"] = self.gaps
        if not self.logged:
            fields.update(self.first)
        self.rt.log("session", self.src, **fields)


def connection(handler):
    """Wrap a protocol handler: connection cap, ignored sources, timeouts, hang-ups and the session line."""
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
        conn = Conn(rt, writer, src, sport)
        try:
            await handler(rt, conn, reader)
        except asyncio.TimeoutError:
            conn.end = "idle"
        except (asyncio.IncompleteReadError, ConnectionError):
            conn.end = "client"
        except (asyncio.LimitOverrunError, OSError, ValueError):
            conn.end = "error"
        finally:
            rt.active.discard(writer)
            writer.transport.abort() if writer.transport.is_closing() else writer.close()
            try:
                conn.finish()
            except Exception:  # a session line must never take the loop down
                pass
    return serve


async def first_bytes(conn: Conn, reader, idle: float) -> tuple[bytes, dict | None]:
    """Read the first byte a client sends. If it opens a TLS record, read the whole ClientHello and return its JA4,
    SNI and ALPN with every byte read; otherwise (that byte, None). Scanners send TLS to every port, so every kind of
    decoy checks: a plain decoy records who tried TLS on it, a TLS decoy goes on to the handshake."""
    first = await conn.read(reader.readexactly(1), idle)
    if first != b"\x16":
        return first, None
    head = first + await conn.read(reader.readexactly(4), idle)
    try:
        hs, raw = await forensics.read_hello(conn.exact(reader, idle), head)
        return raw, forensics.client_hello(hs)
    except forensics.HelloError as exc:
        return head, {"tls_error": str(exc)}


class TLSStream:
    """TLS over memory buffers: reads and writes like the stream pair, after a handshake that starts from a
    ClientHello already read. Reads are on demand, so a client can never make the decoy buffer more than one
    line limit plus one record."""

    def __init__(self, conn: Conn, reader, ctx, limit: int, idle: float):
        import ssl
        self._ssl = ssl
        self.conn, self.raw_reader, self.raw_writer, self.limit, self.idle = conn, reader, conn.writer, limit, idle
        self.inc, self.out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.obj = ctx.wrap_bio(self.inc, self.out, server_side=True)
        self.buf = bytearray()

    def _flush(self) -> None:
        if data := self.out.read():
            self.raw_writer.write(data)

    async def _feed(self) -> None:
        data = await asyncio.wait_for(self.raw_reader.read(65536), self.idle)
        if not data:
            raise asyncio.IncompleteReadError(bytes(self.buf), None)
        self.inc.write(data)

    async def handshake(self, hello: bytes) -> None:
        self.inc.write(hello)
        while True:
            try:
                self.obj.do_handshake()
                break
            except self._ssl.SSLWantReadError:
                self._flush()
                await self.raw_writer.drain()
                await self._feed()
        self._flush()
        await self.raw_writer.drain()

    async def _more(self) -> None:
        while True:
            try:
                chunk = self.obj.read(65536)
            except self._ssl.SSLWantReadError:
                self._flush()
                await self._feed()
                continue
            except self._ssl.SSLZeroReturnError:
                chunk = b""
            self._flush()
            if not chunk:
                raise asyncio.IncompleteReadError(bytes(self.buf), None)
            self.buf += chunk  # counted (and raw-captured) as plaintext by Conn.read, which wraps these reads
            return

    async def readuntil(self, sep: bytes = b"\n") -> bytes:
        start = 0
        while (i := self.buf.find(sep, start)) < 0:
            if len(self.buf) > self.limit:
                raise asyncio.LimitOverrunError("line too long", len(self.buf))
            start = max(0, len(self.buf) - len(sep) + 1)
            await self._more()
        if i + 1 > self.limit:
            raise asyncio.LimitOverrunError("line too long", i)
        out = bytes(self.buf[:i + len(sep)])
        del self.buf[:i + len(sep)]
        return out

    async def readexactly(self, n: int) -> bytes:
        while len(self.buf) < n:
            await self._more()
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def write(self, data: bytes) -> None:
        self.obj.write(data)
        self._flush()

    async def drain(self) -> None:
        await self.raw_writer.drain()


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


PLAIN_ON_TLS = ("<html><head><title>400 Bad Request</title></head><body><h1>Bad Request</h1><p>Your browser sent a "
                "request that this server could not understand.<br />Reason: You're speaking plain HTTP to an "
                "SSL-enabled server port.<br />Instead use the HTTPS scheme to access this URL, please.</p></body>"
                "</html>")
UNSCANNED = ("host", "cookie", "authorization")  # header values never read for indicators


def _http_forensics(rt: Runtime, conn: Conn, fields: dict, names: list[str], headers: dict[str, str],
                    target: str, body: bytes, auth_user: str) -> None:
    """Header-order fingerprint, kept header values, indicators in what was sent, and live intel."""
    client = forensics.http_client(names, headers)
    if client["hfp"] == getattr(conn, "hfp", None):  # keep-alive: the order is on this connection's first line
        client.pop("hdr_order", None)
    conn.hfp = client["hfp"]
    fields.update(client)
    if kept := forensics.selected(headers):
        fields["hdr"] = kept
    ua = headers.get("user-agent", "")
    tcp_os = conn.first.get("tcp", {}).get("os_hint", "") if not conn.logged else ""
    if tcp_os and (claimed := forensics.ua_os(ua)) and claimed != tcp_os:
        fields["os_mismatch"] = f"user agent says {claimed}, TCP stack looks like {tcp_os}"
    path, _, query = target.partition("?")
    values = "\n".join(v for k, v in headers.items() if k not in UNSCANNED
                       and (k != "user-agent" or "://" in v or "${" in v))  # a UA rarely carries a payload
    found = forensics.iocs([query.encode("latin-1", "replace"), body],
                           [path.encode("latin-1", "replace"), values.encode("latin-1", "replace")],
                           keep_query=rt.profile.capture.secrets == "plain", own_host=headers.get("host", ""))
    if found:
        fields["iocs"] = found
    rt.tag(fields, src=conn.src, ua=ua, header_names=names, path=target, account=auth_user, iocs=found)


@connection
async def serve_http(rt: Runtime, conn: Conn, reader) -> None:
    profile, idle = rt.profile, rt.profile.capture.idle_timeout
    pending, hello = await first_bytes(conn, reader, idle)
    if hello is not None:
        conn.first["tls"] = hello
        if not profile.tls_cert or "tls_error" in hello:  # TLS on a plain port: answer as Apache does, then close
            fields = {"status": 400, "error": "TLS handshake on a plain HTTP port" if profile.tls_cert == ""
                      else hello["tls_error"]}
            if rt.mark_canaries(fields, hello.get("sni", "")):
                conn.log("hit", **fields)
            else:
                rt.tag(fields, src=conn.src)
                conn.log("probe", **fields)
            c, ctype, body = _apache_page(400)
            conn.send(_response(profile, c, ctype, body.encode(), {}, head=False, close=True))
            await conn.writer.drain()
            if reason := rt.check(conn.src, unknown="TLS"):
                rt.trip(conn.src, reason)
            return
        from .hive import tls_context  # ssl is imported only by hives that serve TLS
        tls = TLSStream(conn, reader, tls_context(profile), reader_limit(profile), idle)
        try:
            await tls.handshake(pending)
        except (OSError, ValueError) as exc:  # ssl.SSLError is an OSError
            conn.end = "error"
            conn.log("tls_error", error=clip(str(exc) or type(exc).__name__, 120))
            return
        reader, conn.writer, pending = tls, tls, b""
    elif profile.tls_cert:  # plain HTTP on a TLS port: Apache's own 400 page, in plain text
        line = pending + await conn.read(reader.readuntil(b"\n"), idle)
        fields = {"status": 400, "error": "plain HTTP on a TLS port", "request": clip(line.decode("latin-1").strip())}
        conn.log("probe", **fields)
        conn.send(_response(profile, 400, "text/html; charset=iso-8859-1", PLAIN_ON_TLS.encode(), {}, head=False,
                            close=True))
        await conn.writer.drain()
        return
    while True:
        try:
            line = pending + await conn.read(reader.readuntil(b"\n"), idle)
        except asyncio.LimitOverrunError:
            line = None
        except asyncio.IncompleteReadError:
            conn.end = "client"
            return
        pending = b""
        if line is not None and line in (b"\r\n", b"\n"):
            continue  # stray blank lines before a request are allowed (RFC 9112 2.2)

        async def error(code: int, method: str = "", path: str = "", ua: str = "", why: str = "") -> None:
            c, ctype, body = _apache_page(code)
            conn.log("probe", method=clip(method, 20), path=clip(path), ua=clip(ua), status=c,
                     error=clip(why or phrase(c), 120))
            conn.send(_response(profile, c, ctype, body.encode(), {}, head=method == "HEAD", close=True))
            await conn.writer.drain()
            reason = rt.check(conn.src, ident=ua, unknown=f"{method} {path}"[:200])
            if reason:
                rt.trip(conn.src, reason)

        if line is None or len(line) > MAX_REQUEST_LINE:
            return await error(414, why="request line too long")
        parts = line.decode("latin-1").rstrip("\r\n").split(" ")
        if len(parts) != 3 or not re.fullmatch(r"HTTP/\d\.\d", parts[2]) or not parts[0].isalpha():
            return await error(400, clip(parts[0], 20) if parts else "", why="malformed request line")
        method, target, version = parts
        if version not in ("HTTP/1.0", "HTTP/1.1"):
            return await error(505, method, target)
        raw_headers, names, headers = [], [], {}
        while True:
            try:
                h = await conn.read(reader.readuntil(b"\n"), idle)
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
            names.append(name)
            headers.setdefault(name.lower(), value.strip())
        ua = headers.get("user-agent", "")
        if method not in METHODS:
            return await error(501, method, target, ua, "unsupported method")
        hconn = headers.get("connection", "").lower()
        close = hconn == "close" or (version == "HTTP/1.0" and hconn != "keep-alive")
        body = b""
        try:
            n = int(headers.get("content-length") or 0)
        except ValueError:
            n = 0
        if n > 0:
            if n > MAX_BODY:
                close = True
            body = await conn.read(reader.readexactly(min(n, MAX_BODY)), idle)
        if "transfer-encoding" in headers:
            close = True  # a chunked body is not read; it must not be parsed as the next request
        path_only = target.split("?", 1)[0]
        route = next((r for r in profile.routes if r.matches(target)), None)
        unknown = None
        if route is None:
            route, unknown = NOT_FOUND, path_only
        elif route.methods and method not in route.methods:
            route = NOT_ALLOWED
        fields = {"method": method, "path": clip(target), "ua": clip(ua), "status": route.status}
        if host := headers.get("host"):
            fields["host"] = clip(host, 100)
        auth, auth_user, decoded_auth = headers.get("authorization", ""), "", b""
        if auth.lower().startswith("basic "):
            try:
                decoded_auth = base64.b64decode(auth[6:].strip(), validate=True)  # a stolen password comes back here
                user, _, pw = decoded_auth.partition(b":")
                auth_user = user.decode("utf-8", "replace")
                fields["auth_user"] = clip(auth_user, 100)
                fields["auth_pass"] = rt.secret(pw)
            except ValueError:
                fields["auth"] = "malformed basic"
        elif auth:
            fields["auth"] = {"scheme": clip(auth.split(" ", 1)[0], 20), **rt.secret(auth.encode())}
        if body:
            if profile.capture.secrets == "plain" and profile.capture.body_bytes:
                fields["body"] = body[:profile.capture.body_bytes].decode("utf-8", "replace")
            fields["body_fp"] = fingerprint(body)
        _http_forensics(rt, conn, fields, names, headers, target, body, auth_user)
        event = route.event
        if rt.mark_canaries(fields, target, b"".join(raw_headers), body, decoded_auth):
            event = "hit"  # a planted credential came back: always alert
        conn.log(event, **fields)
        reason = rt.check(conn.src, ident=ua, unknown=unknown)
        if reason and profile.scuttle.action != "log-only":
            close = True
        conn.send(_response(profile, route.status, route.type, route.body.encode(),
                            {**profile.headers, **route.headers}, head=method == "HEAD", close=close))
        await conn.writer.drain()  # always answer the triggering request normally first
        if reason:
            rt.trip(conn.src, reason)
        if close:
            return


# ---- tcp ------------------------------------------------------------------------------------------------------------

async def _readline(conn: Conn, reader, limit: int, idle: float, pending: bytes = b"") -> bytes:
    line = pending + await conn.read(reader.readuntil(b"\n"), idle)  # LimitOverrunError past the limit: hang up
    if len(line) > limit + 2:
        raise ValueError("line too long")
    return line.rstrip(b"\r\n")


async def _read_command(conn: Conn, reader, framing: str, limit: int, idle: float,
                        pending: bytes = b"") -> tuple[bytes, bytes]:
    """(verb, arguments) of the next command. RESP arrays are flattened to space-separated arguments."""
    line = await _readline(conn, reader, limit, idle, pending)
    if framing == "resp" and line.startswith(b"*"):
        n = int(line[1:])
        if not 0 < n <= 64:
            raise ValueError("RESP array size")
        parts = []
        for _ in range(n):
            head = await _readline(conn, reader, limit, idle)
            if not head.startswith(b"$"):
                raise ValueError("bad RESP bulk")
            size = int(head[1:])
            if not 0 <= size <= limit:
                raise ValueError("RESP bulk size")
            parts.append((await conn.read(reader.readexactly(size + 2), idle))[:size])
        return parts[0], b" ".join(parts[1:])
    verb, _, args = line.strip().partition(b" ")
    return verb, args


async def _tls_probe(rt: Runtime, conn: Conn, hello: dict) -> None:
    """A ClientHello sent to a decoy that does not speak TLS: record its JA4 and SNI, then hang up."""
    fields = {"error": hello.get("tls_error", "TLS handshake on a plain port"), "tls": hello}
    if rt.mark_canaries(fields, hello.get("sni", "")):
        conn.log("hit", **fields)
    else:
        rt.tag(fields, src=conn.src)
        conn.log("probe", **fields)
    if reason := rt.check(conn.src, unknown="TLS"):
        rt.trip(conn.src, reason)


@connection
async def serve_tcp(rt: Runtime, conn: Conn, reader) -> None:
    profile, cap = rt.profile, rt.profile.capture
    conn.log("connect")
    if profile.greeting:
        conn.send(profile.greeting.encode())
        await conn.writer.drain()
    pending, hello = await first_bytes(conn, reader, cap.idle_timeout)
    if hello is not None:
        return await _tls_probe(rt, conn, hello)
    for _ in range(cap.max_commands):
        verb_b, args_b = await _read_command(conn, reader, profile.framing, cap.max_line, cap.idle_timeout, pending)
        pending = b""
        if not verb_b:
            continue
        verb = verb_b.decode("utf-8", "replace")
        reply = profile.reply_for(verb)
        exact = reply is not None and reply.match != "*"
        fields = {"verb": clip(verb, 32)}
        secret = bool(reply and reply.secret)
        if args_b:
            fields["args"] = rt.secret(args_b) if secret else clip(args_b.decode("utf-8", "replace"))
        found = {} if secret else forensics.iocs([args_b], keep_query=cap.secrets == "plain")
        if found:
            fields["iocs"] = found
        account = args_b.split(b" ", 1)[0].decode("utf-8", "replace") if verb.upper() == "USER" else ""
        rt.tag(fields, src=conn.src, account=account, iocs=found)
        event = reply.event if exact else "probe"
        if rt.mark_canaries(fields, verb_b, args_b):
            event = "hit"
        conn.log(event, **fields)
        if reply and reply.send:
            conn.send(reply.send.encode())
            await conn.writer.drain()
        reason = rt.check(conn.src, ident=verb + " " + args_b[:200].decode("utf-8", "replace"),
                          unknown=None if exact else verb.upper())
        if reason:
            rt.trip(conn.src, reason)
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
async def serve_ssh(rt: Runtime, conn: Conn, reader) -> None:
    profile, idle = rt.profile, rt.profile.capture.idle_timeout
    fields: dict = {}
    ident = ""
    conn.send(profile.version.encode() + b"\r\n")
    await conn.writer.drain()
    try:
        pending, hello = await first_bytes(conn, reader, idle)
        if hello is not None:
            return await _tls_probe(rt, conn, hello)
        for _ in range(10):  # RFC 4253 lets a peer send other lines before its version
            line = pending + await conn.read(reader.readuntil(b"\n"), idle)
            pending = b""
            if len(line) > 256:
                break
            text = line.rstrip(b"\r\n").decode("utf-8", "replace")
            if text.startswith("SSH-"):
                ident = text
                break
            fields.setdefault("preamble", clip(text))
        if ident:
            fields["ident"] = clip(ident, 255)
            conn.send(build_kexinit(profile.algorithms))
            await conn.writer.drain()
            try:
                length, pad = struct.unpack(">IB", await conn.read(reader.readexactly(5), idle))
                if not 5 <= length <= MAX_PACKET or pad >= length:
                    raise ValueError("bad packet length")
                rest = await conn.read(reader.readexactly(length - 1), idle)
                fields["hassh"], algos = hassh(parse_kexinit(rest[:length - 1 - pad]))
                fields["hassh_algorithms"] = clip(algos, 600)
            except ValueError as exc:
                fields["kex_error"] = str(exc)
    except asyncio.TimeoutError:
        conn.end = "idle"
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, OSError):
        conn.end = "client"
    event = "handshake" if ident else ("probe" if "preamble" in fields else "connect")
    rt.tag(fields, src=conn.src, ua=ident)
    if rt.mark_canaries(fields, ident, fields.get("preamble", "")):
        event = "hit"
    conn.log(event, **fields)
    reason = rt.check(conn.src, ident=ident or fields.get("preamble", ""),
                      unknown=None if ident or "preamble" not in fields else fields["preamble"][:64])
    if reason:
        rt.trip(conn.src, reason)


HANDLERS = {"http": serve_http, "tcp": serve_tcp, "ssh": serve_ssh}


def reader_limit(profile: Profile) -> int:
    """The stream reader's buffer limit: one line can never be larger than this."""
    if profile.kind == "http":
        return MAX_REQUEST_LINE + 2
    if profile.kind == "ssh":
        return 1024
    return profile.capture.max_line + 2
