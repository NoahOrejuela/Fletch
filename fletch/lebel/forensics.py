"""What a decoy learns from a connection beyond the request itself. Pure functions, so each is tested on its own.

    http_client     header order (names as sent) -> a group hash, the library whose default order it matches, and
                    whether a browser user agent is contradicted by that order (`ua_mismatch`)
    selected        the request header values worth keeping (proxy chain, locale, client hints)
    iocs            URLs, IPv4 addresses and domains in what a client sent, after one layer of URL and base64 decoding
    tcp_info        Linux only: handshake RTT, the peer's MSS, window scale and TCP options, and a weak OS hint
    client_hello    a TLS ClientHello parsed for JA4 (FoxIO's TLS client fingerprint, BSD 3-Clause), SNI and ALPN
    cadence         the rhythm of a source's requests: machine-speed, fixed interval, or deliberative

Header-order fingerprinting is old (p0f has done it since 2012). This is our own format, not JA4H: the JA4+ methods
other than JA4 itself are under the FoxIO License, not BSD.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import socket
import struct
import sys

# statistics and urllib.parse would cost 1 MB of memory for a median and a percent decoder: both are below.
_PCT = re.compile(rb"%([0-9A-Fa-f]{2})")


def unquote_to_bytes(b: bytes) -> bytes:
    return _PCT.sub(lambda m: bytes([int(m.group(1), 16)]), b)


def unquote(text: str) -> str:
    return unquote_to_bytes(text.encode("utf-8", "surrogateescape")).decode("utf-8", "replace")

# ---- http client ----------------------------------------------------------------------------------------------------
# The default header order of common clients, reduced to these names, as captured on 2026-12-13 from: curl 8.5,
# Wget 1.21, Python urllib (3.13), requests 2.34, httpx 0.29, aiohttp 3.14, Node 22 fetch (undici) and http, and Go
# net/http. Extra headers a tool adds do not change the reduced order; a changed default (a tool that sets its own
# Accept, say) gives no label rather than a wrong one.
SKELETON = ("host", "user-agent", "accept", "accept-encoding", "accept-language", "connection")
LIBRARIES = {
    "host,user-agent,accept": "curl",
    "host,user-agent,accept,accept-encoding,connection": "wget",
    "accept-encoding,host,user-agent,connection": "python-urllib",
    "host,user-agent,accept-encoding,accept,connection": "python-requests",
    "host,accept,accept-encoding,connection,user-agent": "python-httpx",
    "host,accept,accept-encoding,user-agent": "python-aiohttp",
    "host,connection,accept,accept-language,user-agent,accept-encoding": "node-fetch",
    "host,connection": "node-http",
    "host,user-agent,accept-encoding": "go-net/http",
}
BROWSER_UA = re.compile(r"Mozilla/5\.0 \(.*\) .*(?:Chrome|Firefox|Safari|Edg|OPR)/\d")
UA_OS = (("windows", re.compile(r"Windows NT")), ("macos/ios", re.compile(r"Mac OS X|iPhone|iPad")),
         ("linux", re.compile(r"Linux|X11|Android|CrOS")))
SELECTED = ("accept", "accept-language", "accept-encoding", "content-type", "referer", "origin", "x-forwarded-for",
            "x-real-ip", "forwarded", "via", "x-requested-with", "sec-ch-ua", "sec-ch-ua-platform", "sec-fetch-site")


def http_client(names: list[str], headers: dict[str, str]) -> dict:
    """names: header names in the order sent, as sent. headers: lowercased name -> first value."""
    fields: dict = {"hdr_order": ",".join(names)[:600],
                    "hfp": hashlib.sha256(",".join(names).encode("latin-1", "replace")).hexdigest()[:12]}
    low = [n.lower() for n in names]
    if low and all(n == n.lower() for n in names):
        fields["hcase"] = "lower"
    skel = ",".join(n for n in low if n in SKELETON)
    if lib := LIBRARIES.get(skel):
        fields["client"] = lib
    ua = headers.get("user-agent", "")
    if "headlesschrome" in (ua + headers.get("sec-ch-ua", "")).lower():
        fields["headless"] = True
    elif BROWSER_UA.search(ua) and (lib or "accept-language" not in headers):
        why = f"{lib} header order" if lib else "no Accept-Language"
        fields["ua_mismatch"] = why
    return fields


def selected(headers: dict[str, str]) -> dict[str, str]:
    return {k: (v if len(v) <= 120 else v[:120] + "...") for k in SELECTED if (v := headers.get(k))}


def ua_os(ua: str) -> str:
    return next((name for name, rx in UA_OS if rx.search(ua)), "")


# ---- indicators in payloads ----------------------------------------------------------------------------------------

SCHEME_RE = re.compile(rb"(?i)\b(?:https?|ftp|tftp|ldaps?|rmi|dns|iiop|gopher)://")
URL_RE = re.compile(rb"(?i)(?:https?|ftp|tftp|ldaps?|rmi|dns|iiop|gopher)://[^\s'\"<>`\\|;,)}\]]{3,300}")
IPV4_RE = re.compile(rb"(?<![\w./-])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
                     rb"(?![\w.])")
DOMAIN_RE = re.compile(rb"(?i)(?<![\w.@/\\-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})(?![\w.-])")
USERINFO_RE = re.compile(r"://[^/@\s?#]*@")
B64_RE = re.compile(rb"[A-Za-z0-9+/]{16,}={0,2}")
# Words that end like a domain but are file names, code or config: never reported as domains.
NOT_TLDS = set(
    "php html htm js mjs json txt xml asp aspx jsp jspx sh bash py pyc rb pl cgi do action exe dll so jar war ear "
    "env bak old orig swp save dist local lock md yml yaml ini cfg conf config log sql db sqlite mdb csv tsv xls xlsx "
    "doc docx pdf zip gz tgz tar bz2 xz rar png jpg jpeg gif svg ico css map ts go java class key pem crt cer der "
    "ppk pub git svn hg properties toml gradle bat ps psm cmd vbs wsf lnk tmp temp inc tpl twig erb vue jsx tsx "
    "min bin dat img iso pcap ovpn kdbx".split())
MAX_SCAN = 65536
MAX_EACH = 10


def _printable(b: bytes) -> bool:
    return sum(32 <= c < 127 or c in (9, 10, 13) for c in b) >= 0.9 * len(b)


def _url(u: bytes, keep_query: bool) -> str:
    text = USERINFO_RE.sub("://", u.decode("utf-8", "replace").rstrip(".'\""))  # never keep user:password@,
    scheme, _, rest = text.partition("://")                                      # nested URLs' included
    if not keep_query:  # decode first, so an encoded query (%3Ftoken%3D...) is dropped too
        rest = unquote(rest).split("?", 1)[0].split("#", 1)[0]
    return f"{scheme.lower()}://{rest}"[:300]


def _host(url: str) -> str:
    host = url.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0]
    return host.rsplit(":", 1)[0].strip("[]").lower() if host.count(":") <= 1 else host.lower()


def iocs(deep: list[bytes], shallow: list[bytes] = (), *, keep_query: bool = False, own_host: str = "") -> dict:
    """URLs, IPv4 addresses and domains in what a client sent.

    deep: where payloads live (a query string, a body, command arguments). Read for URLs, addresses and domains,
          once more URL-decoded, and in long base64 runs that decode to text (`echo ... | base64 -d | sh`).
    shallow: everything else worth a look (a path, header values). Read for URLs and addresses only: domain-shaped
          words there are mostly file names and versions, and this keeps the common request cheap.
    In hash mode (keep_query False) URLs lose their query string, as it often carries tokens; userinfo
    (user:password@) is always dropped."""
    texts: list[tuple[bytes, bool]] = [(c[:MAX_SCAN], False) for c in shallow if c and (b"://" in c or b"." in c)]
    for c in deep:
        if not c:
            continue
        c = c[:MAX_SCAN]
        texts.append((c, True))
        if b"%" in c and (d := unquote_to_bytes(c)) != c:
            texts.append((d, True))
    decoded = 0
    for t, is_deep in list(texts):
        if not is_deep:
            continue
        for m in B64_RE.finditer(t[:16384]):
            if decoded >= 8:
                break
            raw = m.group(0)
            try:
                d = base64.b64decode(raw + b"=" * (-len(raw) % 4), validate=True)
            except (binascii.Error, ValueError):
                continue
            if len(d) >= 8 and _printable(d):
                texts.append((d, True))
                decoded += 1
    urls: dict[str, None] = {}
    ips: dict[str, None] = {}
    domains: dict[str, None] = {}
    own = own_host.rsplit(":", 1)[0].lower()
    for t, is_deep in texts:
        spans = []
        if b"://" in t:
            for start in SCHEME_RE.finditer(t):  # from every scheme, so a URL inside another's query is found too
                if not (m := URL_RE.match(t, start.start())):
                    continue
                spans.append(m.span())
                u = _url(m.group(0), keep_query)
                urls[u] = None
                h = _host(u)
                if IPV4_RE.fullmatch(h.encode()):
                    ips[h] = None
                elif "." in h and h != own:
                    domains[h] = None
        rest = t
        if spans:  # what the URLs did not cover
            rest = b" ".join(t[a:b] for a, b in zip([0] + [e for _, e in spans], [s for s, _ in spans] + [len(t)])
                             if b > a)
        for m in IPV4_RE.finditer(rest):
            ips[m.group(0).decode()] = None
        if is_deep:
            for m in DOMAIN_RE.finditer(rest[:16384]):
                d = m.group(0).decode("ascii", "replace").lower()
                if m.group(1).decode().lower() not in NOT_TLDS and d != own and not d.replace(".", "").isdigit():
                    domains[d] = None
    out: dict = {}
    for key, found in (("urls", urls), ("ips", ips), ("domains", domains)):
        if found:
            out[key] = list(found)[:MAX_EACH]
    if decoded and out:
        out["decoded_base64"] = decoded
    return out


# ---- tcp ------------------------------------------------------------------------------------------------------------
# struct tcp_info (linux/tcp.h): 8 one-byte fields, then 32-bit ones. Byte 5 is tcpi_options, byte 6 holds
# snd_wscale (low nibble: the scale the peer advertised) and rcv_wscale; tcpi_snd_mss is at 16, tcpi_rtt (us) at 68.
TCP_INFO = getattr(socket, "TCP_INFO", None) if sys.platform.startswith("linux") else None
OPT_TS, OPT_SACK, OPT_WSCALE, OPT_ECN = 1, 2, 4, 8


def tcp_info(sock) -> dict:
    """The peer's TCP traits as the kernel saw them in the handshake. {} where unsupported.

    Weak evidence: it describes whatever opened the connection (a proxy, NAT gateway or VPN endpoint counts), and
    window scale follows buffer settings, not only the OS."""
    if TCP_INFO is None or sock is None:
        return {}
    try:
        raw = sock.getsockopt(socket.IPPROTO_TCP, TCP_INFO, 104)
    except (OSError, AttributeError):
        return {}
    if len(raw) < 72:
        return {}
    opts, scales = raw[5], raw[6]
    snd_mss = struct.unpack_from("<I", raw, 16)[0]
    rtt_us = struct.unpack_from("<I", raw, 68)[0]
    ts = bool(opts & OPT_TS)
    out = {"rtt_ms": round(rtt_us / 1000, 2), "mss": snd_mss + (12 if ts else 0), "ts": ts,
           "sack": bool(opts & OPT_SACK)}
    if opts & OPT_WSCALE:
        out["wscale"] = scales & 0x0F
    if opts & OPT_ECN:
        out["ecn"] = True
    hint = os_hint(ts, out.get("wscale"))
    if hint:
        out["os_hint"] = hint
    return out


def os_hint(ts: bool, wscale: int | None) -> str:
    """Default stacks: Windows sends no timestamps and scale 8; Linux timestamps and 7; Apple timestamps and 6."""
    if wscale == 8 and not ts:
        return "windows"
    if wscale == 7 and ts:
        return "linux"
    if wscale == 6 and ts:
        return "macos/ios"
    return ""


# ---- tls ------------------------------------------------------------------------------------------------------------

TLS_VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2"}


def is_grease(v: int) -> bool:
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


class HelloError(ValueError):
    pass


def hello_length(head: bytes) -> int:
    """Length of the TLS record body announced by a 5-byte record header; raises if it is not a handshake record."""
    if len(head) < 5 or head[0] != 0x16 or head[1] != 0x03:
        raise HelloError("not a TLS handshake record")
    (n,) = struct.unpack(">H", head[3:5])
    if not 4 <= n <= 16384 + 2048:
        raise HelloError("bad TLS record length")
    return n


def client_hello(handshake: bytes) -> dict:
    """Parse a ClientHello handshake message (from its type byte) into JA4, SNI and ALPN.

    JA4 is FoxIO's TLS client fingerprint (BSD 3-Clause, https://github.com/FoxIO-LLC/ja4)."""
    def take(n: int) -> bytes:
        nonlocal off
        if off + n > len(handshake):
            raise HelloError("truncated ClientHello")
        b = handshake[off:off + n]
        off += n
        return b

    off = 0
    if take(1) != b"\x01":
        raise HelloError("not a ClientHello")
    take(3)
    (legacy,) = struct.unpack(">H", take(2))
    take(32)
    take(take(1)[0])  # session id
    (n,) = struct.unpack(">H", take(2))
    cipher_bytes = take(n)
    ciphers = [c for c in struct.unpack(f">{n // 2}H", cipher_bytes[:n - n % 2]) if not is_grease(c)]
    take(take(1)[0])  # compression methods
    exts: list[int] = []
    sni, alpn, versions, sigalgs = "", [], [], []
    if off < len(handshake):
        (total,) = struct.unpack(">H", take(2))
        end = off + total
        while off + 4 <= min(end, len(handshake)):
            et, el = struct.unpack(">HH", take(4))
            data = take(el)
            if is_grease(et):
                continue
            exts.append(et)
            try:
                if et == 0x0000 and len(data) >= 5 and data[2] == 0:
                    (ln,) = struct.unpack(">H", data[3:5])
                    sni = data[5:5 + ln].decode("ascii", "replace")
                elif et == 0x0010 and len(data) >= 2:
                    i = 2
                    while i < len(data):
                        ln = data[i]
                        alpn.append(data[i + 1:i + 1 + ln])
                        i += 1 + ln
                elif et == 0x002B and data:
                    versions = [v for v in struct.unpack(f">{data[0] // 2}H", data[1:1 + data[0] - data[0] % 2])
                                if not is_grease(v)]
                elif et == 0x000D and len(data) >= 2:
                    (ln,) = struct.unpack(">H", data[:2])
                    sigalgs = [s for s in struct.unpack(f">{ln // 2}H", data[2:2 + ln - ln % 2])
                               if not is_grease(s)]  # as FoxIO's reference does
            except struct.error:
                raise HelloError("malformed extension") from None
    version = TLS_VERSIONS.get(max(versions) if versions else legacy, "00")
    first = alpn[0] if alpn else b""
    if not first:
        a = "00"
    elif chr(first[0]).isalnum() and chr(first[-1]).isalnum() and first[0] < 128 and first[-1] < 128:
        a = chr(first[0]) + chr(first[-1])
    else:
        h = first.hex()
        a = h[0] + h[-1]
    ja4_a = f"t{version}{'d' if 0x0000 in exts else 'i'}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{a}"
    ja4_b = (hashlib.sha256(",".join(f"{c:04x}" for c in sorted(ciphers)).encode()).hexdigest()[:12]
             if ciphers else "000000000000")
    rest = sorted(e for e in exts if e not in (0x0000, 0x0010))
    if rest:
        text = ",".join(f"{e:04x}" for e in rest)
        if sigalgs:
            text += "_" + ",".join(f"{s:04x}" for s in sigalgs)
        ja4_c = hashlib.sha256(text.encode()).hexdigest()[:12]
    else:
        ja4_c = "000000000000"
    out = {"ja4": f"{ja4_a}_{ja4_b}_{ja4_c}"}
    if sni:
        out["sni"] = sni[:253]
    if alpn:
        out["alpn"] = [x.decode("ascii", "replace")[:32] for x in alpn[:8]]
    return out


async def read_hello(read, head: bytes) -> tuple[bytes, bytes]:
    """Read the rest of a ClientHello after its 5-byte record header. read(n) is an awaitable exact read.
    Returns (the handshake message, every byte read including head), following fragmentation across records."""
    raw = bytearray(head)
    body = bytearray(await read(hello_length(head)))
    raw += body
    if len(body) < 4:
        raise HelloError("truncated ClientHello")
    want = 4 + int.from_bytes(body[1:4], "big")
    if want > 65536:
        raise HelloError("ClientHello too large")
    while len(body) < want:  # a hello split across records
        nxt = await read(5)
        raw += nxt
        more = await read(hello_length(nxt))
        raw += more
        body += more
    return bytes(body[:want]), bytes(raw)


# ---- cadence --------------------------------------------------------------------------------------------------------

def cadence(gaps: list[float]) -> dict:
    """Label the gaps (seconds) between one source's requests. Needs at least 4 gaps.

    machine-speed   median under half a second: a scanner or a script in a loop
    fixed-interval  spread (coefficient of variation) under 0.15 at any pace: a timer or a sleep() in a loop
    deliberative    median from 1 s to 10 min with a wide spread: something that thinks between requests, which is
                    an LLM-driven agent or a person; the gaps alone do not say which
    """
    if len(gaps) < 4:
        return {}
    ordered = sorted(gaps)
    n = len(ordered)
    med = ordered[n // 2] if n % 2 else (ordered[n // 2 - 1] + ordered[n // 2]) / 2
    mean = sum(ordered) / n
    cv = (sum((g - mean) ** 2 for g in ordered) / n) ** 0.5 / mean if mean > 0 else 0.0
    if cv < 0.15 and med >= 0.5:
        label = "fixed-interval"
    elif med < 0.5:
        label = "machine-speed"
    elif 1.0 <= med <= 600 and cv >= 0.5:
        label = "deliberative"
    else:
        label = "mixed"
    return {"gaps": len(gaps), "median_s": round(med, 3), "cv": round(cv, 2), "label": label}
