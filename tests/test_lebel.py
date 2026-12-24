"""Lebel inside Fletch: profiles, telemetry, the three decoy kinds over real sockets, autoscuttle, the detached
hive, and the tools that drive it."""

import asyncio
import base64
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from fletch import config
from fletch.lebel import decoys
from fletch.lebel.hive import Supervisor, read_state
from fletch.lebel.lint import lint
from fletch.lebel.profile import ProfileError, load_hive, load_profile
from fletch.lebel.report import summarize
from fletch.lebel.telemetry import Telemetry
from fletch.scope import ScopeViolation
from fletch.tools import Registry

from helpers import DATA, OperatorCase

REPO = Path(__file__).resolve().parent.parent
TEMPLATES = REPO / "fletch" / "lebel" / "templates"
CANARY = "AHTEST0001"

HTTP = '''schema = 2
kind = "http"
name = "{name}"
port = 0
banner = "nginx/1.18.0"
[[route]]
path = "/"
body = "home"
[[route]]
path = "/.env"
type = "text/plain"
event = "hit"
body = "KEY=AKIA{{canary}}"
[[route]]
path = "/login"
methods = ["POST"]
status = 401
body = "no"
{extra}'''


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def hive_dir(self, profiles: dict[str, str], hive_toml: str = "") -> Path:
        d = self.tmp / "hive"
        d.mkdir(exist_ok=True)
        for name, text in profiles.items():
            (d / name).write_text(text, encoding="utf-8")
        if hive_toml:
            (d / "hive.toml").write_text(hive_toml, encoding="utf-8")
        return d

    def live(self, profiles: dict[str, str], hive_toml: str = "") -> "Live":
        h = Live(load_hive(self.hive_dir(profiles, hive_toml), log=str(self.tmp / "t.jsonl"), canary=CANARY))
        self.addCleanup(h.close)
        return h

    def events(self) -> list[dict]:
        p = self.tmp / "t.jsonl"
        return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


class Live:
    """A hive served in-process on its own loop in a background thread."""

    def __init__(self, hive):
        self.sup, self.ready = Supervisor(hive), threading.Event()
        self.sup.ready = lambda states: (setattr(self, "states", states), self.ready.set())
        self.code = None
        self.thread = threading.Thread(target=lambda: setattr(self, "code", asyncio.run(self.sup.serve())), daemon=True)
        self.thread.start()
        assert self.ready.wait(5), "hive did not start"

    def port(self, name: str) -> int:
        return self.states[name]["bound_port"]

    def close(self):
        self.sup.stop()
        self.thread.join(5)


def http(port: int, raw: bytes, *, read_all=True, timeout=3) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(raw)
        out = b""
        try:
            while chunk := s.recv(65536):
                out += chunk
                if not read_all and b"\r\n\r\n" in out:
                    break
        except (socket.timeout, ConnectionError):  # reset on Linux, aborted on Windows: both mean dropped
            pass
        return out


def wait_for(pred, timeout=3.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.02)
    return False


class Profiles(Tmp):
    def test_templates_and_starter_hive_load_and_lint_clean(self):
        for t in TEMPLATES.glob("*.toml"):
            if t.name != "hive.toml":
                with self.subTest(t.name):
                    load_profile(t, CANARY)
        hive = load_hive(DATA / "lebel", canary=CANARY)
        self.assertEqual([f for f in lint(hive) if f.level == "error"], [])

    def test_mistakes_are_refused(self):
        bad = {"typo": HTTP.format(name="a", extra="stauts = 1\n"),
               "no route": 'kind = "http"\nport = 1\n'}
        for label, text in bad.items():
            p = self.tmp / f"{label}.toml"
            p.write_text(text)
            with self.subTest(label), self.assertRaises(ProfileError):
                load_profile(p, CANARY)

    def test_lint_refuses_a_private_key(self):
        d = self.hive_dir({"a.toml": HTTP.format(name="a", extra='[[route]]\npath = "/k"\nbody = """-----BEGIN '
                                                               'RSA PRIVATE KEY-----"""\n')})
        self.assertTrue(any(f.level == "error" for f in lint(load_hive(d, canary=CANARY))))


class TelemetryBatching(Tmp):
    def test_without_a_loop_lines_are_written_at_once(self):
        t = Telemetry(self.tmp / "t.jsonl", hive="h")
        t.write(event="recon", src="1.2.3.4")
        self.assertEqual(self.events()[0]["event"], "recon")

    def test_in_a_loop_lines_wait_for_the_batch_but_hits_do_not(self):
        async def go():
            t = Telemetry(self.tmp / "t.jsonl", hive="h")
            t.write(event="recon", src="a")
            self.assertEqual(self.events(), [])  # batched
            t.write(event="hit", src="b")         # urgent: flushes everything waiting
            self.assertEqual([e["event"] for e in self.events()], ["recon", "hit"])
            t.write(event="probe", src="c")
            await asyncio.sleep(0.35)             # the batch timer
            self.assertEqual(self.events()[-1]["event"], "probe")
        asyncio.run(go())

    def test_cap_counts_instead_of_logging(self):
        t = Telemetry(self.tmp / "t.jsonl", cap_bytes=600, hive="h")
        for i in range(20):
            t.write(event="recon", src=f"10.0.0.{i}")
        t.write(event="up", src="-")
        t.flush(counts=True)
        kinds = [e["event"] for e in self.events()]
        self.assertIn("telemetry_capped", kinds)
        self.assertIn("up", kinds)  # lifecycle is always written
        self.assertEqual(sum(e.get("requests", 0) for e in self.events() if e["event"] == "count") +
                         kinds.count("recon"), 20)


class HttpDecoy(Tmp):
    def setUp(self):
        super().setUp()
        self.h = self.live({"a.toml": HTTP.format(name="api", extra="")})
        self.port = self.h.port("api")

    def test_routes_banner_and_telemetry(self):
        out = http(self.port, b"GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: curl/8\r\nConnection: close\r\n\r\n")
        head, _, body = out.partition(b"\r\n\r\n")
        lines = head.decode().split("\r\n")
        self.assertEqual(lines[0], "HTTP/1.1 200 OK")
        self.assertEqual(lines[1], "Server: nginx/1.18.0")  # Server then Date, as the old decoys sent
        self.assertTrue(lines[2].startswith("Date: ") and lines[2].endswith(" GMT"))
        self.assertEqual(body, b"home")
        self.assertTrue(wait_for(lambda: any(e.get("path") == "/" for e in self.events())))
        ev = next(e for e in self.events() if e.get("path") == "/")
        self.assertEqual((ev["event"], ev["ua"], ev["status"], ev["canary"]), ("recon", "curl/8", 200, CANARY))

    def test_bait_canary_404_405_and_keepalive(self):
        out = http(self.port, b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n"
                              b"GET /nope HTTP/1.1\r\nHost: x\r\n\r\n"
                              b"GET /login HTTP/1.1\r\nHost: x\r\n\r\n"
                              b"GET / HTTP/1.1\r\nHost: x\r\nX-Stolen: AKIA" + CANARY.encode() + b"\r\n"
                              b"Connection: close\r\n\r\n")
        self.assertEqual(out.count(b"HTTP/1.1 "), 4)  # four answers on one connection
        self.assertIn(f"KEY=AKIA{CANARY}".encode(), out)
        self.assertIn(b"HTTP/1.1 404 Not Found", out)
        self.assertIn(b"HTTP/1.1 405 Method Not Allowed", out)
        self.assertTrue(wait_for(lambda: len([e for e in self.events() if e.get("decoy") == "api"
                                              and e["event"] != "up"]) >= 4))
        evs = [e for e in self.events() if e.get("path")]
        self.assertEqual([e["event"] for e in evs], ["hit", "probe", "probe", "hit"])
        self.assertEqual(evs[-1]["canary_seen"], [CANARY])

    def test_malformed_requests_get_plain_pages_not_python_ones(self):
        cases = {b"GARBAGE\r\n\r\n": b"400 Bad Request", b"PROPFIND / HTTP/1.1\r\nHost: x\r\n\r\n": b"501",
                 b"GET / HTTP/2.0\r\n\r\n": b"505", b"GET / HTTP/1.1\r\nX-" + b"a" * 9000 + b": 1\r\n\r\n": b"431"}
        for raw, status in cases.items():
            with self.subTest(status):
                out = http(self.port, raw)
                self.assertIn(status, out.split(b"\r\n")[0])
                self.assertNotIn(b"Error response", out)  # http.server's page, a known fingerprint
                self.assertNotIn(b"Python", out)
                self.assertIn(b"Server: nginx/1.18.0", out)

    def test_http_1_0_closes_and_basic_auth_is_hashed(self):
        auth = base64.b64encode(b"admin:hunter2").decode()
        out = http(self.port, f"POST /login HTTP/1.0\r\nAuthorization: Basic {auth}\r\nContent-Length: 3\r\n\r\nabc"
                   .encode())
        self.assertIn(b"Connection: close", out)
        self.assertTrue(wait_for(lambda: any(e.get("auth_user") for e in self.events())))
        ev = next(e for e in self.events() if e.get("auth_user"))
        self.assertEqual(ev["auth_user"], "admin")
        self.assertNotIn("hunter2", json.dumps(ev))
        self.assertEqual(ev["auth_pass"]["len"], 7)

    def test_a_flood_is_answered_not_dropped(self):
        socks = [socket.create_connection(("127.0.0.1", self.port), timeout=5) for _ in range(200)]
        try:
            for s in socks:
                s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            answered = sum(s.recv(12).startswith(b"HTTP/1.1 200") for s in socks)
        finally:
            for s in socks:
                s.close()
        self.assertEqual(answered, 200)  # the threaded decoys answered at most 64 at a time
        self.assertEqual(sum(t.name != "own-name-lookup" for t in threading.enumerate()), 2)  # this thread and the hive's: none per connection


class TcpAndSsh(Tmp):
    def test_redis_resp_and_secret_args(self):
        text = (TEMPLATES / "redis.toml").read_text()
        h = self.live({"r.toml": re.sub(r"(?m)^port\s*=\s*\d+", "port = 0", text)})
        port = h.port(re.search(r'(?m)^name\s*=\s*"(.+)"', text).group(1))
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            s.sendall(b"*1\r\n$4\r\nPING\r\n")
            self.assertEqual(s.recv(64), b"+PONG\r\n")
            s.sendall(b"*2\r\n$4\r\nAUTH\r\n$7\r\nhunter2\r\n")
            s.recv(64)
        self.assertTrue(wait_for(lambda: any(e.get("verb") == "AUTH" for e in self.events())))
        auth = next(e for e in self.events() if e.get("verb") == "AUTH")
        self.assertNotIn("hunter2", json.dumps(auth))

    def test_ftp_line_framing(self):
        text = re.sub(r"(?m)^port\s*=\s*\d+", "port = 0", (TEMPLATES / "ftp.toml").read_text())
        h = self.live({"f.toml": text})
        port = next(iter(h.states.values()))["bound_port"]
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            self.assertTrue(s.recv(128).startswith(b"220"))
            s.sendall(b"USER anonymous\r\n")
            self.assertTrue(s.recv(128)[:1].isdigit())

    def test_ssh_records_ident_and_hassh(self):
        text = re.sub(r"(?m)^port\s*=\s*\d+", "port = 0", (TEMPLATES / "ssh.toml").read_text())
        h = self.live({"s.toml": text})
        port = next(iter(h.states.values()))["bound_port"]
        client = {"kex": "curve25519-sha256", "hostkey": "ssh-ed25519", "ciphers": "aes128-ctr", "macs": "hmac-sha2-256",
                  "compression": "none"}
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            self.assertTrue(s.recv(256).startswith(b"SSH-2.0-OpenSSH"))
            s.sendall(b"SSH-2.0-agentic_scanner_1.0\r\n" + decoys.build_kexinit(client))
            s.recv(4096)
        self.assertTrue(wait_for(lambda: any(e.get("hassh") for e in self.events())))
        ev = next(e for e in self.events() if e.get("hassh"))
        import hashlib
        self.assertEqual(ev["hassh"], hashlib.md5(b"curve25519-sha256;aes128-ctr;hmac-sha2-256;none").hexdigest())
        self.assertEqual(ev["ident"], "SSH-2.0-agentic_scanner_1.0")


class Autoscuttle(Tmp):
    def test_shutdown_then_rearm(self):
        h = self.live({"a.toml": HTTP.format(name="api", extra="[scuttle]\nunknown_paths = 2\nrearm_after = 0.4\n")})
        port = h.port("api")
        out = http(port, b"GET /x HTTP/1.1\r\nHost: a\r\n\r\nGET /y HTTP/1.1\r\nHost: a\r\n\r\n")
        self.assertEqual(out.count(b"HTTP/1.1 404"), 2)  # the tripping request is still answered
        self.assertTrue(wait_for(lambda: h.sup.state["decoys"]["api"]["state"] == "scuttled"))
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
        self.assertTrue(wait_for(lambda: h.sup.state["decoys"]["api"]["state"] == "up", 3))
        kinds = [e["event"] for e in self.events()]
        self.assertEqual([k for k in kinds if k in ("autoscuttle", "down", "rearm")], ["autoscuttle", "down", "rearm"])

    def test_ignore_source_and_scanner_signature(self):
        h = self.live({"a.toml": HTTP.format(name="api", extra='[scuttle]\naction = "ignore-source"\n')})
        port = h.port("api")
        out = http(port, b"GET / HTTP/1.1\r\nHost: a\r\nUser-Agent: Mozilla/5.0 (compatible; Nmap Scripting Engine)"
                         b"\r\n\r\n")
        self.assertIn(b"200 OK", out)
        self.assertEqual(http(port, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), b"")  # dropped from now on
        trip = next(e for e in self.events() if e["event"] == "autoscuttle")
        self.assertEqual(trip["reason"], "scanner signature: nmap")


class HiveLifecycle(Tmp):
    def test_a_taken_port_fails_the_whole_hive(self):
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            taken = busy.getsockname()[1]
            hive = load_hive(self.hive_dir({"a.toml": HTTP.format(name="a", extra="").replace("port = 0", f"port = {taken}"),
                                            "b.toml": HTTP.format(name="b", extra="")}), log=str(self.tmp / "t.jsonl"))
            sup = Supervisor(hive)
            self.assertEqual(asyncio.run(sup.serve()), 3)
        self.assertEqual(sup.state["decoys"]["a"]["state"], "error")
        self.assertEqual(sup.state["decoys"]["b"]["state"], "down")  # started, then stopped with the rest

    def test_detached_start_status_stop(self):
        p1, p2 = free_port(), free_port()
        d = self.hive_dir({"a.toml": HTTP.format(name="a", extra="").replace("port = 0", f"port = {p1}"),
                           "b.toml": HTTP.format(name="b", extra="").replace("port = 0", f"port = {p2}")})
        log, control = self.tmp / "t.jsonl", self.tmp / "t.control"
        run = lambda *a: subprocess.run([sys.executable, "-m", "fletch.lebel", *a], capture_output=True, text=True,
                                        cwd=REPO, timeout=30)
        started = run("start", str(d), "--log", str(log), "--control", str(control), "--canary", CANARY)
        self.assertEqual(started.returncode, 0, started.stderr)
        self.assertIn("started 2 decoy(s)", started.stdout)
        self.assertTrue(read_state(str(control))["running"])
        self.assertIn(b"200 OK", http(p1, b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"))
        again = run("start", str(d), "--log", str(log), "--control", str(control))
        self.assertEqual(again.returncode, 2)  # already running
        stopped = run("stop", "--control", str(control))
        self.assertIn("stopped 2 of 2", stopped.stdout)
        self.assertFalse(read_state(str(control))["running"])
        kinds = [e["event"] for e in self.events()]
        self.assertEqual(kinds.count("up"), 2)
        self.assertEqual(kinds.count("down"), 2)  # written on SIGTERM, after the request line was flushed
        self.assertIn("recon", kinds)
        rep = run("report", str(log))
        self.assertIn("1 touch(es)", rep.stdout)


class FletchIntegration(OperatorCase):
    def test_deploy_status_report_stop_through_the_tools(self):
        for f in (self.root / "lebel").glob("*.toml"):
            if f.name != "hive.toml":
                f.write_text(re.sub(r"(?m)^port\s*=\s*\d+", f"port = {free_port()}", f.read_text()))
        op = config.load(self.root)
        reg = Registry(op.tools, op.root, op.levels["high"], scope=op.scope)
        names = frozenset(n for n in op.tools if n.startswith("lebel_"))
        try:
            status, text, _ = reg.call("lebel_deploy", {"bind": "127.0.0.1", "canary": "IR2026x117"}, names)
            self.assertEqual(status, "ok", text)
            self.assertIn("started 2 decoy(s)", text)
            status, text, _ = reg.call("lebel_status", {}, names)
            self.assertIn("running", text)
            port = int(re.search(r"internal-user-api\s+http\s+port (\d+)", text).group(1))
            http(port, b"GET /api/v1/users HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            time.sleep(0.4)  # one telemetry batch
            status, text, _ = reg.call("lebel_report", {"top": 5}, names)
            self.assertIn("internal-user-api", text)
        finally:
            reg.call("lebel_stop", {}, names)
        with self.assertRaises(ScopeViolation):  # binding is acting on an asset: scope decides
            reg.call("lebel_deploy", {"bind": "192.168.7.7", "canary": "IR2026x117"}, names)

    def test_deception_skill_only_from_medium(self):
        from fletch.policy import build_quiver
        op = config.load(self.root)
        base = {n for n, t in op.tools.items() if t.base}
        risk = {n: t.risk for n, t in op.tools.items()}
        q = lambda lvl: build_quiver(op.skills, op.levels[lvl], op.levels, base, risk)
        self.assertNotIn("deception", q("low").skills)
        self.assertIn("deception", q("medium").skills)
        self.assertIn("lebel_deploy", q("medium").ceiling)
        self.assertNotIn("lebel_deploy", q("low").ceiling)


if __name__ == "__main__":
    unittest.main()
