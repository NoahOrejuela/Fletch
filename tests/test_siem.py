"""The SIEM adapter against stand-in servers. Real Elasticsearch, Wazuh and an independent receiver of Splunk's protocol
are used by live_siem.py, which CI runs."""

import contextlib
import io
import json
import os
import re
import ssl
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from fletch import audit, cli, doctor, siem

from helpers import DATA

SRC = Path(siem.__file__).parent


class FakeSiem:
    """Answers with `script` (a list of (status, body) or a function of the request), and keeps what it was sent."""

    def __init__(self, answer):
        self.got, outer = [], self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                outer.got.append((self.path, self.headers["Authorization"], body))
                status, out, *more = answer(body)
                self.send_response(status)
                for k, v in (more[0] if more else {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(json.dumps(out).encode())

            def log_message(self, *a):
                pass

        with mock.patch("socket.getfqdn", return_value="localhost"):
            self.server = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def splunk_ok(body):
    return 200, {"text": "Success", "code": 0}


def elastic_ok(body):
    ids = [json.loads(ln)["create"]["_id"] for ln in body.splitlines()[::2]]
    return 200, {"errors": False, "items": [{"create": {"_id": i, "status": 201}} for i in ids]}


class Case(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)
        self.state, self.op = self.dir / "state", self.dir / "operator"
        self.op.mkdir()
        self.log = audit.Audit(self.state / "audit.jsonl")
        env = mock.patch.dict(os.environ, {"TOK": "s3cret"})
        env.start()
        self.addCleanup(env.stop)

    def fake(self, answer):
        f = FakeSiem(answer)
        self.addCleanup(f.close)
        return f

    def dest(self, type_, **k):
        k = {"start": "beginning", "name": type_, **({"token_env": "TOK"} if type_ != "wazuh" else {}), **k}
        return siem.Destination(type=type_, **k)

    def tool(self, name="disable_account", **k):
        return self.log.write("tool", **{"tool": name, "args": {"host": "srv04", "account": "deploy"}, "risk": "change", "approval": "auto",
                                         "dry_run": False, "status": "ok", **k})


class Events(Case):
    def test_every_kind_the_code_writes_is_classified(self):
        text = "\n".join(p.read_text(encoding="utf-8") for p in SRC.glob("*.py"))
        written = set(re.findall(r'(?:\.log|audit\.write|\.write)\(\s*"([a-z_]+)"', text)) | set(re.findall(r'"(pursue_[a-z_]+)"', text))
        written |= {f"queue_{s}" for s in re.findall(r'close\("(\w+)"', text)} | {"queue_approved", "queue_failed"}
        self.assertGreater(len(written), 30)
        self.assertEqual(written - set(siem.KINDS), set())

    def test_severity_follows_what_happened(self):
        for given, want in (({"risk": "read", "status": "ok"}, "low"), ({"risk": "change", "status": "ok"}, "medium"),
                            ({"risk": "probe", "status": "ok"}, "high"), ({"risk": "read", "status": "scope_violation"}, "high"),
                            ({"risk": "change", "status": "denied"}, "medium"), ({"risk": "change", "status": "dry_run", "dry_run": True}, "medium")):
            got = siem.severity({"kind": "tool", **given})
            self.assertEqual(got, "low" if given.get("dry_run") else want, given)
        self.assertEqual(siem.severity({"kind": "unattended_run", "verdict": "malicious"}), "high")
        self.assertEqual(siem.severity({"kind": "pursue_undo", "ok": False}), "high")

    def test_an_event_says_who_what_where_and_is_bounded(self):
        ev = siem.event(self.tool(approval_by="rule x", case="a1"))
        self.assertEqual(ev["title"], "fletch disable_account ok on srv04")
        self.assertEqual((ev["target"], ev["case"], ev["severity"], len(ev["id"])), ("srv04", "a1", "medium", 64))
        big = siem.event(self.tool(args={f"a{n}": "x" * 5000 for n in range(50)}))
        self.assertLess(len(json.dumps(big)), 60_000)  # Wazuh drops a line over 64 KB

    def test_elastic_documents_keep_one_type_per_name(self):
        a = siem.ecs(siem.event(self.tool(args={"host": "a", "pid": 7})))
        b = siem.ecs(siem.event(self.tool(args={"host": "a", "pid": "x"})))
        self.assertIsInstance(a["fletch"]["args"], str)
        self.assertIsInstance(b["fletch"]["args"], str)
        self.assertEqual(a["event"]["outcome"], "success")
        self.assertEqual(siem.ecs(siem.event(self.tool()))["user"]["target"]["name"], "deploy")


class Reading(Case):
    def all(self, place=None):
        return siem.read(self.log.path, place or siem.Place())

    def test_a_place_moves_only_past_whole_lines(self):
        self.tool()
        got, here = self.all()
        self.assertEqual([e["kind"] for e in got], ["tool"])
        with self.log.path.open("a") as f:
            f.write('{"kind": "tool", "half')
        self.assertEqual(self.all(here), ([], here))

    def test_an_edited_a_removed_and_an_inserted_line_are_each_reported_once(self):
        for n in range(4):
            self.tool(case=f"c{n}")
        good = self.log.path.read_text().splitlines(keepends=True)
        edited = [*good[:1], good[1].replace("disable_account", "read_log"), *good[2:]]
        removed = [*good[:1], *good[2:]]
        for lines in (edited, removed, [*good[:2], good[0], *good[2:]]):
            self.log.path.write_text("".join(lines))
            got, _ = self.all()
            kinds = [e["kind"] for e in got]
            self.assertIn("audit_broken", kinds)
            self.assertEqual(kinds.count("tool"), len(lines))  # and nothing is held back
            self.assertEqual([e["hash"] for e in got], [e["hash"] for e in self.all()[0]])  # the alarm's id is stable
        self.log.path.write_text("".join(good))
        self.assertNotIn("audit_broken", [e["kind"] for e in self.all()[0]])

    def test_a_log_that_was_deleted_cut_or_rewritten_is_reported(self):
        for n in range(3):
            self.tool(case=f"c{n}")
        _, here = self.all()
        whole = self.log.path.read_text()
        self.log.path.unlink()
        got, _ = self.all(here)
        self.assertEqual([e["kind"] for e in got], ["audit_broken"])
        self.log.path.write_text(whole[:200] + "\n")
        self.assertEqual(self.all(here)[0][0]["kind"], "audit_broken")
        self.log.path.unlink()
        for n in range(9):  # a new log, sound in itself, and longer than the old one
            self.tool(case=f"forged-{n}")
        self.assertEqual(audit.verify(self.log.path)[0], True)
        self.assertIn("audit_broken", [e["kind"] for e in self.all(here)[0]])

    def test_a_line_a_crash_cut_short_is_not_called_tampering(self):
        self.tool()
        with self.log.path.open("a") as f:
            f.write('{"kind": "tool", "half')
        self.tool()
        self.assertEqual([e["kind"] for e in self.all()[0]], ["tool", "audit_damaged", "tool"])


class Splunk(Case):
    def test_events_go_out_once_with_the_token_in_the_header(self):
        s = self.fake(splunk_ok)
        d = self.dest("splunk", url=s.url, index="sec")
        self.tool()
        self.tool("stop_process")
        self.assertEqual(siem.send(self.state, d), 2)
        self.assertEqual(siem.send(self.state, d), 0)
        [(path, auth, body)] = s.got
        self.assertEqual((path, auth), ("/services/collector/event", "Splunk s3cret"))
        first = json.loads(body.splitlines()[0])
        self.assertEqual((first["sourcetype"], first["index"], first["event"]["tool"]), ("fletch:audit", "sec", "disable_account"))
        self.assertIsInstance(first["time"], float)

    def test_nothing_is_lost_while_it_is_down(self):
        up = []
        s = self.fake(lambda b: splunk_ok(b) if up else (503, {"text": "Server is busy", "code": 9}))
        d = self.dest("splunk", url=s.url)
        self.tool()
        with self.assertRaisesRegex(siem.Unavailable, "Server is busy"):
            siem.send(self.state, d)
        self.assertIn("busy", siem.lag(self.state, d)[1]["error"])
        self.tool()
        up.append(1)
        self.assertEqual(siem.send(self.state, d), 2)
        self.assertEqual(siem.lag(self.state, d)[0], 0)

    def test_one_event_it_will_never_take_does_not_hold_back_the_rest(self):
        s = self.fake(lambda b: (400, {"text": "Invalid data format", "code": 6}) if "poison" in b else splunk_ok(b))
        d = self.dest("splunk", url=s.url)
        for case in ("a", "poison", "b"):
            self.tool(case=case)
        self.assertEqual(siem.send(self.state, d), 2)
        [kept] = (self.state / "siem" / "splunk.refused.jsonl").read_text().splitlines()
        self.assertEqual(json.loads(kept)["event"]["case"], "poison")

    def test_a_wrong_index_is_the_operators_to_fix_not_an_event_to_drop(self):
        s = self.fake(lambda b: (400, {"text": "Incorrect index", "code": 7}))
        d = self.dest("splunk", url=s.url)
        self.tool()
        with self.assertRaisesRegex(siem.Unavailable, "Incorrect index"):
            siem.send(self.state, d)
        self.assertFalse((self.state / "siem" / "splunk.refused.jsonl").exists())

    def test_a_redirect_does_not_carry_the_token_away(self):
        thief = self.fake(splunk_ok)
        s = self.fake(lambda b: (302, {}, {"Location": thief.url}))
        self.tool()
        with self.assertRaises(siem.Unavailable):
            siem.send(self.state, self.dest("splunk", url=s.url))
        self.assertEqual(thief.got, [])


class Tls(unittest.TestCase):
    def test_a_named_ca_loses_only_the_formality(self):
        with mock.patch("ssl.SSLContext.load_verify_locations"):
            own = siem.tls("/our/ca.pem")
        self.assertTrue(own.check_hostname)
        self.assertEqual(own.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(siem.tls().verify_flags, ssl.create_default_context().verify_flags)


class Elastic(Case):
    def test_an_event_sent_twice_is_kept_once(self):
        def conflict(body):
            status, out = elastic_ok(body)
            for i in out["items"]:
                i["create"].update(status=409, error={"type": "version_conflict_engine_exception"})
            return status, out
        s = self.fake(conflict)
        self.tool()
        self.assertEqual(siem.send(self.state, self.dest("elastic", url=s.url)), 1)
        path, auth, body = s.got[0]
        self.assertEqual((path, auth), ("/logs-fletch.audit-default/_bulk", "ApiKey s3cret"))
        head, doc = map(json.loads, body.splitlines())
        self.assertEqual(head["create"]["_id"], doc["event"]["id"])

    def test_a_document_it_refuses_is_set_aside_and_a_full_queue_is_waited_for(self):
        for status, waits in ((400, False), (429, True), (403, True)):
            s = self.fake(lambda b, status=status: (200, {"errors": True, "items": [{"create": {"status": status, "error": {"reason": "no"}}}]}))
            d = self.dest("elastic", url=s.url, name=f"e{status}")
            if not self.log.path.exists():
                self.tool()
            with self.assertRaises(siem.Unavailable) if waits else contextlib.nullcontext():
                self.assertEqual(siem.send(self.state, d), 0)


class Wazuh(Case):
    def test_the_file_holds_one_object_per_line_under_one_name(self):
        out = self.dir / "w.json"
        self.tool(args={"host": "srv04", "path": "/tmp/a\nb"})
        self.tool()
        self.assertEqual(siem.send(self.state, self.dest("wazuh", path=str(out))), 2)
        lines = [json.loads(ln) for ln in out.read_text().splitlines()]
        self.assertEqual([list(x) for x in lines], [["fletch"], ["fletch"]])

    def test_the_rules_only_name_fields_an_event_can_have(self):
        rules = (SRC / "data" / "siem" / "wazuh_fletch_rules.xml").read_text()
        ev = {**siem.event(self.tool(why="x")), **siem.event({"kind": "audit_broken", "why": "x"})}
        for name in set(re.findall(r"fletch\.(\w+)", rules)):
            self.assertIn(name, {*ev, "status", "tool"})
        for sev in re.findall(r'"fletch.severity">\^(\w+)\$', rules):
            self.assertIn(sev, siem.SEVERITY)


class Settings(Case):
    def load(self, text):
        (self.op / "siem.toml").write_text(text)
        return siem.load(self.op)

    def test_the_starter_sends_nothing_and_its_examples_are_right(self):
        text = (DATA / "siem.toml").read_text(encoding="utf-8")
        self.assertEqual(siem.load(DATA), [])
        live = "\n".join(ln[2:] for ln in text.splitlines() if re.match(r"# (\[\[siem|\w+ = )", ln))
        if os.name != "nt":  # its Wazuh path is a Linux one
            self.assertEqual([d.type for d in self.load(live)], ["splunk", "elastic", "wazuh"])

    def test_mistakes_that_would_leak_or_lose_are_refused(self):
        ok = 'type = "splunk"\nurl = "https://s:8088"\ntoken_env = "TOK"\n'
        self.assertEqual(len(self.load("[[siem]]\n" + ok)), 1)
        for bad, why in ((ok.replace("https", "http"), "in the clear"), (ok.replace("s:8088", "u:p@s"), "without a password"),
                         (ok + 'token = "x"\n', "unknown setting"), (ok + 'send = ["all"]\n', "send is a list"),
                         ('type = "wazuh"\npath = "x.json"\n', "full path"), ('type = "qradar"\n', "type must be")):
            with self.assertRaisesRegex(siem.SiemError, why):
                self.load("[[siem]]\n" + bad)

    def test_what_is_not_wanted_is_left_out_but_tampering_never_is(self):
        d = self.dest("wazuh", path="/x", send=("cases",), reads=False)
        self.assertFalse(d.wants(siem.event(self.tool())))
        self.assertTrue(d.wants(siem.event({"kind": "audit_broken"})))
        d.send = siem.DEFAULT_SEND
        self.assertFalse(d.wants(siem.event(self.tool(risk="read"))))
        self.assertTrue(d.wants(siem.event(self.tool(risk="read", status="scope_violation"))))
        self.assertFalse(d.wants(siem.event({"kind": "intent", "text": "x"})))


class Command(Case):
    def test_a_command_ships_what_it_writes_and_only_that(self):
        s = self.fake(splunk_ok)
        (self.op / "siem.toml").write_text(f'[[siem]]\ntype = "splunk"\nurl = "{s.url}"\ntoken_env = "TOK"\n')
        self.tool("old_call")
        with siem.shipping(self.op, self.state):
            self.tool("new_call")
        sent = "".join(b for _, _, b in s.got)
        self.assertIn("new_call", sent)
        self.assertNotIn("old_call", sent)

    def test_a_siem_that_is_down_never_fails_the_command(self):
        (self.op / "siem.toml").write_text('[[siem]]\ntype = "splunk"\nurl = "http://127.0.0.1:1"\ntoken_env = "TOK"\n')
        err = io.StringIO()
        with contextlib.redirect_stderr(err), siem.shipping(self.op, self.state):
            self.tool()
        self.assertIn("Nothing is lost", err.getvalue())
        self.assertNotIn("s3cret", err.getvalue())

    def test_doctor_names_a_missing_token_before_the_first_event(self):
        (self.op / "siem.toml").write_text('[[siem]]\ntype = "splunk"\nurl = "https://s:8088"\ntoken_env = "NOT_SET_ANYWHERE"\n')
        [c] = doctor._siem_checks(self.op, self.state)
        self.assertEqual(c.level, "warn")
        self.assertIn("NOT_SET_ANYWHERE is not set", str(c))

    def test_status_and_test(self):
        s = self.fake(splunk_ok)
        (self.op / "siem.toml").write_text(f'[[siem]]\ntype = "splunk"\nurl = "{s.url}"\ntoken_env = "TOK"\nstart = "beginning"\n')
        self.tool()
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(cli.config, "is_operator", return_value=True):
            base = ["--operator", str(self.op), "--state", str(self.state), "siem"]
            self.assertEqual([cli.main([*base, x]) for x in ("test", "send", "status")], [0, 0, 0])
        self.assertIn("took a test event", out.getvalue())
        self.assertIn("1 sent", out.getvalue())


if __name__ == "__main__":
    unittest.main()
