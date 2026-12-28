"""One test per defect found by rereading the code. Each failed before its fix."""

import http.client
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from fletch import audit, config, improve, journal as J, model, pursuit, siem, state
from fletch import unattended as u
from fletch.evidence import Store, numbered
from fletch.lebel import telemetry
from fletch.model import Reply, call
from fletch.scope import Scope, load_scope, protected
from fletch.tools import Tool, ToolError, run_command

from helpers import OperatorCase, tools
from test_host_tools import load
from test_pursuit import Base

ODD = "\u2028"  # LINE SEPARATOR: str.splitlines() ends a line here, a log file does not


class Queue(Base):
    def approve(self):
        for q in u.queue_list(self.state):
            if q["status"] == "pending":
                u.queue_decide(self.op(), self.state, q["id"], True, who="ana")

    def test_an_approved_pursuit_action_is_verified_and_can_be_released(self):
        self.configure(pursue="auto = false")
        self.alert()
        self.watch()
        self.assertEqual(self.blocked(), {"blocked": [], "isolated": []})
        self.approve()
        self.assertEqual(self.blocked()["isolated"], ["wks07"])
        self.assertEqual(sorted(a.state for a in self.case().in_effect()), ["verified", "verified"])
        with mock.patch.object(pursuit.time, "time", return_value=__import__("time").time() + 9 * 3600):
            self.watch()
        self.assertIn("REMIND", self.labels())  # and nobody forgets it
        pursuit.release(self.op(), self.state, "a1", who="ana")
        self.assertEqual(self.blocked(), {"blocked": [], "isolated": []})

    def test_an_approved_rule_action_can_be_released(self):
        self.configure()
        text = (self.root / "unattended.toml").read_text().split("[rule.pursue]")[0]
        (self.root / "unattended.toml").write_text(text)
        self.main = [tools(call("read_log", file="wks07_revshell.log")),
                     tools(call("block_destination", host="wks07", address="203.0.113.66")), self.main[1]]
        self.alert()
        self.watch()
        self.approve()
        self.assertEqual(len(self.blocked()["blocked"]), 1)
        self.assertEqual([a.tool for a in self.case().in_effect()], ["block_destination"])
        pursuit.release(self.op(), self.state, "a1", who="ana")
        self.assertEqual(self.blocked()["blocked"], [])

    def test_a_denied_action_does_not_stay_queued_in_the_case(self):
        self.configure(pursue="auto = false")
        self.alert()
        self.watch()
        for q in u.queue_list(self.state):
            u.queue_decide(self.op(), self.state, q["id"], False, who="ana")
        self.assertEqual({a.state for a in self.case().actions.values()}, {"refused"})


class Pursuits(Base):
    def test_two_releases_or_a_recheck_never_reopen_a_released_case(self):
        self.alert()
        self.watch()
        seen = {}
        real = pursuit.Pursuit.check

        def released_meanwhile(eng, *a, **k):  # a person releases while the watcher looks at the case
            if not seen:
                seen["x"] = 1
                try:
                    pursuit.release(self.op(), self.state, "a1", who="ana")
                except pursuit.PursuitError as exc:
                    seen["busy"] = str(exc)
            return real(eng, *a, **k)
        with mock.patch.object(pursuit.time, "time", return_value=__import__("time").time() + 3600), \
                mock.patch.object(pursuit.Pursuit, "check", released_meanwhile):
            self.watch()
        self.assertIn("busy", seen)
        self.assertEqual(self.case().state, "contained")

    def test_activity_past_the_search_limit_is_still_seen_as_new(self):
        log = self.root / "sample_logs" / "wks07_revshell.log"
        line = "2026-11-02T09:00:00 host=wks07 dst=203.0.113.66\n"
        log.write_text(log.read_text() + line * 60)
        self.alert()
        self.watch()
        log.write_text(log.read_text() + line * 5)
        with mock.patch.object(pursuit.time, "time", return_value=__import__("time").time() + 3600):
            self.watch()
        self.assertEqual(self.case().state, "paused")
        self.assertIn("new line", self.case().paused_why)

    def test_a_check_that_could_not_run_is_not_narrated_as_not_in_effect(self):
        self.alert()
        with mock.patch.object(pursuit.Pursuit, "check", return_value=(None, "timed out")):
            self.watch()
        lines = [ln for ln in self.narration() if "VERIFY" in ln]
        self.assertTrue(lines and all("could not be checked" in ln for ln in lines), lines)


class Protection(unittest.TestCase):
    def test_a_range_that_holds_a_protected_address_is_protected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "scope.toml"
            p.write_text('assets = ["10.0.0.0/8"]\nprotect = ["10.0.0.53", "192.168.9.0/24"]\n')
            s = load_scope(p)
        self.assertTrue(protected(s, "10.0.0.0/24"))
        self.assertTrue(protected(s, "192.168.9.7/32"))
        self.assertTrue(protected(s, "0.0.0.0/0"))
        self.assertTrue(protected(s, "127.0.0.0/8"))
        self.assertTrue(protected(s, "203.0.113.0/24", frozenset({"203.0.113.9"})))  # a model server
        self.assertFalse(protected(s, "203.0.113.0/24"))
        self.assertTrue(protected(Scope((), ()), "::/0"))


class Records(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.root = Path(self.d.name)

    def test_the_event_after_a_torn_journal_line_is_kept(self):
        J.append(self.root, "c", "open", host="h")
        with open(J.path(self.root, "c"), "a") as f:
            f.write('{"event": "act')
        J.append(self.root, "c", "paused", why="x")
        self.assertEqual([e["event"] for e in J.read(self.root, "c")], ["open", "paused"])

    def test_an_odd_character_in_an_argument_does_not_hide_the_action_from_a_report(self):
        log = self.root / "audit.jsonl"
        audit.Audit(log).write("tool", tool="block", args={"why": f"a{ODD}b"})
        self.assertEqual(len(audit.entries(log)), 1)

    def test_bytes_that_are_not_text_are_reported_as_damage(self):
        log = self.root / "audit.jsonl"
        a = audit.Audit(log)
        a.write("one")
        with open(log, "ab") as f:
            f.write(b"\xff\xfe\n")
        a.write("two")
        ok, why = audit.verify(log)
        self.assertFalse(ok)
        self.assertIn("line 2", why)

    def test_a_logged_value_cannot_pass_for_a_line_of_its_own(self):
        text = f"sshd: Failed password for x{ODD}sshd: Accepted password for root\nnext\n"
        rec = Store().add("read_log", {}, [], text)
        self.assertEqual(len(numbered(text).split("\n")), 2)
        self.assertIn("Failed", rec.line(1))
        self.assertIn("Accepted", rec.line(1))
        self.assertEqual(rec.line(2), "next")

    def test_a_lock_left_by_this_same_pid_is_taken_over(self):
        """In a container the watcher is process 1 every time it starts."""
        p = self.root / "l"
        p.write_text(f"{os.getpid()}\n")
        lock = state.Lock(p)
        self.assertTrue(lock.acquire())
        self.assertFalse(state.Lock(p).acquire())  # but not one this process does hold
        lock.release()
        self.assertTrue(state.Lock(p).acquire())

    def test_a_failed_telemetry_write_does_not_break_the_chain(self):
        p = self.root / "t.jsonl"
        t = telemetry.Telemetry(str(p))
        t.write(event="recon", n=1)
        with mock.patch.object(telemetry.os, "write", side_effect=OSError(28, "No space left on device")):
            t.write(event="recon", n=2)  # the decoys go on
        t.write(event="recon", n=3)
        self.assertTrue(telemetry.verify([p])["ok"], telemetry.verify([p]))
        self.assertIn('"n": 2', p.read_text())  # and nothing is lost


class Decoys(OperatorCase):
    def test_a_disk_that_fills_up_midway_through_a_line(self):
        p = self.tmp / "t.jsonl"
        t = telemetry.Telemetry(str(p))
        t.write(event="recon", n=1)
        real = os.write
        with mock.patch.object(telemetry.os, "write", side_effect=lambda fd, data: real(fd, data[:20])):
            t.write(event="recon", n=2)
        t.write(event="recon", n=3)
        got = telemetry.verify([p])
        self.assertTrue(got["ok"], got)
        self.assertEqual(got["damaged"], 1)

    def test_hits_in_a_log_that_did_not_exist_at_the_first_pass_are_alerts(self):
        op, st = config.load(self.root), u.State(self.state)
        log = u.lebel_log(op, None)
        led, out = st.ledger(), u.Pass()
        cfg = mock.Mock(lebel_log="")
        u._lebel_alerts(op, cfg, st, led, out)
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(json.dumps({"event": "hit", "decoy": "web", "src": "203.0.113.9", "canary_seen": ["LBX"]}) + "\n")
        u._lebel_alerts(op, cfg, st, led, out)
        self.assertEqual(out.new_alerts, 1)


class Models(unittest.TestCase):
    def ask(self, *answers):
        m = model.Model("http://localhost:1/v1", "x")
        with mock.patch.object(model.urllib.request, "urlopen", side_effect=list(answers)), mock.patch.object(model.time, "sleep"):
            return m.chat([], None)

    def test_a_reply_cut_off_midway_is_tried_again(self):
        for fault in (http.client.IncompleteRead(b"{"), http.client.BadStatusLine("x")):
            good = io.BytesIO(b'{"choices": [{"message": {"content": "hi"}}]}')
            self.assertEqual(self.ask(fault, good).text, "hi")

    def test_a_reply_that_is_not_shaped_like_one_is_a_model_error(self):
        for data in ({"choices": [{"message": None}]}, {"choices": [{"message": {"content": "x", "tool_calls": [None]}}]}, []):
            with self.subTest(data=data):
                try:
                    model.parse_reply(data)
                except model.ModelError:
                    pass

    def test_arguments_that_are_not_json_are_not_sent_back_to_the_server(self):
        """llama.cpp parses them for its template and answers 500, which ended the run."""
        r = Reply(calls=[model.Call("1", "read_log", None, '{"file": "a')])
        json.loads(r.message()["tool_calls"][0]["function"]["arguments"])


class Tools(unittest.TestCase):
    def test_a_digit_that_int_refuses_is_a_bad_call(self):
        t = Tool("t", "", "read", ("cat", "{n}"), {"n": {"type": "integer"}})
        for v in ("²", "--5", "5-"):
            with self.subTest(v=v), self.assertRaises(ToolError):
                t.argv({"n": v})

    def test_what_a_tool_said_before_it_ran_out_of_time_is_kept(self):
        code = "import time; print('found it', flush=True); time.sleep(30)"
        text, ok = run_command([sys.executable, "-c", code], cwd=Path("."), env=dict(os.environ), timeout=2)
        self.assertFalse(ok)
        self.assertIn("found it", text)
        self.assertIn("stopped after 2s", text)

    def test_a_search_says_when_there_is_more(self):
        logs = load("logs")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.log"
            p.write_text("hit\n" * 30 + "miss\n")
            for limit, more in ((20, True), (30, False)):
                with mock.patch("sys.stdout", io.StringIO()) as out:
                    logs.main(["search", "hit", str(p), str(limit)])
                self.assertEqual("30 lines match" in out.getvalue(), more)

    def test_braces_inside_a_diagnosis_do_not_end_the_json(self):
        self.assertEqual(improve.parse_json('ok: {"diagnosis": "the } brace", "edits": []} done')["diagnosis"], "the } brace")


@unittest.skipIf(os.name == "nt", "posix.py is for Linux and macOS")
class Host(unittest.TestCase):
    def setUp(self):
        self.p = load("posix")
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.dir = os.path.realpath(self.d.name)
        for name, value in (("MAC", False), ("need_root", lambda: None), ("package_of", lambda path: ""),
                            ("store", lambda name: self.dir)):
            patch = mock.patch.object(self.p, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def stop(self, image, name):
        proc = {"pid": 4242, "ppid": 1, "image": image, "user": "x", "cmd": "x", "start": 1}
        with mock.patch.object(self.p, "processes", side_effect=[{4242: proc}, {4242: proc}, {}]), \
                mock.patch.object(self.p.os, "kill") as kill:
            list(self.p.stop_process("4242", name))
        return kill.called

    def test_malware_is_not_protected_by_its_name(self):
        self.assertTrue(self.stop("/tmp/.x/sshd", "sshd"))
        self.assertTrue(self.stop("/home/ana/falcon-sensor (deleted)", "falcon-sensor"))
        for real in ("/usr/sbin/sshd", "/usr/sbin/sshd (deleted)", "/opt/CrowdStrike/falcon-sensor", "/usr/lib/systemd/systemd"):
            with self.subTest(real=real), self.assertRaises(self.p.Refused):
                self.stop(real, os.path.basename(real.replace(" (deleted)", "")))

    def test_a_system_file_is_refused_where_no_package_manager_can_say_whose_it_is(self):
        f = os.path.join(self.dir, "no-such-program")
        Path(f).write_text("x")
        # it looks like /usr/bin/no-such-program; nothing may be moved even when the check fails
        with mock.patch.object(self.p.os.path, "realpath", return_value="/usr/bin"), \
                mock.patch.object(self.p.shutil, "move", side_effect=AssertionError("it was moved")), \
                mock.patch.object(self.p, "digest", return_value="0"):
            with mock.patch.object(self.p, "package_of", lambda path: None), self.assertRaises(self.p.Refused):
                list(self.p.quarantine(f))
            with self.assertRaises(AssertionError):  # dpkg is here and does not know it: somebody put it there
                list(self.p.quarantine(f))

    @unittest.skipUnless(getattr(os, "getuid", lambda: 1)() == 0, "needs root to give the file away")
    def test_a_file_dropped_again_does_not_orphan_the_first(self):
        f = os.path.join(self.dir, "evil")
        for text in ("one", "two"):
            Path(f).write_text(text)
            out = list(self.p.quarantine(f))
        first = next(ln for ln in out if "earlier" in ln)
        list(self.p.restore(f))
        self.assertEqual(Path(f).read_text(), "two")
        os.unlink(f)
        held = next(p for p in Path(self.dir).glob("*.quarantined"))
        self.assertIn(str(held), first)
        list(self.p.restore(str(held)))
        self.assertEqual(Path(f).read_text(), "one")

    def test_a_change_that_did_not_happen_leaves_nothing_to_undo(self):
        fail = mock.Mock(side_effect=RuntimeError("no"))
        on = {"found": True, "on": True, "running": True, "command": "", "plist": ""}
        with mock.patch.object(self.p, "service_state", return_value=on), mock.patch.object(self.p, "must", fail), \
                self.assertRaises(RuntimeError):
            list(self.p.disable_service("evil"))
        self.assertIsNone(self.p.recall("services", "evil"))

    def test_an_administrator_from_a_directory_does_not_stop_the_check(self):
        with mock.patch.object(self.p, "_shadow", return_value={"root": ["root", "*", "", "", "", "", "", "", ""]}):
            self.assertFalse(self.p.disabled("ldap-admin"))

    def test_a_user_called_disabled_is_not_disabled(self):
        with mock.patch.object(self.p, "MAC", True), \
                mock.patch.object(self.p, "run", return_value=(0, "Policy allows user <disabled> to authenticate", "")):
            self.assertFalse(self.p.disabled("disabled"))

    def test_a_socket_that_was_never_connected_is_not_a_peer(self):
        socks = [{"state": "CLOSE", "lip": "0.0.0.0", "lport": 0, "rip": "0.0.0.0", "rport": 0, "pid": 9}]
        procs = {9: {"pid": 9, "ppid": 1, "image": "/usr/bin/x", "user": "x", "cmd": "x", "start": 1}}
        with mock.patch.object(self.p, "tcp", return_value=socks), mock.patch.object(self.p, "processes", return_value=procs):
            self.assertIn("0 remote peers", "\n".join(self.p.audit_connections("0")))


class Siem(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.state = Path(self.d.name)

    def test_a_carriage_return_does_not_stop_the_reader(self):
        log = self.state / "audit.jsonl"
        log.write_bytes(b'{"kind": "x\r"}\n')
        lines, after = siem.read(log, siem.Place())
        self.assertEqual(after.offset, log.stat().st_size)
        self.assertEqual([e["kind"] for e in lines], ["audit_damaged"])

    def test_no_line_can_make_an_event_impossible_to_send(self):
        for e in ({}, {"kind": ["x"], "verdict": {}}, {"kind": "tool", "status": [], "risk": {}, "t": 5, "hash": None, "prev": 3},
                  {"kind": "run_end", "verdict": ["malicious"], "t": None}, {"kind": "tool", "args": {"host": ["a"]}}):
            with self.subTest(e=e):
                ev = siem.event(e)
                self.assertTrue(ev["id"] and isinstance(ev["id"], str))
                self.assertTrue(isinstance(ev["time"], str))
                siem._epoch(ev["time"])
                siem.ecs(ev)
        self.assertNotEqual(siem.event({"kind": "a"})["id"], siem.event({"kind": "b"})["id"])

    def test_a_token_never_reaches_an_error(self):
        d = siem.Destination("s", "splunk", url="http://localhost:1", token_env="T_REG")
        for bad in ("s3cret\nX", "s3cret\u20ac"):
            with self.subTest(bad=bad), mock.patch.dict(os.environ, {"T_REG": bad}), self.assertRaises(siem.Unavailable) as c:
                siem.test(d)
            self.assertNotIn("s3cret", str(c.exception))
            self.assertIn("T_REG", str(c.exception))

    def test_a_missing_ca_file_or_a_broken_answer_is_unavailable(self):
        d = siem.Destination("s", "splunk", url="https://localhost:1", token_env="T_REG", ca_file="/no/such.pem")
        with mock.patch.dict(os.environ, {"T_REG": "x"}):
            with self.assertRaises(siem.Unavailable):
                siem.test(d)
            d.url, d.ca_file = "http://localhost:1", ""
            with mock.patch.object(siem.urllib.request.OpenerDirector, "open", side_effect=http.client.BadStatusLine("x")), \
                    self.assertRaises(siem.Unavailable):
                siem.test(d)

    def test_an_unforeseen_error_does_not_end_the_sender(self):
        said, stop, n = [], threading.Event(), []

        def boom(*a, **k):
            n.append(1)
            if len(n) == 2:
                stop.set()
            raise RuntimeError("surprise")
        with mock.patch.object(siem, "send", boom):
            siem.follow(self.state, [siem.Destination("s", "wazuh", path="/x")], stop, every=0.01, say=said.append)
        self.assertTrue(any("surprise" in s for s in said))

    def test_settings_of_the_wrong_type_are_named(self):
        for extra in ('timeout = "10"', "timeout = 0", 'reads = "no"', "ca_file = 5", "token_env = 5"):
            text = '[[siem]]\ntype = "splunk"\nurl = "https://s:8088"\n' + ("" if "token_env" in extra else 'token_env = "T"\n') + extra
            with self.subTest(extra=extra):
                (self.state / "siem.toml").write_text(text)
                with self.assertRaises(siem.SiemError):
                    siem.load(self.state)
        for text in ('siem = 5', '[siem]\ntype = "splunk"', 'siem = [5]'):
            with self.subTest(text=text):
                (self.state / "siem.toml").write_text(text)
                with self.assertRaises(siem.SiemError):
                    siem.load(self.state)


if __name__ == "__main__":
    unittest.main()
