"""The case log: what `fletch follow` shows is what code recorded; a person can hold a case, even mid-notice."""

import io
import json
import unittest
from pathlib import Path
from unittest import mock

from fletch import cases, config
from fletch import notify
from fletch import unattended as u
from fletch.model import Reply, call
from fletch.tools import ConfigError, parse_tool

from helpers import report, tools
from test_unattended import BLOCK, BLOCK_INTERNAL, READ, Unattended

ISOLATE = call("isolate_host", 3, host="wks07")
NOTIFY_TOOL = '''
[[tool]]
name = "notify"
description = "Tell the on-call channel."
risk = "change"
command = ["python", "scripts/notify.py", "{result}"]
[tool.args]
result = { type = "string" }
'''


class Clock:
    """A notice wait without waiting: sleep moves the clock, and can do something at a given moment."""

    def __init__(self, at=None):
        self.t, self.at = 1000.0, at  # at: (seconds into the wait, callable)

    def clock(self):
        return self.t

    def sleep(self, s):
        self.t += s
        if self.at and self.t - 1000.0 >= self.at[0]:
            self.at[1]()
            self.at = None


class CaseLog(Unattended):
    def follow(self, case=""):
        out = io.StringIO()
        cases.follow(self.state / "audit.jsonl", case, out=out, wait=False)
        return out.getvalue()

    def test_a_run_reads_as_facts_in_order(self):
        self.scripts = [[tools(READ), tools(BLOCK, BLOCK_INTERNAL), report()]]
        self.alert()
        self.watch()
        text = self.follow("a1")
        labels = [ln.split()[1] for ln in text.splitlines()]
        for label in ("CASE", "TASK", "STAGE", "READ", "ACTION", "RESULT", "QUEUED", "VERDICT", "DONE"):
            self.assertIn(label, labels)
        self.assertLess(labels.index("CASE"), labels.index("READ"))
        self.assertLess(labels.index("RESULT"), labels.index("VERDICT"))
        self.assertLess(labels.index("VERDICT"), labels.index("DONE"))
        self.assertIn("block_destination host=wks07 address=203.0.113.66 · ok · on its own (rule)", text)
        self.assertIn("address=10.1.2.3 · outside this rule's auto bounds", text)
        self.assertIn("malicious · confidence medium · path ok M1", text)
        self.assertIn("1 action(s) on its own, 1 queued", text)

    def test_the_model_s_words_appear_only_as_labelled_intent(self):
        """A model that says it isolated the host has not: only a tool result can say what happened."""
        claim = "I have isolated wks07 and blocked the attacker."
        self.scripts = [[tools(READ), Reply(claim, [BLOCK_INTERNAL]), report()]]
        self.alert()
        self.watch()
        text = self.follow("a1")
        [intent] = [ln for ln in text.splitlines() if " INTENT " in ln]
        self.assertIn(f'model says: "{claim}"', intent)
        self.assertNotIn("isolate_host", text)
        self.assertNotIn("RESULT   block_destination", text)  # it was queued, not run
        self.assertIn("QUEUED", text)

    def test_following_everything_names_each_case_and_skips_lines_outside_cases(self):
        self.alert("a1")
        self.alert("a2", proc="cmd.exe")
        self.watch()
        text = self.follow()
        self.assertIn("a1 ", text)
        self.assertIn("a2 ", text)
        self.assertNotIn("heartbeat", text.lower())

    def test_a_broken_chain_is_said_before_anything_is_shown(self):
        self.alert()
        self.watch()
        log = self.state / "audit.jsonl"
        lines = log.read_text().splitlines()
        lines[0] = lines[0].replace('"rule": "shell"', '"rule": "other"', 1)  # an edited value
        log.write_text("\n".join(lines) + "\n")
        self.assertTrue(self.follow("a1").startswith("WARNING: the audit log's hash chain is broken"))

    def test_following_one_case_returns_when_its_run_is_done(self):
        self.alert()
        self.watch()
        out = io.StringIO()
        code = cases.follow(self.state / "audit.jsonl", "a1", out=out, wait=True, sleep=lambda s: self.fail("waited"))
        self.assertEqual(code, 0)
        self.assertIn("DONE", out.getvalue())

    def test_a_case_reopened_after_a_crash_keeps_its_record_and_counts_its_runs(self):
        st = u.State(self.state)
        self.alert()
        (st.inbox / "a1.json").replace(st.processing / "a1.json")
        cases.start(self.state, "a1", rule="shell")
        led = st.ledger()
        led["claims"] = {"a1.json": 1}
        st.save(led)
        self.scripts = [[tools(READ), report()]]
        self.watch()
        rec = cases.read(self.state, "a1")
        self.assertEqual((rec["runs"], rec["status"], rec["verdict"]), (2, "done", "malicious"))

    def test_case_ids_cannot_reach_outside_the_cases_folder(self):
        for bad in ("../x", "a/b", "..", "", ".hidden", "a\\b"):
            with self.assertRaises(cases.CaseError):
                cases.check_id(bad)


class Notices(Unattended):
    def setUp(self):
        super().setUp()
        self.configure(level="high", auto='"isolate_host", "block_destination"', top='sink = "notify"\nnotify = ["notice", "held", "result"]\n',
                       tools_extra=NOTIFY_TOOL)
        (self.root / "scripts" / "notify.py").write_text(
            "import json, sys\nr = json.load(open(sys.argv[1]))\nprint('notified', r['event'], r.get('tool', ''))\n")
        self.assertEqual(config.load(self.root).tools["isolate_host"].notice, 120)

    def run_with(self, clock, script):
        self.scripts = [script]
        self.alert()
        with mock.patch.object(notify, "clock", clock.clock), mock.patch.object(notify, "sleep", clock.sleep):
            self.watch()
        return self.result("a1")

    def sinks(self):
        return [r["result"] for r in self.audit_kinds() if r["kind"] == "unattended_sink"]

    def test_an_announced_action_runs_once_its_notice_passes_unheld(self):
        clock = Clock()
        res = self.run_with(clock, [tools(READ), tools(ISOLATE), report()])
        self.assertEqual([a["tool"] for a in res["auto_actions"]], ["isolate_host"])
        self.assertGreaterEqual(clock.t - 1000.0, 120)
        kinds = [r["kind"] for r in self.audit_kinds()]
        self.assertLess(kinds.index("notice"), kinds.index("unattended_auto"))
        self.assertIn("notified notice isolate_host", self.sinks()[0])
        text = io.StringIO()
        cases.follow(self.state / "audit.jsonl", "a1", out=text, wait=False)
        self.assertIn("NOTICE   isolate_host host=wks07 in 120 s · fletch case hold a1 to stop it", text.getvalue())

    def test_a_tool_without_notice_does_not_wait(self):
        clock = Clock()
        self.run_with(clock, [tools(READ), tools(BLOCK), report()])
        self.assertEqual(clock.t, 1000.0)

    def test_holding_the_case_during_the_notice_queues_the_action_instead(self):
        clock = Clock(at=(30, lambda: cases.hold(self.state, "a1", "sam")))
        res = self.run_with(clock, [tools(READ), tools(ISOLATE), report()])
        self.assertEqual(res["auto_actions"], [])
        [q] = u.queue_list(self.state)
        self.assertEqual((q["tool"], q["why_queued"]), ("isolate_host", "the case was held during its notice"))
        self.assertLess(clock.t - 1000.0, 120)
        self.assertTrue(any("notified held isolate_host" in s for s in self.sinks()))
        self.assertFalse([r for r in self.audit_kinds() if r["kind"] == "tool" and r["tool"] == "isolate_host"
                          and r.get("status") == "ok"])

    def test_stop_during_the_notice_holds_it_too(self):
        clock = Clock(at=(10, lambda: u.State(self.state).stop.touch()))
        self.run_with(clock, [tools(READ), tools(ISOLATE), report()])
        [q] = u.queue_list(self.state)
        self.assertEqual(q["why_queued"], "the kill switch (state/STOP) was set during its notice")

    def test_a_held_case_queues_every_autonomous_action_until_resumed(self):
        cases.start(self.state, "a1", rule="shell")
        cases.hold(self.state, "a1")
        res = self.run_with(Clock(), [tools(READ), tools(BLOCK), report()])
        self.assertEqual(res["auto_actions"], [])
        self.assertIn("this case is on hold (fletch case resume a1)", u.queue_list(self.state)[0]["why_queued"])
        self.assertTrue(cases.resume(self.state, "a1"))
        self.assertFalse(cases.held(self.state, "a1"))


class Cli(Unattended):
    def cli(self, *args):
        import contextlib

        from fletch.cli import main
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["--operator", str(self.root), "--state", str(self.state), *args])
        return code, out.getvalue(), err.getvalue()

    def test_list_show_hold_resume_and_follow(self):
        self.scripts = [[tools(READ), tools(BLOCK), report()]]
        self.alert()
        self.watch()
        code, out, _ = self.cli("case", "list")
        self.assertIn("a1", out)
        self.assertIn("done", out)
        self.assertIn("malicious / medium", out)
        code, out, _ = self.cli("case", "show", "a1")
        self.assertEqual(code, 0)
        self.assertIn('"status": "done"', out)
        self.assertIn("VERDICT", out)
        self.assertEqual(self.cli("case", "hold", "a1")[0], 0)
        self.assertIn("HELD", self.cli("case", "list")[1])
        self.assertIn("case(s) on hold", " ".join(c.what for c in __import__("fletch.doctor", fromlist=["x"])
                                                  ._unattended_checks(self.root, self.state)))
        self.assertIn("resumed", self.cli("case", "resume", "a1")[1])
        self.assertIn("was not held", self.cli("case", "resume", "a1")[1])
        code, out, _ = self.cli("follow", "a1", "--no-wait")
        self.assertIn("HOLD", out)
        self.assertIn("RESUME", out)
        self.assertEqual(self.cli("case", "hold", "nope")[0], 2)
        self.assertEqual(self.cli("follow", "../etc", "--no-wait")[0], 2)


class ToolNotice(unittest.TestCase):
    def test_notice_seconds_is_checked(self):
        base = {"name": "x", "description": "", "command": ["python", "scripts/respond.py"], "risk": "probe"}
        root = Path(__file__).resolve().parents[1] / "fletch" / "data" / "operator"
        self.assertEqual(parse_tool({**base, "notice_seconds": 30}, frozenset({"python"}), root).notice, 30)
        for bad, risk in ((-1, "probe"), (True, "probe"), (5000, "probe"), (10, "read")):
            with self.assertRaises(ConfigError):
                parse_tool({**base, "risk": risk, "notice_seconds": bad}, frozenset({"python"}), root)


if __name__ == "__main__":
    unittest.main()
