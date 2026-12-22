"""Failures that would have been silent: a change nobody is told is still in place, a claim nobody checked, a log that
stops accepting lines. Every test here failed on 0.14."""

import dataclasses
import json
import time
import unittest
from pathlib import Path
from unittest import mock

from fletch import cases, pursuit
from fletch import journal as J
from fletch import notify
from fletch import unattended as u
from fletch.audit import Audit, verify
from fletch.evidence import Store
from fletch.model import Reply, call
from fletch.report import build, init_case
from fletch.review import has_section, review
from fletch.runner import Run
from fletch.skills import parse

from helpers import OperatorCase, report, tools
from test_pursuit import FILL, READ, Base

BLOCK = call("block_destination", 2, host="wks07", address="203.0.113.66")


def without(path, drop):
    """Rewrite a journal as if some lines had never been written: what a crash at that point leaves."""
    lines = [json.loads(x) for x in path.read_text().splitlines()]
    path.write_text("".join(json.dumps(x) + "\n" for x in lines if not drop(x)))


class Expiry(Base):
    def setUp(self):
        super().setUp()
        self.configure(rule='auto = ["block_destination"]', top="[expire]\nblock_destination = { after_hours = 0.0001 }")
        self.key = [Reply("Verdict: suspicious")]  # no pursuit: only the rule's own action
        self.main = [tools(READ, BLOCK), report()]
        self.alert()
        self.watch()
        self.assertEqual(self.blocked()["blocked"], [["out", "wks07", "203.0.113.66"]])

    def test_a_change_whose_result_was_never_recorded_is_still_undone_when_it_expires(self):
        without(J.path(self.state, "a1"), lambda e: e.get("state") == "done")  # the watcher died as the tool returned
        self.assertEqual([a.state for a in self.case().actions.values()], ["started"])
        time.sleep(0.5)
        with mock.patch.object(pursuit.Pursuit, "check", return_value=(None, "check unavailable")):
            self.watch()
        self.assertEqual(self.blocked()["blocked"], [])

    def test_a_change_reported_as_failed_is_still_undone_when_it_expires(self):
        J.append(self.state, "a1", "action", id=next(iter(self.case().actions)), state="failed")  # e.g. it timed out
        time.sleep(0.5)
        self.watch()
        self.assertEqual(self.blocked()["blocked"], [])


class Uncertain(Base):
    """An action that may or may not have run, and a check that cannot say."""

    def half_done(self):
        self.alert()
        self.watch()
        iso = next(a for a in self.case().actions.values() if a.tool == "isolate_host")
        without(J.path(self.state, "a1"), lambda e: (e.get("id") == iso.id and e.get("state") in ("done", "verified"))
                or e["event"] == "contained" or (e["event"] == "phase" and e.get("phase") == "contain"
                                                 and e.get("status") == "done"))
        self.main, self.key = [], []
        return iso.id

    def test_it_can_be_released(self):
        aid = self.half_done()
        real = pursuit.Pursuit.check
        with mock.patch.object(pursuit.Pursuit, "check", return_value=(None, "timed out")):
            self.watch()
        self.assertEqual(self.case().state, "paused")
        self.assertIn("may or may not have run", self.case().paused_why)
        with mock.patch.object(pursuit.Pursuit, "check", real):
            lines = pursuit.release(self.op(), self.state, "a1", who="ana")
        self.assertTrue(any(aid in ln for ln in lines), lines)
        self.assertEqual(self.blocked(), {"blocked": [], "isolated": []})

    def test_the_operator_is_told_once_not_on_every_pass(self):
        self.half_done()
        with mock.patch.object(pursuit.Pursuit, "check", return_value=(None, "timed out")):
            for _ in range(3):
                self.watch()
        self.assertEqual(sum(e["event"] == "paused" for e in self.case().events), 1)

    def test_a_tool_that_times_out_after_working_is_not_written_off(self):
        """The isolation happened, then the script ran out of time: the host is cut off, so release must cover it."""
        real = pursuit.Registry.call

        def slow(self_, name, args, visible):
            status, text, argv = real(self_, name, args, visible)
            return ("failed", "timed out after 60 s", argv) if name == "isolate_host" else (status, text, argv)
        self.alert()
        with mock.patch.object(pursuit.Registry, "call", autospec=True, side_effect=slow):
            self.watch()
        self.assertEqual(self.blocked()["isolated"], ["wks07"])
        self.assertIn("isolate_host", [a.tool for a in self.case().in_effect()])


class Resume(Base):
    def test_after_the_time_limit_the_case_gets_its_time_again(self):
        self.configure(pursue="max_minutes = 5")
        self.clock.at = (30, lambda: cases.hold(self.state, "a1", "ana"))
        self.alert()
        self.watch()
        self.assertEqual(self.case().state, "paused")
        p = J.path(self.state, "a1")
        old = [json.loads(x) for x in p.read_text().splitlines()]
        p.write_text("".join(json.dumps({**e, "ts": e["ts"] - 3600}) + "\n" for e in old))  # an hour ago
        cases.resume(self.state, "a1")
        J.append(self.state, "a1", "resumed", by="ana")
        self.main, self.key = [], [Reply("APPROVE")]
        self.watch()
        self.assertEqual(self.case().state, "contained", self.case().paused_why)

    def test_a_returned_case_puts_the_lapsed_change_back_before_it_says_contained(self):
        self.configure(pursue="recheck_minutes = 0.001")
        self.alert()
        self.watch()
        self.respond_state.write_text(json.dumps({"blocked": [], "isolated": ["wks07"]}))  # the block was removed
        time.sleep(0.1)
        self.watch()
        self.assertIn("returned", self.case().paused_why)
        J.append(self.state, "a1", "resumed", by="ana")
        self.main, self.key = [tools(FILL)], [Reply("APPROVE")]
        self.watch()
        self.assertEqual(self.case().state, "contained")
        self.assertEqual(self.blocked()["blocked"], [["out", "wks07", "203.0.113.66"]])

    def test_contained_is_never_said_of_a_change_that_is_gone(self):
        """The block lapses while the case is paused for something else: resuming must look, not remember."""
        self.clock.at = (30, lambda: cases.hold(self.state, "a1", "ana"))
        self.alert()
        self.watch()
        self.respond_state.write_text(json.dumps({"blocked": [], "isolated": []}))
        cases.resume(self.state, "a1")
        J.append(self.state, "a1", "resumed", by="ana")
        self.main, self.key = [tools(FILL)], [Reply("APPROVE"), Reply("APPROVE")]
        self.watch()
        if self.case().state == "contained":
            self.assertEqual(self.blocked(), {"blocked": [["out", "wks07", "203.0.113.66"]], "isolated": ["wks07"]})


class Settings(Base):
    def paused_before_isolation(self):
        self.clock.at = (30, lambda: cases.hold(self.state, "a1", "ana"))
        self.alert()
        self.watch()
        self.assertEqual(self.case().state, "paused")
        cases.resume(self.state, "a1")
        J.append(self.state, "a1", "resumed", by="ana")
        self.main, self.key = [], [Reply("APPROVE")]

    def test_a_case_can_be_resumed_after_the_settings_that_paused_it_are_fixed(self):
        self.paused_before_isolation()
        with (self.root / "tools.toml").open("a") as f:
            f.write("\n# a fix\n")
        self.watch()
        self.assertEqual(self.case().state, "contained", self.case().paused_why)

    def test_the_second_key_is_still_a_different_model_when_a_case_is_resumed(self):
        self.paused_before_isolation()
        self.watch(models=self.models(main_name="qwen-9b", key_name="qwen-9b"))
        self.assertEqual(self.case().state, "paused")
        self.assertIn("different model", self.case().paused_why)
        self.assertEqual(self.blocked()["isolated"], [])

    def test_a_pursuit_that_breaks_pauses_instead_of_breaking_on_every_pass(self):
        self.paused_before_isolation()
        with mock.patch.object(pursuit.Pursuit, "contain", side_effect=RuntimeError("boom")):
            self.watch()
        self.assertEqual(self.case().state, "paused")


class Contained(Base):
    def test_an_action_that_was_refused_is_named_when_the_case_is_contained(self):
        bad = tools(call("block_destination", 5, host="wks07", address="198.51.100.7"))
        self.main = [tools(READ), report(), bad, bad, bad]
        self.key = [Reply("Verdict: malicious"), Reply("APPROVE")]
        self.alert()
        self.watch()
        self.assertEqual(self.case().state, "contained")
        self.assertTrue(any("CONTAINED" in ln and "NOT done: block_destination on wks07" in ln for ln in self.narration()))


class OldFailures(Base):
    def test_an_attempt_that_failed_once_does_not_block_the_case_after_the_fix(self):
        real = pursuit.Registry.call
        broken = [True]

        def call_(self_, name, args, visible):
            if name == "isolate_host" and broken:
                broken.clear()
                return "failed", "EDR API: 503", []
            return real(self_, name, args, visible)
        self.alert()
        with mock.patch.object(pursuit.Registry, "call", autospec=True, side_effect=call_):
            self.watch()
        self.assertEqual(self.case().state, "paused")
        self.assertIn("its check shows no effect", self.case().paused_why)
        self.assertNotIn("isolate_host", [a.tool for a in self.case().in_effect()])
        J.append(self.state, "a1", "resumed", by="ana")
        self.main, self.key = [], [Reply("APPROVE")]
        self.watch()
        self.assertEqual(self.case().state, "contained", self.case().paused_why)
        self.assertEqual(self.m.seen, [])  # the block still holds: the model is not asked to fill it in again


class CaseReport(Base):
    def test_an_incident_report_lists_what_the_pursuit_and_the_release_did(self):
        self.alert()
        self.watch()
        pursuit.release(self.op(), self.state, "a1", who="ana")
        record = json.loads((self.state / "inbox" / "done" / "a1.result.json").read_text())["record"]
        case = self.tmp / "case.toml"
        case.write_text(init_case([record]))
        _, rec = build(case, self.op(), state=self.state)
        done = "\n".join(rec["facts"]["executed"])
        for want in ("isolate_host", "block_destination", "pursuit", "release_host", "release by ana"):
            self.assertIn(want, done)


class Reminders(Base):
    def test_a_paused_case_with_changes_in_effect_still_reminds(self):
        self.configure(pursue="remind_after_hours = 0.00001")
        self.clock.at = (30, lambda: cases.hold(self.state, "a1", "ana"))
        self.alert()
        self.watch()
        self.assertEqual((self.case().state, len(self.case().in_effect())), ("paused", 1))
        time.sleep(0.1)
        self.watch()
        self.assertTrue(any(e["event"] == "reminder" for e in self.case().events))


class Order(Base):
    def test_nothing_disruptive_runs_before_everything_milder(self):
        self.alert()
        op = self.op()
        for name, disruptive in (("block_destination", True), ("isolate_host", False)):  # by the model, by code
            op.tools[name] = dataclasses.replace(op.tools[name], disruptive=disruptive)
        make, ver = self.models()
        with mock.patch.object(notify, "clock", self.clock.clock), mock.patch.object(notify, "sleep", self.clock.sleep):
            u.watch_once(op, self.state, make, ver)
        ran = [e["id"] for e in self.case().events if e["event"] == "action" and e.get("state") == "started"]
        self.assertEqual([self.case().actions[i].tool for i in ran], ["isolate_host", "block_destination"])


SKILL = """---
name: demo
description: a demo
triggers: [demo-trigger]
---
Do it."""


class Reports(unittest.TestCase):
    def test_the_same_log_line_read_twice_is_one_piece_of_evidence(self):
        store, skill = Store(), parse(SKILL, Path("demo/SKILL.md"))
        line = "2026-12-12T02:42:35Z srv04 conn dst=192.0.2.80:443 state=EST"
        store.add("read_log", {"file": "a.log"}, [], line + "\nother")
        store.add("search_logs", {"file": "a.log"}, [], line)
        r = review("Summary: x\nEvidence:\n- [E1:L1] a\n- [E2:L1] b\nVerdict: malicious\nNext steps:\n- x", skill, store, "")
        self.assertEqual(r.corroboration, 1)
        self.assertTrue(any("independent" in g for g in r.gaps))

    def test_a_word_that_starts_like_a_section_is_not_its_header(self):
        self.assertFalse(has_section("Evidence-based triage says so\nNothing", "Evidence"))
        self.assertFalse(has_section("Summaryless", "Summary"))
        self.assertTrue(has_section("**Evidence:**\n- x", "Evidence"))

    def test_the_summary_is_read_from_the_header_the_reports_use(self):
        text = "Summary: a shell on wks07.\nEvidence:\n- [E1:L1] x\nVerdict: malicious"
        self.assertEqual(pursuit._summary(text), "a shell on wks07.")


class FirstLine(OperatorCase):
    def test_a_trigger_on_the_first_line_of_an_output_counts(self):
        r = self.runner([])
        run = Run("t", "low", [])
        run.evidence.add("read_log", {}, [], "2026-12-12T02:42:35Z srv04 sshd: Failed password for root from 192.0.2.9")
        self.assertTrue(any("ssh-bruteforce" in s for s in r.skipped_skills(run, r.skills["triage"])))


class TornAudit(OperatorCase):
    def test_a_line_cut_short_by_a_crash_does_not_stop_the_log(self):
        log = self.tmp / "audit.jsonl"
        a = Audit(log)
        a.write("one")
        with log.open("a") as f:
            f.write('{"t": "2026-12-22T00:00:00", "kind": "tw')
        a.write("three")
        kinds = [json.loads(x)["kind"] for x in log.read_text().splitlines() if x.endswith("}")]
        self.assertEqual(kinds, ["one", "three"])
        ok, why = verify(log)
        self.assertFalse(ok)  # the damage is still reported, never papered over
        self.assertIn("line 2", why)


if __name__ == "__main__":
    unittest.main()
