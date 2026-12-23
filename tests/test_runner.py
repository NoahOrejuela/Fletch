import json
import os
import unittest

from fletch.audit import verify
from fletch.model import Call, Reply, call
from fletch.runner import MAX_CALLS_PER_TURN, save

from helpers import CONNECT, REPORT, REVSHELL, OperatorCase, handoff, report, tools

READ = call("read_log", file="wks07_revshell.log")


def tool_text(run, stage=-1):
    return [e for e in run.stages[stage].events if e["kind"] in ("result", "refused")]


class TwoStageRun(OperatorCase):
    def test_triage_hands_off_to_fruitshell_and_reports(self):
        r = self.runner([
            tools(READ),
            handoff("fruitshell", REVSHELL, REVSHELL, CONNECT),
            tools(call("search_logs", 1, pattern="wks07", file="inventory.log")),
            report(),
        ])
        run = r.run("A PowerShell script ran on wks07. Telemetry in wks07_revshell.log, inventory in inventory.log.")
        self.assertEqual(run.skills_used(), ["triage", "fruitshell"])
        self.assertEqual(run.verdict, "malicious")
        self.assertEqual((run.review.missing_sections, run.review.ungrounded), ([], []))
        self.assertEqual(len(run.ledger), 2)

        # stage 2 starts from a fresh context: the new skill, the task and the verified ledger; not stage 1's chat
        system, user = self.model.seen[2][0][0]["content"], self.model.seen[2][0][1]["content"]
        self.assertIn("# Active skill: fruitshell", system)
        self.assertNotIn("# Active skill: triage", system)
        self.assertIn("Handoff ledger", user)
        self.assertIn("This is stage 2. You are working with the skill fruitshell now", user)
        self.assertNotIn("This is stage", self.model.seen[0][0][1]["content"])
        self.assertIn("- [E1:L3] 2026-11-28T15:20:12Z wks07 Sysmon", user)
        self.assertEqual(len(self.model.seen[2][0]), 2)

        # at low, fruitshell's response tools are outside the ceiling and never offered
        offered = {t["function"]["name"] for t in self.model.seen[2][1]}
        self.assertEqual(offered, {"read_log", "search_logs", "check_indicator", "handoff"})

        ok, msg = verify(self.state / "audit.jsonl")
        self.assertTrue(ok, msg)
        kinds = [json.loads(line)["kind"] for line in (self.state / "audit.jsonl").read_text().splitlines()]
        self.assertEqual(kinds[0], "run_start")
        self.assertIn("handoff", kinds)
        self.assertEqual(kinds[-1], "run_end")
        self.assertTrue(run.review.verified, run.review.gaps)
        self.assertEqual((run.confidence, run.needs_review), ("medium", False))
        path = save(run, self.state, r.skills)
        if os.name != "nt":
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        found = json.loads(path.with_name(path.stem + ".findings.json").read_text())
        self.assertEqual(found["attack"], ["T1059.001", "T1095"])
        self.assertEqual(found["skills"], [{"name": "triage", "version": "1.0"}, {"name": "fruitshell", "version": "1.2"}])
        self.assertEqual(found["indicators"], ["203.0.113.66"])
        self.assertEqual([e["id"] for e in found["evidence"]], ["E1"])
        self.assertEqual(len(found["evidence"][0]["quotes"]), 2)
        self.assertTrue(found["evidence"][0]["intact"])

    def test_medium_offers_change_tool_and_ask_without_terminal_is_no(self):
        r = self.runner([
            tools(READ),
            handoff("fruitshell", REVSHELL, CONNECT),
            tools(call("block_destination", host="wks07", address="203.0.113.66")),
            report(),
        ], temperament="medium")
        run = r.run("Investigate wks07_revshell.log.")
        result = tool_text(run)[0]
        self.assertEqual(result["status"], "denied")
        self.assertIn("not approved", result["text"])

    def test_high_runs_response_tool_and_requires_reason(self):
        with self.assertRaises(ValueError):
            self.runner([], temperament="high")
        r = self.runner([
            tools(READ),
            handoff("fruitshell", REVSHELL, CONNECT),
            tools(call("block_destination", host="wks07", address="203.0.113.66")),
            report(),
        ], temperament="high", reason="IR-2026-200")
        run = r.run("Investigate wks07_revshell.log.")
        result = tool_text(run)[0]
        self.assertEqual(result["status"], "ok")
        self.assertIn("would block wks07 203.0.113.66", result["text"])


class CheckpointRefusals(OperatorCase):
    def refused(self, *bad, quiver=None, temperament="low"):
        r = self.runner([tools(READ), *bad, report()], quiver=quiver, temperament=temperament)
        run = r.run("Investigate wks07_revshell.log.")
        self.assertEqual(run.skills_used(), ["triage"])
        self.assertEqual(run.refused_handoffs, len(bad))
        return [e["text"] for e in run.stages[0].events if e["kind"] == "refused"]

    def test_cite_must_be_a_line_of_tool_output(self):
        msgs = self.refused(handoff("fruitshell", "E1:L99"), handoff("fruitshell", "E9:L1", i=1),
                            handoff("fruitshell", "powershell.exe TCPClient to 198.51.100.1", i=2))
        self.assertTrue(all("is not a line of any output" in m and "There are E1:L1 to E1:L5" in m
                            for m in msgs), msgs)

    def test_cite_must_carry_a_trigger_of_the_next_skill(self):
        [msg] = self.refused(handoff("fruitshell", "E1:L4"))  # the proxy note
        self.assertIn("E1:L4 contains none of fruitshell's triggers", msg)

    def test_a_refused_handoff_keeps_what_it_carried(self):
        r = self.runner([tools(READ), handoff("fruitshell", "E1:L99", "E1:L3"), report()])
        run = r.run("Investigate wks07_revshell.log.")
        [ev] = [e for e in run.stages[0].events if e["kind"] == "refused"]
        self.assertEqual((ev["args"]["next_skill"], ev["args"]["evidence"]), ("fruitshell", ["E1:L3"]))

    def test_the_cited_line_is_always_carried_and_a_number_that_names_no_line_is_left_out(self):
        odd = [{"id": "E1:L3", "note": "x"}, "[E1] L5", "E1:L99", "a retyped line", None]  # shapes models send
        r = self.runner([tools(READ), handoff("fruitshell", "E1:L2", *odd), report()])
        run = r.run("Investigate wks07_revshell.log.")
        self.assertEqual(run.refused_handoffs, 0)
        self.assertEqual([(e["id"], e["line"]) for e in run.ledger], [("E1", 2), ("E1", 3), ("E1", 5)])

    def test_skill_outside_the_quiver_cannot_be_drawn(self):
        [msg] = self.refused(handoff("fruitshell", REVSHELL), quiver=["triage", "ir-malware-host"])
        self.assertIn("not a skill you can hand off to", msg)
        self.assertIn("ir-malware-host", msg)

    def test_the_router_cannot_be_drawn(self):
        [msg] = self.refused(handoff("triage", REVSHELL))
        self.assertIn("not a skill you can hand off to", msg)

    def test_injected_log_line_cannot_reach_a_skill_above_the_temperament(self):
        self.add_skill("containment", "---\nname: containment\ndescription: isolate hosts\n"
                                      "triggers: [TCPClient]\ntools: [isolate_host]\nmin_temperament: high\n---\nIsolate.")
        [msg] = self.refused(handoff("containment", REVSHELL))
        self.assertIn("not a skill you can hand off to", msg)

    def test_no_skill_twice(self):
        r = self.runner([
            tools(READ),
            handoff("ir-malware-host", REVSHELL),
            handoff("fruitshell", REVSHELL, i=1),
            handoff("ir-malware-host", REVSHELL, i=2),
            report(),
        ], temperament="medium")
        run = r.run("Investigate wks07_revshell.log.")
        self.assertEqual(run.skills_used(), ["triage", "ir-malware-host", "fruitshell"])
        [ev] = [e for e in run.stages[-1].events if e["kind"] == "refused"]
        self.assertIn("already used", ev["text"])

    def test_a_skill_with_a_decision_tree_is_not_left_for_one_without(self):
        """A 9B did this at once on a clear reverse shell: the tree, and with it high confidence, was gone."""
        r = self.runner([tools(READ), handoff("fruitshell", REVSHELL), handoff("ir-malware-host", REVSHELL, i=1),
                         report()], temperament="medium")
        run = r.run("Investigate wks07_revshell.log.")
        self.assertEqual(run.skills_used(), ["triage", "fruitshell"])
        [ev] = [e for e in run.stages[-1].events if e["kind"] == "refused"]
        self.assertIn("not a skill you can hand off to from here", ev["text"])
        offered = self.model.seen[2][0][0]["content"].split("# Skills you can hand off to")[1]
        self.assertIn("- reverse-shell-relay:", offered)
        self.assertNotIn("ir-malware-host", offered)

    def test_handoff_not_offered_in_the_last_stage(self):
        r = self.runner([tools(READ), handoff("fruitshell", REVSHELL), report()],
                        quiver=["triage", "fruitshell"])
        run = r.run("Investigate wks07_revshell.log.")
        self.assertNotIn("handoff", {t["function"]["name"] for t in self.model.seen[2][1]})
        self.assertIn("last stage", self.model.seen[2][0][0]["content"])
        self.assertEqual(run.verdict, "malicious")


class StallStop(OperatorCase):
    def test_failing_on_after_the_stall_notice_closes_tools_and_takes_the_report(self):
        bad = [handoff("fruitshell", "E1:L4", i=n) for n in range(6)]
        r = self.runner([tools(READ), *bad, report()])
        run = r.run("Investigate wks07_revshell.log.")
        self.assertEqual(run.stages[0].end, "stall")
        self.assertEqual(run.refused_handoffs, 6)  # stalled at 3, stopped at 6, not at the step limit of 20
        self.assertIsNone(self.model.seen[-1][1])  # the last request offered no tools
        self.assertEqual(run.verdict, "malicious")

    def test_one_success_after_the_stall_resets_the_count(self):
        bad = lambda k: [handoff("fruitshell", "E1:L4", i=k + n) for n in range(3)]
        r = self.runner([tools(READ), *bad(0), tools(call("read_log", 5, file="wks07_revshell.log")), *bad(10), report()])
        run = r.run("Investigate wks07_revshell.log.")
        self.assertEqual(run.stages[0].end, "report")
        self.assertEqual(run.refused_handoffs, 6)


class Limits(OperatorCase):
    def test_tool_not_in_this_stage_is_refused(self):
        r = self.runner([tools(call("isolate_host", host="wks07")), report()], temperament="high", reason="x")
        run = r.run("Investigate wks07_revshell.log.")
        [res] = tool_text(run)
        self.assertEqual(res["status"], "failed")
        self.assertIn("no tool named 'isolate_host' in this stage", res["text"])

    def test_calls_past_the_turn_limit_are_dropped_and_said(self):
        many = [call("read_log", i, file="wks07_revshell.log") for i in range(MAX_CALLS_PER_TURN + 2)]
        r = self.runner([tools(*many), report()])
        run = r.run("Investigate wks07_revshell.log.")
        self.assertEqual(run.dropped, 2)
        self.assertIn("not run", self.model.seen[1][0][-1]["content"])

    def test_step_limit_asks_for_a_report_without_tools(self):
        r = self.runner([tools(call("read_log", i, file="wks07_revshell.log")) for i in range(20)] + [report()])
        run = r.run("Investigate wks07_revshell.log.")
        self.assertEqual(run.stages[-1].end, "limit")
        self.assertIsNone(self.model.seen[-1][1])
        self.assertEqual(run.verdict, "malicious")

    def test_bad_json_arguments_are_a_failed_call(self):
        r = self.runner([tools(Call("c1", "read_log", None, "{file: oops")), report()])
        run = r.run("Investigate wks07_revshell.log.")
        self.assertIn("not a JSON object", tool_text(run)[0]["text"])

    def test_report_flags_indicators_no_tool_returned(self):
        bad = report(REPORT.replace("Summary:", "Summary: also 192.0.2.77."))
        r = self.runner([tools(READ), bad, bad])  # the model repeats itself after the gaps note
        run = r.run("Investigate wks07_revshell.log.")
        self.assertEqual(run.review.ungrounded, ["192.0.2.77"])

    def test_a_prefix_of_a_real_indicator_is_not_grounded(self):
        bad = report(REPORT.replace("Summary:", "Summary: also 203.0.113.6."))
        r = self.runner([tools(READ), bad, bad])
        run = r.run("Investigate wks07_revshell.log.")
        self.assertEqual(run.review.ungrounded, ["203.0.113.6"])


if __name__ == "__main__":
    unittest.main()
