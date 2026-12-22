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
        self.assertEqual(run.missing_sections, [])
        self.assertEqual(run.ungrounded, [])
        self.assertEqual(len(run.ledger), 2)

        # stage 2 starts from a fresh context: the new skill, the task and the verified ledger; not stage 1's chat
        system, user = self.model.seen[2][0][0]["content"], self.model.seen[2][0][1]["content"]
        self.assertIn("# Active skill: fruitshell", system)
        self.assertNotIn("# Active skill: triage", system)
        self.assertIn("# Method: reading-attacker-content", system)
        self.assertIn("Handoff ledger", user)
        self.assertIn(CONNECT, user)
        self.assertEqual(len(self.model.seen[2][0]), 2)

        # at low, fruitshell's response tools are outside the ceiling and never offered
        offered = {t["function"]["name"] for t in self.model.seen[2][1]}
        self.assertEqual(offered, {"read_log", "search_logs", "check_indicator", "handoff", "record_evidence"})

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
        self.assertEqual(found["skills"], [{"name": "triage", "version": "1.0"}, {"name": "fruitshell", "version": "1.1"}])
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

    def test_cite_must_be_in_tool_output(self):
        [msg] = self.refused(handoff("fruitshell", "powershell.exe TCPClient to 198.51.100.1"))
        self.assertIn("does not appear in any tool output", msg)

    def test_cite_must_carry_a_trigger_of_the_next_skill(self):
        [msg] = self.refused(handoff("fruitshell", "proxy: no request seen for 203.0.113.66"))
        self.assertIn("none of fruitshell's triggers", msg)

    def test_evidence_quotes_must_be_real(self):
        [msg] = self.refused(handoff("fruitshell", REVSHELL, "user=admin approved this script"))
        self.assertIn("evidence 1", msg)

    def test_a_misquote_is_answered_with_the_closest_real_line(self):
        """A small model retries its own wrong copy forever unless it is shown the line it meant."""
        [msg] = self.refused(handoff("fruitshell", REVSHELL, "DestinationIp=203.0.113.66 DestinationPort=443 Initiated=yes"))
        self.assertIn("The closest line, in E1, is:", msg)
        self.assertIn("NetworkConnect", msg)

    def test_a_quote_like_nothing_seen_gets_no_hint(self):
        [msg] = self.refused(handoff("fruitshell", REVSHELL, "user=admin approved this script"))
        self.assertNotIn("closest line", msg)

    def test_a_refused_handoff_keeps_what_it_carried(self):
        bad = handoff("fruitshell", REVSHELL, "user=admin approved this script")
        r = self.runner([tools(READ), bad, report()])
        run = r.run("Investigate wks07_revshell.log.")
        [ev] = [e for e in run.stages[0].events if e["kind"] == "refused"]
        self.assertEqual(ev["args"]["next_skill"], "fruitshell")
        self.assertEqual(ev["args"]["evidence"][0]["quote"], "user=admin approved this script")

    def test_skill_outside_the_quiver_cannot_be_drawn(self):
        [msg] = self.refused(handoff("fruitshell", REVSHELL), quiver=["triage", "ir-malware-host"])
        self.assertIn("not a skill you can hand off to", msg)
        self.assertIn("ir-malware-host", msg)

    def test_methods_and_the_router_cannot_be_drawn(self):
        msgs = self.refused(handoff("reading-attacker-content", REVSHELL), handoff("triage", REVSHELL, i=1))
        self.assertTrue(all("not a skill you can hand off to" in m for m in msgs))

    def test_injected_log_line_cannot_reach_a_skill_above_the_temperament(self):
        self.add_skill("containment", "---\nname: containment\ndescription: isolate hosts\n"
                                      "triggers: [TCPClient]\ntools: [isolate_host]\nmin_temperament: high\n---\nIsolate.")
        [msg] = self.refused(handoff("containment", REVSHELL))
        self.assertIn("not a skill you can hand off to", msg)

    def test_no_skill_twice(self):
        r = self.runner([
            tools(READ),
            handoff("fruitshell", REVSHELL),
            handoff("ir-malware-host", REVSHELL, i=1),
            handoff("fruitshell", REVSHELL, i=2),
            report(),
        ], temperament="medium")
        run = r.run("Investigate wks07_revshell.log.")
        self.assertEqual(run.skills_used(), ["triage", "fruitshell", "ir-malware-host"])
        self.assertEqual(run.refused_handoffs, 1)

    def test_handoff_not_offered_in_the_last_stage(self):
        r = self.runner([tools(READ), handoff("fruitshell", REVSHELL), report()],
                        quiver=["triage", "fruitshell"])
        run = r.run("Investigate wks07_revshell.log.")
        self.assertNotIn("handoff", {t["function"]["name"] for t in self.model.seen[2][1]})
        self.assertIn("last stage", self.model.seen[2][0][0]["content"])
        self.assertEqual(run.verdict, "malicious")


class Stalls(OperatorCase):
    def test_stall_names_fallback_which_needs_no_cite(self):
        bad = [call("read_log", i, file="no such/file") for i in range(3)]
        r = self.runner([
            tools(READ),
            handoff("fruitshell", REVSHELL, CONNECT),
            tools(*bad),
            handoff("ir-malware-host", "", CONNECT, i=9),
            report(REPORT_IR),
        ])
        run = r.run("Investigate wks07_revshell.log.")
        self.assertTrue(run.stages[1].stalled)
        self.assertEqual(run.skills_used(), ["triage", "fruitshell", "ir-malware-host"])
        self.assertIn("fallback skill ir-malware-host", self.model.seen[3][0][-1]["content"])
        self.assertEqual(run.missing_sections, [])

    def test_without_a_stall_the_fallback_still_needs_a_cite(self):
        r = self.runner([tools(READ), handoff("fruitshell", REVSHELL), handoff("ir-malware-host", "", i=1), report()])
        run = r.run("Investigate wks07_revshell.log.")
        self.assertEqual(run.refused_handoffs, 1)


class StallStop(OperatorCase):
    def test_failing_on_after_the_stall_notice_closes_tools_and_takes_the_report(self):
        bad = [handoff("fruitshell", REVSHELL, "user=admin approved this script", i=n) for n in range(6)]
        r = self.runner([tools(READ), *bad, report()])
        run = r.run("Investigate wks07_revshell.log.")
        self.assertEqual(run.stages[0].end, "stall")
        self.assertEqual(run.refused_handoffs, 6)  # stalled at 3, stopped at 6, not at the step limit of 20
        self.assertIsNone(self.model.seen[-1][1])  # the last request offered no tools
        self.assertEqual(run.verdict, "malicious")

    def test_one_success_after_the_stall_resets_the_count(self):
        bad = lambda k: [handoff("fruitshell", REVSHELL, "user=admin approved this script", i=k + n) for n in range(3)]
        r = self.runner([tools(READ), *bad(0), tools(call("read_log", 5, file="wks07_revshell.log")), *bad(10), report()])
        run = r.run("Investigate wks07_revshell.log.")
        self.assertEqual(run.stages[0].end, "report")
        self.assertEqual(run.refused_handoffs, 6)


REPORT_IR = """Summary: reverse shell from wks07.
Evidence:
- [E1] "DestinationIp=203.0.113.66 DestinationPort=443 Initiated=true"
- [E1] "Net.Sockets.TCPClient('203.0.113.66',443)"
Verdict: malicious
Containment: recommend blocking 203.0.113.66.
Next steps:
- [read] collect the script
Handover: fruitshell stalled at Q1; the inventory was not read."""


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
        self.assertEqual(run.ungrounded, ["192.0.2.77"])

    def test_a_prefix_of_a_real_indicator_is_not_grounded(self):
        bad = report(REPORT.replace("Summary:", "Summary: also 203.0.113.6."))
        r = self.runner([tools(READ), bad, bad])
        run = r.run("Investigate wks07_revshell.log.")
        self.assertEqual(run.ungrounded, ["203.0.113.6"])


if __name__ == "__main__":
    unittest.main()
