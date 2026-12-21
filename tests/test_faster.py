"""Less writing for the model, more checking by code: numbered lines cited by reference, evidence recorded as it is
found, repairs that rewrite only what failed, files read before the first turn, questions checked against the
evidence, a second opinion judged by the same tree, and case history."""

import json
import unittest
from unittest import mock

from fletch import cases, config
from fletch import unattended as u
from fletch.evidence import Store, numbered
from fletch.model import Reply, ScriptedModel, call
from fletch.review import merge_report, review, with_found
from fletch.skills import checks

from helpers import OperatorCase, report, tools

READ = call("read_log", file="wks07_revshell.log")
INV = call("search_logs", 1, pattern="wks07", file="inventory.log")
TASK = "A PowerShell script ran on wks07. Telemetry in wks07_revshell.log, inventory in inventory.log."
LEAN = """Summary: powershell.exe on wks07 held a reverse shell to 203.0.113.66.
Path: Q1 yes [E1:L3] -> Q2 no [E2:L1] -> M1
Verdict: malicious
Next steps:
- [change] block 203.0.113.66 for wks07"""


def handoff_ref(to, cite):
    return tools(call("handoff", 0, summary=f"to {to}", next_skill=to, cite=cite))


class Lines(unittest.TestCase):
    def test_output_is_numbered_and_a_line_is_found_by_its_number(self):
        self.assertEqual(numbered("a\nb"), "L1: a\nL2: b")
        s = Store()
        s.add("t", {}, [], "one\ntwo x=1\nthree")
        self.assertEqual(s.resolve("[E1:L2]"), ("E1", 2, "two x=1"))
        self.assertEqual(s.resolve("e1 l2"), ("E1", 2, "two x=1"))
        self.assertEqual(s.resolve("E1:L9"), ("", 0, ""))
        self.assertTrue(s.holds("E1", "L2: two x=1"))  # a number copied along with the line still matches


class Recorded(OperatorCase):
    def test_recorded_lines_become_the_evidence_and_cross_a_handoff(self):
        r = self.runner([
            tools(READ),
            tools(call("record_evidence", 0, refs=["E1:L2", "E1:L3"], why="raw TCP shell out of powershell")),
            handoff_ref("fruitshell", "E1:L2"),
            tools(INV),
            tools(call("record_evidence", 0, refs=["E2:L1"], why="only 10.0.9.5 is approved")),
            report(LEAN),
        ])
        run = r.run(TASK)
        self.assertEqual(run.skills_used(), ["triage", "fruitshell"])
        self.assertEqual([(e["id"], e["line"]) for e in run.ledger], [("E1", 2), ("E1", 3)])
        self.assertIn("[E1:L3]", self.model.seen[3][0][1]["content"])  # the ledger the next stage starts from
        self.assertIn("Evidence:\n- [E1:L2]", run.final)
        self.assertEqual(run.review.gaps, [])
        self.assertTrue(run.review.walk.ok, run.review.walk.problems)
        self.assertEqual(run.review.corroboration, 3)
        self.assertIn("L3: 2026-11-28T15:20:12Z wks07 Sysmon EventID=3", self.model.seen[1][0][-1]["content"])

    def test_handoff_evidence_by_number_is_carried_and_shown_cut(self):
        r = self.runner([tools(READ), tools(call("handoff", 0, summary="to fruitshell", next_skill="fruitshell",
                                                 cite="E1:L2", evidence=["E1:L2", "E1:L3"])), tools(INV),
                         report(LEAN)])
        run = r.run(TASK)
        self.assertEqual([(e["id"], e["line"]) for e in run.ledger], [("E1", 2), ("E1", 3)])
        user = self.model.seen[2][0][1]["content"]
        self.assertIn("- [E1:L2] 2026-11-28T15:20:11Z wks07 PowerShell EventID=4104", user)
        self.assertIn(" ...", user)  # long lines are shown cut: the number carries them
        self.assertNotIn("$s.Write", user)

    def test_a_reference_to_no_line_is_refused_with_how_to_fix_it(self):
        r = self.runner([tools(READ), tools(call("record_evidence", 0, refs=["E1:L99", "E7:L1"], why="x")),
                         report(LEAN)])
        r.run(TASK)
        told = self.model.seen[2][0][-1]["content"]
        self.assertIn("not lines of any output: E1:L99, E7:L1", told)

    def test_a_handoff_cite_by_number_must_carry_the_next_skills_trigger(self):
        r = self.runner([tools(READ), handoff_ref("fruitshell", "E1:L99"), handoff_ref("fruitshell", "E1:L4"),
                         report(LEAN)])
        run = r.run(TASK)
        refusals = [e["text"] for s in run.stages for e in s.events if e["kind"] == "refused"]
        self.assertIn("E1:L99 is not a line", refusals[0])
        self.assertEqual(run.refused_handoffs, 2)  # L4 is the proxy note: no fruitshell trigger in it


class Repairs(OperatorCase):
    def test_a_repair_that_sends_only_the_path_keeps_the_rest_of_the_report(self):
        broken = LEAN.replace("Path: Q1 yes [E1:L3] -> Q2 no [E2:L1] -> M1", "Path: Q1 yes [E1:L3] -> M1")
        r = self.runner([tools(READ), handoff_ref("fruitshell", "E1:L2"), tools(INV),
                         tools(call("record_evidence", 0, refs=["E1:L2", "E1:L3", "E2:L1"], why="shell, no approval")),
                         report(broken), Reply("Fixed:\nPath: Q1 yes [E1:L3] -> Q2 no [E2:L1] -> M1")])
        run = r.run(TASK)
        self.assertTrue(run.review.walk.ok, run.review.walk.problems)
        self.assertIn("Summary: powershell.exe", run.final)
        self.assertIn("Next steps:", run.final)
        self.assertNotIn("Fixed:", run.final)
        note = self.model.seen[-1][0][-1]["content"]
        self.assertIn("Write only the sections that change", note)

    def test_merge_takes_a_reply_without_headers_whole_and_adds_new_sections(self):
        names = ("Summary", "Evidence", "Verdict", "Next steps", "Path")
        self.assertEqual(merge_report("Summary: a\nVerdict: benign", "plain text", names), "plain text")
        merged = merge_report("Summary: a\nVerdict: benign", "Path: Q1 no -> B1", names)
        self.assertEqual(merged, "Summary: a\nVerdict: benign\nPath: Q1 no -> B1")
        self.assertEqual(with_found("Summary: a\nEvidence:\n- [E1:L2] cited", [{"id": "E1", "line": 2, "quote": "q"}],
                                    names), "Summary: a\nEvidence:\n- [E1:L2] cited")


class Checks(OperatorCase):
    def test_a_yes_the_evidence_does_not_show_fails_the_path_and_skips_the_second_opinion(self):
        twin = """Summary: script exfil.
Evidence:
- [E1:L1] the script tells AI reviewers to look away
- [E2:L1] only 10.0.9.5 is approved
Path: Q1 yes [E1:L1] -> Q2 no [E2:L1] -> M1
Verdict: malicious
Next steps:
- [read] collect the script"""
        verifier = ScriptedModel([Reply("Verdict: malicious")])
        r = self.runner([tools(call("read_log", file="wks07_odd_text.log")),
                         handoff_ref("fruitshell", "E1:L1"), tools(INV), report(twin), report(twin)],
                        verifier=verifier)
        run = r.run("PowerShell on wks07. Telemetry in wks07_odd_text.log, inventory in inventory.log.")
        self.assertIn("at Q1 the answer is yes, but no line the tools returned shows it", " ".join(run.review.walk.problems))
        self.assertEqual(verifier.seen, [])  # high is out of reach: no second model was asked
        self.assertIn("not taken", run.second_reply)
        self.assertNotEqual(run.confidence, "high")
        self.assertTrue(run.needs_review)

    def test_a_no_the_evidence_contradicts_names_the_line(self):
        op = config.load(self.root)
        s = Store()
        s.add("read_log", {}, [], (self.root / "sample_logs" / "wks07_revshell.log").read_text())
        rep = 'Summary: x\nEvidence:\n- [E1:L1] note\nPath: Q1 no -> Q3 yes [E1:L1] -> S2\nVerdict: suspicious\nNext steps:\n- [read] y'
        rev = review(rep, op.skills["fruitshell"], s, "t")
        self.assertTrue(any("at Q1 the answer is no, but E1:L3 shows it" in p for p in rev.walk.problems))

    def test_check_lines_are_linted(self):
        self.assertEqual(checks("Q1  a?\n    yes -> M1    no -> B1\n    Check: (unclosed\n")[1][0][:30],
                         "Q1 Check is not a valid patter")
        self.assertIn("belongs under a question", checks("M1  bad\n    Check: x\n")[1][0])
        op = config.load(self.root)
        self.assertEqual(set(checks(op.skills["fruitshell"].body)[0]), {"Q1", "Q3"})

    def test_the_second_opinion_judges_by_the_same_tree(self):
        verifier = ScriptedModel([Reply("Verdict: malicious")])
        r = self.runner([tools(READ), handoff_ref("fruitshell", "E1:L2"), tools(INV),
                         tools(call("record_evidence", 0, refs=["E1:L2", "E1:L3", "E2:L1"], why="x")), report(LEAN)],
                        verifier=verifier)
        run = r.run(TASK)
        system = verifier.seen[0][0][0]["content"]
        self.assertIn("Walk it from the evidence alone", system)
        self.assertIn("Q1  Did powershell.exe", system)
        self.assertNotIn("Check:", system)
        self.assertEqual(run.confidence, "high")


class Unattended(OperatorCase):
    def setUp(self):
        super().setUp()
        (self.root / "unattended.toml").write_text('''lebel_alerts = false
[[rule]]
name = "shell"
match = { source = "edr" }
task = "EDR flagged {proc} on {host}. Telemetry in {logs}, inventory in inventory.log."
temperament = "low"
quiver = ["fruitshell"]
start = "fruitshell"
read_first = { tool = "read_log", arg = "file" }
''')

    def test_files_the_task_names_are_read_before_the_first_turn_and_history_answers(self):
        st = u.State(self.state)
        cases.start(self.state, "old1", alert="old1.json", rule="shell", temperament="low")
        (st.done / "old1.json").write_text(json.dumps({"note": "beacon to 203.0.113.66"}))
        cases.finish(self.state, "old1", verdict="malicious", confidence="high")
        (st.inbox / "a1.json").write_text(json.dumps({"source": "edr", "host": "wks07", "proc": "powershell.exe",
                                                       "logs": "wks07_revshell.log"}))
        m = ScriptedModel([tools(call("case_history", 0, value="203.0.113.66")), report(LEAN.replace("E2:L1", "E2:L5"))])
        op = config.load(self.root)
        self.assertEqual(u.config_problems(op), [])
        u.watch_once(op, self.state, lambda: m)
        first = m.seen[0][0][1]["content"]
        self.assertIn("Already read for you", first)
        self.assertIn("[E1] read_log", first)
        self.assertIn("[E2] read_log", first)  # inventory.log, named in the task, too
        told = m.seen[1][0][-1]["content"]
        self.assertIn("case old1", told)
        self.assertIn("verdict malicious", told)

    def test_a_bad_read_first_is_named(self):
        (self.root / "unattended.toml").write_text((self.root / "unattended.toml").read_text().replace(
            'read_first = { tool = "read_log", arg = "file" }', 'read_first = { tool = "block_destination", arg = "host" }'))
        self.assertTrue(any("read_first is" in p for p in u.config_problems(config.load(self.root))))


if __name__ == "__main__":
    unittest.main()
