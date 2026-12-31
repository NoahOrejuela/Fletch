"""The decision-path check: a verdict counts as the skill's only when the report walks the skill's tree to it."""

import unittest
from pathlib import Path

from fletch.review import Review, Walk, check_path, confidence
from fletch.skills import load, render
from fletch.tree import parse

from fletch.model import call

from helpers import CONNECT, REVSHELL, OperatorCase, handoff, report, tools

READ = call("read_log", file="wks07_revshell.log")

SKILLS = load(Path(__file__).resolve().parents[1] / "fletch" / "data" / "operator" / "skills")
SSH = SKILLS["ssh-bruteforce"]


def walk(path_line, verdict="suspicious", skill=SSH, cited=("E1", "E2")):
    return check_path(f"Summary: x\nVerdict: {verdict}\n{path_line}", skill, verdict, set(cited))


class Tree(unittest.TestCase):
    def test_every_shipped_tree_parses_and_lints_clean(self):
        for s in SKILLS.values():
            self.assertEqual(s.tree.lint(), [], s.name)
        self.assertEqual(SSH.tree.nodes["Q2"].edges, {"yes": "M1", "no": "S1", "missing": "S1"})
        self.assertEqual(SSH.tree.start, "Q1")

    def test_step_nodes_with_their_own_answers_are_part_of_the_tree(self):
        tree = SKILLS["deception"].tree
        self.assertIn("W1  ", tree.text)  # the second model sees every step, not only the questions
        self.assertEqual(tree.nodes["W1"].edges, {"canary seen": "M1", "touches only": "S2", "nothing yet": "S3"})
        self.assertEqual(tree.nodes["Q2"].edges["yes"], "D1")

    def test_a_skill_without_questions_has_no_tree(self):
        self.assertFalse(SKILLS["ir-malware-host"].tree)
        self.assertFalse(SKILLS["triage"].tree)

    def test_lint_finds_trees_that_cannot_be_walked(self):
        body = "Q1  q?\n    yes -> D1\nD1  do it\nM1  malicious\nB1  benign"
        problems = parse(body).lint()
        self.assertIn("question Q1 needs both a yes and a no branch", problems)
        self.assertIn("step D1 has no branch to follow", problems)
        self.assertIn("node M1 is never reached from any question", problems)

    def test_a_benign_end_node_must_say_what_explains_the_activity(self):
        """fruitshell's "B1  no sign of this family" cleared a recorded Empire attack."""
        body = "Q1  q?\n    yes -> M1    no -> B1\nM1  malicious: x\nB1  no sign of this family."
        [problem] = parse(body).lint()
        self.assertIn("'not this family' is unknown", problem)
        self.assertEqual(parse(body.replace("B1  no sign of", "B1  benign: a listed")).lint(), [])

    def test_no_shipped_skill_answers_every_question_no_and_calls_it_benign(self):
        for name in ("fruitshell", "encoded-powershell", "reverse-shell-relay", "ransomware-llm", "ssh-bruteforce"):
            tree, node = SKILLS[name].tree, SKILLS[name].tree.start
            while node[0] == "Q":
                node = tree.nodes[node].edges["no"]
            self.assertEqual(tree.nodes[node].verdict, "unknown", name)

    def test_the_path_instruction_goes_only_to_skills_with_a_tree(self):
        self.assertIn("Path: Q1 yes [E2]", render(SSH))
        self.assertNotIn("Path:", render(SKILLS["ir-malware-host"]))


class Walking(unittest.TestCase):
    def test_a_path_that_follows_the_tree_to_the_verdict_is_ok(self):
        w = walk("Path: Q1 yes [E1] -> Q2 no -> S1")
        self.assertTrue(w.ok, w.problems)
        self.assertEqual(w.end, "S1")
        self.assertEqual(w.steps[0], ("Q1", "yes", ["E1"]))

    def test_layout_variants_are_read(self):
        for line in ("**Path:** Q1 yes [E1] → Q2 no → S1", "- Path: `Q1 yes E1 -> Q2 no -> S1`",
                     "## Path: Q1 Yes [E1] => Q2 No => S1.",
                     "Path: Q1 yes [E1:L2] -> Q2 no [E2:L1] -> S1"):
            self.assertTrue(walk(line).ok, line)

    def test_a_verdict_the_tree_does_not_reach_is_named(self):
        """The 9B's twin answer: it saw the failures, found no success, and still wrote benign."""
        w = walk("Path: Q1 yes [E1] -> Q2 no -> S1", verdict="benign")
        self.assertFalse(w.ok)
        self.assertIn("ends at S1, which is suspicious, but the Verdict says benign", w.problems[0])

    def test_a_step_that_does_not_follow_its_branch_is_refused(self):
        w = walk("Path: Q1 yes [E1] -> B1", verdict="benign")
        self.assertIn("at Q1, 'yes' leads to Q2, not B1", w.problems[0])

    def test_an_answer_the_node_does_not_have_is_refused(self):
        w = walk("Path: Q1 maybe [E1] -> Q2 no -> S1")
        self.assertIn("at Q1 the answer must be one of: yes, no, missing", w.problems[0])

    def test_a_positive_answer_needs_a_cited_record(self):
        self.assertIn("after Q1 yes, name the record", walk("Path: Q1 yes -> Q2 no -> S1").problems[0])
        self.assertIn("after Q1 yes, name the record", walk("Path: Q1 yes [E7] -> Q2 no -> S1").problems[0])
        self.assertTrue(walk("Path: Q1 no -> Q3 no -> U2", verdict="unknown").ok)  # "no" asserts no line, so needs none

    def test_custom_answers_need_records_too(self):
        dec = SKILLS["deception"]
        ok = walk("Path: Q1 no -> Q2 yes [E1] -> D1 yes [E2] -> W1 canary seen [E2] -> M1", "malicious", dec)
        self.assertTrue(ok.ok, ok.problems)
        bad = walk("Path: Q1 no -> Q2 yes [E1] -> D1 yes [E2] -> W1 canary seen -> M1", "malicious", dec)
        self.assertIn("after W1 canary seen", bad.problems[0])

    def test_the_walk_must_start_at_the_first_question_and_end_on_an_end_node(self):
        self.assertIn("must start at Q1", walk("Path: Q2 no -> S1").problems[0])
        self.assertIn("stops at Q2", walk("Path: Q1 yes [E1] -> Q2").problems[0])
        self.assertIn("goes on after it", walk("Path: Q1 no -> Q3 no -> U2 -> Q2", verdict="unknown").problems[0])
        self.assertIn("leads to Q2, not Q9", walk("Path: Q1 yes [E1] -> Q9 no -> S1").problems[0])
        self.assertIn("'whatever' in the Path line is not a node", walk("Path: Q1 yes [E1] -> whatever -> S1").problems[0])

    def test_a_report_without_a_path_line_is_told_how_to_write_one(self):
        w = check_path("Verdict: suspicious", SSH, "suspicious", {"E1"})
        self.assertIn("there is no Path line", w.problems[0])

    def test_the_last_path_line_counts(self):
        self.assertTrue(walk("Path: Q1 no -> B1\nPath: Q1 yes [E1] -> Q2 no -> S1").ok)

    def test_a_missing_source_on_the_way_is_flagged(self):
        w = walk("Path: Q1 yes [E1] -> Q2 missing -> S1")
        self.assertTrue(w.ok and w.missing)


class Confidence(unittest.TestCase):
    def rev(self, line, verdict="suspicious", skill=SSH):
        r = Review(verdict=verdict)
        r.walk = walk(line, verdict, skill) if skill else Walk()
        return r

    def test_high_needs_the_path(self):
        self.assertEqual(confidence(self.rev("Path: Q1 yes [E1] -> Q2 no -> S1"), "agree", "medium"), ("high", False))

    def test_a_path_that_misses_the_verdict_caps_at_medium_and_goes_to_a_human(self):
        self.assertEqual(confidence(self.rev("Path: Q1 yes [E1] -> Q2 no -> S1", "benign"), "agree", "low"),
                         ("medium", True))

    def test_a_missing_source_on_the_path_caps_at_medium(self):
        self.assertEqual(confidence(self.rev("Path: Q1 yes [E1] -> Q2 missing -> S1"), "agree", "low"),
                         ("medium", False))

    def test_an_unknown_always_goes_to_a_human_even_when_both_models_agree(self):
        r = self.rev("Path: Q1 no -> Q3 no -> U2", "unknown")
        self.assertTrue(r.walk.ok, r.walk.problems)
        self.assertEqual(confidence(r, "agree", "low")[1], True)

    def test_a_skill_without_a_tree_never_reaches_high(self):
        # two models agreeing is not enough: with no tree there is nothing but models behind the verdict
        self.assertEqual(confidence(self.rev("", "malicious", None), "agree", "medium"), ("medium", False))
        self.assertEqual(confidence(self.rev("", "malicious", None), "agree", "high"), ("medium", True))



class InTheRun(OperatorCase):
    def test_a_report_without_a_path_gets_one_repair_turn_that_asks_for_it(self):
        bare = report().text.replace("\nPath: Q1 yes [E1] -> Q2 no -> M1", "")
        r = self.runner([tools(READ), handoff("fruitshell", REVSHELL, CONNECT), report(bare), report()])
        run = r.run("Investigate wks07_revshell.log.")
        [gaps] = [e for s in run.stages for e in s.events if e["kind"] == "gaps"]
        self.assertTrue(any(g.startswith("Path: there is no Path line") for g in gaps["gaps"]))
        self.assertTrue(run.review.walk.ok)
        self.assertEqual(run.review.walk.end, "M1")

    def test_a_path_still_wrong_after_the_repair_turn_sends_the_finding_to_a_human(self):
        wrong = report().text.replace("Q2 no -> M1", "Q2 yes -> S1")
        r = self.runner([tools(READ), handoff("fruitshell", REVSHELL, CONNECT), report(wrong), report(wrong)])
        run = r.run("Investigate wks07_revshell.log.")
        self.assertFalse(run.review.walk.ok)
        self.assertTrue(run.needs_review)
        self.assertNotEqual(run.confidence, "high")
        self.assertIn("ends at S1, which is suspicious, but the Verdict says malicious", " ".join(run.review.walk.problems))
