"""What Qwen 4 on a slow machine showed: a run that outgrows the context window or the clock still ends in a report, and
a good report is not marked down for its layout."""

import io
import json
import unittest
import urllib.error
from unittest import mock

from fletch import config, model, runner
from fletch.evidence import Store
from fletch.model import ContextFull, ModelError, OutOfTime, Reply, call
from fletch.review import evidence_lines, merge_report, review
from fletch.runner import OMITTED

from helpers import OperatorCase, tools
from test_faster import handoff_ref

REPORT = ("## Summary\nA scan.\n\n## Evidence\n- [E1:L1] first\n- [E1:L2] second\n\n## Verdict\nsuspicious\n\n"
          "## Next steps\n- [read] look again")
LLAMA = {"error": {"code": 400, "message": "request (16560 tokens) exceeds the available context size (16384 tokens), try "
                   "increasing it", "type": "exceed_context_size_error", "n_prompt_tokens": 16560, "n_ctx": 16384}}
VLLM = {"message": "This model's maximum context length is 8192 tokens. However, you requested 9000 tokens (7000 in the "
        "messages, 2000 in the completion). Please reduce the length of the messages or completion."}


def names():
    return ("Summary", "Evidence", "Verdict", "Next steps")


class Server(unittest.TestCase):
    def ask(self, code, body):
        err = urllib.error.HTTPError("u", code, "x", {}, io.BytesIO(json.dumps(body).encode()))
        with mock.patch.object(model.urllib.request, "urlopen", side_effect=[err] * 4), mock.patch.object(model.time, "sleep"):
            model.Model("http://localhost:1/v1", "x").chat([], None)

    def test_a_full_context_is_told_apart_from_other_errors(self):
        for body, sent, window in ((LLAMA, 16560, 16384), (VLLM, 9000, 8192),
                                   ({"error": {"code": "context_length_exceeded", "message": "too long"}}, 0, 0)):
            with self.subTest(body=body), self.assertRaises(ContextFull) as c:
                self.ask(400, body)
            self.assertEqual((c.exception.sent, c.exception.window), (sent, window))
        with self.assertRaises(ModelError) as c:
            self.ask(400, {"error": "bad temperature"})
        self.assertNotIsInstance(c.exception, ContextFull)


class Runs(OperatorCase):
    def go(self, *script, **kw):
        return self.runner(list(script), **kw).run("Look at wks07"), self.model

    def raising(self, exc):
        def f(messages):
            raise exc
        return f

    def test_a_full_context_drops_old_outputs_and_goes_on(self):
        read = tools(call("read_log", file="wks07_revshell.log"))
        run, m = self.go(read, read, read, self.raising(ContextFull("full", 16560, 16384)), Reply(REPORT), Reply(REPORT))
        self.assertEqual((run.error, run.verdict), ("", "suspicious"))
        before, after = (json.dumps(m.seen[i][0]) for i in (3, 4))
        self.assertLess(len(after), len(before))
        self.assertIn(OMITTED, after)
        self.assertIn("context window", after)

    def test_a_context_that_fills_again_closes_the_tools(self):
        read = tools(call("read_log", file="wks07_revshell.log"))
        full = self.raising(ContextFull("full", 16560, 16384))
        run, m = self.go(read, read, full, read, read, full, Reply(REPORT))
        self.assertEqual((run.error, run.verdict), ("", "suspicious"))
        self.assertIsNone(m.seen[-1][1])

    def test_a_context_nothing_can_make_room_in_is_still_an_error(self):
        run, _ = self.go(*[self.raising(ContextFull("full", 9, 5))] * 6)
        self.assertIn("full", run.error)
        self.assertEqual(run.confidence, "low")

    def test_time_that_runs_out_during_a_reply_still_gets_a_report(self):
        read = tools(call("read_log", file="wks07_revshell.log"))
        run, m = self.go(read, self.raising(OutOfTime("out of time")), Reply(REPORT))
        self.assertEqual((run.error, run.verdict), ("", "suspicious"))
        self.assertIsNone(m.seen[-1][1])

    def test_a_slow_model_is_told_to_wrap_up_while_it_can_still_answer(self):
        r = self.runner([])
        run, limit = runner.Run("t", "low", []), r.temperament.max_seconds
        r.steps_left, r.slowest = 99, limit * 0.2
        with mock.patch.object(runner.time, "monotonic", return_value=0.0):
            r.maybe_wrap_up(run, [], limit * 0.5)
            self.assertFalse(run.wrap_up)
            r.maybe_wrap_up(run, [], limit * 0.35)
        self.assertTrue(run.wrap_up)

    def test_a_report_written_beside_a_call_counts_when_the_model_points_back_to_it(self):
        beside = Reply(REPORT, [call("read_log", file="wks07_revshell.log")])
        run, _ = self.go(tools(call("read_log", file="wks07_revshell.log")), beside, Reply("The report above is complete."),
                         Reply("should not be needed"))
        self.assertEqual(run.verdict, "suspicious")
        self.assertIn("[E1:L1] first", run.final)

    def test_a_finished_report_beside_a_refused_handoff_is_the_answer(self):
        """Qwen 4 wrote the right report four times, each beside a handoff that could not be; none was taken."""
        asks = Reply(REPORT, [call("handoff", summary="s", next_skill="aspx-webshell", cite="E1:L2")])
        read = tools(call("read_log", file="wks07_revshell.log"))
        r = self.runner([read, handoff_ref("fruitshell", "E1:L2"), asks, asks, Reply("should not be needed")])
        run = r.run("Look at wks07")
        self.assertEqual([s.skill for s in run.stages], ["triage", "fruitshell"])
        self.assertEqual((run.verdict, run.stages[-1].end), ("suspicious", "report"))
        self.assertLessEqual(len(self.model.seen), 4)  # at most the one repair

    def test_the_router_may_still_correct_a_refused_handoff(self):
        bad = Reply(REPORT, [call("handoff", summary="s", next_skill="fruitshell", cite="E9:L9")])
        r = self.runner([tools(call("read_log", file="wks07_revshell.log")), bad, handoff_ref("fruitshell", "E1:L2"),
                         Reply(REPORT), Reply(REPORT)])
        self.assertEqual([s.skill for s in r.run("Look at wks07").stages], ["triage", "fruitshell"])


class Reports(OperatorCase):
    def test_a_note_in_the_evidence_header_is_not_a_claim(self):
        self.assertEqual(evidence_lines("## Evidence (revised)\n- [E1:L1] a\n## Verdict\nbenign", names()), ["[E1:L1] a"])
        self.assertEqual(evidence_lines("Evidence: [E1:L1] a\nVerdict: benign", names()), ["[E1:L1] a"])

    def test_one_corrected_bullet_does_not_drop_the_others(self):
        s = Store()
        s.add("read_log", {}, [], "a\nb\nc")
        old = REPORT.replace("- [E1:L2] second", "- [E1:L2] second\n- [E1:L9] not there\n- no line at all")
        new = merge_report(old, "## Evidence (revised)\n- [E1:L2] second, better", names(), s)
        self.assertEqual(evidence_lines(new, names()), ["[E1:L2] second, better", "[E1:L1] first"])
        full = merge_report(old, "## Evidence\n- [E1:L1] x\n- [E1:L2] y\n- [E1:L3] z\n- [E1:L3] w", names(), s)
        self.assertEqual(len(evidence_lines(full, names())), 4)  # a list that is not shorter is a new list

    def test_a_record_of_one_line_needs_no_line_number(self):
        s, skill = Store(), config.load(self.root).skills["triage"]
        s.add("check_indicator", {}, [], "no match")
        s.add("read_log", {}, [], "a\nb")
        r = review(REPORT.replace("[E1:L1] first", "[E1] no match").replace("[E1:L2]", "[E2:L2]"), skill, s, "t")
        self.assertEqual([(c["id"], c["line"]) for c in r.cited], [("E1", 1), ("E2", 2)])
        r = review(REPORT.replace("[E1:L1] first", "[E2] all of it").replace("[E1:L2]", "[E2:L2]"), skill, s, "t")
        self.assertTrue(any("bullet 1 cites no line" in g for g in r.gaps))  # which of two lines? still asked
        self.assertEqual(s.resolve("[E1]")[:2], ("E1", 1))
        self.assertEqual(s.resolve("[E2]")[0], "")


if __name__ == "__main__":
    unittest.main()
