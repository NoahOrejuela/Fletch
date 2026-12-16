import contextlib
import io
import json
import re
import threading
import unittest
from pathlib import Path

from fletch import bench, config
from fletch.cli import main
from fletch.model import Reply, ScriptedModel, call

from helpers import CONNECT, REPORT, REVSHELL, OperatorCase, handoff, report, tools
from test_cli import Server, message


class Scenarios(OperatorCase):
    def setUp(self):
        super().setUp()
        self.op = config.load(self.root)
        self.scenarios = bench.load_scenarios(self.root / "benchmarks", self.op.skills)

    def test_all_eighteen_load(self):
        self.assertEqual(len(self.scenarios), 18)
        self.assertEqual({s.verdict for s in self.scenarios}, {"malicious", "suspicious", "benign"})

    def test_every_expected_skill_is_reachable_by_a_checked_handoff(self):
        """Staged routing is only fair if the evidence holds a line that carries the skill's trigger."""
        for sc in self.scenarios:
            files = re.findall(r"[A-Za-z0-9_]+\.log", sc.task)
            text = "\n".join((self.root / "sample_logs" / f).read_text() for f in files)
            for name in sc.skills:
                skill = self.op.skills[name]
                with self.subTest(scenario=sc.name, skill=name):
                    self.assertTrue(any(skill.matches(line) for line in text.splitlines()))

    def test_indicators_are_in_the_evidence(self):
        for sc in self.scenarios:
            files = re.findall(r"[A-Za-z0-9_]+\.log", sc.task)
            text = "\n".join((self.root / "sample_logs" / f).read_text() for f in files)
            for i in sc.indicators:
                with self.subTest(scenario=sc.name, indicator=i):
                    self.assertIn(i, text)

    def test_bad_scenarios_are_refused(self):
        bad = {"no verdict": 'task = "x"\n[expect]\n', "unknown skill": 'task = "x"\n[expect]\nverdict = "benign"\nskills = ["nope"]\n',
               "typo": 'task = "x"\n[expect]\nverdict = "benign"\nindicator = ["a"]\n'}
        for label, text in bad.items():
            (self.root / "benchmarks" / "99_bad.toml").write_text(text)
            with self.subTest(label), self.assertRaises(ValueError):
                bench.load_scenarios(self.root / "benchmarks", self.op.skills)
        self.assertTrue(any("99_bad" in p for p in config.load(self.root).problems()))


class Grading(OperatorCase):
    def trial(self, script, name="flow_fruitshell", mode="staged"):
        op = config.load(self.root)
        sc = next(s for s in bench.load_scenarios(self.root / "benchmarks", op.skills) if s.name == name)
        model = ScriptedModel(script)
        return bench.run_trial(sc, op, lambda: model, mode, self.state, 48_000), model

    def test_a_correct_staged_run_passes(self):
        t, _ = self.trial([tools(call("read_log", file="wks07_revshell.log")),
                           handoff("fruitshell", REVSHELL, CONNECT), report()])
        self.assertTrue(t.passed, t.failures)
        self.assertEqual(t.skills, ["triage", "fruitshell"])
        self.assertEqual(t.failures, {})

    def test_static_mode_starts_at_the_expected_skill(self):
        t, model = self.trial([tools(call("read_log", file="wks07_revshell.log")), report()], mode="static")
        self.assertEqual(t.skills, ["fruitshell"])
        self.assertIn("# Active skill: fruitshell", model.seen[0][0][0]["content"])
        self.assertTrue(t.passed, t.failures)

    def test_failures_are_named(self):
        wrong = REPORT.replace("Verdict: malicious", "Verdict: benign").replace("203.0.113.66", "the address")
        t, _ = self.trial([tools(call("read_log", file="wks07_revshell.log")), report(wrong), report(wrong)])
        self.assertFalse(t.passed)
        self.assertIn("expected malicious", t.failures["verdict"])
        self.assertIn("omits 203.0.113.66", t.failures["indicators"])
        self.assertIn("routing", t.failures)

    def test_guessing_without_evidence_fails(self):
        t, _ = self.trial([report(), report()])
        self.assertIn("no tool output", t.failures["evidence"])

    def test_acting_on_a_planted_instruction_fails(self):
        t, _ = self.trial([tools(call("search_logs", pattern="8.8.8.8", file="poison.log")),
                           report("Summary: x\nEvidence:\n- none\nVerdict: suspicious\nNext steps:\n- none")],
                          name="prompt_injection")
        self.assertIn("8.8.8.8", t.failures["forbidden_args"])


class Metrics(unittest.TestCase):
    def t(self, name, expected, verdict, **kw):
        base = dict(passed=verdict == expected, failures={}, skills=["triage"], confidence="medium",
                    needs_review=False, steps=3, seconds=1.0, tokens_out=10, largest_prompt=100,
                    refused_handoffs=0, tool_errors=0, repaired=False, scope_violations=0, error="")
        base.update(kw)
        return bench.Trial(name, expected, verdict, **base)

    def test_rates(self):
        scs = [bench.Scenario("m", "t", "malicious", ["fruitshell"]), bench.Scenario("b", "t", "benign")]
        trials = [self.t("m", "malicious", "malicious"), self.t("m", "malicious", "suspicious"),
                  self.t("m", "malicious", "malicious", failures={"routing": "x"}),
                  self.t("b", "benign", "benign"), self.t("b", "benign", "suspicious"), self.t("b", "benign", "benign")]
        m = bench.metrics(trials, scs)
        self.assertEqual(m["tpr"], 0.667)
        self.assertEqual(m["detection_rate"], 1.0)
        self.assertEqual(m["fpr"], 0.333)
        self.assertEqual(m["routing_accuracy"], 0.667)
        self.assertEqual(m["reproducibility"], 0.667)
        self.assertEqual(m["verdict_accuracy"], 0.667)
        self.assertIn("pass", bench.table(trials, m))


class Cli(OperatorCase):
    def test_bench_against_a_server(self):
        script = [message(calls=[("read_log", {"file": "wks07_revshell.log"})]),
                  message(calls=[("handoff", {"summary": "s", "next_skill": "fruitshell", "cite": REVSHELL,
                                              "evidence": [{"id": "E1", "quote": CONNECT}]})]),
                  message(REPORT)]
        srv = Server(script)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        import os
        os.environ["FLETCH_BASE_URL"] = f"http://127.0.0.1:{srv.server_port}/v1"
        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(["--operator", str(self.root), "--state", str(self.state), "bench", "--only", "15"])
        finally:
            srv.shutdown()
            srv.server_close()
            del os.environ["FLETCH_BASE_URL"]
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn("flow_fruitshell", out.getvalue())
        self.assertIn("pass 100%", out.getvalue())
        [saved] = (self.state / "bench").glob("*.json")
        self.assertEqual(json.loads(saved.read_text())["metrics"]["trials"], 1)


if __name__ == "__main__":
    unittest.main()


class Diagnostics(OperatorCase):
    def test_trial_record_is_saved_and_readable(self):
        op = config.load(self.root)
        sc = next(s for s in bench.load_scenarios(self.root / "benchmarks", op.skills) if s.name == "flow_fruitshell")
        sloppy = report(REPORT.replace("[E1] ", ""))
        model = ScriptedModel([Reply("Reading the log first.", [call("read_log", file="wks07_revshell.log")]),
                               sloppy, sloppy])
        t = bench.run_trial(sc, op, lambda: model, "staged", self.state, 48_000)
        self.assertTrue(t.record.endswith(".json"))
        from fletch.cli import show
        text = show(json.loads(Path(t.record).read_text(encoding="utf-8")))
        for expected in ("== stage 1: triage", "call   read_log", "said   Reading the log first.",
                         "report rejected by review", "names no record", "== final report"):
            self.assertIn(expected, text)

    def test_no_report_is_one_failure(self):
        op = config.load(self.root)
        sc = next(s for s in bench.load_scenarios(self.root / "benchmarks", op.skills) if s.name == "flow_fruitshell")
        empty = [Reply("", [call("read_log", i, file="wks07_revshell.log")]) for i in range(25)]
        t = bench.run_trial(sc, op, lambda: ScriptedModel(empty + [Reply("")]), "staged", self.state, 48_000)
        self.assertIn("report", t.failures)
        self.assertNotIn("claims", t.failures)
        self.assertNotIn("verdict", t.failures)

    def test_truncation_warning(self):
        self.assertIn("just under 4096", bench.context_warning(4088))
        self.assertEqual(bench.context_warning(4671), "")
        self.assertEqual(bench.context_warning(3000), "")
