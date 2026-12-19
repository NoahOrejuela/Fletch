import unittest
from pathlib import Path

from fletch import config
from fletch.policy import PolicyError, build_quiver
from fletch.skills import SkillError, flow_problems, lint, load, parse, render

from helpers import OperatorCase

P = Path("skills/x/SKILL.md")


def fm(*lines, body="Do the thing."):
    return "---\n" + "\n".join(lines) + "\n---\n" + body


class Parse(unittest.TestCase):
    def test_full_skill(self):
        s = parse(fm("name: x", "description: \"a: colon\"", "triggers: [TCPClient, \"a, b\", powershell.exe]",
                     "tools: []", "# a comment", "", "report_sections: [Summary, Next steps]"), P)
        self.assertEqual(s.triggers, ("TCPClient", "a, b", "powershell.exe"))
        self.assertEqual(s.tools, ())
        self.assertEqual(s.report_sections, ("Summary", "Next steps"))
        self.assertEqual(s.description, "a: colon")
        self.assertEqual(s.kind, "procedure")
        self.assertEqual(s.matches("...new-object net.sockets.tcpclient(..."), "TCPClient")

    def test_refuses_what_it_does_not_understand(self):
        bad = {
            "indented": fm("name: x", "description: d", "  triggers: [a]"),
            "nested": fm("name: x", "description: d", "tools:", "- read_log"),
            "unknown key": fm("name: x", "description: d", "model: gpt"),
            "duplicate": fm("name: x", "name: y", "description: d"),
            "anchor": fm("name: x", "description: &a d"),
            "flow map": fm("name: x", "description: d", "tools: [{a: b}]"),
            "unclosed list": fm("name: x", "description: d", "tools: [a, b"),
            "scalar as list": fm("name: x", "description: d", "tools: read_log"),
            "list as scalar": fm("name: x", "description: [d]"),
            "bad name": fm("name: X_y", "description: d"),
            "no description": fm("name: x"),
            "bad kind": fm("name: x", "description: d", "kind: agent"),
            "no body": fm("name: x", "description: d", body=""),
            "long body": fm("name: x", "description: d", body="x" * 6001),
            "not closed": "---\nname: x\ndescription: d\n",
            "no frontmatter": "name: x\n",
            "stray quote": fm("name: x", "description: d", 'triggers: [a"b]'),
        }
        for label, text in bad.items():
            with self.subTest(label), self.assertRaises(SkillError):
                parse(text, P)

    def test_folder_must_match_name(self):
        import tempfile
        d = Path(tempfile.mkdtemp()) / "skills" / "other"
        d.mkdir(parents=True)
        (d / "SKILL.md").write_text(fm("name: x", "description: d"))
        with self.assertRaises(SkillError):
            load(d.parent)

    def test_flow_branches(self):
        body = "Q1  q?\n    yes -> M1    no -> B2\nM1  malicious\nB1  benign"
        self.assertEqual(flow_problems(body), ["branch to missing node B2", "node B1 is never reached from any question"])
        self.assertEqual(flow_problems("no flow here -> Q9"), [])


class Lint(unittest.TestCase):
    def test_problems(self):
        sk = {
            "a": parse(fm("name: a", "description: d", "triggers: [ps]", "tools: [nope]", "fallback: zz",
                          "uses: [b]", "min_temperament: extreme"), Path("a")),
            "b": parse(fm("name: b", "description: d"), Path("b")),
            "m": parse(fm("name: m", "description: d", "kind: method", "triggers: [abcd]"), Path("m")),
        }
        problems = "\n".join(lint(sk, {"read_log"}, ["low", "high"]))
        for expected in ("unknown tool 'nope'", "fallback 'zz' does not exist", "uses 'b', which is not a method",
                         "unknown min_temperament", "shorter than", "skills/b: a procedure needs triggers",
                         "skills/m: a method has only a body"):
            self.assertIn(expected, problems)

    def test_render_includes_methods_notes_and_sections(self):
        sk = {"a": parse(fm("name: a", "description: d", "triggers: [abcd]", "uses: [m]",
                            "report_sections: [Summary]"), Path("a")),
              "m": parse(fm("name: m", "description: d", "kind: method", body="Method text."), Path("m"))}
        text = render(sk["a"], sk)
        self.assertIn("Method text.", text)
        self.assertIn("must have these sections: Summary", text)


class Quivers(OperatorCase):
    def setUp(self):
        super().setUp()
        self.op = config.load(self.root)
        self.base = {n for n, t in self.op.tools.items() if t.base}
        self.risk = {n: t.risk for n, t in self.op.tools.items()}

    def q(self, level, names=None, start=""):
        return build_quiver(self.op.skills, self.op.levels[level], self.op.levels, self.base, self.risk, names, start)

    def test_starter_folder_lints_clean(self):
        self.assertEqual(self.op.problems(), [])

    def test_ceiling_follows_temperament(self):
        self.assertEqual(self.q("low").ceiling, {"read_log", "search_logs", "check_indicator"})
        self.assertEqual(self.q("medium").ceiling, {"read_log", "search_logs", "check_indicator", "block_destination", "block_source",
                                                     "lebel_lint", "lebel_deploy", "lebel_status", "lebel_report",
                                                     "lebel_stop"})
        self.assertIn("isolate_host", self.q("high").ceiling)

    def test_ceiling_is_only_the_quivers_tools(self):
        self.assertEqual(self.q("high", ["triage"]).ceiling, {"read_log", "search_logs", "check_indicator"})

    def test_entry_is_the_router_unless_named(self):
        self.assertEqual(self.q("low").entry, "triage")
        self.assertEqual(self.q("low", start="fruitshell").entry, "fruitshell")
        self.assertEqual(self.q("low", ["fruitshell"]).entry, "fruitshell")

    def test_operator_mistakes_are_refused(self):
        self.add_skill("hot", fm("name: hot", "description: d", "triggers: [abcd]", "min_temperament: high"))
        self.op = config.load(self.root)
        for names, start in ((["nope"], ""), (["reading-attacker-content"], ""), (["hot"], ""),
                             (["triage"], "fruitshell")):
            with self.subTest(names=names, start=start), self.assertRaises(PolicyError):
                self.q("low", names, start)
        self.assertNotIn("hot", self.q("low").skills)
        self.assertIn("hot", self.q("high").skills)


if __name__ == "__main__":
    unittest.main()
