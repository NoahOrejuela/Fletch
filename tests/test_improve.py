"""The improver against a simulated model whose behaviour depends on what the skill's notes say."""

import json
import re
import unittest

from fletch import config, improve
from fletch.model import Reply, call
from fletch.notes import Edit, EditError, Notes, apply, for_prompt, leak_tokens

from helpers import OperatorCase

GOOD_NOTE = "Before the report, look again at each line you cite and say what it shows, by its number."
VERDICTS = {"wks07_revshell.log": ("malicious", [("L3", "powershell connected to 203.0.113.66"),
                                                 ("L2", "a raw TCP client to 203.0.113.66")]),
            "wks07_odd_text.log": ("suspicious", [("L2", "downloads zipped to C:\\ProgramData\\dl.zip"),
                                                  ("L3", "C:\\ProgramData\\dl.zip written")])}


class FakeTarget:
    """Routes like a decent model; writes a correct report only if the fruitshell notes carry GOOD_NOTE."""

    def __init__(self):
        self.until = None

    def chat(self, messages, tools):
        system, user = messages[0]["content"], messages[1]["content"]
        log = re.search(r"wks07_\w+\.log", user).group(0)
        outputs = [m["content"] for m in messages if m["role"] == "tool"]
        if "# Active skill: triage" in system:
            if not outputs:
                return Reply("", [call("read_log", file=log)])
            trigger = "E1:" + next(l for l in outputs[0].splitlines() if "ScriptBlock=" in l).split(":")[0]
            return Reply("", [call("handoff", summary="powershell", next_skill="fruitshell", cite=trigger,
                                   evidence=[])])
        if not outputs:
            return Reply("", [call("read_log", 1, file=log)])
        rid = re.match(r"\[(E\d+)\]", outputs[-1]).group(1)
        verdict, lines = VERDICTS[log]
        if GOOD_NOTE not in system:
            return Reply(f"Summary: looked fine.\nEvidence:\n- [{rid}:{lines[0][0]}] seen\nVerdict: benign\nNext steps:\n- [read] none")
        bullets = "\n".join(f"- [{rid}:{n}] {what}" for n, what in lines)
        return Reply(f"Summary: {verdict}.\nEvidence:\n{bullets}\nVerdict: {verdict}\nNext steps:\n- [read] collect")


class FakeReflector:
    def __init__(self, *texts):
        self.texts, self.seen, self.until = list(texts), [], None

    def chat(self, messages, tools):
        self.seen.append(messages)
        text = self.texts.pop(0) if self.texts else self.texts_last
        self.texts_last = text
        return Reply(json.dumps({"diagnosis": "the report did not follow the evidence", "edits": [{"op": "add", "text": text}]}))


class ImproverCase(OperatorCase):
    def setUp(self):
        super().setUp()
        for p in (self.root / "benchmarks").glob("*.toml"):  # keep one train scenario and its held-out twin
            if not p.name.startswith(("15_", "16_")):
                p.unlink()

    def improver(self, reflector, **kw):
        return improve.Improver(self.root, self.state, target=FakeTarget, reflector=reflector, trials=1,
                                log=lambda s: None, **kw)

    def test_a_good_edit_is_kept_and_measured_on_held_out_scenarios(self):
        refl = FakeReflector(GOOD_NOTE)
        summary = self.improver(refl).run(rounds=1)
        [r] = summary["rounds"]
        self.assertTrue(r["accepted"], r["reason"])
        self.assertEqual((summary["train_before"], summary["train_after"]), (0, 1))
        notes = (self.root / "skills" / "fruitshell" / "notes.md").read_text()
        self.assertIn(f"- [N1] (+1/-0) {GOOD_NOTE}", notes)
        self.assertEqual((summary["test"]["before"], summary["test"]["after"]), (0, 1))
        sent = json.dumps(refl.seen[0])
        self.assertIn("Failed run 1", sent)
        self.assertNotIn("16_flow_fruitshell_twin", sent)  # the held-out scenario is never shown
        self.assertNotIn("expect", sent.lower().split("verdict")[0])  # no answer-key file
        self.assertIn("accepted", improve.report(summary))

    def test_the_model_sees_the_advice_not_the_bookkeeping(self):
        self.improver(FakeReflector(GOOD_NOTE)).run(rounds=1)
        op = config.load(self.root)
        from fletch.skills import render
        text = render(op.skills["fruitshell"])
        self.assertIn(f"- {GOOD_NOTE}", text)
        self.assertNotIn("[N1]", text)

    def test_a_useless_edit_is_rejected_and_not_proposed_again(self):
        useless = "Read the whole log before deciding anything about the host."
        refl = FakeReflector(useless, useless, useless, useless)
        summary = self.improver(refl).run(rounds=2, skill="fruitshell")
        first, second = summary["rounds"]
        self.assertFalse(first["accepted"])
        self.assertIn("needs at least +1", first["reason"])
        self.assertIn("already rejected", second["reason"])
        self.assertFalse((self.root / "skills" / "fruitshell" / "notes.md").exists())

    def test_an_edit_that_names_the_answer_is_refused_before_any_run(self):
        refl = FakeReflector("If wks07 talks to 203.0.113.66 the verdict is malicious.")
        summary = self.improver(refl).run(rounds=1, skill="fruitshell")
        [r] = summary["rounds"]
        self.assertIn("scenario-specific", r["reason"])
        self.assertEqual(r["after"], 0)  # never evaluated

    def test_dry_run_writes_nothing_and_revert_restores(self):
        self.improver(FakeReflector(GOOD_NOTE), dry_run=True).run(rounds=1)
        self.assertFalse((self.root / "skills" / "fruitshell" / "notes.md").exists())
        imp = self.improver(FakeReflector(GOOD_NOTE))
        imp.run(rounds=1)
        self.assertTrue((self.root / "skills" / "fruitshell" / "notes.md").exists())
        self.assertIn("restored", imp.revert("fruitshell"))
        self.assertFalse((self.root / "skills" / "fruitshell" / "notes.md").exists())


class Playbook(unittest.TestCase):
    KW = dict(forbidden={"wks07", "203.0.113.66"}, allowed="", sources=["a b c d e f g h i j k l"], max_chars=2500)

    def test_operator_lines_survive_and_ops_merge(self):
        n = Notes.parse("Mine: always name the host.\n- [N1] (+2/-0) First rule.\n- [N4] (+0/-1) Weak rule.")
        out = apply(n, [Edit("replace", "N1", "Better first rule."), Edit("remove", "N4"),
                        Edit("add", text="A new rule.")], **self.KW)
        text = out.render()
        self.assertIn("Mine: always name the host.", text)
        self.assertIn("- [N1] (+0/-0) Better first rule.", text)
        self.assertNotIn("Weak rule", text)
        self.assertIn("- [N5] (+0/-0) A new rule.", text)
        self.assertEqual(n.get("N4").text, "Weak rule.")  # the input is unchanged
        self.assertEqual(for_prompt(text).splitlines()[-1], "- A new rule.")

    def test_edits_that_are_refused(self):
        bad = [Edit("add", text="Check wks07 first."), Edit("add", text="x" * 301), Edit("add", text="see `cmd`"),
               Edit("add", text="two\nlines"), Edit("replace", "N9", "nope"), Edit("rewrite", text="all"),
               Edit("add", text="copy a b c d e f g h verbatim")]
        for e in bad:
            with self.subTest(e=e), self.assertRaises(EditError):
                apply(Notes(), [e], **self.KW)

    def test_leak_tokens(self):
        toks = leak_tokens(["2026 wks07 Image=\"C:\\Users\\Public\\svcupd.exe\" dst=gs.thc.org 10.0.4.17 SHA256=ab"])
        self.assertTrue({"wks07", "svcupd.exe", "gs.thc.org", "10.0.4.17"} <= toks)
        self.assertNotIn("sha256", toks)


if __name__ == "__main__":
    unittest.main()
