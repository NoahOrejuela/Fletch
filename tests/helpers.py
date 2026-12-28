import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fletch import config, pursuit
from fletch.audit import Audit
from fletch.model import Reply, ScriptedModel, call
from fletch.policy import build_quiver
from fletch.runner import Runner
from fletch.tools import Registry, deny_all

DATA = Path(__file__).resolve().parents[1] / "fletch" / "data" / "operator"

REVSHELL, CONNECT = "E1:L2", "E1:L3"  # wks07_revshell.log, read first: the TCP client, and Sysmon's connection
REPORT = """Summary: powershell.exe on wks07 held a reverse shell to 203.0.113.66 for hours, bypassing the proxy.
Evidence:
- [E1:L2] the script opens a raw TCP shell to 203.0.113.66:443
- [E1:L3] powershell.exe connected out
Verdict: malicious
Next steps:
- [change] block 203.0.113.66 for wks07
Path: Q1 yes [E1] -> Q2 no -> M1"""


def report(text=REPORT):
    return Reply(text)


def tools(*calls):
    return Reply("", list(calls))


def handoff(to, cite, *evidence, i=0):
    """cite and evidence are line numbers, as the model gives them: E1:L2."""
    return tools(call("handoff", i, summary=f"moving to {to}", next_skill=to, cite=cite, evidence=list(evidence)))


class OperatorCase(unittest.TestCase):
    """Each test gets its own copy of the starter operator folder and state folder."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root = self.tmp / "operator"
        shutil.copytree(DATA, self.root)
        self.state = self.tmp / "state"
        settle = mock.patch.object(pursuit.Pursuit, "settle")  # the wait before a check: real seconds
        settle.start()
        self.addCleanup(settle.stop)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def add_skill(self, name, text):
        d = self.root / "skills" / name
        d.mkdir(parents=True)
        (d / "SKILL.md").write_text(text, encoding="utf-8")

    def runner(self, script, temperament="low", quiver=None, start="", reason="", approve=deny_all, shadow=False,
               **kw):
        op = config.load(self.root)
        self.assertEqual(op.problems(), [])
        t = op.levels[temperament]
        reg = Registry(op.tools, op.root, t, approve=approve, dry_run=shadow, scope=op.scope)
        q = build_quiver(op.skills, t, op.levels, reg.base(), reg.risks(), quiver, start)
        self.model = ScriptedModel(script)
        self.audit = Audit(self.state / "audit.jsonl")
        return Runner(model=self.model, registry=reg, skills=op.skills, quiver=q, core=op.core, audit=self.audit,
                      reason=reason, **kw)
