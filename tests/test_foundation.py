"""The pursuit foundation: argument provenance, protected assets, undo and verify on tools, Respond lines."""

import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from pathlib import Path

from fletch import config
from fletch import unattended as u
from fletch.provenance import KINDS, canon, find, tokens
from fletch.scope import Scope, load_scope, protected, self_assets
from fletch.tree import ROLES
from fletch.tools import ConfigError, links, load_tools, parse_tool

DATA = Path(__file__).resolve().parents[1] / "fletch" / "data" / "operator"
RELAY = "2026-12-12T02:42:35Z srv04 conn proto=tcp comm=gs-netcat dst=192.0.2.80:443 state=ESTABLISHED user=deploy"
DNS = "2026-12-12T02:42:34Z srv04 dns query=gs.thc.org answer=192.0.2.80 comm=gs-netcat"
AUTH = "Dec 12 02:42:05 srv04 sshd[2333]: Accepted password for deploy from 203.0.113.140 port 40188 ssh2"
QUOTES = [("E2", RELAY), ("E3", DNS), ("E1", AUTH)]


class Provenance(unittest.TestCase):
    def found(self, value, kind, quotes=QUOTES):
        hit = find(value, kind, quotes)
        return hit[0] if hit else None

    def test_values_in_the_evidence_are_found_with_their_quote(self):
        for value, kind, rid in (("192.0.2.80", "ip", "E2"), ("203.0.113.140", "ip", "E1"), ("gs.thc.org", "domain", "E3"),
                                 ("deploy", "account", "E2"), ("srv04", "host", "E2"), ("443", "port", "E2"),
                                 ("40188", "port", "E1"), ("203.0.113.140/32", "cidr", "E1")):
            self.assertEqual(self.found(value, kind), rid, (value, kind))
        self.assertEqual(find("192.0.2.80", "ip", QUOTES), ("E2", RELAY))

    def test_near_misses_are_not_found(self):
        quotes = [("E1", "dst=10.0.0.50 host=wks070 query=notevil.com user=deployer")]
        for value, kind in (("10.0.0.5", "ip"), ("wks07", "host"), ("evil.com", "domain"), ("deploy", "account")):
            self.assertIsNone(self.found(value, kind, quotes), (value, kind))
        for value, kind in (("thc.org", "domain"), ("192.0.2.8", "ip"), ("srv0", "host"), ("203.0.113.0/24", "cidr")):
            self.assertIsNone(self.found(value, kind), (value, kind))

    def test_spellings_are_normalised_before_comparing(self):
        self.assertEqual(self.found("::ffff:192.0.2.80", "ip"), "E2")
        self.assertEqual(self.found("GS.THC.ORG.", "domain"), "E3")
        self.assertEqual(self.found("SRV04", "host"), "E2")
        self.assertEqual(self.found("srv04.corp.example", "host"), "E2")  # a short name matches an FQDN's first label
        self.assertIsNone(canon("192.000.2.80", "ip"))  # leading zeros are refused, not read as octal or decimal
        self.assertEqual(canon("2001:0db8:0000::0001", "ip"), "2001:db8::1")
        self.assertEqual(tokens("x fe80::1 and 2001:db8::1 at 02:42:35", "ip"), {"fe80::1", "2001:db8::1"})

    def test_a_look_alike_domain_compares_as_itself(self):
        cyrillic = "gs.th\u0441.org"  # the c is Cyrillic
        self.assertNotEqual(canon(cyrillic, "domain"), "gs.thc.org")
        self.assertIsNone(self.found(cyrillic, "domain"))
        self.assertEqual(self.found(cyrillic, "domain", [("E9", f"query={cyrillic}")]), "E9")

    def test_accounts_come_only_from_the_shapes_logs_use(self):
        self.assertEqual(tokens(AUTH, "account"), {"deploy"})
        self.assertEqual(tokens("Failed password for invalid user admin from 1.2.3.4", "account"), {"admin"})
        self.assertEqual(tokens("Account Name:  svc-backup", "account"), {"svc-backup"})
        self.assertEqual(tokens("the deploy failed for everyone", "account"), set())

    def test_a_value_that_is_not_of_its_kind_is_never_found(self):
        self.assertIsNone(find("not an ip", "ip", QUOTES))
        self.assertIsNone(find("99999", "port", QUOTES))
        with self.assertRaises(ValueError):
            canon("x", "colour")
        self.assertEqual(set(KINDS), {"ip", "cidr", "host", "domain", "account", "hash", "port"})


class Protection(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "scope.toml").write_text('assets = ["wks*", "10.0.0.0/8"]\nprotect = ["dc*", "10.0.0.53/32"]\n')
        self.scope = load_scope(self.tmp / "scope.toml")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_the_protect_list_uses_the_scope_syntax(self):
        self.assertTrue(self.scope.protects("DC01"))
        self.assertTrue(self.scope.protects("10.0.0.53"))
        self.assertTrue(self.scope.protects("::ffff:10.0.0.53"))
        self.assertFalse(self.scope.protects("10.0.0.54"))
        self.assertFalse(self.scope.protects("wks07"))

    def test_loopback_and_link_local_are_always_protected(self):
        for v in ("127.0.0.1", "::1", "169.254.1.1", "fe80::1", "0.0.0.0", "::ffff:127.0.0.1"):
            self.assertTrue(Scope((), ()).protects(v), v)

    def test_a_name_that_dns_does_not_answer_for_costs_seconds_not_minutes(self):
        """A Mac's own NAME.local took 35 s and more to fail, at the start of every pursuit."""
        answered = threading.Event()

        def slow(*a, **k):
            answered.wait(10)
            raise OSError("no such name")
        with mock.patch("fletch.scope.OWN_NAME_SECONDS", 0.2), mock.patch("socket.getfqdn", slow), \
                mock.patch("socket.gethostname", return_value="Box.local"), mock.patch("socket.getaddrinfo", slow):
            began = time.monotonic()
            own = self_assets({})
            took = time.monotonic() - began
            answered.set()  # let the thread that is still waiting go
        self.assertLess(took, 3)
        self.assertLessEqual({"box", "box.local"}, own)

    def test_fletch_protects_what_it_depends_on(self):
        own = self_assets({"FLETCH_BASE_URL": "http://model.corp.example:8080/v1"}, extra=["10.9.9.9"])
        self.assertIn("model.corp.example", own)
        self.assertIn("model", own)
        self.assertIn("10.9.9.9", own)
        self.assertIn(__import__("socket").gethostname().lower(), own)
        self.assertIn("depends on it", protected(self.scope, "MODEL.corp.example", own))
        self.assertIn("protected", protected(self.scope, "dc01", own))
        self.assertEqual(protected(self.scope, "203.0.113.140", own), "")

    def test_a_bad_protect_entry_is_refused(self):
        (self.tmp / "scope.toml").write_text('assets = ["wks*"]\nprotect = ["*"]\n')
        with self.assertRaises(ValueError):
            load_scope(self.tmp / "scope.toml")


BASE = {"name": "x", "description": "", "command": ["python", "scripts/respond.py"], "risk": "change"}


class ToolFields(unittest.TestCase):
    def parse(self, **raw):
        return parse_tool({**BASE, **raw}, frozenset({"python"}), DATA)

    def test_the_starter_response_tools_say_how_to_check_and_undo_them(self):
        tools = load_tools(DATA / "tools.toml")
        for name, undo in (("block_destination", "unblock_destination"), ("block_source", "unblock_source"),
                           ("isolate_host", "release_host"), ("lebel_deploy", "lebel_stop")):
            self.assertEqual(tools[name].undo, undo)
        self.assertTrue(tools["isolate_host"].disruptive)
        self.assertEqual(tools["block_destination"].kinds(), {"host": "host", "address": "ip"})
        self.assertEqual(tools["block_destination"].verify_call({"host": "wks07", "address": "203.0.113.9"}),
                         ("check_blocked", {"host": "wks07", "address": "203.0.113.9", "direction": "out"},
                          "state: blocked", False))

    def test_field_mistakes_are_refused(self):
        bad = [dict(undo=7), dict(settle_seconds=-1), dict(disruptive="yes"),
               dict(verify={"tool": "t"}), dict(verify={"tool": "t", "expect": "a", "expect_absent": "b"}),
               dict(verify={"tool": "t", "expect": "("}),
               dict(args={"a": {"type": "string", "kind": "colour"}}),
               dict(args={"a": {"type": "integer", "kind": "ip"}}),
               dict(risk="read", undo="y"), dict(risk="read", disruptive=True)]
        for raw in bad:
            with self.assertRaises(ConfigError, msg=raw):
                self.parse(**raw)
        self.assertEqual(self.parse(args={"p": {"type": "integer", "kind": "port"}}).kinds(), {"p": "port"})

    def test_undo_and_verify_must_name_tools_that_can_take_what_they_are_given(self):
        tools = load_tools(DATA / "tools.toml")
        t = dict(tools)
        bad = self.parse(name="zz", undo="nope", verify={"tool": "block_source", "expect": "x"},
                         args={"host": {"type": "string"}})
        t["zz"] = bad
        problems = "\n".join(links(t))
        self.assertIn("undo 'nope' is not a tool", problems)
        self.assertIn("verify tool 'block_source' must be read-only", problems)
        t["zz"] = self.parse(name="zz", undo="unblock_destination", args={"host": {"type": "string"}},
                             verify={"tool": "check_isolated", "args": {"host": "{host}", "extra": "x"}, "expect": "x"})
        problems = "\n".join(links(t))
        self.assertIn("undo 'unblock_destination' needs ['address']", problems)
        self.assertIn("verify arguments must match what 'check_isolated' takes", problems)


class RespondLines(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        shutil.copytree(DATA, self.tmp / "op")
        self.root = self.tmp / "op"

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_the_shipped_skills_prescribe_their_response_and_lint_clean(self):
        op = config.load(self.root)
        self.assertEqual(op.problems(), [])
        self.assertEqual(op.skills["reverse-shell-relay"].tree.nodes["M1"].respond,
                                     [("block_destination", {"host": "target", "address": "destination"}),
                                      ("isolate_host", {"host": "target"})])
        self.assertEqual(op.skills["ssh-bruteforce"].tree.nodes["M1"].respond,
                         [("block_source", {"host": "target", "address": "source"})])
        self.assertEqual(set(ROLES), {"target", "source", "destination", "account", "hash"})

    def lint_with(self, line, node="M1"):
        p = self.root / "skills" / "fruitshell" / "SKILL.md"
        text = p.read_text()
        start = text.index("    Respond:")
        end = text.index("\n", start)
        text = text[:start] + line + text[end:]
        if node != "M1":  # move the line under another end node
            text = text.replace(line + "\n", "", 1).replace("\nU2  ", f"\n{line}\nU2  ", 1)
        p.write_text(text)
        op = config.load(self.root)
        return "\n".join(op.problems())

    def test_a_respond_line_that_cannot_be_carried_out_is_refused(self):
        cases = {
            "    Respond: wipe_host(host=target)": ["not in this skill's tools", "no such tool"],
            "    Respond: block_destination(host=target, address=victim)": ["'victim' is not a role"],
            "    Respond: block_destination(host=target, address=account)": ["address is a ip, which a account cannot be"],
            "    Respond: block_destination(host=target)": ["missing ['address']"],
            "    Respond: block_destination(host=target, port=source)": ["has no argument 'port'"],
            "    Respond: block_destination host=target": ["Respond must be tool(argument=role"],
            "    Respond: isolate_host(host=target), isolate_host(host=target)": ["listed twice"],
        }
        for line, expected in cases.items():
            got = self.lint_with(line)
            for e in expected:
                self.assertIn(e, got, line)

    def test_only_malicious_end_nodes_respond(self):
        got = self.lint_with("    Respond: isolate_host(host=target)", node="U1")
        self.assertIn("only malicious end nodes (M) prescribe a response", got)

    def test_a_respond_tool_needs_undo_verify_and_typed_arguments(self):
        tools = (self.root / "tools.toml").read_text()
        tools = tools.replace('undo = "release_host"\n', "", 1)
        tools = tools.replace('host = { type = "string", description = "internal host name", pattern = "[A-Za-z0-9.\\\\-]+", scope = true, kind = "host" }\n\n# The undos',
                              'host = { type = "string", description = "internal host name", pattern = "[A-Za-z0-9.\\\\-]+", scope = true }\n\n# The undos', 1)
        (self.root / "tools.toml").write_text(tools)
        op = config.load(self.root)
        got = "\n".join(op.problems())
        self.assertIn("M1 Respond isolate_host: needs undo and verify", got)
        self.assertIn("argument 'host' needs a kind", got)


class Starter(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        shutil.copytree(DATA / "scripts", self.tmp / "scripts")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def respond(self, *args):
        return subprocess.run([sys.executable, str(self.tmp / "scripts" / "respond.py"), *args], capture_output=True,
                              text=True, check=True).stdout.strip()

    def test_the_example_checks_answer_as_real_ones_would(self):
        self.assertEqual(self.respond("check-blocked", "wks07", "203.0.113.9", "out"), "state: open")
        self.assertIn("would block wks07 203.0.113.9", self.respond("block", "wks07", "203.0.113.9"))
        self.assertEqual(self.respond("check-blocked", "WKS07", "203.0.113.9", "out"), "state: blocked")
        self.assertEqual(self.respond("check-blocked", "wks07", "203.0.113.9", "in"), "state: open")
        self.respond("unblock", "wks07", "203.0.113.9")
        self.assertEqual(self.respond("check-blocked", "wks07", "203.0.113.9", "out"), "state: open")
        self.respond("isolate", "wks07")
        self.assertEqual(self.respond("check-isolated", "wks07"), "state: isolated")
        self.respond("release", "wks07")
        self.assertEqual(self.respond("check-isolated", "wks07"), "state: connected")


class Expire(RespondLines):
    def test_expire_takes_the_undo_from_the_tool(self):
        cfg = u.load_config(config.load(self.root))
        self.assertEqual(cfg.expire["lebel_deploy"]["undo"], "lebel_stop")
        (self.root / "unattended.toml").write_text(
            (self.root / "unattended.toml").read_text().replace("lebel_deploy = { after_hours = 24 }",
                                                                 "check_blocked = { after_hours = 1 }"))
        self.assertIn("expire.check_blocked: needs an undo", "\n".join(config.load(self.root).problems()))


if __name__ == "__main__":
    unittest.main()


class BoldHeaders(unittest.TestCase):
    def test_a_bold_header_with_the_colon_inside_leaves_no_stray_bullet(self):
        from fletch.review import evidence_lines, has_section
        for header in ("**Evidence:**", "**Evidence**:", "## Evidence", "Evidence:", "*Evidence:*"):
            report = f"Summary: x\n{header}\n- [E1:L1] why\nVerdict: malicious"
            self.assertEqual(evidence_lines(report, ["Summary", "Evidence", "Verdict"]), ['[E1:L1] why'], header)
            self.assertTrue(has_section(report, "Evidence"))
        self.assertEqual(evidence_lines("**Evidence:** [E1:L1] a\n", ["Evidence"]), ['[E1:L1] a'])
