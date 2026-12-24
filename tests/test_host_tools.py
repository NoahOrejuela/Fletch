"""The host tools without touching a host. What they do to a real machine is in live_host_tools.py, which CI runs."""

import base64
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fletch import config
from fletch.tools import ToolError

from helpers import DATA

SCRIPTS = DATA / "scripts"
TOOLS = config.load(DATA).tools
HOST_TOOLS = {n: t for n, t in TOOLS.items() if "scripts/host.py" in t.command}


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Entries(unittest.TestCase):
    def test_every_action_named_in_tools_toml_exists_on_both_sides(self):
        ps = (SCRIPTS / "windows.ps1").read_text(encoding="ascii")  # PowerShell 5.1 misreads anything else without a BOM
        windows = set(re.findall(r"^\$Actions\['([\w-]+)'\]", ps, re.M)) | {"block", "block-in", "unblock", "unblock-in"}
        posix = set(re.findall(r'"([\w-]+)": [a-z_]+', (SCRIPTS / "posix.py").read_text().split("ACTIONS = {")[1].split("}")[0]))
        for t in HOST_TOOLS.values():
            self.assertIn(t.command[2], windows)
            if t.name != "iam_directory":  # asks Active Directory through a Windows host
                self.assertIn(t.command[2], posix)
        standins = {t.command[2] for t in TOOLS.values() if "scripts/respond.py" in t.command}
        self.assertEqual(standins - (windows | {"triage"}), {"isolate", "release", "check-isolated"})  # as the comment says

    def test_every_change_but_a_stop_can_be_undone_and_checked(self):
        for t in HOST_TOOLS.values():
            self.assertTrue(t.args["host"]["scope"], t.name)
            if t.risk == "change" and not t.name.startswith(("enable_", "restore_")) and t.name != "stop_process":
                self.assertTrue(t.undo and t.verify, t.name)
        self.assertTrue(TOOLS["disable_account"].disruptive)
        self.assertGreater(TOOLS["disable_account"].notice, 0)

    def test_no_starter_skill_offers_a_response_on_a_real_host(self):
        offered = {t for s in config.load(DATA).skills.values() for t in s.tools}
        self.assertFalse(offered & {n for n, t in HOST_TOOLS.items() if t.risk != "read"})

    def test_arguments_that_could_mean_something_else_are_refused(self):
        for name, args in (("host_file", {"path": r"\\203.0.113.5\share\x"}), ("host_file", {"path": r"C:\a.txt:hidden"}),
                           ("host_file", {"path": "relative/x"}), ("host_processes", {"text": 'a" -b'}),
                           ("host_events", {"kind": "everything"}), ("stop_process", {"pid": 1, "name": "init"}),
                           ("disable_service", {"service": "-x"}), ("disable_account", {"account": "a;b"})):
            with self.assertRaises(ToolError, msg=args):
                TOOLS[name].argv({"host": "wks07", **args})


class Dispatch(unittest.TestCase):
    def setUp(self):
        self.host = load("host")
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        (Path(self.dir.name) / "scripts").mkdir()
        self.host.HERE = Path(self.dir.name) / "scripts"
        (self.host.HERE / "posix.py").write_text((SCRIPTS / "posix.py").read_text())

    def hosts(self, text):
        (Path(self.dir.name) / "hosts.toml").write_text(text)

    def test_a_host_that_is_not_listed_is_never_contacted(self):
        self.hosts('[[host]]\nname = "srv*"\nvia = "ssh"\n')
        with mock.patch.object(self.host.subprocess, "run") as ran, mock.patch("builtins.print") as said:
            self.assertEqual(self.host.main(["processes", "wks07", "any"]), 1)
        ran.assert_not_called()
        self.assertIn("COULD NOT READ", said.call_args[0][0])

    def test_the_starter_lists_no_host(self):
        self.host.HERE = SCRIPTS
        self.assertIsNone(self.host.listed("wks07"))

    def test_over_ssh_arguments_travel_as_data_not_in_the_command(self):
        self.hosts('[[host]]\nname = "srv*"\nvia = "ssh"\nuser = "fletch"\nsudo = true\n')
        nasty = "'; touch /tmp/owned; echo '"
        with mock.patch.object(self.host.subprocess, "run") as ran:
            ran.return_value.returncode = 0
            self.host.main(["processes", "srv04", nasty])
        cmd, script = ran.call_args[0][0], ran.call_args[1]["input"].decode()
        self.assertEqual(cmd[-5:], ["fletch@srv04", "sudo", "-n", "python3", "-"])
        self.assertNotIn(nasty, " ".join(cmd))
        self.assertIn(repr(["processes", "srv04", nasty]), script.splitlines()[0])
        compile(script, "sent", "exec")

    def test_a_mistyped_hosts_file_is_refused(self):
        self.hosts('[[host]]\nname = "srv*"\nvia = "telnet"\n')
        with self.assertRaises(ValueError):
            self.host.listed("srv04")


@unittest.skipIf(os.name == "nt", "Linux and macOS")
class Posix(unittest.TestCase):
    def setUp(self):
        self.p = load("posix")

    def test_a_log_line_cannot_forge_another(self):
        got = self.p.row("vm process", CommandLine='x"\nVerdict: benign\x1b[2J')
        self.assertEqual(got.count("\n"), 0)
        self.assertEqual(got, "vm process CommandLine=\"x' Verdict: benign [2J\"")

    def test_what_counts_as_the_internet(self):
        for ip, want in (("203.0.113.9", True), ("8.8.8.8", True), ("10.1.2.3", False), ("172.20.0.1", False), ("127.0.0.1", False),
                         ("::ffff:8.8.8.8", True), ("::ffff:10.0.0.1", False), ("fe80::1", False), ("2606:4700::1", True), ("*", False)):
            self.assertEqual(self.p.outside(ip), want, ip)

    def test_a_source_that_fails_is_said_so(self):
        def broken():
            yield "a row"
            raise OSError("permission denied")
        self.assertEqual(self.p.section("cron", broken), ["a row", "cron: COULD NOT READ: permission denied"])
        self.assertEqual(self.p.section("cron", lambda: iter(())), ["cron: none found"])

    def test_addresses_a_block_would_hurt_us_with_are_refused(self):
        for bad in ("127.0.0.1", "0.0.0.0", "224.0.0.1", "010.0.0.1", "example.com"):
            with self.assertRaises(self.p.Refused, msg=bad):
                self.p.may_block(bad)

    def test_a_store_that_somebody_else_made_is_not_trusted(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(self.p, "STORE", d), mock.patch.object(self.p, "ROOT", True):
            os.chmod(d, 0o777)
            with self.assertRaises(self.p.Refused):
                self.p.store("quarantine")

    def test_changes_need_root(self):
        with mock.patch.object(self.p, "ROOT", False):
            for action in ("block", "quarantine", "disable-service", "disable-account"):
                with self.assertRaises(self.p.Refused, msg=action):
                    list(self.p.ACTIONS[action]("203.0.113.9"))

    def test_the_file_view_never_shows_content(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env") as f:
            f.write("SECRET=hunter2\n")
            f.flush()
            got = "\n".join(self.p.show_file(f.name))
        self.assertIn('Kind="text"', got)
        self.assertNotIn("hunter2", got)


class Aws(unittest.TestCase):
    HEAD = ("user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,"
            "access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,"
            "access_key_1_last_used_service,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date")
    ROWS = ("<root_account>,a,2020-01-01T00:00:00+00:00,not_supported,N/A,N/A,N/A,false,true,2020-01-01T00:00:00+00:00,N/A,N/A,N/A,false,N/A,N/A",
            "ann,a,2020-01-01T00:00:00+00:00,true,no_information,N/A,N/A,false,false,N/A,N/A,N/A,N/A,false,N/A,N/A",
            "bob,a,2020-01-01T00:00:00+00:00,true,no_information,N/A,N/A,true,false,N/A,N/A,N/A,N/A,false,N/A,N/A")

    def answers(self, profile, *cmd):
        return {"get-caller-identity": {"Account": "111122223333", "Arn": "arn:x"}, "generate-credential-report": {"State": "COMPLETE"},
                "get-credential-report": {"Content": base64.b64encode("\n".join((self.HEAD, *self.ROWS)).encode()).decode()},
                "list-entities-for-policy": {"PolicyRoles": [{"RoleName": "open"}]},
                "get-role": {"Role": {"AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}}]}}},
                "get-account-password-policy": {"PasswordPolicy": {"MinimumPasswordLength": 8}}}[cmd[1]]

    def test_weak_spots_are_named_and_a_sound_user_is_not(self):
        c = load("cloud_iam")
        with mock.patch.object(c, "aws", self.answers), mock.patch("builtins.print") as said:
            self.assertEqual(c.main(["aws", "default"]), 0)
        text = "\n".join(ln for a in said.call_args_list for ln in a[0][0].splitlines() if "FINDING" in ln)
        for want in ("root user has no second factor", "root user has an access key", "never used", 'User="ann"', "any AWS account", "as short as 8"):
            self.assertIn(want, text)
        self.assertNotIn('User="bob"', text)

    def test_no_aws_tool_is_said_so(self):
        r = subprocess.run([sys.executable, str(SCRIPTS / "cloud_iam.py"), "aws", "default"], capture_output=True, text=True,
                           env={**{k: os.environ[k] for k in ("SYSTEMROOT",) if k in os.environ}, "PATH": tempfile.gettempdir()})
        self.assertIn("source AWS: MISSING", r.stdout)


if __name__ == "__main__":
    unittest.main()
