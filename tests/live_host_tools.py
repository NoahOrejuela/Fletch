"""The host tools on this very machine, through Fletch's own registry: CHANGES IT. For throwaway machines only.

    FLETCH_LIVE=1 python tests/live_host_tools.py        elevated, or with sudo

Creates a process, a file, a service, a scheduled task (Windows), an account and a firewall block, contains each one,
checks the effect from outside Fletch, and undoes it. unittest discovery does not pick this file up."""

import getpass
import os
import re
import plistlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fletch import config  # noqa: E402
from fletch.scope import load_scope  # noqa: E402
from fletch.tools import Registry  # noqa: E402

DATA = Path(__file__).resolve().parents[1] / "fletch" / "data" / "operator"
WIN, MAC = os.name == "nt", sys.platform == "darwin"
NAME, PASSWORD = "fletchtest", "Tr1al-" + os.urandom(3).hex()  # over 14 characters `net user` stops to ask
OUTSIDE = "example.com"


def sh(*cmd, ok=True):
    r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=120)
    if ok and r.returncode:
        raise AssertionError(f"{cmd}: {r.stdout} {r.stderr}")
    return r


class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        root = Path(cls.dir) / "operator"
        shutil.copytree(DATA, root)
        text = (root / "tools.toml").read_text(encoding="utf-8").split("\n")  # make the block tools real, as its comment says
        real = ('"triage"', '"block"', '"block-in"', '"unblock"', '"unblock-in"', '"check-blocked"')
        text = [ln.replace("scripts/respond.py", "scripts/host.py") if any(v in ln for v in real) else ln for ln in text]
        (root / "tools.toml").write_text("\n".join(text), encoding="utf-8")
        (root / "scope.toml").write_text('assets = ["localhost"]\n')
        op = config.load(root)
        cls.reg = Registry(op.tools, op.root, op.levels["high"], scope=load_scope(root / "scope.toml"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def call(self, tool, want="ok", **args):
        began = time.monotonic()
        status, text, _ = self.reg.call(tool, {"host": "localhost", **args}, frozenset({tool}))
        print(f"\n--- {tool} {args}: {status}, {time.monotonic() - began:.1f} s\n" + "\n".join(ln[:400] for ln in text.splitlines()[:25]))
        self.assertEqual(status, want, text)
        for broken in ("Traceback", "is not recognized", "Cannot bind", "cannot be found on this object", "ParserError"):
            self.assertNotIn(broken, text)
        return text

    def contained(self, tool, args):
        """The tool's own verify, as a pursuit runs it."""
        check, given, expect, _ = self.reg.tools[tool].verify_call({"host": "localhost", **args})
        given.pop("host")
        return expect in self.call(check, **given)

    # -- evidence
    def test_evidence_is_read_without_errors(self):
        me = getpass.getuser() if WIN else "root"
        self.assertIn(me.lower(), self.call("host_iam").lower())
        text = self.call("host_protection")
        self.assertNotIn("COULD NOT READ", text)
        self.assertNotIn("COULD NOT READ", self.call("host_persistence"))
        self.assertIn("SHA256", self.call("host_file", path=sys.executable if WIN else os.path.realpath(sys.executable)))
        self.assertIn("entries in", self.call("host_file", path="C:\\Windows" if WIN else "/private/etc" if MAC else "/etc"))
        self.assertIn("== persistence", self.call("collect_triage"))

    def test_every_kind_of_event_answers(self):
        kinds = self.reg.tools["host_events"].args["kind"]["pattern"].split("|")
        for kind in kinds:
            if MAC and kind != "privilege":  # `log show` takes minutes on a runner; the kinds differ only in their filter
                continue
            text = self.call("host_events", kind=kind, hours=1, limit=3)
            self.assertIn("source", text)
            self.assertNotIn("COULD NOT READ", text)
            self.assertNotIn("function Has-Text", text)  # Fletch reading its own script back as evidence

    def test_powershell_that_imitates_fletch_is_still_shown(self):
        if not WIN:
            return
        script = Path(self.reg.root) / "scripts" / "windows.ps1"
        home = os.environ["SYSTEMROOT"] + r"\System32\WindowsPowerShell\v1.0\powershell.exe"
        fake = f"{home} -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File {script} "
        sh("powershell", "-NoProfile", "-Command", f"'imitation'  # {fake}")
        self.assertIn("imitation", self.call("host_events", kind="powershell", hours=1, limit=20))

    def test_connections_and_the_audit_see_a_live_one(self):
        with socket.create_connection((OUTSIDE, 443), 10) as s:
            ip = s.getpeername()[0]
            text = self.call("host_connections", text=ip)
            self.assertIn(f"DestinationIp={ip}", text)
            self.assertIn("python", text.lower())
            text = self.call("audit_connections", seconds=5)
            [mine] = [ln for ln in text.splitlines() if ip in ln and "python" in ln.lower()]
            self.assertIn("FINDING", mine)
            self.assertIn("script", mine)

    # -- response
    def test_stop_process(self):
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)  # fletchtest"])
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        text = self.call("host_processes", text=str(p.pid))
        image = next(ln for ln in text.splitlines() if f"pid={p.pid} " in ln).split('Image="')[1].split('"')[0]
        name = image.replace("\\", "/").split("/")[-1]
        self.assertIn("look again", self.call("stop_process", "failed", pid=p.pid, name="other.exe"))
        self.assertIsNone(p.poll())
        self.call("stop_process", pid=p.pid, name=name)
        self.assertIsNotNone(p.wait(10))
        self.assertIn("refused", self.call("stop_process", "failed", pid=os.getpid(), name=name))

    def test_a_borrowed_name_does_not_protect_a_process(self):
        if MAC:  # it does not run a copy of its own programs
            return
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder, True)
        name = "svchost.exe" if WIN else "sshd"
        shutil.copy(os.environ["SYSTEMROOT"] + r"\System32\PING.EXE" if WIN else os.path.realpath("/bin/bash"), folder / name)
        p = subprocess.Popen([str(folder / name), *(["-n", "300", "127.0.0.1"] if WIN else ["-c", "read x"])], stdin=subprocess.PIPE,
                             stdout=subprocess.DEVNULL)
        self.addCleanup(p.stdin.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        time.sleep(1)
        self.assertIsNone(p.poll())
        self.call("stop_process", pid=p.pid, name=name)
        self.assertIsNotNone(p.wait(10))
        real = next(ln for ln in self.call("host_processes", text="svchost" if WIN else "journald").splitlines() if " pid=" in ln)
        pid, image = re.search(r" pid=(\d+)", real).group(1), re.search(r'Image="([^"]+)"', real).group(1)
        self.assertIn("refused", self.call("stop_process", "failed", pid=int(pid), name=image.replace("\\", "/").split("/")[-1]))

    def test_a_file_that_comes_back_is_held_beside_the_first(self):
        folder = Path(os.path.realpath(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, folder, True)
        f = folder / "back.bin"
        for text in ("one", "two"):
            f.write_text(text)
            self.call("quarantine_file", path=str(f))
        self.call("restore_file", path=str(f))
        self.assertEqual(f.read_text(), "two")

    def test_quarantine_and_restore(self):
        folder = Path(os.path.realpath(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, folder, True)
        f = folder / "bad [1].bin"
        f.write_bytes(b"evil\r\n\x00")
        if not WIN:
            f.chmod(0o751)
        args = {"path": str(f)}
        self.assertFalse(self.contained("quarantine_file", args))
        self.call("quarantine_file", **args)
        self.assertFalse(f.exists())
        self.assertTrue(self.contained("quarantine_file", args))
        self.call("restore_file", **args)
        self.assertEqual(f.read_bytes(), b"evil\r\n\x00")
        if not WIN:
            self.assertEqual(f.stat().st_mode & 0o777, 0o751)
        self.call("restore_file", "failed", **args)
        self.assertIn("refused", self.call("quarantine_file", "failed", path="C:\\Windows\\System32\\notepad.exe" if WIN else "/bin/ls"))

    def test_block_ends_the_connection_and_the_undo_restores_it(self):
        if WIN:
            sh("netsh", "advfirewall", "set", "allprofiles", "state", "on")
        ip = next(a[4][0] for a in socket.getaddrinfo(OUTSIDE, 443, socket.AF_INET))

        def reaches():
            try:
                socket.create_connection((ip, 443), 4).close()
                return True
            except OSError:
                return False
        args = {"address": ip}
        self.assertTrue(reaches())
        self.addCleanup(self.reg.call, "unblock_destination", {"host": "localhost", **args}, frozenset({"unblock_destination"}))
        self.call("block_destination", **args)
        time.sleep(1)
        self.assertTrue(self.contained("block_destination", args))
        self.assertFalse(reaches(), "the check said blocked, and it was not")
        self.assertIn("state: open", self.call("check_blocked", address=ip, direction="in"))
        self.call("block_source", **args)
        self.assertTrue(self.contained("block_source", args))
        self.call("unblock_source", **args)
        self.assertTrue(self.contained("block_destination", args))  # lifting one leaves the other
        self.call("unblock_destination", **args)
        self.assertFalse(self.contained("block_destination", args))
        time.sleep(1)
        self.assertTrue(reaches())
        self.assertIn("refused", self.call("block_destination", "failed", address="127.0.0.1"))

    def service(self):
        """A service of our own. Returns (its name, a function telling whether it runs now)."""
        if WIN:
            sh("sc.exe", "create", "FletchTest", "binPath=", r"C:\ProgramData\fletchtest.exe -k", "start=", "auto")
            self.addCleanup(sh, "sc.exe", "delete", "FletchTest", ok=False)
            return "FletchTest", None  # a program that is not there: it can be disabled, not run
        if MAC:
            path = "/Library/LaunchDaemons/example.fletchtest.plist"
            with open(path, "wb") as f:
                plistlib.dump({"Label": "example.fletchtest", "ProgramArguments": ["/bin/sleep", "987"], "KeepAlive": True}, f)
            os.chmod(path, 0o644)
            self.addCleanup(os.unlink, path)
            self.addCleanup(sh, "launchctl", "bootout", "system/example.fletchtest", ok=False)
            sh("launchctl", "bootstrap", "system", path)
            return "example.fletchtest", lambda: sh("pgrep", "-f", "sleep 987", ok=False).returncode == 0
        path = "/etc/systemd/system/fletchtest.service"
        Path(path).write_text("[Service]\nExecStart=/bin/sleep 987\nRestart=always\n[Install]\nWantedBy=multi-user.target\n")
        self.addCleanup(sh, "systemctl", "daemon-reload")
        self.addCleanup(os.unlink, path)
        self.addCleanup(sh, "systemctl", "disable", "--now", "fletchtest", ok=False)
        sh("systemctl", "daemon-reload")
        sh("systemctl", "enable", "--now", "fletchtest")
        return "fletchtest", lambda: sh("pgrep", "-f", "sleep 987", ok=False).returncode == 0

    def test_disable_service_and_back(self):
        name, runs = self.service()
        time.sleep(1)
        self.assertIn("fletchtest", self.call("host_persistence", text="fletchtest").lower())
        args = {"service": name}
        self.assertFalse(self.contained("disable_service", args))
        self.call("disable_service", **args)
        self.assertTrue(self.contained("disable_service", args))
        if runs:
            time.sleep(2)
            self.assertFalse(runs())
        self.assertIn("already", self.call("disable_service", "failed", **args))
        self.call("enable_service", **args)
        self.assertFalse(self.contained("disable_service", args))
        if runs:
            time.sleep(2)
            self.assertTrue(runs())
        core = "WinDefend" if WIN else "com.apple.logd" if MAC else "systemd-journald"
        self.assertIn("refused", self.call("disable_service", "failed", service=core))

    def test_disable_task_and_back(self):
        if not WIN:
            self.assertIn("quarantine_file", self.call("disable_task", "failed", task="\\x"))
            return
        sh("schtasks", "/create", "/tn", r"\Fletch\Test", "/tr", "powershell.exe -c exit", "/sc", "daily", "/f")
        self.addCleanup(sh, "schtasks", "/delete", "/tn", r"\Fletch\Test", "/f")
        args = {"task": r"\Fletch\Test"}
        self.assertIn(r"\Fletch\Test", self.call("host_persistence", text="fletch"))
        self.assertFalse(self.contained("disable_task", args))
        self.call("disable_task", **args)
        self.assertTrue(self.contained("disable_task", args))
        self.call("enable_task", **args)
        self.assertFalse(self.contained("disable_task", args))

    def test_disable_account_and_back(self):
        if WIN:
            sh("net", "user", NAME, PASSWORD, "/add")
            self.addCleanup(sh, "net", "user", NAME, "/delete")

            def lets_in():
                import ctypes
                token = ctypes.c_void_p()
                return bool(ctypes.windll.advapi32.LogonUserW(NAME, ".", PASSWORD, 3, 0, ctypes.byref(token)))
        elif MAC:
            sh("sysadminctl", "-addUser", NAME, "-password", PASSWORD)
            self.addCleanup(sh, "sysadminctl", "-deleteUser", NAME)

            def lets_in():
                return sh("dscl", ".", "-authonly", NAME, PASSWORD, ok=False).returncode == 0
        else:
            sh("useradd", "-m", "-s", "/bin/bash", NAME)
            self.addCleanup(sh, "userdel", "-r", NAME, ok=False)
            subprocess.run(["chpasswd"], input=f"{NAME}:{PASSWORD}", text=True, check=True)

            def lets_in():
                return sh("su", NAME, "-c", "true", ok=False).returncode == 0
        args = {"account": NAME}
        self.assertTrue(lets_in())
        self.assertIn(NAME, self.call("host_iam"))
        self.assertFalse(self.contained("disable_account", args))
        self.call("disable_account", **args)
        self.assertTrue(self.contained("disable_account", args))
        self.assertFalse(lets_in(), "the check said disabled, and it can still log in")
        self.assertIn("already", self.call("disable_account", "failed", **args))
        self.call("enable_account", **args)
        self.assertFalse(self.contained("disable_account", args))
        self.assertTrue(lets_in())
        me = getpass.getuser() if WIN else "root"
        self.assertIn("refused", self.call("disable_account", "failed", account=me))


if __name__ == "__main__":
    if os.environ.get("FLETCH_LIVE") != "1":  # refused, not skipped: a skipped run looks like a passed one
        sys.exit("this changes the machine it runs on; set FLETCH_LIVE=1 on one you can throw away")
    unittest.main(verbosity=2)
