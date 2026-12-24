"""Looks at, and acts on, a real host: Windows through windows.ps1, Linux and macOS through posix.py.

    host.py ACTION HOST [ARGUMENT ...]

HOST is the machine Fletch runs on (its name, localhost or 127.0.0.1), or one listed in hosts.toml. A host that is
neither is never contacted: names come from alerts and from a model. Arguments reach the other side as data, never as
part of a shell command."""

import fnmatch
import os
import socket
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent


def is_local(host: str) -> bool:
    me = socket.gethostname().lower()
    return host.lower() in {"localhost", "127.0.0.1", me, me.split(".")[0]}


def listed(host: str) -> dict | None:
    """This host's entry in hosts.toml; the first whose name pattern fits."""
    path = HERE.parent / "hosts.toml"
    if not path.is_file():
        return None
    with open(path, "rb") as f:
        entries = tomllib.load(f).get("host", [])
    for e in entries:
        unknown = set(e) - {"name", "via", "user", "sudo"}
        if unknown or e.get("via") not in ("ssh", "winrm") or not isinstance(e.get("name"), str):
            raise ValueError("hosts.toml: a [[host]] has name, via (ssh or winrm), and for ssh user and sudo")
        if fnmatch.fnmatchcase(host.lower(), e["name"].lower()):
            return e
    return None


def powershell(argv: list[str]) -> int:
    root = os.environ.get("SYSTEMROOT", r"C:\Windows")
    home = Path(root) / "System32" / "WindowsPowerShell" / "v1.0"  # by full path: PATH may not be trusted here
    env = dict(os.environ, PSMODULEPATH=str(home / "Modules"))  # only the modules that ship with Windows
    drive = Path(root).drive
    for name, value in (("SYSTEMDRIVE", drive), ("PROGRAMDATA", drive + r"\ProgramData"), ("PROGRAMFILES", drive + r"\Program Files")):
        env.setdefault(name, value)  # Fletch passes a short environment; some modules need these
    # without a place for this cache PowerShell looks through every module on every start: 22 s on a small machine
    env["PSMODULEANALYSISCACHEPATH"] = str(Path(tempfile.gettempdir()) / "fletch-powershell-modules")
    return subprocess.run([str(home / "powershell.exe"), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                           "-File", str(HERE / "windows.ps1"), *argv], env=env, stdin=subprocess.DEVNULL).returncode


def over_ssh(entry: dict, argv: list[str]) -> int:
    """posix.py is piped into the other machine's Python with its arguments as a literal: nothing is installed there."""
    script = (HERE / "posix.py").read_text(encoding="utf-8")
    script = f"FLETCH_ARGS = {argv!r}\n" + script + "\nsys.exit(main(FLETCH_ARGS))\n"
    where = f"{entry['user']}@{argv[1]}" if entry.get("user") else argv[1]
    remote = ["sudo", "-n", "python3", "-"] if entry.get("sudo") else ["python3", "-"]
    return subprocess.run(["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", where, *remote],
                          input=script.encode("utf-8")).returncode


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: host.py ACTION HOST [ARGUMENT ...]", file=sys.stderr)
        return 2
    host = argv[1]
    if is_local(host):
        if os.name == "nt":
            return powershell(argv)
        return subprocess.run([sys.executable, "-I", str(HERE / "posix.py"), *argv], stdin=subprocess.DEVNULL).returncode
    entry = listed(host)
    if entry is None:
        print(f"COULD NOT READ: {host} is not the machine Fletch runs on and is not listed in hosts.toml, so it was not contacted. "
              "Nothing is known about its state.")
        return 1
    if entry["via"] == "winrm":
        if os.name != "nt":
            print(f"COULD NOT READ: {host} is reached over WinRM, which needs Fletch to run on Windows.")
            return 1
        return powershell(argv)
    return over_ssh(entry, argv)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}")
        sys.exit(1)
