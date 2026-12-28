"""Host evidence and response for Linux and macOS, using only Python and what ships with the system.

Run by host.py, here or on another machine over ssh (piped into `python3 -`, so nothing is installed there):

    posix.py ACTION HOST [A] [B] [C] [D]

Every action prints one line per fact, in the form the skills' Check patterns read. A source that is missing or cannot
be read is said so in words: silence must never look like "nothing happened". Most of it needs root to see everything,
and every change needs it. Keep this file to Python 3.8: it also runs on whatever the other machine has."""

import base64
import glob
import grp
import hashlib
import ipaddress
import json
import os
import plistlib
import pwd
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
import uuid

MAC = sys.platform == "darwin"
ME = socket.gethostname().split(".")[0].lower()
ROOT = os.geteuid() == 0
STORE = "/Library/Application Support/Fletch" if MAC else "/var/lib/fletch"
SHELLS = re.compile(r"^-?(ba|da|z|k|c|tc|fi)?sh$|^(python|perl|ruby|php|node|osascript|nc|ncat|netcat|socat|telnet|awk|lua)[\d.]*$", re.I)
OPEN_DIRS = re.compile(r"^(/private)?(/tmp|/var/tmp|/dev/shm)/|^/run/user/|/\.cache/|^/Users/Shared/")  # anyone may write here
ODD = re.compile(r"\b(curl|wget|nc|ncat|socat|base64|osascript|python\d?|perl|ruby)\b.*(\||https?:|-e\b|-c\b)|/dev/tcp/|/tmp/|/dev/shm/")
EDR = re.compile(r"falcon|crowdstrike|sentinel|wdavdaemon|mdatp|wazuh|osquery|ossec|elastic-(agent|endpoint)|auditbeat|cbagent|"
                 r"cbdaemon|jamf|santa|xagt|sysmon\b|falco", re.I)


class Refused(Exception):
    pass


# -- shared -------------------------------------------------------------------------------------------------------------

def clean(value, most=300):
    """Evidence is attacker-controlled: one line, no stray quotes, bounded."""
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value)).replace('"', "'").strip()
    return s if len(s) <= most else s[:most] + "..."


def row(head, **fields):
    parts = [head]
    for k, v in fields.items():
        v = "" if v is None else clean(v)
        if v and v != "-":
            parts.append(f"{k}={v}" if re.fullmatch(r"[0-9.:]+", v) else f'{k}="{v}"')
    return " ".join(parts)


def stamp(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t)) if t else ""


def run(*cmd, inp=None, timeout=60):
    """(exit code, output, error text). A program that is not there is code 127, never an exception."""
    env = dict(os.environ, LC_ALL="C", PATH=os.environ.get("PATH", "") + ":/usr/sbin:/sbin:/usr/bin:/bin:/usr/libexec/ApplicationFirewall")
    try:
        r = subprocess.run(cmd, input=inp, stdin=None if inp is not None else subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout, env=env, universal_newlines=True, errors="replace")
    except FileNotFoundError:
        return 127, "", f"{cmd[0]} is not installed"
    except subprocess.TimeoutExpired:
        return 124, "", f"{cmd[0]} took longer than {timeout} s"
    return r.returncode, r.stdout, r.stderr.strip()


def must(*cmd, **k):
    code, out, err = run(*cmd, **k)
    if code:
        raise RuntimeError(f"{' '.join(cmd[:4])}: {err or out.strip() or f'exit code {code}'}")
    return out


def section(what, rows):
    """Rows of one source, or a line saying it had none or could not be read."""
    out, blind = [], []
    try:
        for r in rows():
            (blind if r.startswith("COULD NOT READ") else out).append(r)
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        blind.append(f"COULD NOT READ: {clean(exc)}")
    return out + [f"{what}: {b}" for b in blind] if out or blind else [f"{what}: none found"]


def lines_of(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read().splitlines()


def has(text, want):
    return want == "any" or want.lower() in str(text).lower()


def need_root():
    if not ROOT:
        raise Refused("this needs root: run Fletch with sudo, or set sudo = true for this host in hosts.toml")


def user_of(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def outside(ip):
    """An address on the internet, as opposed to one of the ranges networks use for themselves."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    own = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
    return not (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified
                or any(a in ipaddress.ip_network(n) for n in own if ipaddress.ip_network(n).version == a.version))


# -- processes and connections --------------------------------------------------------------------------------------------

def processes():
    """{pid: {pid, ppid, user, start, image, cmd}}"""
    out = {}
    if MAC:
        names = {}
        for ln in must("ps", "-axo", "pid=,comm=").splitlines():
            pid, _, comm = ln.strip().partition(" ")
            names[int(pid)] = comm.strip()
        for ln in must("ps", "-axwwo", "pid=,ppid=,user=,stat=,lstart=,command=").splitlines():
            m = re.match(r"\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\w{3}\s+\w{3}\s+\d+\s+[\d:]+\s+\d{4})\s+(.*)", ln)
            if m:
                start = time.mktime(time.strptime(" ".join(m.group(5).split()), "%a %b %d %H:%M:%S %Y"))
                out[int(m.group(1))] = {"pid": int(m.group(1)), "ppid": int(m.group(2)), "user": m.group(3), "start": start,
                                        "image": names.get(int(m.group(1)), ""),
                                        "cmd": "" if m.group(4).startswith("Z") else m.group(6)}  # Z: ended, not yet collected
        return out
    boot = next(int(ln.split()[1]) for ln in lines_of("/proc/stat") if ln.startswith("btime"))
    tick = os.sysconf("SC_CLK_TCK")
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/stat", errors="replace") as f:
                text = f.read()
            comm, rest = text[text.index("(") + 1:text.rindex(")")], text[text.rindex(")") + 2:].split()
            with open(f"/proc/{d}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
            owner = os.stat(f"/proc/{d}").st_uid
        except (OSError, ValueError):
            continue  # it ended while we looked
        try:
            image = os.readlink(f"/proc/{d}/exe")  # ends in " (deleted)" when the file is gone from disk
        except OSError:
            image = f"[{comm}]" if not cmd else comm
        out[int(d)] = {"pid": int(d), "ppid": int(rest[1]), "user": user_of(owner), "start": boot + int(rest[19]) / tick,
                       "image": image, "cmd": cmd}
    return out


STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT",
          "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}


def _hex_address(text):
    raw, port = text.split(":")
    if len(raw) == 8:
        ip = socket.inet_ntop(socket.AF_INET, int(raw, 16).to_bytes(4, sys.byteorder))
    else:
        packed = b"".join(int(raw[i:i + 8], 16).to_bytes(4, sys.byteorder) for i in range(0, 32, 8))
        ip = socket.inet_ntop(socket.AF_INET6, packed)
        ip = ip[7:] if ip.startswith("::ffff:") and "." in ip else ip
    return ip, int(port, 16)


def tcp():
    """Every TCP socket: [{state, lip, lport, rip, rport, pid}], pid 0 when its owner cannot be seen."""
    out = []
    if MAC:
        code, text, err = run("lsof", "-nP", "-iTCP", "-F", "pPnT")
        if code and not text and err:
            raise RuntimeError(err)
        pid, cur = 0, None
        for ln in text.splitlines():
            tag, val = ln[:1], ln[1:]
            if tag == "p":
                pid = int(val)
            elif tag == "f":
                cur = None
            elif tag == "n":
                local, _, remote = val.partition("->")
                lip, _, lport = local.rpartition(":")
                rip, _, rport = remote.rpartition(":")
                cur = {"state": "", "lip": lip.strip("[]").replace("*", "0.0.0.0"), "lport": int(lport) if lport.isdigit() else 0,
                       "rip": rip.strip("[]"), "rport": int(rport) if rport.isdigit() else 0, "pid": pid}
                out.append(cur)
            elif tag == "T" and val.startswith("ST=") and cur:
                cur["state"] = val[3:]
        return out
    owner = {}
    for fd in glob.glob("/proc/[0-9]*/fd/*"):
        try:
            to = os.readlink(fd)
        except OSError:
            continue
        if to.startswith("socket:["):
            owner.setdefault(to[8:-1], int(fd.split("/")[2]))
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        if not os.path.exists(path):
            continue
        for ln in lines_of(path)[1:]:
            f = ln.split()
            (lip, lport), (rip, rport) = _hex_address(f[1]), _hex_address(f[2])
            out.append({"state": STATES.get(f[3], f[3]), "lip": lip, "lport": lport, "rip": rip, "rport": rport, "pid": owner.get(f[9], 0)})
    return out


def show_processes(want, *_):
    procs = processes()
    hits = sorted((p for p in procs.values() if want == str(p["pid"]) or has(f"{p['image']} {p['cmd']} {p['user']}", want)),
                  key=lambda p: p["start"])
    # Linux lists its own threads as processes. They have no program and no command, and descend from thread 2: a program
    # that borrows such a name has a file behind it, and stays in the list
    own = [p for p in hits if not MAC and not p["cmd"] and 2 in (p["pid"], p["ppid"]) and p["image"].startswith("[")]
    if want == "any" and own:
        hits = [p for p in hits if p not in own]
        yield f"{len(own)} kernel threads left out"
    for p in hits[-200:]:
        up = procs.get(p["ppid"])
        yield row(f"{stamp(p['start'])} {ME} process", pid=p["pid"], ppid=p["ppid"], Image=p["image"],
                  Parent=up["image"] if up else "exited", User=p["user"], CommandLine=p["cmd"],
                  Why="; ".join(program_findings(p["image"], p)))
    yield f"{len(hits)} of {len(procs)} running processes match '{clean(want)}'" + ("; the newest 200 are shown" if len(hits) > 200 else "")


def show_connections(want, *_):
    procs, found = processes(), []
    for c in sorted(tcp(), key=lambda c: (c["state"] == "LISTEN", c["rip"])):
        p = procs.get(c["pid"], {})
        live = c["state"] != "LISTEN"
        text = row(f"{ME} connection", State=c["state"], Image=p.get("image", "unknown (not visible without root)" if not ROOT else "none (kernel or closing)"),
                   pid=c["pid"] or "", User=p.get("user"), Local=f"{c['lip']} port {c['lport']}",
                   DestinationIp=c["rip"] if live else "", DestinationPort=c["rport"] if live else "")
        if has(text, want):
            found.append(text)
    yield from found[:200]
    yield f"{len(found)} TCP sockets match '{clean(want)}' right now" + ("; 200 are shown" if len(found) > 200 else "")
    if not MAC:
        yield "note: sockets inside containers with their own network are not listed"


def audit_connections(seconds, *_):
    """Watch for a while, then say what stands out. The findings are rules in code; whether one matters is the reader's call."""
    seconds, seen, listening, rounds = int(seconds), {}, {}, 0
    until = time.monotonic() + seconds
    procs = {}
    while True:
        procs.update(processes())  # a program that ends while we watch is remembered
        rounds += 1
        for c in tcp():
            p = procs.get(c["pid"], {})
            image = p.get("image") or ("no visible owner" if c["pid"] == 0 else "?")
            if c["state"] == "LISTEN":
                listening[(image, c["lip"], c["lport"])] = p
            elif c["rport"] and c["pid"] and not ipaddress.ip_address(c["rip"].split("%")[0]).is_loopback:  # port 0: not connected
                e = seen.setdefault((image, c["rip"], c["rport"]), {"rounds": set(), "ports": set(), "first": set(), "p": p, "lport": c["lport"]})
                e["rounds"].add(rounds)
                if rounds > 1 and c["lport"] not in e["first"]:  # connections already open when we started are not news
                    e["ports"].add(c["lport"])
                elif rounds == 1:
                    e["first"].add(c["lport"])
        if time.monotonic() >= until:
            break
        time.sleep(min(2, max(0.1, until - time.monotonic())))
    served = {port for _, _, port in listening}
    flagged = 0
    for (image, rip, rport), e in sorted(seen.items(), key=lambda x: (x[0][0], x[0][1])):
        incoming = e["lport"] in served
        why = program_findings(image, e["p"])
        name = os.path.basename(image.replace(" (deleted)", ""))
        if SHELLS.match(name) and outside(rip):
            why.append("a shell or script interpreter talking to the internet")
        if not incoming and len(e["ports"]) >= 3:
            why.append(f"opened {len(e['ports'])} new connections to it in {seconds} s")
        flagged += bool(why)
        yield row(f"{stamp(time.time())} {ME} {'FINDING' if why else 'connection'}", Image=image, pid=e["p"].get("pid"), User=e["p"].get("user"),
                  Direction="in" if incoming else "out", DestinationIp=rip, DestinationPort=rport if not incoming else "",
                  LocalPort=e["lport"] if incoming else "", Seen=f"{len(e['rounds'])} of {rounds} looks", Why="; ".join(why))
    for (image, lip, lport), p in sorted(listening.items(), key=lambda x: x[0][2]):
        open_to_all = lip in ("0.0.0.0", "::")
        why = program_findings(image, p)
        if SHELLS.match(os.path.basename(image.replace(" (deleted)", ""))) and open_to_all:
            why.append("a shell or script interpreter accepting connections from any address")
        flagged += bool(why)
        yield row(f"{stamp(time.time())} {ME} {'FINDING' if why else 'listener'}", Image=image, pid=p.get("pid"), User=p.get("user"),
                  Local=f"{lip} port {lport}", Reach="any address" if open_to_all else "local or one address", Why="; ".join(why))
    yield (f"watched {seconds} s, {rounds} looks: {len(seen)} remote peers, {len(listening)} listeners, {flagged} with a finding. "
           "A connection shorter than 2 s can be missed")
    if not ROOT:
        yield "COULD NOT READ everything: without root, other users' programs are not visible"


def program_findings(image, p):
    why = []
    if image.endswith("(deleted)"):
        why.append("its program file was deleted from disk while it runs")
    if OPEN_DIRS.search(image) or os.path.basename(os.path.dirname(image)).startswith("."):
        why.append("it runs from a hidden folder or one anyone can write to")
    if not MAC and p.get("cmd") and "memfd:" in image:
        why.append("it runs from memory, with no file")
    return why


# -- logs -----------------------------------------------------------------------------------------------------------------

LINUX_KINDS = {
    "logon": r"Accepted (password|publickey|keyboard-interactive)|session opened for user|New session \S+ of user",
    "failed_logon": r"Failed (password|publickey)|Invalid user|authentication failure|FAILED LOGIN|maximum authentication attempts",
    "privilege": r"\bsudo(\[\d+\])?:.*(COMMAND=|NOT in sudoers|incorrect password)|\bsu(\[\d+\])?: |\bpkexec",
    "account_change": r"\b(useradd|usermod|userdel|groupadd|groupdel|gpasswd|chage|chpasswd|passwd|chfn|chsh)(\[\d+\])?:",
    "service": r"systemd\[1\]: (Started|Stopped|Reloading|Reloaded|Failed)",
    "task": r"\b(CRON|cron|crond|crontab|anacron|atd)(\[\d+\])?:",
}
MAC_KINDS = {
    "logon": '(process BEGINSWITH "sshd" AND eventMessage CONTAINS "Accepted") OR (process == "loginwindow" AND eventMessage CONTAINS "login proceeding")',
    "failed_logon": '(process BEGINSWITH "sshd" AND (eventMessage CONTAINS "Failed" OR eventMessage CONTAINS "Invalid user")) OR '
                    '(process == "opendirectoryd" AND eventMessage CONTAINS "Authentication failed")',
    "privilege": 'process == "sudo" AND eventMessage CONTAINS "COMMAND="',
    "account_change": 'process == "sysadminctl" OR process == "dscl" OR process == "pwpolicy"',
    "service": 'subsystem == "com.apple.backgroundtaskmanagement"',
    "antivirus": 'subsystem BEGINSWITH "com.apple.xprotect" OR process BEGINSWITH "XProtect" OR (process == "syspolicyd" AND eventMessage CONTAINS "GK")',
}


def show_events(kind, hours, want, limit):
    hours, limit = int(hours), int(limit)
    kinds = MAC_KINDS if MAC else dict(LINUX_KINDS, process="")
    if kind not in kinds:
        yield f"source: MISSING, '{clean(kind)}' has no log of its own on {'macOS' if MAC else 'Linux'}. Kinds here: {', '.join(sorted(kinds))}"
        return
    if MAC:
        code, text, err = run("log", "show", "--last", f"{hours}h", "--style", "syslog", "--info", "--predicate", kinds[kind], timeout=170)
        if code:
            yield f"source unified log: COULD NOT READ: {clean(err)}. Ask for fewer hours if it ran out of time"
            return
        found = [ln for ln in text.splitlines() if re.match(r"\d{4}-", ln)]
        yield from _tail("unified log", found, want, limit, hours)
        return
    if kind == "process":  # only auditd records every program start
        path = "/var/log/audit/audit.log"
        if not os.path.exists(path):
            yield f"source {path}: MISSING, auditd is not recording program starts on {ME}"
            return
        since, found = time.time() - hours * 3600, []
        for ln in lines_of(path):
            m = re.match(r"type=(EXECVE|SYSCALL) msg=audit\((\d+)", ln)
            if m and int(m.group(2)) >= since and ("a0=" in ln or "exe=" in ln):
                found.append(f"{stamp(int(m.group(2)))} {ME} auditd {ln}")
        yield from _tail(path, found, want, limit, hours)
        return
    pattern, used = re.compile(kinds[kind]), False
    code, text, err = run("journalctl", "--since", f"-{hours}h", "-o", "short-iso", "--no-pager", "-q", timeout=110)
    if code == 0 and text.strip():
        used = True
        yield from _tail("systemd journal", [ln for ln in text.splitlines() if pattern.search(ln)], want, limit, hours)
        if not ROOT:
            yield "source systemd journal: only your own entries may be visible without root"
    elif code not in (0, 127):
        yield f"source systemd journal: COULD NOT READ: {clean(err)}"
    for path in () if used else ("/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/messages", "/var/log/cron"):
        if os.path.exists(path):
            used = True
            try:
                found = [ln for ln in lines_of(path) if pattern.search(ln) and _recent(ln, hours)]
            except OSError as exc:
                yield f"source {path}: COULD NOT READ: {clean(exc)}"
                continue
            yield from _tail(path, found, want, limit, hours)
    if not used:
        yield f"source: MISSING, {ME} has neither a systemd journal with entries nor a syslog file"


def _recent(line, hours):
    """False only for a line whose own time is readable and too old."""
    now = time.time()
    m = re.match(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)", line)
    try:
        if m:
            return time.mktime(time.strptime(" ".join(m.groups()), "%Y-%m-%d %H:%M:%S")) >= now - hours * 3600 - 86400  # its zone is not read
        t = time.mktime(time.strptime(f"{time.localtime().tm_year} {line[:15]}", "%Y %b %d %H:%M:%S"))
        return (t if t <= now + 86400 else t - 365 * 86400) >= now - hours * 3600
    except ValueError:
        return True


def _tail(source, found, want, limit, hours):
    hits = [ln for ln in found if has(ln, want)]
    for ln in hits[-limit:]:
        yield clean(ln, 600)
    yield f"source {source}: {len(hits)} matching lines in the last {hours} h" + (f", the newest {limit} shown" if len(hits) > limit else "")


# -- what starts by itself --------------------------------------------------------------------------------------------------

def homes():
    return sorted({(u.pw_name, u.pw_dir) for u in pwd.getpwall() if u.pw_dir not in ("/", "/nonexistent", "/var/empty", "/dev/null")
                   and os.path.isdir(u.pw_dir)})


def show_persistence(want, *_):
    out = []
    parts = [("launch agents and daemons", _launchd)] if MAC else [("systemd units added on this host", _units)]
    for what, rows in parts + [("scheduled jobs (cron, at)", _cron), ("shell start-up files", _shell_files), ("other start-up hooks", _hooks)]:
        out += section(what, rows)
    hits = [ln for ln in out if want == "any" or "COULD NOT READ" in ln or has(ln, want)]
    yield from hits
    if want != "any":
        yield f"{len(hits)} of {len(out)} persistence lines match '{clean(want)}'"


def _launchd():
    dirs = [("root", "/Library/LaunchDaemons"), ("every user", "/Library/LaunchAgents")]
    for owner, d in dirs + [(u, f"{h}/Library/LaunchAgents") for u, h in homes()]:
        for path in sorted(glob.glob(f"{d}/*.plist")):
            try:
                with open(path, "rb") as f:
                    p = plistlib.load(f)
            except Exception as exc:  # a malformed plist raises whatever its parser does
                yield row(f"{ME} launchd", Path=path, Note=f"unreadable: {exc}")
                continue
            run_it = " ".join(map(str, p.get("ProgramArguments") or [p.get("Program", "")]))
            yield row(f"{stamp(os.stat(path).st_mtime)} {ME} launchd", Label=p.get("Label"), RunsAs=p.get("UserName") or owner, Path=path,
                      CommandLine=run_it, Note="odd command" if ODD.search(run_it) else "")


def _units():
    """Units an admin or an intruder wrote: package units live in /usr/lib, and links to them are left out."""
    places = ["/etc/systemd/system", "/run/systemd/system", "/etc/systemd/user"] + [f"{h}/.config/systemd/user" for _, h in homes()]
    for d in places:
        for path in sorted(glob.glob(f"{d}/*") + glob.glob(f"{d}/*.d/*.conf")):
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            starts = [ln.split("=", 1)[1].strip() for ln in lines_of(path) if re.match(r"(Exec\w+|OnCalendar|Listen\w+)=", ln)]
            yield row(f"{stamp(os.stat(path).st_mtime)} {ME} unit", Path=path, CommandLine=" ; ".join(starts),
                      Note="odd command" if ODD.search(" ".join(starts)) else "")


def _cron():
    files = ["/etc/crontab", "/etc/anacrontab"] + sorted(glob.glob("/etc/cron.d/*"))
    spools = ("/var/at/tabs", "/usr/lib/cron/tabs") if MAC else ("/var/spool/cron/crontabs", "/var/spool/cron", "/var/spool/at", "/var/spool/cron/atjobs")
    done = set()
    for d in spools:
        if os.path.isdir(d) and os.path.realpath(d) not in done:
            done.add(os.path.realpath(d))
            if not os.access(d, os.R_OK | os.X_OK):
                yield f"COULD NOT READ: {d}: needs root"
                continue
            files += [f for f in sorted(glob.glob(f"{d}/*")) if os.path.isfile(f)]
    for path in files:
        if not os.path.isfile(path):
            continue
        for ln in lines_of(path):
            if ln.strip() and not ln.lstrip().startswith("#") and not re.match(r"\s*\w+\s*=", ln):
                yield row(f"{stamp(os.stat(path).st_mtime)} {ME} cron", Path=path, CommandLine=ln, Note="odd command" if ODD.search(ln) else "")
    for d in ("hourly", "daily", "weekly", "monthly"):
        for path in sorted(glob.glob(f"/etc/cron.{d}/*")):
            pack = package_of(path)
            if not pack:
                yield row(f"{stamp(os.stat(path).st_mtime)} {ME} cron", Path=path, Note="" if pack is None else "no package installed this file")


def _shell_files():
    """Only lines that fetch, decode or run something: these files are long and mostly dull."""
    names = (".bashrc", ".bash_profile", ".profile", ".bash_login", ".bash_logout", ".zshrc", ".zprofile", ".zshenv", ".zlogin", ".config/fish/config.fish")
    paths = ["/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/zshrc", "/etc/zprofile", "/etc/zshenv", "/etc/environment"] + sorted(glob.glob("/etc/profile.d/*"))
    for path in paths + [f"{h}/{n}" for _, h in homes() for n in names]:
        if not os.path.isfile(path):
            continue
        try:
            text = lines_of(path)
        except OSError as exc:
            yield f"COULD NOT READ: {clean(exc)}"
            continue
        for ln in text:
            if ODD.search(ln) and not ln.lstrip().startswith("#"):
                yield row(f"{stamp(os.stat(path).st_mtime)} {ME} shell-file", Path=path, CommandLine=ln)


def _hooks():
    for path in ("/etc/ld.so.preload", "/etc/rc.local", "/etc/rc.d/rc.local", "/etc/launchd.conf"):
        if os.path.isfile(path):
            for ln in lines_of(path):
                if ln.strip() and not ln.lstrip().startswith("#") and ln.strip() != "exit 0":
                    yield row(f"{stamp(os.stat(path).st_mtime)} {ME} hook", Path=path, CommandLine=ln)
    for path in sorted(glob.glob("/etc/udev/rules.d/*")):
        for ln in lines_of(path):
            if re.search(r"\bRUN\b", ln):
                yield row(f"{ME} hook", Path=path, CommandLine=ln)
    if MAC:
        code, out, _ = run("defaults", "read", "com.apple.loginwindow", "LoginHook")
        if code == 0:
            yield row(f"{ME} hook", Path="com.apple.loginwindow LoginHook", CommandLine=out)


# -- one file -----------------------------------------------------------------------------------------------------------------

def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def package_of(path):
    """The package that installed a file, '' when none did, None when no package manager here can say."""
    asked = False
    for p in dict.fromkeys((path, os.path.realpath(path), re.sub(r"^/usr(/s?bin/|/lib)", r"\1", path))):  # merged /usr: either name may be listed
        code, out, _ = run("dpkg", "-S", p)
        asked |= code != 127  # 127: not installed
        if code == 0 and ": " in out:
            return out.split(": ")[0]
        code, out, _ = run("rpm", "-qf", p)
        asked |= code != 127
        if code == 0 and out.strip():
            return out.split()[0]
    return "" if asked else None


def show_file(path, *_):
    if not os.path.lexists(path):
        yield f"no such file or folder on {ME}: {clean(path)}"
        return
    s = os.lstat(path)
    if stat.S_ISDIR(s.st_mode):
        kids = sorted((os.path.join(path, n) for n in os.listdir(path)), key=lambda p: -os.lstat(p).st_mtime)
        for k in kids[:60]:
            e = os.lstat(k)
            yield row(f"{stamp(e.st_mtime)} {ME} entry", Path=k, Size=e.st_size, Mode=stat.filemode(e.st_mode), Owner=user_of(e.st_uid))
        yield f"{len(kids)} entries in {clean(path)}, newest first" + ("; 60 are shown" if len(kids) > 60 else "")
        return
    more = {"LinkTo": os.readlink(path)} if stat.S_ISLNK(s.st_mode) else {}
    if stat.S_ISREG(s.st_mode):
        more["SHA256"] = digest(path)
        if MAC:
            code, out, err = run("codesign", "-dv", "--verbose=2", path)
            more["Signer"] = "; ".join(re.findall(r"^Authority=(.*)$", err, re.M)) or ("unsigned" if code else "ad hoc, no identity")
            more["SignatureOK"] = str(run("codesign", "--verify", path)[0] == 0)
            code, out, _ = run("xattr", "-p", "com.apple.quarantine", path)
            more["DownloadedFrom"] = out if code == 0 else ""
        else:
            pack = package_of(path)
            more["Package"] = "unknown: neither dpkg nor rpm is here" if pack is None else pack or "none: no package installed this file"
            code, out, _ = run("lsattr", "-d", path)
            more["Attributes"] = "immutable" if code == 0 and "i" in out.split()[0] else ""
        with open(path, "rb") as f:
            start = f.read(120)
        kind = {b"\x7fELF": "ELF program", b"\xcf\xfa\xed\xfe": "Mach-O program", b"\xca\xfe\xba\xbe": "Mach-O program"}.get(start[:4])
        if start[:2] == b"#!":
            kind = "script, " + start.split(b"\n")[0].decode("utf-8", "replace")
        more["Kind"] = kind or ("data" if b"\0" in start else "text")  # never its content: this may be a key or a password file
    yield row(f"{stamp(s.st_ctime)} {ME} file", Path=path, Size=s.st_size, Modified=stamp(s.st_mtime), Mode=stat.filemode(s.st_mode),
              Owner=user_of(s.st_uid), RunsAsOwner="yes, setuid" if s.st_mode & stat.S_ISUID else "", **more)


# -- who may do what -------------------------------------------------------------------------------------------------------

ROOT_GROUPS = ("root", "sudo", "wheel", "admin")
NEAR_ROOT = {"docker": "can start a container that owns the host", "lxd": "can start a container that owns the host",
             "disk": "can read and write every disk", "shadow": "can read password hashes"}


def members(group):
    try:
        g = grp.getgrnam(group)
    except KeyError:
        return set()
    return set(g.gr_mem) | {u.pw_name for u in pwd.getpwall() if u.pw_gid == g.gr_gid and u.pw_uid != 0}


def admins():
    return {"root"} | {u for g in ROOT_GROUPS for u in members(g)}


def finding(what, **fields):
    return row(f"{ME} FINDING", **fields, Why=what)


def show_iam(*_):
    yield from section("accounts", _accounts)
    yield from section("sudo rules", _sudoers)
    yield from section("ssh keys that can log in", _keys)
    yield from section("ssh server settings", _sshd)
    yield from section("logged-on users", lambda: (row(f"{ME} session", Line=ln) for ln in must("who").splitlines()))


def _shadow():
    return {ln.split(":")[0]: ln.split(":") for ln in lines_of("/etc/shadow")}


def disabled(name):
    """Whether an account is closed to every way of logging in, as disable_account leaves it."""
    if MAC:
        return bool(re.search(r"not allowed|disabled", " ".join(run("pwpolicy", "-u", name, "authentication-allowed")[1:]).replace(name, ""), re.I))
    f = _shadow().get(name)  # none: an account from a directory (LDAP, AD), which is not ours to judge
    return f is not None and f[1].startswith(("!", "*")) and f[7].strip() != "" and int(f[7]) * 86400 <= time.time()


def _accounts():
    boss = admins()
    shadow = {}
    if not MAC:
        try:
            shadow = _shadow()
        except OSError:
            yield "COULD NOT READ: /etc/shadow needs root, so passwords and expiry are not checked"
    for u in pwd.getpwall():
        login = os.path.basename(u.pw_shell) not in ("nologin", "false", "sync", "shutdown", "halt", "")
        if u.pw_uid == 0 and u.pw_name != "root":
            yield finding("it has user id 0, so it is root under another name", User=u.pw_name)
        near = [f"{g} group: {why}" for g, why in NEAR_ROOT.items() if u.pw_name in members(g)]
        for why in near:
            yield finding(f"as good as root: {why}", User=u.pw_name)
        if not login and u.pw_name not in boss:
            continue
        s = shadow.get(u.pw_name)
        state, set_on = "", ""
        if s:
            state = "none, anyone can use it" if s[1] == "" else "locked" if s[1].startswith(("!", "*")) else "set"
            set_on = stamp(int(s[2]) * 86400) if s[2].isdigit() else ""
            if s[1] == "" and login:
                yield finding("no password is needed for it", User=u.pw_name)
            if s[1].startswith("$1$") or (s[1] and s[1][0] not in "$!*_" and len(s[1]) == 13):
                yield finding("its password is stored with a hash that is quick to crack", User=u.pw_name)
            if state == "set" and login and 0 < u.pw_uid < 1000:
                yield finding("a service account with a login shell and a password", User=u.pw_name)
            if disabled(u.pw_name):
                state = "account disabled"
        elif MAC and login:
            state = "account disabled" if disabled(u.pw_name) else ""
            if 0 < u.pw_uid < 500 and not u.pw_name.startswith("_"):
                yield finding("a user id under 500 hides it from the login window", User=u.pw_name)
        yield row(f"{ME} account", User=u.pw_name, uid=u.pw_uid, Admin="yes" if u.pw_name in boss else "", Shell=u.pw_shell, Home=u.pw_dir,
                  Password=state, PasswordSet=set_on)


def _sudoers():
    for path in ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*")):
        try:
            text = lines_of(path)
        except OSError as exc:
            yield f"COULD NOT READ: {clean(exc)}"
            continue
        for ln in text:
            if not ln.strip() or re.match(r"\s*(#(?!include)|Defaults|@include|#include)", ln):
                continue
            yield finding("root without a password", Path=path, Rule=ln) if "NOPASSWD" in ln else row(f"{ME} sudo", Path=path, Rule=ln)


def _keys():
    for user, home in homes():
        for path in (f"{home}/.ssh/authorized_keys", f"{home}/.ssh/authorized_keys2"):
            try:
                if not os.path.exists(path):
                    continue
                text, s = lines_of(path), os.stat(path)
            except OSError as exc:
                yield f"COULD NOT READ: {clean(exc)}"
                continue
            if s.st_mode & 0o022:
                yield finding("other accounts can add a key to it", User=user, Path=path)
            for ln in text:
                m = re.search(r"(ssh-\S+|ecdsa-\S+|sk-\S+)\s+(\S+)\s*(.*)", ln)
                if m and not ln.lstrip().startswith("#"):
                    try:
                        raw = base64.b64decode(m.group(2) + "==")
                        print_ = "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
                    except ValueError:
                        print_ = "unreadable"
                    yield row(f"{stamp(s.st_mtime)} {ME} ssh-key", User=user, Type=m.group(1), Fingerprint=print_, Comment=m.group(3),
                              Limits=ln[:m.start()].strip(), Path=path)


def _sshd():
    code, out, err = run("sshd", "-T")
    if code:
        yield f"COULD NOT READ: {clean(err)}" if code != 127 else row(f"{ME} sshd", Note="no ssh server installed")
        return
    conf = dict(ln.split(" ", 1) for ln in out.splitlines() if " " in ln)
    risky = {"permitrootlogin": ("yes", "root can log in with a password"), "permitemptypasswords": ("yes", "accounts with no password can log in"),
             "passwordauthentication": ("yes", "passwords are accepted, so they can be guessed")}
    for k, (bad, why) in risky.items():
        yield finding(why, Setting=k, Value=conf.get(k)) if conf.get(k) == bad else row(f"{ME} sshd", Setting=k, Value=conf.get(k))


def show_protection(*_):
    """Is anything watching, and has someone turned it off?"""
    if MAC:
        checks = (("system integrity protection", ("csrutil", "status")), ("gatekeeper", ("spctl", "--status")),
                  ("disk encryption", ("fdesetup", "status")), ("application firewall", ("socketfilterfw", "--getglobalstate")))
        for what, cmd in checks:
            code, out, err = run(*cmd)
            yield row(f"{ME} protection", What=what, State=(out or err).strip())
    else:
        for unit in ("auditd", "rsyslog", "systemd-journald", "ufw", "firewalld", "nftables", "fail2ban"):
            code, out, err = run("systemctl", "is-active", unit)
            yield row(f"{ME} protection", What=unit, State=out.strip() or f"unknown: {err}")
        code, out, err = run("nft", "list", "ruleset")
        yield row(f"{ME} protection", What="nftables rules", State=str(len(re.findall(r"\b(accept|drop|reject)$", out, re.M))) if code == 0 else f"COULD NOT READ: {err}")
        for what, path in (("SELinux enforcing", "/sys/fs/selinux/enforce"), ("AppArmor", "/sys/module/apparmor/parameters/enabled")):
            yield row(f"{ME} protection", What=what, State=lines_of(path)[0] if os.path.exists(path) else "absent")
    agents = sorted({os.path.basename(p["image"]) for p in processes().values() if EDR.search(p["image"])})
    yield row(f"{ME} protection", What="security agents running", State=", ".join(agents) or "none recognised")


# -- response: the store and its records ------------------------------------------------------------------------------------

def store(name):
    """A folder only root can open. Restore writes where a record says, so one that anybody else owns is never trusted."""
    need_root()
    for d in (STORE, os.path.join(STORE, name)):
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            pass
        s = os.lstat(d)
        if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
            raise Refused(f"{d} is not a folder that only root can write. Look at who made it, then remove it")
    return os.path.join(STORE, name)


def remember(kind, name, data):
    path = os.path.join(store(kind), hashlib.sha256(name.encode()).hexdigest()[:24] + ".json")
    with open(path + ".new", "w") as f:
        json.dump(dict(data, name=name, when=stamp(time.time())), f)
    os.replace(path + ".new", path)


def recall(kind, name, drop=False):
    path = os.path.join(store(kind), hashlib.sha256(name.encode()).hexdigest()[:24] + ".json")
    if not os.path.exists(path):
        return None
    with open(path) as f:
        data = json.load(f)
    if drop:
        os.unlink(path)
    return data


def change(kind, name, was, *cmd):
    """How it was goes on record, then the command runs. The record comes first, so a crash in between can be undone; one
    that did nothing leaves none, or a later undo would act on something Fletch never did."""
    remember(kind, name, was)
    try:
        must(*cmd)
    except RuntimeError:
        recall(kind, name, drop=True)
        raise


def ancestors():
    procs, pid, out = processes(), os.getpid(), []
    while pid in procs and pid not in out:
        out.append(pid)
        pid = procs[pid]["ppid"]
    return out


# -- response: firewall -------------------------------------------------------------------------------------------------------

def may_block(address):
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        raise Refused(f"not a plain IPv4 address: {clean(address)}") from None
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or address == "255.255.255.255":
        raise Refused(f"{address} is not a remote host")
    mine = run("ifconfig")[1] if MAC else run("ip", "-4", "addr")[1]
    if re.search(rf"inet {re.escape(address)}\b", mine):
        raise Refused(f"{address} is {ME} itself")
    way = run("netstat", "-rn", "-f", "inet")[1] if MAC else run("ip", "route")[1]
    if re.search(rf"^default\s+(via\s+)?{re.escape(address)}\s", way, re.M):
        raise Refused(f"{address} is the gateway of {ME}")
    names = run("scutil", "--dns")[1] if MAC else "\n".join(lines_of("/etc/resolv.conf") if os.path.exists("/etc/resolv.conf") else [])
    if re.search(rf"nameserver\S*\s*:?\s*{re.escape(address)}\s*$", names, re.M):
        raise Refused(f"{address} is a DNS server {ME} depends on")
    up = set(ancestors())
    if any(c["rip"] == address and c["pid"] in up for c in tcp()):
        raise Refused(f"{address} is managing {ME} right now")


ANCHOR = "com.apple/fletch"  # the stock pf.conf evaluates every com.apple/* anchor, so no file has to change


def pf_ready():
    """'' when a rule in our anchor would be enforced, else why not."""
    if "Status: Enabled" not in run("pfctl", "-s", "info")[1]:
        return "the packet filter is off"
    return "" if 'anchor "com.apple/*" all' in run("pfctl", "-s", "rules")[1] else "the packet filter's rules leave out com.apple/*"


def pf_rules():
    return [ln.strip() for ln in run("pfctl", "-a", ANCHOR, "-s", "rules")[1].splitlines() if ln.startswith("block")]


def pf_line(address, way):
    return f"block drop out quick inet from any to {address}" if way == "out" else f"block drop in quick inet from {address} to any"


def nft_handles(address, way):
    """[(chain, handle)] of our rules for this block."""
    code, out, _ = run("nft", "-j", "list", "table", "inet", "fletch")
    rules = [x["rule"] for x in json.loads(out)["nftables"] if "rule" in x] if code == 0 else []
    return [(r["chain"], r["handle"]) for r in rules if r.get("comment") == f"{way}:{address}"]


def block(way):
    def act(address, *_):
        need_root()
        may_block(address)
        if MAC:
            if pf_ready() == "the packet filter is off":
                must("pfctl", "-f", "/etc/pf.conf")
                m = re.search(r"Token : (\d+)", " ".join(run("pfctl", "-E")[1:]))
                if m:
                    remember("firewall", "pf", {"token": m.group(1)})
            if pf_ready():
                raise Refused(f"a rule would not be enforced on {ME}: {pf_ready()}")
            rules = [r for r in pf_rules() if r != pf_line(address, way)] + [pf_line(address, way)]
            must("pfctl", "-a", ANCHOR, "-f", "-", inp="\n".join(rules) + "\n")
            run("pfctl", "-k", "0.0.0.0/0", "-k", address) if way == "out" else run("pfctl", "-k", address)  # end what is open
        else:
            unblock_rules(address, way)
            side, chains = ("daddr", ("out", "through")) if way == "out" else ("saddr", ("in", "through"))
            must("nft", "-f", "-", inp="add table inet fletch\n" + "".join(
                f"add chain inet fletch {c} {{ type filter hook {h} priority -10; policy accept; }}\n"
                for c, h in (("in", "input"), ("out", "output"), ("through", "forward"))) + "".join(  # forward: containers
                f'add rule inet fletch {c} ip {side} {address} drop comment "{way}:{address}"\n' for c in chains))
            # an open session would survive the block being lifted; the kernel may lack this, and the block holds without it
            run("ss", "-K", "dst", address)
        yield f"blocked {'traffic to' if way == 'out' else 'traffic from'} {address} on {ME}, all ports, until unblocked or restarted"
    return act


def unblock_rules(address, way):
    for chain, handle in nft_handles(address, way):
        must("nft", "delete", "rule", "inet", "fletch", chain, "handle", str(handle))


def unblock(way):
    def act(address, *_):
        need_root()
        if MAC:
            rules = [r for r in pf_rules() if r != pf_line(address, way)]
            must("pfctl", "-a", ANCHOR, "-f", "-", inp="".join(r + "\n" for r in rules))
            if not rules and (was := recall("firewall", "pf", drop=True)):
                run("pfctl", "-X", was["token"])  # we turned it on, so we let it go
        else:
            unblock_rules(address, way)
        yield f"removed the block on {address} on {ME}"
    return act


def check_blocked(address, way, *_):
    need_root()
    if MAC:
        why = pf_ready()
        yield f"state: open ({why})" if why else "state: blocked" if pf_line(address, way) in pf_rules() else "state: open"
    else:
        yield "state: blocked" if len(nft_handles(address, way)) == 2 else "state: open"


# -- response: processes, files, services, accounts ----------------------------------------------------------------------------

KEEP_RUNNING = re.compile(r"^(systemd.*|init|launchd|kernel_task|sshd.*|dbus-(daemon|broker)|auditd|loginwindow|WindowServer|opendirectoryd|"
                          r"logd|securityd|syspolicyd|XProtect.*|tccd|configd|NetworkManager|containerd|dockerd)$")


def stop_process(pid, name, *_):
    pid, procs = int(pid), processes()
    p = procs.get(pid)
    if p is None:
        yield f"process {pid} is not running on {ME}"
        return
    is_ = os.path.basename(p["image"].replace(" (deleted)", ""))
    if name not in (is_, p["image"], p["image"].replace(" (deleted)", "")):
        raise Refused(f"process {pid} is {is_}, not {clean(name)}. Process ids are reused: look again")
    planted = OPEN_DIRS.search(p["image"]) or re.match(r"/(home|Users|root|var/root|(private/)?var/folders)/", p["image"])  # the real ones never run from there
    if pid < 3 or is_.startswith("[") or ((KEEP_RUNNING.match(is_) or EDR.search(is_)) and not planted):
        raise Refused(f"{is_} is part of the system or its security")
    if pid in ancestors():
        raise Refused(f"process {pid} is running Fletch")
    yield row("stopping", pid=pid, Image=p["image"], User=p["user"], CommandLine=p["cmd"])
    for c in procs.values():
        if c["ppid"] == pid:
            yield row("note: its child keeps running", pid=c["pid"], Image=c["image"], CommandLine=c["cmd"])
    os.kill(pid, signal.SIGKILL)
    for _ in range(20):
        now = processes().get(pid)
        if now is None or now["start"] != p["start"] or not now["cmd"]:  # gone, reused, or only waiting to be collected
            yield f"stopped process {pid} ({is_}) on {ME}"
            return
        time.sleep(0.25)
    raise RuntimeError(f"process {pid} is still running")


VITAL = re.compile(r"^(/private)?/etc/(passwd|shadow|group|gshadow|sudoers|fstab|hosts|resolv\.conf|master\.passwd|pam|ssh/|ld\.so\.(conf|cache))"
                   r"|^/(boot|proc|sys|dev/(?!shm/))|^/(System|bin|sbin|usr/(?!local/|share/local))")


def quarantine(path, *_):
    folder = store("quarantine")
    s = os.lstat(path)
    if not stat.S_ISREG(s.st_mode):
        raise Refused("that is not a regular file" if not stat.S_ISLNK(s.st_mode) else "that is a link, not the file itself")
    real = os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))
    pack = "" if MAC else package_of(real)
    if pack:
        raise Refused(f"{real} was installed by the package {pack}. Reinstall that package instead")
    if VITAL.search(real) and (MAC or pack is None or not re.match(r"/(usr|bin|sbin)/", real)):  # no package put it there: it may go
        raise Refused(f"{real} is part of the system" + ("" if MAC or pack == "" else ", as far as can be told without dpkg or rpm"))
    held = os.path.join(folder, uuid.uuid4().hex + ".quarantined")
    before = recall("quarantine", path)
    if before:  # the same path was cleaned once already: that file goes by the name it is held under from now on
        remember("quarantine", before["held"], before)
    remember("quarantine", path, {"held": held, "sha256": digest(real), "mode": stat.S_IMODE(s.st_mode), "uid": s.st_uid, "gid": s.st_gid, "real": real})
    try:
        shutil.move(real, held)
    except OSError:
        recall("quarantine", path, drop=True)
        if before:
            remember("quarantine", path, before)
            recall("quarantine", before["held"], drop=True)
        raise
    os.chown(held, 0, 0, follow_symlinks=False)
    os.chmod(held, 0o400)
    if digest(held) != recall("quarantine", path)["sha256"]:
        remember("quarantine", path, dict(recall("quarantine", path), sha256=digest(held)))
        yield "note: the file changed while it was being moved; the copy held is the later one"
    yield row(f"quarantined on {ME}", Path=path, SHA256=digest(held), Held=held)
    if before:
        yield row("note: an earlier file from this path is still held; restore it by this name", Path=before["held"], SHA256=before["sha256"])
    users = [p for p in processes().values() if p["image"].replace(" (deleted)", "") in (real, held)]
    for p in users:
        yield row("note: a process started from it keeps running", pid=p["pid"], CommandLine=p["cmd"])


def restore(path, *_):
    r = recall("quarantine", path)
    if r is None:
        raise Refused(f"nothing in quarantine came from {clean(path)}")
    if os.path.lexists(r["real"]):
        raise Refused(f"a new file is at {r['real']}; look at it first")
    if os.path.realpath(os.path.dirname(r["real"])) != os.path.dirname(r["real"]):
        raise Refused("its folder is now a link to somewhere else")
    if digest(r["held"]) != r["sha256"]:
        raise Refused("the held copy no longer matches its hash")
    os.chown(r["held"], r["uid"], r["gid"])
    os.chmod(r["held"], r["mode"])
    shutil.move(r["held"], r["real"])
    recall("quarantine", path, drop=True)
    yield f"restored {r['real']} on {ME}"


def service_state(name):
    """{found, on (starts by itself), running, command, plist}"""
    if MAC:
        plist = next((p for p in glob.glob("/Library/LaunchDaemons/*.plist") if _label(p) == name), "")
        code, out, _ = run("launchctl", "print", f"system/{name}")
        off = re.search(rf'"{re.escape(name)}" => (disabled|true)', run("launchctl", "print-disabled", "system")[1])
        return {"found": bool(plist) or code == 0, "on": not off, "running": code == 0, "command": plist, "plist": plist}
    code, out, err = run("systemctl", "show", "-p", "LoadState,ActiveState,UnitFileState,FragmentPath", name)
    if code:
        raise RuntimeError(err)
    v = dict(ln.split("=", 1) for ln in out.splitlines() if "=" in ln)
    return {"found": v.get("LoadState") != "not-found", "on": v.get("UnitFileState") not in ("disabled", "masked", "static", "indirect", ""),
            "running": v.get("ActiveState") in ("active", "activating", "reloading"), "command": v.get("FragmentPath"), "plist": ""}


def _label(path):
    try:
        with open(path, "rb") as f:
            return plistlib.load(f).get("Label")
    except Exception:  # a malformed plist raises whatever its parser does
        return None


KEEP_SERVICE = re.compile(r"^(ssh|sshd|systemd-.*|dbus.*|auditd|rsyslog|NetworkManager|networkd.*|cron|crond|polkit|getty.*|firewalld|ufw|nftables|"
                          r"com\.apple\..*|com\.openssh\..*)(\.\w+)?$")


def disable_service(name, *_):
    need_root()
    if KEEP_SERVICE.match(name) or EDR.search(name):
        raise Refused(f"{name} is part of the system or its security")
    s = service_state(name)
    if not s["found"]:
        raise Refused(f"no service named {clean(name)} on {ME}")
    if not s["on"] and not s["running"]:
        raise Refused("it was already stopped and disabled, so there is nothing to undo later")
    if MAC:
        change("services", name, s, "launchctl", "disable", f"system/{name}")
        run("launchctl", "bootout", f"system/{name}")
    else:
        change("services", name, s, "systemctl", "disable" if s["on"] else "stop", name)
        must("systemctl", "stop", name)
    yield row(f"stopped and disabled service on {ME}", Service=name, Path=s["command"])


def enable_service(name, *_):
    s = recall("services", name)
    if s is None:
        raise Refused(f"Fletch did not disable {clean(name)} on {ME}, so it does not know how it was set")
    if MAC:
        must("launchctl", "enable" if s["on"] else "disable", f"system/{name}")
        if s["running"] and s["plist"]:
            must("launchctl", "bootstrap", "system", s["plist"])
    else:
        if s["on"]:
            must("systemctl", "enable", name)
        if s["running"]:
            must("systemctl", "start", name)
    recall("services", name, drop=True)
    yield f"service {name} on {ME} is as it was before"


def no_task(*_):
    raise Refused("scheduled tasks are a Windows thing. A systemd timer is a service here (disable_service NAME.timer), and a cron "
                  "file can be moved with quarantine_file")


def disable_account(name, *_):
    need_root()
    try:
        u = pwd.getpwnam(name)
    except KeyError:
        raise Refused(f"no account named {clean(name)} on {ME}") from None
    me = {os.environ.get("SUDO_USER"), user_of(os.getuid())} | {processes()[p]["user"] for p in ancestors()}
    if u.pw_uid == 0 or name in me:
        raise Refused(f"{name} is root, or the account Fletch runs as")
    if u.pw_uid < (500 if MAC else 1000):
        raise Refused(f"{name} is a system account: stop its service instead")
    if not MAC and name not in _shadow():
        raise Refused(f"{name} is not a local account: disable it in the directory it comes from")
    if disabled(name):
        raise Refused("it was already disabled, so there is nothing to undo later")
    left = [a for a in admins() - {name, "root"} if not disabled(a)]
    if name in admins() and not left:
        raise Refused(f"{name} is the last administrator of {ME}")
    if MAC:
        change("accounts", name, {}, "pwpolicy", "-u", name, "-disableuser")
    else:  # a lock stops only the password; an expiry date stops ssh keys too
        s = _shadow()[name]
        change("accounts", name, {"locked": s[1].startswith("!"), "expires": s[7]}, "usermod", "--lock", "--expiredate", "1", name)
    yield f"disabled account {name} on {ME}: no new logins" + ("" if MAC else " by password or ssh key")
    for p in [p for p in processes().values() if p["user"] == name][:20]:
        yield row("note: still running as this account", pid=p["pid"], Image=p["image"], CommandLine=p["cmd"])


def enable_account(name, *_):
    s = recall("accounts", name)
    if s is None:
        raise Refused(f"Fletch did not disable {clean(name)} on {ME}, so it does not know how it was set")
    if MAC:
        must("pwpolicy", "-u", name, "-enableuser")
    else:
        must("usermod", "--expiredate", s["expires"], name)
        if not s["locked"]:
            must("usermod", "--unlock", name)
    recall("accounts", name, drop=True)
    yield f"account {name} on {ME} is as it was before"


def check(what, item, *_):
    need_root()
    if what == "file":
        r = recall("quarantine", item)
        if os.path.lexists(item):
            yield "state: present (a file is at that path)"
        else:
            yield "state: contained (in quarantine)" if r and os.path.exists(r["held"]) else "state: gone (not at that path, not in quarantine)"
    elif what == "service":
        s = service_state(item)
        yield ("state: gone (no such service)" if not s["found"] else "state: contained (stopped and disabled)" if not s["on"] and not s["running"]
               else f"state: active ({'starts by itself' if s['on'] else 'does not start by itself'}, {'running' if s['running'] else 'stopped'})")
    elif what == "account":
        pwd.getpwnam(item)
        yield "state: contained (disabled)" if disabled(item) else "state: active"
    else:
        no_task()


def triage(*_):
    for what, rows in (("protection", show_protection), ("iam", show_iam), ("processes", lambda: show_processes("any")),
                       ("connections", lambda: show_connections("any")), ("persistence", lambda: show_persistence("any"))):
        yield f"== {what}"
        yield from section(what, rows)


ACTIONS = {"processes": show_processes, "connections": show_connections, "audit-connections": audit_connections, "events": show_events,
           "persistence": show_persistence, "file": show_file, "iam": show_iam, "protection": show_protection, "triage": triage,
           "block": block("out"), "block-in": block("in"), "unblock": unblock("out"), "unblock-in": unblock("in"), "check-blocked": check_blocked,
           "stop-process": stop_process, "quarantine": quarantine, "restore": restore, "disable-service": disable_service,
           "enable-service": enable_service, "disable-task": no_task, "enable-task": no_task, "disable-account": disable_account,
           "enable-account": enable_account, "check": check}


def main(argv):
    if len(argv) < 2 or argv[0] not in ACTIONS:
        print(f"error: {clean(argv[0]) if argv else 'nothing'} is not an action here. Actions: {', '.join(sorted(ACTIONS))}")
        return 2
    try:
        for ln in ACTIONS[argv[0]](*argv[2:]):
            print(ln, flush=True)
    except Refused as exc:
        print(f"error: refused: {exc}")
        return 1
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        print(f"error: {clean(exc)}" + ("" if ROOT else " (without root much is out of reach)"))
        return 1
    return 0


if __name__ == "__main__" and "FLETCH_ARGS" not in globals():
    sys.exit(main(sys.argv[1:]))
