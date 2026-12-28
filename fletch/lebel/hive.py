"""The hive: every decoy in one process on one asyncio loop, a state file for `status`, and detached start/stop.

`run` stays in the foreground (systemd, a container, a terminal). `start` launches `run` detached and waits for the
child to report over a pipe that every decoy has bound its port or failed, so a taken port is reported to whoever ran
`start`. A hive starts whole or not at all.

With `intel` set (hive.toml, or --intel), the pinned framework indicator set is loaded once and lines are tagged as
they are written. With `raw_bytes` set on a profile, raw captures go to a sidecar next to the log (LOG.raw.jsonl).

State file (JSON, rewritten atomically on each change), also the control file (it holds the pid):
    {"lebel": "0.3.0", "pid": 1234, "hive": "name", "bind": "...", "log": "...", "canary": "...",
     "started": "...", "decoys": {"<name>": {"kind": "http", "port": 8080, "state": "up", "reason": "", "since": "..."}}}
Decoy states: starting, up, scuttled (down, will rearm), down, error.
"""
from __future__ import annotations

import asyncio
import functools
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from . import __version__
from .decoys import HANDLERS, Runtime, reader_limit
from .profile import Hive, Profile
from .telemetry import Telemetry, stamp

WINDOWS = os.name == "nt"


@functools.lru_cache(maxsize=None)
def _tls(cert: str, key: str):
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    return ctx


def tls_context(profile: Profile):
    return _tls(profile.tls_cert, profile.tls_key)


def bind_hint(bind: str, port: int, exc: OSError) -> str:
    """What to do about a port that would not bind: the nearest free one, or why a low port is refused."""
    import errno
    import socket
    if exc.errno in (errno.EACCES, errno.EPERM) and 0 < port < 1024:
        alt = port + 8000 if port < 1000 else 8000 + port % 1000
        return f" (ports below 1024 need root or CAP_NET_BIND_SERVICE; try port = {alt})"
    if exc.errno not in (errno.EADDRINUSE, getattr(errno, "WSAEADDRINUSE", -1), 10048):
        return ""
    for candidate in range(port + 1, min(port + 50, 65536)):
        with socket.socket() as s:
            try:
                s.bind((bind, candidate))
            except OSError:
                continue
        return f" (in use, by a running hive? `lebel status`; the next free port is {candidate})"
    return " (in use)"


def raw_path(log: str) -> str:
    root, ext = os.path.splitext(log)
    return root + ".raw" + (ext or ".jsonl")


def write_json_atomic(path: str, data: dict) -> None:
    path = os.path.abspath(path)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".lebel-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, path)


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if WINDOWS:  # os.kill(pid, 0) would terminate the process on Windows
        import ctypes
        k32 = ctypes.windll.kernel32
        handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        code = ctypes.c_ulong()
        k32.GetExitCodeProcess(handle, ctypes.byref(code))
        k32.CloseHandle(handle)
        return code.value == 259  # STILL_ACTIVE
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


class Supervisor:
    def __init__(self, hive: Hive, state_path: str | None = None):
        self.hive, self.state_path = hive, state_path
        cap = int(hive.telemetry_cap_mb * 1024 * 1024)
        self.tele = Telemetry(hive.log, cap, hive=hive.name)
        self.raw = Telemetry(raw_path(hive.log), cap, hive=hive.name) if any(
            p.capture.raw_bytes for p in hive.profiles) else None
        self.intel = None
        if hive.intel:
            from .intel import LiveIntel
            self.intel = LiveIntel(hive.intel) or None  # an empty or missing set: no tagging (lint warns)
        self.servers: dict[str, asyncio.base_events.Server] = {}
        self.runtimes: dict[str, Runtime] = {}
        self.ready = None  # called once, with the decoy states, when every decoy is up or failed
        self._stop: asyncio.Event | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self.state = {"lebel": __version__, "pid": os.getpid(), "hive": hive.name, "bind": hive.bind,
                      "log": os.path.abspath(hive.log), "canary": hive.canary, "started": stamp(),
                      "decoys": {p.name: {"kind": p.kind, "port": p.port, "state": "starting", "reason": "",
                                          "since": stamp()} for p in hive.profiles}}
        if self.intel:
            self.state["intel"] = f"{self.intel.pinned}, {self.intel.count} live indicators"

    def _set(self, name: str, state: str, reason: str = "", *, save: bool = True, **extra) -> None:
        self.state["decoys"][name].update(state=state, reason=reason, since=stamp(), **extra)
        if save:
            self.save()

    def save(self) -> None:
        if self.state_path:
            try:
                write_json_atomic(self.state_path, self.state)
            except OSError:  # a full disk must not kill the decoys: telemetry stays the record
                pass

    def _lifecycle(self, p: Profile, event: str, port: int, reason: str = "") -> None:
        extra: dict = {"reason": reason} if reason else {}
        if event == "up" and p.traces:  # so a report can say where a returned {trace} value was planted
            extra["traces"] = p.traces
        self.tele.write(decoy=p.name, kind=p.kind, port=port, src="-", event=event, canary=p.canary, **extra)

    async def _listen(self, p: Profile) -> int:
        rt = self.runtimes[p.name]
        handler = HANDLERS[p.kind]
        srv = await asyncio.start_server(lambda r, w: handler(rt, r, w), self.hive.bind, p.port,
                                         limit=reader_limit(p), reuse_address=not WINDOWS, backlog=256)
        self.servers[p.name] = srv
        rt.on_shutdown = functools.partial(self._scuttle, p)
        return srv.sockets[0].getsockname()[1]

    def _scuttle(self, p: Profile) -> None:
        """Autoscuttle (shutdown): stop listening at once; connections in progress finish on their own."""
        rt, srv = self.runtimes[p.name], self.servers.pop(p.name, None)
        port = self.state["decoys"][p.name].get("bound_port", p.port)
        if srv is not None:
            srv.close()
        self.tele.flush(counts=True)
        self._lifecycle(p, "down", port, rt.scuttle_reason)
        wait = p.scuttle.rearm_after
        if not wait:
            self._set(p.name, "down", rt.scuttle_reason)
            return
        self._set(p.name, "scuttled", f"{rt.scuttle_reason}; rearming in {wait:g}s")
        self._loop.call_later(wait, lambda: asyncio.ensure_future(self._rearm(p)))

    async def _rearm(self, p: Profile) -> None:
        if self._stop.is_set():
            return
        self.runtimes[p.name].reset()
        try:
            port = await self._listen(p)
        except OSError as exc:
            reason = f"cannot rearm on {self.hive.bind}:{p.port}: {exc.strerror or exc}"
            self._lifecycle(p, "error", p.port, reason)
            self._set(p.name, "error", reason)
            return
        self._lifecycle(p, "rearm", port)
        self._set(p.name, "up", bound_port=port)

    async def serve(self) -> int:
        """Run until stopped. Returns an exit code: 3 if any decoy failed to start (then none keeps running)."""
        self._loop, self._stop = asyncio.get_running_loop(), asyncio.Event()
        self.save()
        failed = False
        canaries, origins = self.hive.known_canaries, self.hive.trace_origins
        for p in self.hive.profiles:
            self.runtimes[p.name] = Runtime(p, self.tele, canaries, origins=origins, intel=self.intel, raw=self.raw)
            try:
                port = await self._listen(p)
            except OSError as exc:
                reason = (f"cannot start on {self.hive.bind}:{p.port}: {exc.strerror or exc}"
                          f"{bind_hint(self.hive.bind, p.port, exc)}")
                self._lifecycle(p, "error", p.port, reason)
                self._set(p.name, "error", reason, save=False)
                failed = True
                continue
            self._lifecycle(p, "up", port)
            self._set(p.name, "up", save=False, bound_port=port)
        self.save()
        if self.ready:
            self.ready(json.loads(json.dumps(self.state["decoys"])))
        if not failed:
            self._install_stop_handlers()
            await self._stop.wait()
        await self._shutdown()
        return 3 if failed else 0

    def _install_stop_handlers(self) -> None:
        try:
            for sig in (signal.SIGTERM, signal.SIGINT):
                self._loop.add_signal_handler(sig, self._stop.set)
        except (NotImplementedError, RuntimeError, ValueError):  # Windows, or not the main thread
            pass
        if WINDOWS and self.state_path:  # Windows has no SIGTERM to catch: `stop` leaves a request file instead
            async def watch():
                flag = self.state_path + ".stop"
                while not self._stop.is_set():
                    if os.path.exists(flag):
                        os.unlink(flag)
                        self._stop.set()
                    await asyncio.sleep(0.5)
            self._loop.create_task(watch())

    def stop(self) -> None:
        """Stop from another thread (tests, embedding)."""
        if self._loop and self._stop and not self._loop.is_closed():  # a second stop is harmless
            self._loop.call_soon_threadsafe(self._stop.set)

    async def _shutdown(self) -> None:
        for srv in self.servers.values():
            srv.close()
        for rt in self.runtimes.values():
            for w in list(rt.active):
                w.transport.abort()
        self.servers.clear()
        await asyncio.sleep(0.05)  # let the aborted connections write their session lines
        self.tele.flush(counts=True)
        if self.raw:
            self.raw.flush()
        for p in self.hive.profiles:
            d = self.state["decoys"][p.name]
            if d["state"] in ("up", "scuttled", "starting"):
                self._lifecycle(p, "down", d.get("bound_port", p.port), "stopped")
                d.update(state="down", reason="stopped", since=stamp())
        self.save()

    def run(self) -> int:
        """Foreground: serve until SIGTERM / SIGINT / Ctrl-C."""
        try:
            return asyncio.run(self.serve())
        except KeyboardInterrupt:
            return 0


# ---- detached control (start / status / stop) ----------------------------------------------------------------------

def _pkg_parent() -> str:
    here = str(Path(__file__).resolve().parent.parent.parent)
    extra = os.environ.get("PYTHONPATH", "")
    return here + (os.pathsep + extra if extra else "")


def launch(argv_run: list[str], control: str, *, timeout: float = 8.0) -> tuple[int, dict]:
    """Start `lebel run ... --state CONTROL --ready` detached; wait for its one readiness line on a pipe."""
    if os.path.exists(control):
        try:
            old = json.loads(Path(control).read_text(encoding="utf-8"))
            if pid_alive(int(old.get("pid", 0))) and any(d["state"] in ("up", "scuttled", "starting")
                                                         for d in old.get("decoys", {}).values()):
                return 2, {"error": f"a hive is already running from {control} (pid {old['pid']}); stop it first"}
        except (ValueError, OSError, KeyError, TypeError):
            pass
        os.unlink(control)
    Path(control + ".stop").unlink(missing_ok=True)  # Windows: left by a supervisor that died first, it would stop this one
    errlog = control + ".err"
    detach = {"creationflags": 0x00000008 | 0x00000200} if WINDOWS else {"start_new_session": True}
    with open(errlog, "wb") as err:
        proc = subprocess.Popen([sys.executable, "-B", "-P", "-m", "fletch.lebel", *argv_run, "--state", control,
                                 "--ready"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err,
                                env={**os.environ, "PYTHONPATH": _pkg_parent()}, **detach)
    line: list[bytes] = []
    reader = threading.Thread(target=lambda: line.append(proc.stdout.readline()), daemon=True)
    reader.start()
    reader.join(timeout)
    proc.stdout.close()
    if not line or not line[0].strip():
        if proc.poll() is not None:
            err = Path(errlog).read_text(encoding="utf-8", errors="replace").strip()
            if proc.returncode == 3 and os.path.exists(control):
                return 3, json.loads(Path(control).read_text(encoding="utf-8"))
            return 3, {"error": f"supervisor exited ({proc.returncode}) {err[-500:]}".strip()}
        _terminate(proc.pid, control)
        return 3, {"error": "decoys did not come up in time"}
    state = json.loads(Path(control).read_text(encoding="utf-8"))
    if any(d["state"] == "error" for d in state["decoys"].values()):
        return 3, state
    return 0, state


def _terminate(pid: int, control: str = "", wait: float = 5.0) -> bool:
    if WINDOWS and control:
        Path(control + ".stop").touch()  # the supervisor stops itself and writes its down lines
    else:
        try:
            os.kill(pid, signal.SIGTERM)
        except (ProcessLookupError, OSError):
            return False
    end = time.monotonic() + wait
    while time.monotonic() < end:
        if not WINDOWS:
            try:
                if os.waitpid(pid, os.WNOHANG)[0]:
                    return True
            except ChildProcessError:
                pass
        if not pid_alive(pid):
            return True
        time.sleep(0.05)
    try:
        os.kill(pid, signal.SIGKILL if not WINDOWS else signal.SIGTERM)
    except (ProcessLookupError, OSError):
        pass
    return True


def read_state(control: str) -> dict:
    state = json.loads(Path(control).read_text(encoding="utf-8"))
    alive = pid_alive(int(state.get("pid", 0)))
    state["running"] = alive
    if not alive:
        for d in state.get("decoys", {}).values():
            if d["state"] in ("up", "starting", "scuttled"):
                d["state"], d["reason"] = "down", "supervisor not running"
    return state


def stop_hive(control: str) -> tuple[bool, dict]:
    state = json.loads(Path(control).read_text(encoding="utf-8"))
    pid = int(state.get("pid", 0))
    if not pid_alive(pid):
        return False, read_state(control)
    _terminate(pid, control)
    return True, read_state(control)
