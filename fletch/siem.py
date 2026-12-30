"""Tells a SIEM what Fletch's tools did, from the audit log: Splunk (HTTP Event Collector), Elastic (the _bulk API) and
Wazuh (a JSON file its agent reads). Destinations are in operator/siem.toml.

The audit log already holds every tool call, approval, refusal, undo and verdict, whoever or whatever caused it, so it is
the only source and no tool has to know about a SIEM. Each destination has its own place in it (state/siem/NAME.json),
moved only after the SIEM took the events: one that is down gets everything later and delays neither a run nor another
destination. An event's id is its line's hash, so sending a line twice gives the same event.

The reader follows the hash chain as it goes. A line that was edited, removed or put in is itself reported, at the point
where it happened, and what was sent before is already out of reach of whoever did it."""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import ipaddress
import io
import json
import os
import socket
import ssl
import sys
import threading
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .audit import GENESIS, _digest
from .state import Lock, iso, write_json

BATCH, BATCH_BYTES = 200, 500_000
TEXT, WHOLE = 1000, 20_000  # characters kept of one value, and of all of a call's arguments
ROTATE_BYTES = 20_000_000
GROUPS = ("tools", "approvals", "cases", "health", "narrative")
DEFAULT_SEND = ("tools", "approvals", "cases", "health")
SEVERITY = {"info": 0, "low": 21, "medium": 47, "high": 73, "critical": 99}  # numbers as Elastic's rules use them

# kind of audit line: (group, severity). A kind that is not here still goes out, as health and low: a new kind must not
# be silently unseen. `narrative` is the model's own words and the harness's bookkeeping: only sent when asked for.
KINDS = {
    "tool": ("tools", "low"), "notice": ("tools", "medium"), "unattended_auto": ("tools", "medium"),
    "unattended_expired": ("tools", "medium"), "pursue_undo": ("tools", "medium"), "pursue_action": ("tools", "medium"),
    "pursue_verify": ("tools", "low"),
    "unattended_queued": ("approvals", "medium"), "held": ("approvals", "medium"), "queue_approved": ("approvals", "medium"),
    "queue_denied": ("approvals", "low"), "queue_expired": ("approvals", "low"),
    "queue_refused": ("approvals", "medium"), "queue_failed": ("approvals", "medium"), "case_hold": ("approvals", "medium"),
    "case_resume": ("approvals", "medium"), "pursue_key": ("approvals", "low"), "pursue_resumed": ("approvals", "medium"),
    "case_open": ("cases", "low"), "case_attach": ("cases", "low"), "run_end": ("cases", "low"),
    "unattended_run": ("cases", "low"), "pursue_open": ("cases", "high"), "pursue_contained": ("cases", "high"),
    "pursue_returned": ("cases", "high"), "pursue_paused": ("cases", "high"), "pursue_released": ("cases", "medium"),
    "pursue_skipped": ("cases", "low"), "pursue_preserved": ("cases", "low"), "pursue_found": ("cases", "medium"),
    "pursue_reminder": ("cases", "medium"),
    "unattended_heartbeat": ("health", "info"), "unattended_failed": ("health", "medium"), "problem": ("health", "medium"),
    "unattended_paused": ("health", "high"), "unattended_crash_loop": ("health", "high"),
    "unattended_ledger_corrupt": ("health", "high"), "unattended_skipped": ("health", "low"),
    "unattended_lebel_start": ("health", "low"), "unattended_sink": ("health", "low"),
    "audit_broken": ("health", "critical"), "audit_damaged": ("health", "medium"), "siem_test": ("health", "info"),
    **{k: ("narrative", "info") for k in ("run_start", "stage", "intent", "handoff", "handoff_refused", "record_evidence", "stall",
                                          "stall_stop", "wrap_up", "context_full", "report_gaps", "pursue_phase", "pursue_check")},
}


class SiemError(ValueError):
    pass


class Unavailable(Exception):
    """Not delivered: try the same events again later."""


# ---- one audit line, as an event ----------------------------------------------------------------------------------------

def _short(value, most: int = TEXT):
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    s = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    return s if len(s) <= most else s[:most] + "..."


def _word(e: dict, key: str) -> str:
    """A field that should be text, as text: this log may hold lines nobody here wrote, and none may stop the sender."""
    return v if isinstance(v := e.get(key), str) else ""


def severity(e: dict) -> str:
    kind = _word(e, "kind")
    if kind == "tool":
        status, risk = _word(e, "status"), _word(e, "risk")
        if status == "scope_violation":
            return "high"
        if status in ("denied", "queued") or (status == "failed" and risk != "read"):
            return "medium"
        if risk == "read" or e.get("dry_run"):
            return "low"
        return "high" if risk == "probe" else "medium"
    if kind in ("run_end", "unattended_run"):
        return {"malicious": "high", "suspicious": "medium"}.get(_word(e, "verdict"), "low")
    if kind in ("unattended_expired", "pursue_undo", "pursue_verify") and e.get("ok") is False:
        return "high"  # a change that should be gone or in effect, and is not
    return KINDS.get(kind, ("health", "low"))[1]


def event(e: dict) -> dict:
    """The common form each destination starts from. Names are the audit log's, plus who, where and how serious."""
    kind = _word(e, "kind") or "unknown"
    args = e.get("args") if isinstance(e.get("args"), dict) else {}
    args = {str(k)[:60]: _short(v) for k, v in args.items()}
    if len(json.dumps(args)) > WHOLE:
        args = {"note": "arguments too large to send; they are in the audit log"}
    target = args.get("host") or e.get("host") or ""
    what = [str(e.get("tool", ""))] if kind == "tool" else [kind.replace("_", " "), str(e.get("tool", ""))]
    how = str(e.get("status") or e.get("verdict") or "")
    if not how and "ok" in e:
        how = "ok" if e["ok"] else "failed"
    ident = _word(e, "hash") or hashlib.sha256(json.dumps(e, sort_keys=True, default=str).encode()).hexdigest()
    out = {
        "schema": 1, "id": ident, "time": iso(_epoch(e.get("t"))), "kind": kind, "group": KINDS.get(kind, ("health", ""))[0],
        "severity": severity(e), "sensor": socket.gethostname(),
        "title": " ".join(x for x in ("fletch", *what, how, f"on {target}" if target else "") if x),
        "target": str(target), "args": args, "chain_prev": _word(e, "prev"),
    }
    for k in ("tool", "status", "risk", "approval", "approval_by", "dry_run", "ok", "case", "alert", "rule", "why", "by", "verdict",
              "confidence", "needs_review", "error", "temperament", "indicator", "after", "seconds", "problems", "text",
              "skill", "stopped", "line"):
        if e.get(k) not in (None, "", [], {}):
            out[k] = _short(e[k])
    if out["group"] == "approvals" and e.get("id"):
        out["queue_id"] = _short(e["id"])
    return out


# ---- reading the log ------------------------------------------------------------------------------------------------------

@dataclass
class Place:
    """How far one destination has got: the byte after the last line sent, and that line's hash."""
    offset: int = 0
    prev: str = GENESIS


def _alarm(kind: str, place: Place, why: str, seed: str) -> dict:
    """An event about the log itself. Its id depends only on what was found and where, so it is not repeated as new."""
    return {"kind": kind, "why": why, "t": iso(time.time()), "prev": place.prev,
            "hash": hashlib.sha256(f"{kind} {place.offset} {seed}".encode()).hexdigest()}


def read(log: Path, place: Place) -> tuple[list[dict], Place]:
    """(the next audit lines, alarms among them where the chain breaks; the place after them)"""
    out: list[dict] = []
    here = Place(place.offset, place.prev)
    size = log.stat().st_size if log.is_file() else 0
    if size == here.offset:
        return out, here
    with (log.open("rb") if size else contextlib.nullcontext()) as f:
        torn = False
        if size and 0 < here.offset < size:
            f.seek(here.offset - 1)
            torn = f.read(1) != b"\n"
        if size < here.offset or torn:
            out.append(_alarm("audit_broken", here, f"the audit log no longer holds what was sent from it: it has {size} bytes and "
                              f"{here.offset} had been read. It was cut, removed or replaced", f"replaced {size}"))
            here = Place()
        if not size:
            return out, here
        f.seek(here.offset)
        data = f.read(BATCH_BYTES)
        while b"\n" not in data and len(data) < size - here.offset:  # one line longer than a batch
            data += f.read(BATCH_BYTES)
    for raw in io.BytesIO(data):  # ends a line at \n alone; splitlines() would wait forever after a stray \r
        if not raw.endswith(b"\n") or len(out) >= BATCH:
            break  # still being written, or enough for one batch
        try:
            e = json.loads(raw)
            if not isinstance(e, dict):
                raise ValueError("not an object")
        except ValueError:
            if raw.strip():
                out.append(_alarm("audit_damaged", here, "a line of the audit log is not valid JSON: a crash cut it short, or it was "
                                  "damaged", hashlib.sha256(raw).hexdigest()))
            here = Place(here.offset + len(raw), here.prev)
            continue
        if e.get("prev") != here.prev or e.get("hash") != _digest(str(e.get("prev", "")), e):
            what = "was edited" if e.get("prev") == here.prev else "does not follow the one before it: a line was removed, inserted or changed"
            out.append(_alarm("audit_broken", here, f"the audit line at byte {here.offset} {what}", str(e.get("hash"))))
        out.append(e)
        here = Place(here.offset + len(raw), str(e.get("hash", "")))
    return out, here


# ---- destinations ---------------------------------------------------------------------------------------------------------

def tls(ca_file: str = "") -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=ca_file or None)
    if ca_file:
        # Python 3.13 also wants fields that private CAs often lack, the one Elasticsearch makes for itself among them.
        # Only that formality is dropped, and only for a CA the operator named: chain, dates and host name still count
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # following one would hand the token to another address
        return None


@dataclass
class Destination:
    name: str
    type: str
    url: str = ""
    token_env: str = ""
    index: str = ""
    path: str = ""
    ca_file: str = ""
    send: tuple = DEFAULT_SEND
    reads: bool = True
    start: str = "now"
    timeout: float = 10.0
    refused: list = field(default_factory=list)  # (event, reason) of the last delivery: the SIEM will never take these

    def wants(self, ev: dict) -> bool:
        if ev["group"] not in self.send and ev["kind"] not in ("audit_broken", "siem_test"):
            return False
        return self.reads or not (ev["kind"] == "tool" and ev.get("risk") == "read" and ev.get("status") == "ok")

    def deliver(self, events: list[dict]) -> None:
        self.refused = []
        {"splunk": self._splunk, "elastic": self._elastic, "wazuh": self._wazuh}[self.type](events)

    def _post(self, path: str, body: bytes, auth: str, kind: str) -> tuple[int, dict]:
        token = os.environ.get(self.token_env, "").strip()
        if not token:
            raise Unavailable(f"the environment variable {self.token_env} is not set")
        if not (token.isascii() and token.isprintable()):  # http.client would refuse it, and quote it in the error
            raise Unavailable(f"the token in {self.token_env} holds a character that cannot be sent")
        req = urllib.request.Request(self.url.rstrip("/") + path, body, {"Authorization": f"{auth} {token}", "Content-Type": kind})
        handlers: list = [_NoRedirect()]
        try:
            if self.url.startswith("https:"):
                handlers.append(urllib.request.HTTPSHandler(context=tls(self.ca_file)))
            with urllib.request.build_opener(*handlers).open(req, timeout=self.timeout) as r:
                code, text = r.status, r.read()
        except urllib.error.HTTPError as exc:
            code, text = exc.code, exc.read(5000)
        except (OSError, ValueError, http.client.HTTPException) as exc:  # URLError, a timeout, a bad certificate, half an answer
            raise Unavailable(f"cannot reach {self.url}: {getattr(exc, 'reason', exc) or type(exc).__name__}") from None
        try:
            answer = json.loads(text)
        except ValueError:
            answer = {}
        return code, answer if isinstance(answer, dict) else {}

    def _splunk(self, events: list[dict]) -> None:
        def body(evs):
            out = []
            for ev in evs:
                rec = {"time": _epoch(ev["time"]), "host": ev["sensor"], "source": "fletch", "sourcetype": "fletch:audit", "event": ev}
                if self.index:
                    rec["index"] = self.index
                out.append(json.dumps(rec, ensure_ascii=False))
            return "\n".join(out).encode()

        code, answer = self._post("/services/collector/event", body(events), "Splunk", "application/json")
        if code == 200 and answer.get("code") == 0:
            return
        said = f"Splunk answered HTTP {code}: {answer.get('text', 'no reason given')}"
        # 5, 6, 12, 13: an event is at fault, not the token or the index. Nothing of a refused batch can be counted on, so
        # each goes alone; one that is refused alone is set aside, or it would hold back everything after it
        if code == 400 and answer.get("code") in (5, 6, 12, 13):
            if len(events) == 1:
                self.refused.append((events[0], said))
                return
            for ev in events:
                code, answer = self._post("/services/collector/event", body([ev]), "Splunk", "application/json")
                if code == 400 and answer.get("code") in (5, 6, 12, 13):
                    self.refused.append((ev, f"Splunk answered: {answer.get('text')}"))
                elif code != 200:
                    raise Unavailable(f"Splunk answered HTTP {code}: {answer.get('text', 'no reason given')}")
            return
        raise Unavailable(said)

    def _elastic(self, events: list[dict]) -> None:
        lines = []
        for ev in events:
            lines += [json.dumps({"create": {"_id": ev["id"]}}), json.dumps(ecs(ev), ensure_ascii=False)]
        path = f"/{urllib.parse.quote(self.index or 'logs-fletch.audit-default', safe='')}/_bulk"
        code, answer = self._post(path, ("\n".join(lines) + "\n").encode(), "ApiKey", "application/x-ndjson")
        if code != 200 or not isinstance(answer.get("items"), list) or len(answer["items"]) != len(events):
            err = answer.get("error")
            raise Unavailable(f"Elasticsearch answered HTTP {code}: {_short(err.get('reason') if isinstance(err, dict) else err, 300)}")
        for ev, item in zip(events, answer["items"]):
            got = item.get("create", {})
            status, why = got.get("status", 0), got.get("error", {})
            if status in (200, 201, 409):  # 409: this id is there already, from a try whose answer was lost
                continue
            if status in (429, 401, 403, 404) or status >= 500:
                raise Unavailable(f"Elasticsearch did not take an event (HTTP {status}): {_short(why.get('reason'), 300)}")
            self.refused.append((ev, _short(why.get("reason", f"HTTP {status}"), 300)))

    def _wazuh(self, events: list[dict]) -> None:
        path = Path(self.path)
        try:
            if path.is_file() and path.stat().st_size > ROTATE_BYTES:
                with contextlib.suppress(OSError):  # Windows: the agent may hold it open; next time
                    os.replace(path, path.with_name(path.name + ".1"))
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
            with os.fdopen(fd, "a", encoding="utf-8", newline="\n") as f:
                # under one name: at the top level Wazuh takes id, status, action and others for fields of its own
                f.write("".join(json.dumps({"fletch": ev}, ensure_ascii=False) + "\n" for ev in events))
                f.flush()
                os.fsync(f.fileno())
        except OSError as exc:
            raise Unavailable(f"cannot write {path}: {exc.strerror or exc}") from None


def _epoch(t) -> float:
    import datetime
    try:
        return datetime.datetime.fromisoformat(t).timestamp()
    except (TypeError, ValueError):
        return time.time()


def ecs(ev: dict) -> dict:
    """The event in the Elastic Common Schema, with everything Fletch knows under `fletch`."""
    failed = ev.get("status") in ("failed", "denied", "scope_violation") or ev.get("ok") is False
    done = ev.get("status") == "ok" or ev.get("ok") is True
    changed = ev["kind"] == "tool" and ev.get("risk") in ("change", "probe")
    doc = {
        "@timestamp": ev["time"], "message": ev["title"], "ecs": {"version": "8.11.0"},
        "event": {"id": ev["id"], "module": "fletch", "dataset": "fletch.audit", "provider": "fletch",
                  "kind": "alert" if SEVERITY[ev["severity"]] >= SEVERITY["high"] else "event",
                  "category": ["configuration"] if changed else ["process"], "type": ["change"] if changed else ["info"],
                  "action": ev.get("tool") or ev["kind"], "outcome": "failure" if failed else "success" if done else "unknown",
                  "severity": SEVERITY[ev["severity"]]},
        "observer": {"name": ev["sensor"], "product": "fletch", "type": "agent-harness"},
        # as text: one tool's `pid` is a number and another's `item` is not, and Elasticsearch keeps one type for a name
        "fletch": {**ev, "args": json.dumps(ev["args"], ensure_ascii=False, sort_keys=True)},
    }
    if ev["target"]:
        doc["host"] = {"name": ev["target"]}
    if ev["args"].get("account"):
        doc["user"] = {"target": {"name": str(ev["args"]["account"])}}
    if (addr := str(ev["args"].get("address") or "")):
        with contextlib.suppress(ValueError):
            doc["related"] = {"ip": [str(ipaddress.ip_address(addr))]}
    if ev.get("rule"):
        doc["rule"] = {"name": ev["rule"]}
    return doc


def load(operator: str | Path) -> list[Destination]:
    path = Path(operator) / "siem.toml"
    if not path.is_file():
        return []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise SiemError(f"siem.toml: {exc}") from None
    if set(data) - {"siem"}:
        raise SiemError(f"siem.toml: unknown setting '{sorted(set(data) - {'siem'})[0]}'; destinations go in [[siem]]")
    common = {"name", "type", "send", "reads", "start"}
    http = common | {"url", "token_env", "index", "ca_file", "timeout"}
    allowed = {"splunk": http, "elastic": http, "wazuh": common | {"path"}}
    out: list[Destination] = []
    entries = data.get("siem", [])
    if not isinstance(entries, list) or not all(isinstance(d, dict) for d in entries):
        raise SiemError("siem.toml: each destination starts with [[siem]], in double brackets")
    for d in entries:
        name, type_ = d.get("name", d.get("type", "")), d.get("type")
        where = f"siem.toml [{name}]"
        if type_ not in allowed:
            raise SiemError(f"{where}: type must be splunk, elastic or wazuh")
        if set(d) - allowed[type_]:
            raise SiemError(f"{where}: unknown setting '{sorted(set(d) - allowed[type_])[0]}' for {type_}")
        if not str(name).replace("-", "").replace("_", "").isalnum() or name in {x.name for x in out}:
            raise SiemError(f"{where}: name must be letters, digits, - and _, and used once")
        for k in {"url", "token_env", "index", "ca_file", "path", "name"} & set(d):
            if not isinstance(d[k], str):
                raise SiemError(f"{where}: {k} must be text in quotes")
        if not isinstance(d.get("reads", True), bool):
            raise SiemError(f"{where}: reads is true or false")
        if isinstance(t := d.get("timeout", 10), bool) or not isinstance(t, (int, float)) or not 0 < t <= 300:
            raise SiemError(f"{where}: timeout is a number of seconds, up to 300")
        send = d.get("send", list(DEFAULT_SEND))
        if not isinstance(send, list) or not send or set(send) - set(GROUPS):
            raise SiemError(f"{where}: send is a list of: {', '.join(GROUPS)}")
        if d.get("start", "now") not in ("now", "beginning"):
            raise SiemError(f"{where}: start is now or beginning")
        if type_ == "wazuh":
            if not d.get("path") or not Path(d["path"]).is_absolute():
                raise SiemError(f"{where}: path must be the full path of the file the Wazuh agent reads")
        else:
            u = urllib.parse.urlsplit(str(d.get("url", "")))
            if u.scheme not in ("http", "https") or not u.hostname or u.username:
                raise SiemError(f"{where}: url must look like https://siem.example:8088, without a password in it")
            if u.scheme == "http" and u.hostname not in ("localhost", "127.0.0.1", "::1"):
                raise SiemError(f"{where}: http would send the token and the events in the clear; use https (ca_file names your own CA)")
            if not d.get("token_env"):
                raise SiemError(f"{where}: token_env must name the environment variable that holds the token")
        out.append(Destination(**{**d, "name": name, "send": tuple(send)}))
    return out


# ---- sending ----------------------------------------------------------------------------------------------------------------

def _paths(state: Path, dest: Destination) -> tuple[Path, Path, Path]:
    folder = Path(state) / "siem"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    return folder / f"{dest.name}.json", folder / f"{dest.name}.refused.jsonl", folder / f"{dest.name}.lock"


def _load_place(state: Path, dest: Destination) -> Place:
    where, log = _paths(state, dest)[0], Path(state) / "audit.jsonl"
    try:
        d = json.loads(where.read_text(encoding="utf-8"))
        return Place(int(d["offset"]), str(d["prev"]))
    except FileNotFoundError:
        pass
    except (ValueError, KeyError, TypeError):
        return Place()  # unreadable: everything again. The ids are the same, so Elastic keeps one of each
    place = Place()
    if dest.start == "now" and log.is_file():  # the first time: what is there already is history, not news
        last = b""
        with log.open("rb") as f:
            for raw in f:
                if raw.endswith(b"\n"):
                    place.offset, last = place.offset + len(raw), raw
        with contextlib.suppress(ValueError, AttributeError):
            place.prev = str(json.loads(last).get("hash", GENESIS))
    _save_place(state, dest, place, 0)
    return place


def _save_place(state: Path, dest: Destination, place: Place, sent: int, error: str = "") -> None:
    where = _paths(state, dest)[0]
    old = {}
    with contextlib.suppress(OSError, ValueError):
        old = json.loads(where.read_text(encoding="utf-8"))
    write_json(where, {"offset": place.offset, "prev": place.prev, "sent": old.get("sent", 0) + sent,
                       "last_sent": iso(time.time()) if sent else old.get("last_sent", ""), "error": error})


def send(state: str | Path, dest: Destination, *, wait: float = 0.0) -> int:
    """Everything new, to one destination. How many events it took; Unavailable when it cannot be reached, with nothing lost."""
    state = Path(state)
    lock = Lock(_paths(state, dest)[2])
    if not lock.acquire(wait):
        return 0  # another process is sending to it
    total = 0
    with lock:
        place = _load_place(state, dest)
        while True:
            lines, after = read(state / "audit.jsonl", place)
            if after == place and not lines:
                return total
            events = [ev for ev in map(event, lines) if dest.wants(ev)]
            if events:
                try:
                    dest.deliver(events)
                except Unavailable as exc:
                    _save_place(state, dest, place, 0, str(exc)[:300])
                    raise
                if dest.refused:
                    with _paths(state, dest)[1].open("a", encoding="utf-8") as f:
                        for ev, why in dest.refused:
                            f.write(json.dumps({"why": why, "event": ev}, ensure_ascii=False) + "\n")
            place = after
            took = len(events) - len(dest.refused) if events else 0
            _save_place(state, dest, place, took)
            total += took


def test(dest: Destination) -> None:
    """One harmless event, straight to the destination."""
    now = iso(time.time())
    ev = event({"t": now, "kind": "siem_test", "hash": hashlib.sha256(f"test {time.time_ns()}".encode()).hexdigest(),
                "text": "a test event from `fletch siem test`"})
    dest.deliver([ev])
    if dest.refused:
        raise Unavailable(f"it refused the event: {dest.refused[0][1]}")


def lag(state: str | Path, dest: Destination) -> tuple[int, dict]:
    """(bytes of the audit log not sent yet, what is known about the last delivery)"""
    log = Path(state) / "audit.jsonl"
    size = log.stat().st_size if log.is_file() else 0
    try:
        d = json.loads((Path(state) / "siem" / f"{dest.name}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return size, {}
    return max(0, size - int(d.get("offset", 0))), d


def follow(state: str | Path, dests: list[Destination], stop: threading.Event, *, every: float = 2.0, say=None) -> None:
    """Send as lines are written, until `stop`. A destination that fails is tried less and less often, up to once a minute."""
    say = say or (lambda text: print(text, file=sys.stderr, flush=True))
    due, pause, failing = dict.fromkeys((d.name for d in dests), 0.0), {}, {}
    while True:
        ending = stop.is_set()
        for d in dests:
            if time.monotonic() < due[d.name] and not ending:
                continue
            try:
                send(state, d)
                if failing.pop(d.name, None):
                    say(f"siem {d.name}: delivering again")
                pause.pop(d.name, None)
            except Exception as exc:  # noqa: BLE001 - whatever it is, the thread must outlive it: it is said, and tried again
                why = str(exc) if isinstance(exc, (Unavailable, OSError)) else f"{type(exc).__name__}: {exc}"
                if failing.get(d.name) != why:
                    say(f"siem {d.name}: {why}. Nothing is lost: it is sent once this works")
                failing[d.name] = why
                pause[d.name] = min(60.0, pause.get(d.name, every) * 2)
                due[d.name] = time.monotonic() + pause[d.name]
        if ending:
            return
        stop.wait(every)


@contextlib.contextmanager
def shipping(operator: str | Path, state: str | Path):
    """While a command runs, send what it writes. Never delays or fails the command: at the end it waits a few seconds at most."""
    try:
        dests = load(operator)
    except SiemError as exc:
        print(f"siem: {exc}. Nothing is sent", file=sys.stderr)
        dests = []
    if not dests:
        yield
        return
    for d in dests:  # before the command writes anything, or "now" would come after its first lines
        with contextlib.suppress(OSError), Lock(_paths(Path(state), d)[2]) as lock:
            if lock.acquire():
                _load_place(Path(state), d)
    stop = threading.Event()
    t = threading.Thread(target=follow, args=(state, dests, stop), daemon=True, name="siem")
    t.start()
    try:
        yield
    finally:
        stop.set()
        t.join(15)
