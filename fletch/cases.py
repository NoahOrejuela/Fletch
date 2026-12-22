"""Cases and the live case log.

A case is one unattended run of one alert. Every audit line written for it carries `case`, so the hash-chained audit
log is the case log: `fletch follow` renders those lines as they are written, and `fletch case show` renders them
after. There is no second record to drift from the first.

What the narration may claim is fixed by where a line comes from. ACTION, RESULT, QUEUED, NOTICE, HELD and VERDICT
lines come from code: tool exit status, the rule's decision, the review. The model's own words appear only on INTENT
lines, labelled as its words, so the stream can never say that something was done because the model said so.

Holds: `fletch case hold ID` stops the case's autonomous actions (anything it tries is queued instead), including
one announced and waiting out its notice. `fletch case resume ID` lifts it. state/STOP still stops everything.
"""

from __future__ import annotations

import contextlib
import datetime
import json
import os
import re
import sys
import time
from pathlib import Path

CASE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
ARGS_CHARS = 140
TEXT_CHARS = 220


class CaseError(ValueError):
    """A case id that does not exist or is not a case id. Written for the operator."""


def case_dir(state: Path) -> Path:
    d = Path(state) / "cases"
    d.mkdir(parents=True, exist_ok=True)
    return d


def check_id(case: str) -> str:
    if not CASE_ID.fullmatch(case or "") or ".." in case:
        raise CaseError(f"'{case}' is not a case id (see `fletch case list`)")
    return case


def _write(path: Path, data: dict) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, indent=1, default=str), encoding="utf-8")
    os.replace(tmp, path)


def start(state: Path, case: str, **fields) -> dict:
    """Open (or reopen, after a crash) a case's record."""
    path = case_dir(state) / f"{check_id(case)}.json"
    rec = read(state, case) or {"id": case, "opened": _iso(time.time())}
    rec.update(fields, status="running", runs=rec.get("runs", 0) + 1)
    _write(path, rec)
    return rec


def finish(state: Path, case: str, **fields) -> None:
    rec = read(state, case) or {"id": case}
    rec.update(fields, closed=_iso(time.time()))
    _write(case_dir(state) / f"{check_id(case)}.json", rec)


def read(state: Path, case: str) -> dict | None:
    try:
        return json.loads((case_dir(state) / f"{check_id(case)}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def listing(state: Path) -> list[dict]:
    out = []
    for p in sorted(case_dir(state).glob("*.json"), key=lambda p: p.stat().st_mtime):
        with contextlib.suppress(OSError, ValueError):
            rec = json.loads(p.read_text(encoding="utf-8"))
            rec["held"] = held(state, rec.get("id", ""))
            out.append(rec)
    return out


def _hold_path(state: Path, case: str) -> Path:
    return case_dir(state) / f"{check_id(case)}.hold"


def held(state: Path, case: str) -> bool:
    try:
        return bool(case) and _hold_path(state, case).exists()
    except CaseError:
        return False


def hold(state: Path, case: str, who: str = "") -> None:
    if read(state, case) is None:
        raise CaseError(f"no case '{case}' (see `fletch case list`)")
    _hold_path(state, case).write_text(f"{who or os.environ.get('USER') or os.environ.get('USERNAME') or 'operator'} "
                                       f"{_iso(time.time())}\n", encoding="utf-8")


def resume(state: Path, case: str) -> bool:
    p = _hold_path(state, case)
    if p.exists():
        p.unlink()
        return True
    return False


# ---- narration ------------------------------------------------------------------------------------------------------

def _iso(t: float) -> str:
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).isoformat(timespec="seconds")


def _args(args) -> str:
    if not isinstance(args, dict) or not args:
        return ""
    text = " ".join(f"{k}={v}" for k, v in args.items())
    return text if len(text) <= ARGS_CHARS else text[:ARGS_CHARS] + "..."


def _one_line(text, n: int = TEXT_CHARS) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= n else text[:n] + "..."


def narrate(e: dict) -> tuple[str, str] | None:
    """(label, text) for one audit line, or None for lines a person following the case does not need. Every label
    but INTENT states a fact that code recorded."""
    k = e.get("kind", "")
    if k == "case_open":
        return "CASE", f"{e.get('case')} · alert {e.get('alert')} · rule {e.get('rule')} · temperament {e.get('temperament')}"
    if k == "run_start":
        return "TASK", _one_line(e.get("task", "").split("\n\n")[0])
    if k == "stage":
        return "STAGE", f"{e.get('number')}: {e.get('skill')}"
    if k == "intent":
        return "INTENT", f"model says: \"{_one_line(e.get('text'))}\""
    if k == "tool":
        status, approval = e.get("status"), e.get("approval")
        name = f"{e.get('tool')} {_args(e.get('args'))}".strip()
        if status == "queued" or e.get("approval_by") == "pursuit-check":
            return None  # unattended_queued says it once, with the queue id; a VERIFY line says what a check showed
        if e.get("risk") == "read":
            return ("READ", name) if status == "ok" else ("READ", f"{name} · {status}")
        who = {"rule": "on its own (rule)", "auto": "temperament allows", "ask": "a person approved"}.get(approval, approval)
        if e.get("approval_by") == "expiry":
            who = "expiry undo"
        elif e.get("approval_by") == "pursuit":
            who = "pursuit"
        elif e.get("approval_by"):
            who = f"approved by {e['approval_by']}"
        if status == "dry_run":
            return "ACTION", f"{name} · shadow, not run"
        if status in ("denied", "scope_violation"):
            return "REFUSED", f"{name} · {status.replace('_', ' ')}{' · ' + _one_line(e.get('why'), 120) if e.get('why') else ''}"
        return "RESULT", f"{name} · {'ok' if status == 'ok' else 'FAILED'} · {who}"
    if k == "unattended_auto":
        return "ACTION", f"{e.get('tool')} {_args(e.get('args'))} · on its own, rule {e.get('rule')}"
    if k == "unattended_queued":
        return "QUEUED", f"{e.get('tool')} {_args(e.get('args'))} · {e.get('why')} · fletch queue approve {e.get('id')}"
    if k == "notice":
        return "NOTICE", (f"{e.get('tool')} {_args(e.get('args'))} in {e.get('seconds'):g} s · "
                          f"fletch case hold {e.get('case')} to stop it")
    if k == "held":
        return "HELD", f"{e.get('tool')} {_args(e.get('args'))} · held ({e.get('why')}), queued instead"
    if k == "handoff":
        return "HANDOFF", f"{e.get('source')} -> {e.get('to')} · cites \"{_one_line(e.get('cite'), 120)}\""
    if k == "handoff_refused":
        return "REFUSED", f"handoff {e.get('source')} -> {e.get('to')}: {_one_line(e.get('why'), 160)}"
    if k == "report_gaps":
        return "CHECK", f"report sent back to fix {len(e.get('gaps') or [])} problem(s): {_one_line('; '.join(e.get('gaps') or []), 160)}"
    if k in ("stall", "stall_stop", "wrap_up"):
        return "LIMIT", {"stall": "the stage stalled", "stall_stop": "stalled again: tools closed, report now",
                         "wrap_up": "budget nearly spent: wrapping up"}[k]
    if k == "run_end":
        path = e.get("path") or {}
        how = ("path " + ("ok " + str(path.get("end")) if path.get("ok") else "NOT ok")) if path.get("checked") else "no tree"
        second = f" · second model {e.get('agreement')}" if e.get("agreement") else ""
        review = " · needs review" if e.get("needs_review") else ""
        return "VERDICT", f"{e.get('verdict') or 'none'} · confidence {e.get('confidence')} · {how}{second}{review}"
    if k == "unattended_run":
        return "DONE", f"{e.get('auto')} action(s) on its own, {e.get('queued')} queued" + (" · model error" if e.get("error") else "")
    if k == "unattended_failed":
        return "FAILED", _one_line(e.get("error"), 200)
    if k == "unattended_expired":
        return "UNDO", f"{e.get('tool')} after {e.get('after')} · {'ok' if e.get('ok') else 'FAILED, retried in 10 min'}"
    if k.startswith("pursue_") or k in ("problem", "case_attach"):
        return _pursuit(k, e)
    if k in ("case_hold", "case_resume"):
        return ("HOLD" if k == "case_hold" else "RESUME"), f"by {e.get('by')}"
    if k.startswith("queue_"):
        return "DECIDED", f"{e.get('tool')} {_args(e.get('args'))} · {k[6:]} by {e.get('by')}"
    return None


def _pursuit(k: str, e: dict) -> tuple[str, str] | None:
    """Pursuit lines. Each states what code did or decided; the second key's answer is that model's, and says so."""
    case = e.get("case", "")
    if k == "pursue_open":
        how = "rehearsal: checked, nothing run" if e.get("rehearsal") else \
            ("on its own" if e.get("auto") else "planned and checked, each action queued for a person")
        return "PURSUE", (f"{e.get('host')} · {e.get('skill')} {e.get('end')} prescribes {', '.join(e.get('actions') or [])}"
                          f" · {how} · second key {e.get('second_key')}")
    if k == "pursue_skipped":
        return "SKIPPED", f"no pursuit: {_one_line(e.get('why'), 200)}"
    if k == "pursue_phase":
        return "PHASE", str(e.get("phase"))
    if k == "pursue_found":
        if not e.get("host"):
            if e.get("indicator") in ("", "none"):
                return "FOUND", "the cited lines hold no attacker address, domain or hash to search for"
            return "FOUND", f"no other in-scope host shows {e.get('indicator')}"
        return "FOUND", (f"{e.get('host')} also shows {e.get('indicator')}: \"{_one_line(e.get('line'), 120)}\""
                         f" · {'pursued too' if e.get('pursued') else 'named, not pursued (scope = host)'}")
    if k == "pursue_preserved":
        return "PRESERVE", f"{e.get('tool')} on {e.get('host')} · sha256 {e.get('sha256')} · {e.get('file')}"
    if k == "pursue_check":
        return "CHECK", f"{e.get('what')} · " + ("passed: " if e.get("ok") else "refused: ") + _one_line(e.get("why"), 160)
    if k == "pursue_key":
        return "KEY", (f"{e.get('tool')} {_args(e.get('args'))} · second key ({e.get('model')}) says "
                       + ("APPROVE" if e.get("ok") else f"REFUSE: {_one_line(e.get('why'), 140)}"))
    if k == "pursue_action":
        return ("ACTION", f"{e.get('tool')} {_args(e.get('args'))} · rehearsal, not run") \
            if e.get("status") == "rehearsed" else None  # a run action's RESULT line comes from the tool record
    if k == "pursue_verify":
        if e.get("tool") == "recheck":
            return "VERIFY", f"recheck {int(e.get('recheck', 0)) + 1}: every change still in effect, no new activity"
        return "VERIFY", (f"{e.get('tool')} {_args(e.get('args'))} · " + ("in effect" if e.get("ok") else "NOT in effect")
                          + (" · after a stop" if e.get("recovered") else ""))
    if k == "pursue_paused":
        return "PAUSED", f"{_one_line(e.get('why'), 200)} · fletch case resume {case} | fletch case release {case}"
    if k == "pursue_contained":
        if e.get("rehearsal"):
            return "REHEARSED", f"{e.get('actions')} action(s) would run on {', '.join(e.get('targets') or [])}"
        if e.get("queued"):
            return "QUEUED", f"{e.get('actions')} action(s) waiting for a person · fletch queue list"
        return "CONTAINED", (f"{e.get('actions')} action(s) on {', '.join(e.get('targets') or [])}, each verified · "
                             f"containment is not removal · fletch case release {case} when it is clean")
    if k == "pursue_undo":
        return "RELEASE", f"{e.get('tool')} {_args(e.get('args'))} (undoing {e.get('after')}) · " + \
            ("undone, checked" if e.get("ok") else "FAILED")
    if k == "pursue_released":
        return "RELEASED", f"by {e.get('by')} · {e.get('left')} change(s) still in effect"
    if k == "pursue_returned":
        return "RETURNED", "; ".join(e.get("problems") or [])[:220] + " · paused"
    if k == "pursue_reminder":
        return "REMIND", (f"still {e.get('state') or 'contained'} after {e.get('hours'):g} h, {e.get('actions')} change(s) in effect · "
                          f"fletch case release {case}")
    if k == "pursue_resumed":
        return "RESUME", f"pursuit resumed by {e.get('by')}"
    if k == "problem":
        return "PROBLEM", f"{_one_line(e.get('text'), 200)} ({'the model' if e.get('by') == 'model' else 'code'})"
    if k == "case_attach":
        return "ATTACH", f"alert {e.get('alert')} on {e.get('host')} joined this case"
    return None


def line(e: dict, *, show_case: bool = False) -> str | None:
    n = narrate(e)
    if n is None:
        return None
    t = str(e.get("t", ""))[11:19]
    case = f"{e.get('case', '')[:24]:<24}  " if show_case else ""
    return f"{t}  {case}{n[0]:<8} {n[1]}"


def _entries(path: Path, offset: int) -> tuple[list[dict], int]:
    """Complete lines from offset; a line being written is left for the next read."""
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            data = f.read()
    except FileNotFoundError:
        return [], offset
    end = data.rfind(b"\n") + 1
    out = []
    for raw in data[:end].splitlines():
        with contextlib.suppress(ValueError):
            out.append(json.loads(raw))
    return out, offset + end


def follow(audit: Path, case: str = "", *, out=None, wait: bool = True, poll: float = 0.5,
           stop_when_done: bool = True, clock=time.monotonic, sleep=time.sleep, idle_limit: float | None = None) -> int:
    """Print the case log as it is written. With a case: that case's lines, and return once its run is done (unless
    stop_when_done is False). Without: every case. The chain is checked first, so a reader knows the record it is
    following has not been edited."""
    out = out or sys.stdout
    from .audit import verify
    if Path(audit).exists():
        ok, msg = verify(audit)
        if not ok:
            print(f"WARNING: the audit log's hash chain is broken ({msg}); what follows may have been edited", file=out)
    offset, idle_since = 0, clock()
    while True:
        entries, offset = _entries(Path(audit), offset)
        done = False
        for e in entries:
            if not e.get("case") or (case and e["case"] != case):
                continue
            idle_since = clock()
            if (text := line(e, show_case=not case)):
                print(text, file=out, flush=True)
            if case and e.get("kind") in ("unattended_run", "unattended_failed"):
                done = True
        if not wait or (done and stop_when_done):
            return 0
        if idle_limit is not None and clock() - idle_since > idle_limit:
            return 0
        sleep(poll)


def history(state: Path, value: str, *, exclude: str = "", limit: int = 10) -> str:
    """Earlier cases whose alert or final report mentions a value, newest first, one line each: what an analyst asks
    first about an address or a hash. Read from the state folder alone."""
    state, needle = Path(state), value.strip().lower()
    if len(needle) < 3:
        return ""
    out = []
    for rec in reversed(listing(state)):
        cid = rec.get("id", "")
        if not cid or cid == exclude:
            continue
        texts = []
        result = Path(rec.get("result", ""))
        if not result.is_file():
            result = state / "inbox" / "done" / f"{cid}.result.json"
        with contextlib.suppress(OSError, ValueError):
            res = json.loads(result.read_text(encoding="utf-8"))
            run = Path(res.get("record") or "")
            if not run.is_file():
                run = state / "runs" / run.name
            with contextlib.suppress(OSError, ValueError):
                texts.append(str(json.loads(run.read_text(encoding="utf-8")).get("final", "")))
        with contextlib.suppress(OSError):
            texts.append((state / "inbox" / "done" / rec.get("alert", "")).read_text(encoding="utf-8"))
        if any(needle in t.lower() for t in texts):
            out.append(f"case {cid} opened {rec.get('opened', '')[:16]} rule {rec.get('rule', '')}: verdict "
                       f"{rec.get('verdict') or 'none'} at {rec.get('confidence') or '-'} confidence"
                       + (f", pursuit {rec['pursuit']}" if rec.get("pursuit") else ""))
        if len(out) >= limit:
            break
    return "\n".join(out)
