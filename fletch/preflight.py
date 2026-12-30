"""Checks that run before work starts, so a mistake costs seconds, not a bench.

`server(model)` asks the model server what it is, whether it holds the model, and how long its context window is.
It only reads: GET /models, and on Ollama GET /api/version and POST /api/show, on llama.cpp GET /props. It never
sends a chat request, so it costs the model nothing. `require()` is the gate in front of run, bench, improve and
report build; `fletch doctor` shows every check.

Each Check carries the fix as a command for the shell in use (PowerShell on Windows, POSIX elsewhere).
"""
from __future__ import annotations

import difflib
import json
import os
import socket
import ssl
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlsplit

DEFAULT_URL = "http://localhost:8000/v1"
OLLAMA_URL = "http://localhost:11434/v1"
TIMEOUT = 5.0


@dataclass
class Check:
    level: str            # ok | warn | fail | info
    what: str
    fix: str = ""
    code: int = 0         # the exit code a failing check means: 2 a setting, 3 a server that cannot be reached


def set_var(name: str, value: str) -> str:
    """How to set an environment variable in this shell."""
    if os.name == "nt":
        return f'$env:{name} = "{value}"   (PowerShell; cmd.exe: set {name}={value})'
    return f'export {name}="{value}"'


def _http(url: str, *, data: dict | None = None, key: str = "", timeout: float = TIMEOUT) -> tuple[int, object]:
    """(status, parsed JSON or text). Raises OSError subclasses for transport failures."""
    headers = {"Content-Type": "application/json"} if data is not None else {}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(url, json.dumps(data).encode() if data is not None else None, headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(1 << 20)
            status = r.status
    except urllib.error.HTTPError as exc:
        body, status = exc.read(4096), exc.code
    try:
        return status, json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return status, body.decode("utf-8", "replace")


def _why(exc: BaseException, url: str) -> str:
    """A transport failure in words."""
    reason = getattr(exc, "reason", exc)
    parts = urlsplit(url)
    where = f"{parts.hostname}:{parts.port or (443 if parts.scheme == 'https' else 80)}"
    if isinstance(reason, ConnectionRefusedError):
        return f"nothing is listening at {where}"
    if isinstance(reason, socket.gaierror):
        return f"the host name {parts.hostname} does not resolve"
    if isinstance(reason, (socket.timeout, TimeoutError)) or "timed out" in str(reason):
        return f"{where} did not answer within {TIMEOUT:.0f} s"
    if isinstance(reason, ssl.SSLError):
        return f"TLS to {where} failed: {reason}"
    return f"{where}: {reason}"


def _root(base_url: str) -> str:
    return base_url[:-3] if base_url.endswith("/v1") else base_url


REPLY_ROOM = 2048   # tokens left for an answer: Fletch's replies are short reports and tool calls
MIN_CHARS = 16_000  # below this a stage cannot hold the skill, the core rules and much evidence


def needed_tokens(context_chars: int, max_tokens: int = REPLY_ROOM) -> int:
    """About four characters a token, plus room for the reply."""
    return context_chars // 4 + min(max_tokens, REPLY_ROOM)


def _suggest_ctx(need: int) -> int:
    size = 4096
    while size < need:
        size *= 2
    return size


def server(model, *, label: str = "model", var: str = "FLETCH", context_chars: int = 48_000,
           timeout: float = TIMEOUT) -> list[Check]:
    """Checks for one model setting (the main model, or the verify/report/reflect one, by its variable prefix)."""
    out: list[Check] = []
    url = model.base_url
    if url.endswith("/chat/completions"):
        fixed = url[: -len("/chat/completions")]
        return [Check("fail", f"{label}: {var}_BASE_URL is the full endpoint ({url})",
                      f"give the base instead: {set_var(var + '_BASE_URL', fixed)}", 2)]
    if not url.startswith(("http://", "https://")):
        return [Check("fail", f"{label}: {var}_BASE_URL is not an http(s) URL: {url!r}",
                      set_var(var + "_BASE_URL", OLLAMA_URL), 2)]
    try:
        status, listing = _http(url + "/models", key=model.api_key, timeout=timeout)
    except (OSError, ValueError) as exc:
        why = _why(exc, url)
        fix = "start the model server, or point Fletch at it: " + set_var(var + "_BASE_URL", "http://HOST:PORT/v1")
        if url == DEFAULT_URL and _ollama_version(OLLAMA_URL, timeout=1.5):
            fix = f"Ollama is running on its own port: {set_var(var + '_BASE_URL', OLLAMA_URL)}"
        elif urlsplit(url).port == 11434:
            fix = "start Ollama (`ollama serve`, or open the Ollama app)"
        return [Check("fail", f"{label}: cannot reach {url}: {why}", fix, 3)]
    if status in (401, 403):
        return [Check("fail", f"{label}: {url} refused the request (HTTP {status}): it wants an API key",
                      set_var(var + "_API_KEY", "..."), 2)]
    ollama = _ollama_version(url, timeout=timeout)
    kind = f"Ollama {ollama}" if ollama else "an OpenAI-compatible server"
    ids: list[str] = []
    entries: list[dict] = []
    if status == 200 and isinstance(listing, dict) and isinstance(listing.get("data"), list):
        entries = [e for e in listing["data"] if isinstance(e, dict)]
        ids = [str(e.get("id", "")) for e in entries if e.get("id")]
    elif status == 404 and not url.endswith("/v1"):
        out.append(Check("warn", f"{label}: {url} answers, but has no /models; most servers expect the base URL to "
                                 "end in /v1", set_var(var + "_BASE_URL", url.rstrip("/") + "/v1")))
    out.append(Check("ok", f"{label}: {url} answers ({kind})"))
    name = model.name
    if ids:
        have = {i for i in ids} | {i.removesuffix(":latest") for i in ids}
        if not name:
            if ollama or len(ids) > 1:
                pick = ids[0].removesuffix(":latest")
                out.append(Check("fail" if ollama else "warn",
                                 f"{label}: no model named ({var}_MODEL is unset); the server holds "
                                 f"{', '.join(ids[:8])}{' ...' if len(ids) > 8 else ''}",
                                 set_var(var + "_MODEL", pick), 2 if ollama else 0))
            else:
                out.append(Check("ok", f"{label}: the server's only model, {ids[0]}, will answer"))
        elif name not in have:
            names = sorted({i.removesuffix(":latest") for i in ids})
            close = difflib.get_close_matches(name, names, n=3, cutoff=0.5)
            hint = f"did you mean {', '.join(close)}? " if close else ""
            out.append(Check("fail", f"{label}: {name!r} is not on the server; it holds "
                                     f"{', '.join(ids[:8])}{' ...' if len(ids) > 8 else ''}",
                             hint + set_var(var + "_MODEL", (close or names)[0]), 2))
        else:
            out.append(Check("ok", f"{label}: model {name} is on the server"))
    elif not name and ollama:
        out.append(Check("fail", f"{label}: no model named ({var}_MODEL is unset) and Ollama needs one",
                         set_var(var + "_MODEL", "qwen3:8b") + "   (`ollama list` shows yours)", 2))
    ctx, where = _context(url, name, entries, ollama, model.api_key, timeout)
    need = needed_tokens(context_chars, getattr(model, "max_tokens", 4096))
    if ctx and ctx < need:
        fix = (f"raise it to {_suggest_ctx(need)}: a Modelfile with `FROM {name or 'MODEL'}` and "
               f"`PARAMETER num_ctx {_suggest_ctx(need)}`, then `ollama create {(name or 'model').split(':')[0]}-ctx "
               f"-f Modelfile`; or start Ollama with OLLAMA_CONTEXT_LENGTH={_suggest_ctx(need)}" if ollama else
               f"raise the server's context (vLLM --max-model-len, llama.cpp -c) to {_suggest_ctx(need)}")
        smaller = (ctx - REPLY_ROOM) * 4
        if smaller >= MIN_CHARS:
            fix += f"; or run with --context-chars {smaller // 1000 * 1000} (less evidence per stage)"
        out.append(Check("warn", f"{label}: context window {ctx} tokens ({where}); a stage needs about {need} "
                                 f"(--context-chars {context_chars}): longer prompts are refused, or cut off without an error",
                         fix))
    elif ctx:
        out.append(Check("ok", f"{label}: context window {ctx} tokens ({where})"))
    return out


def _ollama_version(url: str, *, timeout: float) -> str:
    try:
        status, body = _http(_root(url) + "/api/version", timeout=timeout)
    except (OSError, ValueError):
        return ""
    return str(body.get("version", "")) if status == 200 and isinstance(body, dict) else ""


def _context(url, name, entries, ollama, key, timeout) -> tuple[int, str]:
    """The context window the server will use, and where that number came from. (0, "") when unknown."""
    if ollama and name:
        try:
            status, body = _http(_root(url) + "/api/show", data={"model": name}, timeout=timeout)
        except (OSError, ValueError):
            return 0, ""
        if status == 200 and isinstance(body, dict):
            for line in str(body.get("parameters", "")).splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[0] == "num_ctx" and parts[1].isdigit():
                    return int(parts[1]), "num_ctx in its Modelfile"
            if os.environ.get("OLLAMA_CONTEXT_LENGTH", "").isdigit():  # set for a server started from this shell
                return int(os.environ["OLLAMA_CONTEXT_LENGTH"]), "OLLAMA_CONTEXT_LENGTH"
            return 4096, "no num_ctx in its Modelfile, so Ollama's default, 4096 unless OLLAMA_CONTEXT_LENGTH is set"
        return 0, ""
    for e in entries:  # vLLM lists max_model_len per model
        if e.get("max_model_len") and (not name or e.get("id") == name):
            return int(e["max_model_len"]), "the server's max_model_len"
    try:
        status, body = _http(_root(url) + "/props", key=key, timeout=timeout)  # llama.cpp
    except (OSError, ValueError):
        return 0, ""
    if status == 200 and isinstance(body, dict):
        n = (body.get("default_generation_settings") or {}).get("n_ctx") or body.get("n_ctx")
        if n:
            return int(n), "the server's n_ctx"
    return 0, ""


def report(checks: list[Check], out=None) -> None:
    out = out or sys.stderr
    for c in checks:
        if c.level in ("fail", "warn"):
            print(f"{c.level}: {c.what}" + (f"\n  fix: {c.fix}" if c.fix else ""), file=out)


def require(models: list[tuple], *, context_chars: int = 48_000, out=None) -> int:
    """The gate before work: (model, label, prefix) per model the command will call. Prints problems; returns 0 to go
    on, or the exit code of the first failure. Warnings print and do not stop."""
    out = out or sys.stderr
    for model, label, var in models:
        checks = server(model, label=label, var=var, context_chars=context_chars)
        report(checks, out)
        failed = [c for c in checks if c.level == "fail"]
        if failed:
            print("(fletch doctor checks everything at once)", file=out)
            return failed[0].code or 3
    return 0
