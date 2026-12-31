"""The model: an OpenAI-compatible chat server (vLLM, llama.cpp, SGLang, Ollama), and a scripted stand-in for tests."""

from __future__ import annotations

import http.client
import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field


class ModelError(RuntimeError):
    pass


class OutOfTime(ModelError):
    """The run's time was up before the answer came."""


class ContextFull(ModelError):
    """The prompt is longer than the model's context window. `sent` and `window` are tokens, 0 when not said."""

    def __init__(self, text: str, sent: int = 0, window: int = 0):
        super().__init__(text)
        self.sent, self.window = sent, window


TOO_LONG = re.compile(r"exceed_context_size|context_length_exceeded|exceeds the available context|maximum context length|"
                      r"prompt is too long|input is too long", re.I)
SENT = re.compile(r'"n_prompt_tokens"\s*:\s*(\d+)|requested (\d+) tokens|request \((\d+) tokens', re.I)
WINDOW = re.compile(r'"n_ctx"\s*:\s*(\d+)|maximum context length is (\d+)', re.I)


def context_full(text: str) -> ContextFull | None:
    """The error a server's refusal stands for, when what it refuses is the length of the prompt."""
    if not TOO_LONG.search(text):
        return None
    sent, window = (int(m[m.lastindex]) if (m := p.search(text)) else 0 for p in (SENT, WINDOW))
    return ContextFull(f"the model's context window is full: {text[:300]}", sent, window)


@dataclass
class Call:
    id: str
    name: str
    args: dict | None  # None: the model sent arguments that are not a JSON object
    raw: str = ""


@dataclass
class Reply:
    text: str = ""
    calls: list[Call] = field(default_factory=list)
    reasoning: str = ""
    tokens_in: int = 0
    tokens_out: int = 0

    def message(self) -> dict:
        """The assistant message to append to the conversation."""
        m: dict = {"role": "assistant", "content": self.text}
        if self.calls:
            m["tool_calls"] = [{"id": c.id, "type": "function",
                                "function": {"name": c.name, "arguments":
                                             "{}" if c.args is None else c.raw or json.dumps(c.args)}}
                               for c in self.calls]  # never what was not JSON: llama.cpp answers 500 to it
        if self.reasoning:
            m["reasoning_content"] = self.reasoning  # some servers need it back to continue a tool call
        return m


THINK = re.compile(r"<think>(.*?)</think>", re.S)


def split_thinking(content: str) -> tuple[str, str]:
    """(answer, thinking). Qwen3 and similar models put their reasoning in <think> tags inside the content when the
    server does not split it out; left in, it would be read as the report."""
    thoughts = THINK.findall(content)
    content = THINK.sub("", content)
    if "</think>" in content:  # an opening tag the template already sent
        head, content = content.split("</think>", 1)
        thoughts.insert(0, head)
    return content.strip(), "\n".join(t.strip() for t in thoughts)


def parse_reply(data: dict) -> Reply:
    try:
        msg = data["choices"][0]["message"]
    except (KeyError, IndexError, TypeError):
        msg = None
    if not isinstance(msg, dict):
        raise ModelError(f"the server's reply has no message: {str(data)[:300]}")
    calls = []
    for i, c in enumerate(c for c in msg.get("tool_calls") or [] if isinstance(c, dict)):
        fn = c.get("function") or {}
        raw = fn.get("arguments") or "{}"
        try:
            args = json.loads(raw) if isinstance(raw, str) else raw
        except json.JSONDecodeError:
            args = None
        calls.append(Call(c.get("id") or f"call_{i}", str(fn.get("name", "")), args if isinstance(args, dict) else None,
                          raw if isinstance(raw, str) else json.dumps(raw)))
    usage = data.get("usage") or {}
    content, reasoning = split_thinking(msg.get("content") or "")
    return Reply(content, calls, msg.get("reasoning_content") or msg.get("reasoning") or reasoning,
                 int(usage.get("prompt_tokens") or 0), int(usage.get("completion_tokens") or 0))


class Model:
    """Settings come from FLETCH_BASE_URL, _MODEL, _API_KEY, _MAX_TOKENS, _TEMPERATURE, _TIMEOUT, _EXTRA_BODY."""

    def __init__(self, base_url: str = "", name: str = "", api_key: str = "", *, max_tokens: int | None = None,
                 temperature: float | None = None, timeout: float | None = None, extra_body: dict | None = None):
        env = os.environ.get
        self.base_url = (base_url or env("FLETCH_BASE_URL", "http://localhost:8000/v1")).rstrip("/")
        self.name = name or env("FLETCH_MODEL", "")
        self.api_key = (api_key or env("FLETCH_API_KEY", "")).strip()
        self.max_tokens = max_tokens or int(env("FLETCH_MAX_TOKENS", "4096"))
        self.temperature = float(env("FLETCH_TEMPERATURE", "0.2")) if temperature is None else temperature
        self.timeout = timeout or float(env("FLETCH_TIMEOUT", "600"))
        self.extra_body = extra_body if extra_body is not None else json.loads(env("FLETCH_EXTRA_BODY", "{}"))
        self.until: float | None = None  # monotonic deadline set by the runner

    @classmethod
    def named(cls, prefix: str) -> "Model | None":
        """The model set by PREFIX_MODEL (with PREFIX_BASE_URL and PREFIX_API_KEY, else the main server's), or None."""
        env = os.environ.get
        return cls(env(prefix + "_BASE_URL", ""), env(prefix + "_MODEL", ""), env(prefix + "_API_KEY", "")) \
            if env(prefix + "_MODEL") else None

    def chat(self, messages: list[dict], tools: list[dict] | None) -> Reply:
        body = {"model": self.name, "messages": messages, "max_tokens": self.max_tokens,
                "temperature": self.temperature, **self.extra_body}
        if tools:
            body["tools"] = tools
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            if not (self.api_key.isascii() and self.api_key.isprintable()):  # http.client would quote it in its error
                raise ModelError("the API key holds a character that cannot be sent")
            headers["Authorization"] = f"Bearer {self.api_key}"
        last = ""
        for attempt in range(4):  # the first try and up to three retries, 2, 4 and 8 seconds apart
            left = self.timeout if self.until is None else min(self.timeout, self.until - time.monotonic())
            if left <= 1:
                raise OutOfTime("out of time before the model answered")
            req = urllib.request.Request(self.base_url + "/chat/completions", json.dumps(body).encode(), headers)
            try:
                with urllib.request.urlopen(req, timeout=left) as resp:
                    return parse_reply(json.load(resp))
            except urllib.error.HTTPError as exc:
                said = exc.read(2000).decode(errors="replace")
                last = f"HTTP {exc.code}: {said[:300]}"
                if full := context_full(said):  # whatever the code: some servers answer 500 to it
                    raise full from None
                if exc.code < 500 and exc.code != 429:
                    break  # a request the server will never accept
            except (OSError, http.client.HTTPException, ValueError) as exc:  # not reached, cut off midway, or not JSON
                last = str(exc) or type(exc).__name__
            if attempt < 3:
                time.sleep(min(2 ** (attempt + 1), max(0.0, (self.until or float("inf")) - time.monotonic())))
        raise ModelError(f"the model server failed: {last}")


class ScriptedModel:
    """Replays a list of replies in order and records what it was sent. Each item is a Reply, or a function of the
    messages that returns one, so a test can react to what the harness showed the model."""

    def __init__(self, script):
        self.script = list(script)
        self.seen: list[tuple[list[dict], list[dict] | None]] = []
        self.until = None

    def chat(self, messages, tools):
        self.seen.append(([dict(m) for m in messages], tools))
        if not self.script:
            return Reply("Summary: out of script.\nVerdict: unknown")
        item = self.script.pop(0)
        return item(messages) if callable(item) else item


def call(name: str, i: int = 0, **args) -> Call:
    """Shorthand for tests and docs."""
    return Call(f"call_{name}_{i}", name, args, json.dumps(args))
