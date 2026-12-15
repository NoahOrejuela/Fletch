"""The CLI end to end against a local stand-in for an OpenAI-compatible server."""

import contextlib
import io
import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from fletch.cli import main

from helpers import CONNECT, REPORT, REVSHELL, OperatorCase


def message(content="", calls=()):
    return {"choices": [{"message": {"content": content, "tool_calls": [
        {"id": f"c{i}", "type": "function", "function": {"name": n, "arguments": json.dumps(a)}}
        for i, (n, a) in enumerate(calls)]}}], "usage": {"prompt_tokens": 100, "completion_tokens": 10}}


SCRIPT = [
    message(calls=[("read_log", {"file": "wks07_revshell.log"})]),
    message(calls=[("handoff", {"summary": "reverse shell", "next_skill": "fruitshell", "cite": REVSHELL,
                                "evidence": [{"id": "E1", "quote": CONNECT}]})]),
    message(REPORT),
]


class Server(ThreadingHTTPServer):
    def __init__(self, script):
        super().__init__(("127.0.0.1", 0), Handler)
        self.script, self.requests = list(script), []


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append((self.path, body))
        data = json.dumps(self.server.script.pop(0)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


class EndToEnd(OperatorCase):
    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["--operator", str(self.root), "--state", str(self.state), *args])
        return code, out.getvalue(), err.getvalue()

    def test_run_against_a_server(self):
        srv = Server(SCRIPT)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        env = {"FLETCH_BASE_URL": f"http://127.0.0.1:{srv.server_port}/v1", "FLETCH_MODEL": "test-model"}
        old = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        try:
            code, out, err = self.cli("run", "Investigate", "wks07_revshell.log")
        finally:
            srv.shutdown()
            srv.server_close()
            for k, v in old.items():
                os.environ.pop(k) if v is None else os.environ.__setitem__(k, v)
        self.assertEqual(code, 0, err)
        self.assertIn("Verdict: malicious", out)
        self.assertIn("skills: triage -> fruitshell", err)
        path, body = srv.requests[0]
        self.assertEqual(path, "/v1/chat/completions")
        self.assertEqual(body["model"], "test-model")
        self.assertEqual(self.cli("audit", "verify")[0], 0)

    def test_lint_and_config_mistakes(self):
        self.assertEqual(self.cli("skills", "--lint")[0], 0)
        self.add_skill("broken", "---\nname: broken\ndescription: d\ntriggers: [abcd]\ntools: [nope]\n---\nx")
        code, out, _ = self.cli("skills", "--lint")
        self.assertEqual(code, 1)
        self.assertIn("unknown tool 'nope'", out)
        self.assertEqual(self.cli("run", "x")[0], 2)  # a run never starts on a broken operator folder

    def test_lebel_help_reaches_lebel(self):
        # argparse's REMAINDER used to drop a leading option, so `fletch lebel --help` was an error
        for args in (["lebel", "--help"], ["--debug", "lebel", "-h"], ["lebel", "run", "--help"]):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
                main(args)
            self.assertEqual(ctx.exception.code, 0, err.getvalue())
            self.assertIn("usage: fletch lebel", out.getvalue())

    def test_high_needs_a_reason(self):
        code, _, err = self.cli("run", "x", "--temperament", "high")
        self.assertEqual(code, 2)
        self.assertIn("requires a reason", err)


if __name__ == "__main__":
    unittest.main()
