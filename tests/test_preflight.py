"""Error tolerance: near-miss suggestions, operator discovery, the model-server gate and `fletch doctor`.
Each test is a mistake someone made: a typo, one dash, a wrong folder, no server, a misspelt model, a small window."""

import contextlib
import errno
import io
import json
import os
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from fletch import config, preflight
from fletch.cli import main, suggest
from fletch.lebel.hive import bind_hint
from fletch.model import Model

from helpers import OperatorCase


def fake(routes: dict):
    """A server answering GET/POST paths from routes: path -> (status, json)."""

    class H(BaseHTTPRequestHandler):
        def _answer(self):
            if self.command == "POST":
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
            status, body = routes.get(self.path, (404, {"error": "not found"}))
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = _answer

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.stop = lambda: (srv.shutdown(), srv.server_close())
    return srv, f"http://127.0.0.1:{srv.server_port}/v1"


def ollama(num_ctx=None):
    params = f"num_ctx {num_ctx}\nstop <|im_end|>" if num_ctx else "stop <|im_end|>"
    return fake({"/api/version": (200, {"version": "0.13.1"}),
                 "/v1/models": (200, {"data": [{"id": "qwen3.5-4b:latest"}, {"id": "qwen3.5-4b-16k:latest"}]}),
                 "/api/show": (200, {"parameters": params})})


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Env:
    def __init__(self, **values):
        self.values = values

    def __enter__(self):
        self.old = {k: os.environ.get(k) for k in self.values}
        for k, v in self.values.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)

    def __exit__(self, *exc):
        for k, v in self.old.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)


def checks(model, **kw):
    found = preflight.server(model, **kw)
    return {c.level: c for c in reversed(found)}, found


FAST = 6  # seconds: Windows takes about 2 s to refuse a connection to a closed local port


class Suggestions(unittest.TestCase):
    OPTS = {"--lint", "--trials", "--only", "--mode", "-h", "--help"}

    def test_near_command(self):
        msg = "argument cmd: invalid choice: 'skils' (choose from 'init', 'doctor', 'skills', 'tools')"
        self.assertEqual(suggest(msg, self.OPTS), "did you mean skills?")

    def test_one_dash_bare_word_and_misspelt_flag(self):
        self.assertIn("-lint -> --lint", suggest("unrecognized arguments: -lint", self.OPTS))
        self.assertIn("lint -> --lint", suggest("unrecognized arguments: lint", self.OPTS))
        self.assertIn("--trails -> --trials", suggest("unrecognized arguments: --trails 3", self.OPTS))
        self.assertEqual(suggest("unrecognized arguments: zzz", self.OPTS), "")

    def test_the_cli_prints_the_hint(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as stop:
            main(["skills", "-lint"])
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("--lint", err.getvalue())


class OperatorFolder(OperatorCase):
    def setUp(self):
        super().setUp()
        self.cwd = os.getcwd()
        self.addCleanup(os.chdir, self.cwd)

    def test_missing_folder_says_what_to_do(self):
        empty = self.tmp / "empty"
        empty.mkdir()
        os.chdir(empty)
        with self.assertRaises(config.MissingOperator) as e:
            config.load("operator")
        self.assertIn("fletch init", str(e.exception))

    def test_a_folder_one_level_down_is_named(self):
        os.chdir(self.tmp)  # self.root is self.tmp/operator; look from a sibling that contains it one level down
        outer = self.tmp / "outer"
        (outer / "Fletch-main").mkdir(parents=True)
        (self.root).rename(outer / "Fletch-main" / "operator")
        os.chdir(outer)
        with self.assertRaises(config.MissingOperator) as e:
            config.load("operator")
        self.assertIn("Fletch-main", str(e.exception))

    def test_running_from_a_subfolder_uses_the_operator_folder_above(self):
        deep = self.tmp / "work" / "notes"
        deep.mkdir(parents=True)
        os.chdir(deep)
        self.assertIsNone(config.find_operator(deep, levels=1))
        os.chdir(self.tmp / "work")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["skills", "--lint"])
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn("using operator folder", err.getvalue())
        self.assertIn("lint: no problems", out.getvalue())


class Server(unittest.TestCase):
    def test_nothing_listening_fails_fast_with_exit_3(self):
        start = time.monotonic()
        by, _ = checks(Model(f"http://127.0.0.1:{free_port()}/v1", "m"))
        self.assertLess(time.monotonic() - start, FAST)
        self.assertEqual(by["fail"].code, 3)
        self.assertIn("nothing is listening", by["fail"].what)
        self.assertIn("FLETCH_BASE_URL", by["fail"].fix)

    def test_a_pasted_endpoint_is_corrected(self):
        by, _ = checks(Model("http://localhost:11434/v1/chat/completions", "m"))
        self.assertEqual(by["fail"].code, 2)
        self.assertIn('"http://localhost:11434/v1"', by["fail"].fix)

    def test_an_api_key_is_asked_for(self):
        srv, url = fake({"/v1/models": (401, {"error": "unauthorized"})})
        self.addCleanup(srv.stop)
        by, _ = checks(Model(url, "m"))
        self.assertIn("API key", by["fail"].what)
        self.assertIn("FLETCH_API_KEY", by["fail"].fix)

    def test_ollama_misspelt_model_names_the_near_one(self):
        srv, url = ollama(16384)
        self.addCleanup(srv.stop)
        by, _ = checks(Model(url, "qwen3.5-b4-16k"))
        self.assertEqual(by["fail"].code, 2)
        self.assertIn('FLETCH_MODEL', by["fail"].fix)  # export or $env:, by platform
        self.assertIn('"qwen3.5-4b-16k"', by["fail"].fix)
        self.assertNotIn(":latest?", by["fail"].fix)

    def test_ollama_needs_a_model_name(self):
        srv, url = ollama(16384)
        self.addCleanup(srv.stop)
        by, _ = checks(Model(url, ""))
        self.assertIn("FLETCH_MODEL is unset", by["fail"].what)

    def test_ollama_default_window_is_flagged_with_the_modelfile_fix(self):
        srv, url = ollama(None)
        self.addCleanup(srv.stop)
        with Env(OLLAMA_CONTEXT_LENGTH=None):
            by, all_ = checks(Model(url, "qwen3.5-4b"))
        self.assertNotIn("fail", by)
        self.assertIn("context window 4096", by["warn"].what)
        self.assertIn("PARAMETER num_ctx 16384", by["warn"].fix)
        self.assertIn("ollama create", by["warn"].fix)

    def test_ollama_with_a_big_enough_window_passes(self):
        srv, url = ollama(16384)
        self.addCleanup(srv.stop)
        _, all_ = checks(Model(url, "qwen3.5-4b-16k"))
        self.assertEqual({c.level for c in all_}, {"ok"})
        self.assertTrue(any("16384" in c.what for c in all_))

    def test_vllm_and_llamacpp_windows_are_read(self):
        srv, url = fake({"/v1/models": (200, {"data": [{"id": "glm", "max_model_len": 8192}]})})
        self.addCleanup(srv.stop)
        by, _ = checks(Model(url, "glm"))
        self.assertIn("8192", by["warn"].what)
        self.assertIn("--max-model-len", by["warn"].fix)
        srv2, url2 = fake({"/v1/models": (200, {"data": [{"id": "q"}]}),
                           "/props": (200, {"default_generation_settings": {"n_ctx": 32768}})})
        self.addCleanup(srv2.stop)
        _, all_ = checks(Model(url2, "q"))
        self.assertTrue(any("32768" in c.what and c.level == "ok" for c in all_))

    def test_a_server_without_a_models_list_still_passes(self):
        srv, url = fake({})  # every path 404, as some minimal servers do
        self.addCleanup(srv.stop)
        _, all_ = checks(Model(url, "m"))
        self.assertNotIn("fail", {c.level for c in all_})


class Gate(OperatorCase):
    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["--operator", str(self.root), "--state", str(self.state), *args])
        return code, out.getvalue(), err.getvalue()

    def test_run_and_bench_stop_in_seconds_without_a_server(self):
        with Env(FLETCH_BASE_URL=f"http://127.0.0.1:{free_port()}/v1", FLETCH_MODEL="m"):
            for args in (("run", "check", "auth.log"), ("bench", "--only", "01")):
                start = time.monotonic()
                code, out, err = self.cli(*args)
                self.assertEqual(code, 3, err)
                self.assertLess(time.monotonic() - start, FAST)
                self.assertIn("nothing is listening", err)
                self.assertNotIn("[unverified", err)
        self.assertFalse((self.state / "runs").exists())  # nothing ran, nothing was recorded

    def test_report_build_points_at_no_model(self):
        case = self.tmp / "case.toml"
        case.write_text("")
        with Env(FLETCH_BASE_URL=f"http://127.0.0.1:{free_port()}/v1", FLETCH_MODEL="m"):
            code, _, err = self.cli("report", "build", str(case))
        self.assertEqual(code, 3)
        self.assertIn("--no-model", err)

    def test_doctor(self):
        srv, url = ollama(16384)
        self.addCleanup(srv.stop)
        with Env(FLETCH_BASE_URL=url, FLETCH_MODEL="qwen3.5-4b-16k"):
            code, out, _ = self.cli("doctor")
        self.assertEqual(code, 0, out)
        self.assertIn("all checks passed", out)
        self.assertIn("context window 16384", out)
        with Env(FLETCH_BASE_URL=url, FLETCH_MODEL="qwen3.5-b4"):
            code, out, _ = self.cli("doctor")
        self.assertEqual(code, 1)
        self.assertIn("FAIL", out)
        self.assertIn("did you mean", out)


class Lebel(unittest.TestCase):
    def test_a_taken_port_names_the_next_free_one(self):
        with socket.socket() as held:
            held.bind(("127.0.0.1", 0))
            held.listen()
            port = held.getsockname()[1]
            with socket.socket() as again:
                try:
                    again.bind(("127.0.0.1", port))
                    self.skipTest("this platform let two sockets bind one port")
                except OSError as exc:
                    self.assertRegex(bind_hint("127.0.0.1", port, exc), r"next free port is \d+")

    def test_a_low_port_without_root(self):
        hint = bind_hint("127.0.0.1", 22, PermissionError(errno.EACCES, "Permission denied"))
        self.assertIn("port = 8022", hint)


if __name__ == "__main__":
    unittest.main()
