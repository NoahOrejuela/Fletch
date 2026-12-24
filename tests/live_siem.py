"""The SIEM adapter against real software in containers, for CI: FLETCH_LIVE=1 python tests/live_siem.py

Real tools run through Fletch's registry, `fletch siem send` ships what they did, and each SIEM is then asked, through
its own interface, what it knows. unittest discovery does not pick this file up."""

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from fletch import audit, config, siem  # noqa: E402
from fletch.scope import ScopeViolation, load_scope  # noqa: E402
from fletch.tools import Registry  # noqa: E402

VECTOR, ELASTIC, WAZUH = "timberio/vector:0.43.1-debian", "docker.elastic.co/elasticsearch/elasticsearch:8.17.0", "wazuh/wazuh-manager:4.9.2"
TOKEN, PASSWORD = "11111111-2222-3333-4444-" + os.urandom(6).hex(), "Pw-" + os.urandom(8).hex()


def sh(*cmd, ok=True, inp=None):
    r = subprocess.run(cmd, input=inp, capture_output=True, text=True, timeout=400)
    if ok and r.returncode:
        raise AssertionError(f"{cmd}: {r.stdout[-2000:]} {r.stderr[-2000:]}")
    return r


def until(what, check, seconds=180):
    end, last = time.monotonic() + seconds, None
    while time.monotonic() < end:
        try:
            if (got := check()):
                return got
        except (OSError, AssertionError, ValueError, KeyError) as exc:
            last = exc
        time.sleep(3)
    raise AssertionError(f"{what} did not happen in {seconds} s; last: {last}")


class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.dir, True)
        cls.op, cls.state = cls.dir / "operator", cls.dir / "state"
        shutil.copytree(ROOT / "fletch" / "data" / "operator", cls.op)
        (cls.op / "scope.toml").write_text('assets = ["localhost"]\n')
        # what Fletch does: a read, a change that works, one that is refused, and a host out of scope
        log, op = audit.Audit(cls.state / "audit.jsonl"), config.load(cls.op)
        reg = Registry(op.tools, op.root, op.levels["high"], scope=load_scope(cls.op / "scope.toml"),
                       on_call=lambda rec: log.write("tool", **rec, case="live"))
        victim = cls.dir / "bad.bin"
        victim.write_text("evil")
        every = frozenset(op.tools)
        reg.call("host_iam", {"host": "localhost"}, every)
        cls.first = reg.call("quarantine_file", {"host": "localhost", "path": str(victim)}, every)[0]  # needs root: may fail, and is told
        reg.call("block_destination", {"host": "localhost", "address": "203.0.113.66"}, every)
        reg.call("isolate_host", {"host": "localhost"}, every)
        try:
            reg.call("host_iam", {"host": "dc01"}, every)
        except ScopeViolation:
            pass

    def ship(self, text, **env):
        (self.op / "siem.toml").write_text(text)
        r = subprocess.run([sys.executable, "-m", "fletch", "--operator", str(self.op), "--state", str(self.state), "siem", "send"],
                           cwd=ROOT, env={**os.environ, **env}, capture_output=True, text=True)
        print(r.stdout, r.stderr)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def container(self, name, *args):
        sh("docker", "rm", "-f", name, ok=False)
        self.addCleanup(sh, "docker", "rm", "-f", name, ok=False)
        sh("docker", "run", "-d", "--name", name, *args)

    def test_splunk_protocol(self):
        conf = self.dir / "vector.yaml"
        conf.write_text(f"sources:\n  hec:\n    type: splunk_hec\n    address: 0.0.0.0:8088\n    valid_tokens: ['{TOKEN}']\n"
                        "sinks:\n  out:\n    type: console\n    inputs: [hec]\n    encoding: {codec: json}\n")
        self.container("vec", "-p", "127.0.0.1:8088:8088", "-v", f"{conf}:/etc/vector/vector.yaml:ro", VECTOR)
        text = '[[siem]]\nname = "splunk"\ntype = "splunk"\nurl = "http://127.0.0.1:8088"\ntoken_env = "T"\nstart = "beginning"\n'
        until("the receiver", lambda: urllib.request.urlopen("http://127.0.0.1:8088/services/collector/health", timeout=3).status == 200)
        (self.op / "siem.toml").write_text(text)
        bad = subprocess.run([sys.executable, "-m", "fletch", "--operator", str(self.op), "--state", str(self.state), "siem", "test"],
                             cwd=ROOT, env={**os.environ, "T": "wrong"}, capture_output=True, text=True)
        print("wrong token:", bad.returncode, bad.stderr)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("5 event(s)", self.ship(text, T=TOKEN))
        lines = until("events", lambda: [json.loads(ln) for ln in sh("docker", "logs", "vec").stdout.splitlines() if '"fletch' in ln or "isolate_host" in ln])
        print(json.dumps(lines[-1])[:900])
        whole = json.dumps(lines)
        for want in ("host_iam", "block_destination", "isolate_host", "scope_violation", "fletch:audit"):
            self.assertIn(want, whole)

    def test_elasticsearch(self):
        self.container("es", "-p", "127.0.0.1:9200:9200", "-m", "2g", "-e", "discovery.type=single-node", "-e", f"ELASTIC_PASSWORD={PASSWORD}", ELASTIC)
        ca = self.dir / "ca.crt"
        until("its certificate", lambda: sh("docker", "cp", "es:/usr/share/elasticsearch/config/certs/http_ca.crt", str(ca)).returncode == 0)
        tls = siem.tls(str(ca))
        basic = "Basic " + base64.b64encode(f"elastic:{PASSWORD}".encode()).decode()

        def ask(method, path, body=None):
            req = urllib.request.Request("https://localhost:9200" + path, json.dumps(body).encode() if body else None,
                                         {"Authorization": basic, "Content-Type": "application/json"}, method=method)
            with urllib.request.urlopen(req, timeout=30, context=tls) as r:
                return json.loads(r.read())
        until("Elasticsearch", lambda: ask("GET", "/_cluster/health")["status"] in ("green", "yellow"))
        key = ask("POST", "/_security/api_key", {"name": "fletch", "role_descriptors": {"w": {"indices": [
            {"names": ["logs-fletch.*"], "privileges": ["auto_configure", "create_doc"]}]}}})["encoded"]
        text = (f'[[siem]]\nname = "elastic"\ntype = "elastic"\nurl = "https://localhost:9200"\ntoken_env = "K"\nca_file = "{ca}"\n'
                'start = "beginning"\n')
        with self.assertRaisesRegex(siem.Unavailable, "CERTIFICATE_VERIFY_FAILED"):  # without ca_file its CA is a stranger
            siem.test(siem.Destination("x", "elastic", url="https://localhost:9200", token_env="PATH"))
        self.assertIn("5 event(s)", self.ship(text, K=key))
        (self.state / "siem" / "elastic.json").unlink()  # as if the answer had been lost: everything goes out again
        self.ship(text, K=key)
        ask("POST", "/logs-fletch.audit-default/_refresh")
        hits = ask("GET", "/logs-fletch.audit-default/_search?size=50")["hits"]
        print(json.dumps(hits["hits"][1]["_source"], indent=1)[:2500])
        self.assertEqual(hits["total"]["value"], 5)  # once each
        found = ask("POST", "/logs-fletch.audit-default/_search", {"query": {"bool": {"filter": [
            {"term": {"event.kind": "alert"}}, {"term": {"fletch.status": "scope_violation"}}, {"term": {"host.name": "dc01"}}]}}})
        self.assertEqual(found["hits"]["total"]["value"], 1)
        self.assertFalse((self.state / "siem" / "elastic.refused.jsonl").exists())

    def test_wazuh(self):
        shared = self.dir / "shared"
        shared.mkdir()
        shared.chmod(0o755)
        self.container("wz", "-v", f"{shared}:/fletch", WAZUH)
        until("the manager", lambda: "wazuh-analysisd is running" in sh("docker", "exec", "wz", "/var/ossec/bin/wazuh-control", "status", ok=False).stdout)
        out = shared / "siem.json"
        out.touch(mode=0o644)
        rules = ROOT / "fletch" / "data" / "siem" / "wazuh_fletch_rules.xml"
        sh("docker", "cp", str(rules), "wz:/var/ossec/etc/rules/fletch_rules.xml")
        sh("docker", "exec", "-i", "wz", "sh", "-c", "chown root:wazuh /var/ossec/etc/rules/fletch_rules.xml; chmod 660 /var/ossec/etc/rules/fletch_rules.xml;"
           " cat >> /var/ossec/etc/ossec.conf",
           inp="\n<ossec_config>\n  <localfile>\n    <log_format>json</log_format>\n    <location>/fletch/siem.json</location>\n  </localfile>\n</ossec_config>\n")
        print(sh("docker", "exec", "wz", "/var/ossec/bin/wazuh-control", "restart").stdout[-400:])
        until("the file being watched", lambda: "Analyzing file: '/fletch/siem.json'" in sh("docker", "exec", "wz", "cat", "/var/ossec/logs/ossec.log").stdout)
        time.sleep(5)
        text = f'[[siem]]\nname = "wazuh"\ntype = "wazuh"\npath = "{out}"\nstart = "beginning"\n'
        self.assertIn("5 event(s)", self.ship(text))
        log = self.state / "audit.jsonl"  # someone changes the log: cuts what was sent, and adds a line of their own
        whole = log.read_text()
        self.addCleanup(log.write_text, whole)
        log.write_text("".join(whole.splitlines(keepends=True)[:2]))
        self.ship(text)

        def alerts():
            lines = sh("docker", "exec", "wz", "cat", "/var/ossec/logs/alerts/alerts.json").stdout.splitlines()
            got = {a["rule"]["id"]: a for a in map(json.loads, lines) if a["rule"]["id"].startswith("1175")}
            return got if "117504" in got and "117505" in got else None
        got = until("the alerts", alerts, 90)
        for i, a in sorted(got.items()):
            print(i, a["rule"]["level"], a["rule"]["description"], json.dumps(a["data"])[:300])
        self.assertIn("117503", got)  # the isolation
        self.assertIn("scope_violation", json.dumps(got["117505"]))


if __name__ == "__main__":
    if os.environ.get("FLETCH_LIVE") != "1":
        sys.exit("this starts containers; set FLETCH_LIVE=1")
    unittest.main(verbosity=2)
