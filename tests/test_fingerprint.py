import csv
import datetime
import json
import tempfile
import unittest
from pathlib import Path

from fletch import report
from fletch.fingerprint import Intel
from fletch.model import Reply, call

from helpers import DATA, OperatorCase, tools

ROWS = [  # type, value, confidence, framework, review_by
    ("user_agent", "alpha-agent/2.0", "high", "alpha", ""),
    ("domain", "alpha-c2.example", "high", "alpha", ""),
    ("ipv4", "198.51.100.7", "medium", "alpha", ""),
    ("ipv4", "198.51.100.8", "high", "beta", ""),
    ("ipv4", "198.51.100.9", "high", "beta", ""),
    ("domain", "dnslog.cn", "high", "alpha", ""),
    ("domain", "dnslog.cn", "high", "gamma", ""),
    ("string", "lowpriv", "medium", "gamma", ""),
    ("file_path", "/opt/old-tool/", "high", "delta", "2026-01-01"),
    ("port", "8787", "high", "alpha", ""),
]


def intel_dir(rows=ROWS) -> Path:
    root = Path(tempfile.mkdtemp())
    d = root / "intel" / "agentic-attack-detections"
    d.mkdir(parents=True)
    with open(d / "indicators.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["type", "value", "confidence", "context", "actor", "source", "source_url", "reported",
                    "review_by", "framework"])
        for t, v, c, fw, rb in rows:
            w.writerow([t, v, c, "", "", "Src", f"https://example.org/{fw}", "2026-11-01", rb, fw])
    (d / "SOURCE.toml").write_text('commit = "abc123"\n[frameworks]\nalpha = "Alpha Framework"\n')
    return root


class Matching(unittest.TestCase):
    def setUp(self):
        self.intel = Intel(intel_dir(), today=datetime.date(2026, 12, 11))

    def attr(self, text):
        return {a.framework: a for a in self.intel.attribute(self.intel.scan(text, "R1:E1"))}

    def test_two_distinct_indicators_with_a_high_non_address_is_likely(self):
        a = self.attr("GET / UA=alpha-agent/2.0\nquery alpha-c2.example")["alpha"]
        self.assertEqual((a.level, a.name), ("likely", "Alpha Framework"))

    def test_one_indicator_is_only_possible(self):
        self.assertEqual(self.attr("UA=Alpha-Agent/2.0")["alpha"].level, "possible")  # case-insensitive

    def test_addresses_alone_are_never_likely(self):
        b = self.attr("conn 198.51.100.8 and 198.51.100.9")["beta"]
        self.assertEqual(b.level, "possible")
        self.assertIn("infrastructure overlap", b.note)
        self.assertEqual(self.attr("conn 198.51.100.80"), {})  # whole tokens only

    def test_shared_indicators_split_and_do_not_make_likely(self):
        found = self.attr("lookup x.dnslog.cn\nlookup alpha-c2.example")
        self.assertEqual(found["alpha"].level, "possible")  # the second hit is shared with gamma
        self.assertEqual(found["gamma"].score, 1.5)

    def test_short_text_needs_a_whole_word(self):
        self.assertIn("gamma", self.attr("user lowpriv logged in"))
        self.assertEqual(self.attr("user lowprivileged logged in"), {})

    def test_ports_are_ignored_and_stale_is_downgraded(self):
        self.assertEqual(self.attr("listening on 8787"), {})
        [m] = self.attr("ls /opt/old-tool/bin")["delta"].matches
        self.assertEqual((m.confidence, m.stale), ("medium", True))

    def test_two_close_frameworks_are_not_separable(self):
        rows = ROWS + [("user_agent", "beta-agent/1.0", "high", "beta", ""), ("domain", "beta.example", "high", "beta", "")]
        intel = Intel(intel_dir(rows))
        found = intel.attribute(intel.scan("alpha-agent/2.0 alpha-c2.example beta-agent/1.0 beta.example", "R1:E1"))
        self.assertTrue(all(a.level == "possible" for a in found[:2]))
        self.assertIn("not separable", found[0].note)


class PinnedData(unittest.TestCase):
    def test_the_shipped_set_attributes_artex_and_is_quiet_on_the_starter_logs(self):
        intel = Intel(DATA)
        self.assertGreater(len(intel.indicators), 1500)
        self.assertIn("7379bf02c6a9", intel.pinned())
        found = intel.attribute(intel.scan(
            "2026-11-20T10:00:00Z GET /api user_agent=artex-readonly/1.0\nDNS query nginxmysql.com", "R1:E1"))
        self.assertEqual((found[0].framework, found[0].level), ("artex", "likely"))
        for log in sorted((DATA / "sample_logs").glob("*")):
            with self.subTest(log=log.name):
                self.assertEqual(intel.scan(log.read_text(encoding="utf-8"), log.name), [])


class InReport(OperatorCase):
    def test_report_carries_framework_attribution(self):
        (self.root / "sample_logs" / "edge.log").write_text(
            "2026-11-20T10:00:00Z web01 GET /admin ua=artex-readonly/1.0 src=203.0.113.9\n"
            "2026-11-20T10:00:02Z res01 query nginxmysql.com from 10.0.0.5\n")
        r = self.runner([tools(call("read_log", file="edge.log")),
                         Reply("Summary: x\nEvidence:\n- [E1:L1] an ARTEX user agent\nVerdict: suspicious\n"
                               "Next steps:\n- [read] more")])
        from fletch.runner import save
        rec = save(r.run("Review edge.log"), self.state, r.skills)
        case = self.tmp / "case.toml"
        case.write_text(report.init_case([str(rec)]))
        from fletch import config
        md, data = report.build(case, config.load(self.root), state=self.state)
        self.assertIn("## Framework attribution", md)
        self.assertIn("ARTEX: likely", md)
        self.assertIn("crowdstrike.com", md)
        self.assertEqual(data["facts"]["attribution"][0]["framework"], "artex")

    def test_tool_lookup(self):
        r = self.runner([tools(call("check_indicator", value="nginxmysql.com")),
                         Reply("Summary: x\nEvidence:\n- none\nVerdict: unknown\nNext steps:\n- [read] more")])
        run = r.run("look it up")
        out = run.evidence.records["E1"].text
        self.assertIn("framework=artex", out)
        self.assertIn("exact:", out)


if __name__ == "__main__":
    unittest.main()
