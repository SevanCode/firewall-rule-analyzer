"""Automated Java CLI, JSON/ZIP and local Python HTTP integration tests."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from urllib.request import urlopen, Request
from urllib.error import HTTPError
from zipfile import ZipFile
import io
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ui.app import Handler, JavaClient, ThreadingHTTPServer, link, UPLOAD_TOKEN


class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.store = Path(cls.tmp.name) / "snapshots"
        cls.client = JavaClient(cls.store)
        original = ROOT / "samples/rules_sample.txt"
        changed = ROOT / "samples/rules_changed.txt"
        cls.client.call("save", "web", "original", str(original))
        cls.client.call("save", "web", "changed", str(changed))
        cls.client.call("save", "database", "original", str(original))
        Handler.client = cls.client
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()
        cls.tmp.cleanup()

    def get(self, **query):
        with urlopen(self.url + link(**query), timeout=90) as response:
            return response.read(), response.headers

    def test_01_snapshot_list_and_report(self):
        data = self.client.json("list")
        self.assertEqual({s["systemId"]: len(s["snapshots"]) for s in data["systems"]},
                         {"database": 1, "web": 2})
        report = self.client.json("report", "web", "original")
        self.assertEqual(report["summary"]["ruleCount"], 57)
        line33 = next(r for r in report["rankedRules"] if r["rule"]["lineNumber"] == 33)
        self.assertEqual(line33["risk"]["score"], 25)
        self.assertIn("broad_source", [f["kind"] for f in line33["risk"]["findings"]])

    def test_02_snapshot_comparison(self):
        report = self.client.json("compare", "web", "original", "web", "changed")
        self.assertEqual(report["counts"]["ADDED"], 2)
        exposures = report["rankedNewExposures"]
        self.assertGreaterEqual(len(exposures), 2)
        priorities = [x["exposurePriority"] for x in exposures]
        self.assertEqual(priorities, sorted(priorities, reverse=True))
        self.assertEqual(priorities, [65.0, 65.0])
        self.assertTrue(all(x["afterRisk"]["scoreComponents"]["risky_port"] == 40 for x in exposures))

    def test_03_evidence_integrity(self):
        raw = (ROOT / "samples/rules_sample.txt").read_bytes()
        with ZipFile(io.BytesIO(self.client.evidence("web", "original"))) as z:
            self.assertEqual(set(z.namelist()), {"raw.rules", "parsed.json",
                                                 "analysis.json", "manifest.json"})
            self.assertEqual(z.read("raw.rules"), raw)
            manifest = json.loads(z.read("manifest.json"))
            for name, info in manifest["files"].items():
                self.assertEqual(hashlib.sha256(z.read(name)).hexdigest(), info["sha256"])
                self.assertEqual(len(z.read(name)), info["bytes"])
            self.assertEqual(len(json.loads(z.read("parsed.json"))["rules"]), 57)

    def test_04_combined_system_separation(self):
        report = self.client.json("combine", "database", "original",
                                  "web", "original", "web", "changed")
        self.assertEqual(report["systemCount"], 2)
        self.assertEqual(report["snapshotCount"], 3)
        self.assertEqual({s["systemId"]: len(s["snapshots"]) for s in report["systems"]},
                         {"database": 1, "web": 2})

    def test_05_invalid_input_and_overwrite(self):
        with self.assertRaises(ValueError):
            self.client.call("save", "web", "original", str(ROOT / "samples/rules_changed.txt"))
        with self.assertRaises(ValueError):
            self.client.call("report", "../outside", "original")
        with self.assertRaises(ValueError):
            self.client.call("investigate", "web", "original", "0")

    def test_06_report_no_overwrite(self):
        path = Path(self.tmp.name) / "report.json"
        prefix = self.client.prefix + ["--output", str(path), "report", "web", "original"]
        self.assertEqual(subprocess.run(prefix, capture_output=True).returncode, 0)
        original = path.read_bytes()
        self.assertNotEqual(subprocess.run(prefix, capture_output=True).returncode, 0)
        self.assertEqual(path.read_bytes(), original)

    def test_07_configurable_prefix(self):
        client = JavaClient(self.store, min_prefix=16)
        report = client.json("report", "web", "original")
        line33 = next(r for r in report["rankedRules"] if r["rule"]["lineNumber"] == 33)
        self.assertNotIn("broad_source", [f["kind"] for f in line33["risk"]["findings"]])

    def test_08_browser_rule_ranking_and_filter(self):
        data, headers = self.get(view="analysis", snapshot="web/original")
        self.assertIn(b"Risk ranking", data)
        self.assertIn(b"Download evidence ZIP", data)
        self.assertIn("text/html", headers["Content-Type"])
        filtered, _ = self.get(view="analysis", snapshot="web/original", q="33", risk="LOW")
        self.assertIn(b"line=33", filtered)

    def test_09_browser_investigation_cleanup_comparison(self):
        data, _ = self.get(view="investigate", snapshot="web/original", line=33)
        self.assertIn(b"Rule investigation", data)
        self.assertIn(b"broad_source", data)
        data, _ = self.get(view="cleanup", snapshot="web/original")
        self.assertIn(b"Redundancy groups", data)
        data, _ = self.get(view="compare", snapshot="web/original", second="web/changed")
        self.assertIn(b"Potential new exposures, ranked", data)

    def test_10_browser_downloads_and_combined(self):
        data, headers = self.get(view="analysis", snapshot="web/original", download="json")
        self.assertEqual(json.loads(data)["reportType"], "analysis")
        self.assertIn("attachment", headers["Content-Disposition"])
        data, _ = self.get(view="evidence", snapshot="web/original")
        with ZipFile(io.BytesIO(data)) as z:
            self.assertEqual(z.read("raw.rules"), (ROOT / "samples/rules_sample.txt").read_bytes())
        data, _ = self.get(view="combined", download="json")
        self.assertEqual(json.loads(data)["systemCount"], 2)

    def test_11_browser_rejects_unknown_snapshot(self):
        with self.assertRaises(HTTPError) as context:
            self.get(view="analysis", snapshot="../outside")
        self.assertEqual(context.exception.code, 400)

    def post_file(self, name, raw, filename="rules.txt", system="uploaded", token=UPLOAD_TOKEN,
                  origin=None):
        boundary = "----firewall-test-upload-boundary"
        parts = []
        for field, value in (("system", system), ("snapshot", name), ("token", token)):
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{field}"\r\n\r\n{value}\r\n'.encode())
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\nContent-Type: text/plain\r\n\r\n'.encode()
                     + raw + b"\r\n")
        parts.append(f"--{boundary}--\r\n".encode())
        headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
        if origin:
            headers["Origin"] = origin
        req = Request(self.url + "/upload", data=b"".join(parts), headers=headers)
        with urlopen(req, timeout=90) as response:
            return response.read(), response.geturl()

    def test_12_browser_upload_from_empty_store(self):
        raw = b"*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 3389 -j ACCEPT\nCOMMIT\n"
        with tempfile.TemporaryDirectory() as folder:
            Handler.client = JavaClient(Path(folder) / "fresh")
            try:
                empty, _ = self.get(view="analysis")
                self.assertIn(b"Upload &amp; analyze", empty)
                self.assertIn(b"No saved snapshots yet", empty)
                page, url = self.post_file("monday", raw, origin=self.url)
                self.assertIn("uploaded%2Fmonday", url)
                self.assertIn(b"Risk ranking", page)
                self.assertIn(b"broad_source", page)
                self.assertIn(b"risky_port", page)
                data = Handler.client.json("report", "uploaded", "monday")
                risk = data["rankedRules"][0]["risk"]
                self.assertEqual(risk["score"], 65)
                self.assertEqual(risk["scoreComponents"], {"broad_source":25, "risky_port":40})
                self.assertEqual({f["kind"] for f in risk["findings"]}, {"broad_source","risky_port"})
                with ZipFile(io.BytesIO(Handler.client.evidence("uploaded", "monday"))) as z:
                    self.assertEqual(z.read("raw.rules"), raw)
                investigation, _ = self.get(view="investigate", snapshot="uploaded/monday", line=3)
                self.assertIn(b"Scoring explanation", investigation)
                self.assertIn(b"All findings involving this rule", investigation)
            finally:
                Handler.client = self.client

    def test_13_upload_rejects_invalid_or_existing_snapshots(self):
        valid = b"-A INPUT -p tcp --dport 443 -j ACCEPT\n"
        before = self.client.json("list")
        for name, raw, options in (
            ("original", valid, {"system":"web"}),
            ("bad", b"not a firewall", {}),
            ("bad", valid, {"filename":"rules.exe"}),
            ("bad", valid, {"system":"../outside"}),
            ("bad", b"", {}),
            ("bad", b"\x00", {}),
            ("bad", b"a" * (257*1024), {}),
            ("bad", valid * 501, {}),
        ):
            with self.assertRaises(HTTPError) as context:
                self.post_file(name, raw, **options)
            self.assertEqual(context.exception.code, 400)
        with self.assertRaises(HTTPError) as context:
            self.post_file("bad", valid, token="wrong")
        self.assertEqual(context.exception.code, 403)
        with self.assertRaises(HTTPError) as context:
            self.post_file("bad", valid, origin="http://example.invalid")
        self.assertEqual(context.exception.code, 403)
        self.assertEqual(self.client.json("list"), before)

    def test_14_policy_warning_and_skipped_entries(self):
        raw = b"*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 443 -j ACCEPT\nINVALID\nCOMMIT\n"
        page, _ = self.post_file("policy", raw)
        self.assertIn(b"Permissive default policy", page)
        self.assertIn(b"Skipped input (1)", page)
        data = self.client.json("report", "uploaded", "policy")
        self.assertEqual(data["summary"]["policyFindingCount"], 1)
        self.assertEqual(data["policyFindings"][0]["scope"], "filter/INPUT")
        self.assertEqual(data["summary"]["skippedCount"], 1)

    def test_15_unrestricted_findings_and_context_retained(self):
        raw = b"*filter\n:INPUT DROP [0:0]\n-A INPUT -j ACCEPT\n-A INPUT -j ACCEPT\nCOMMIT\n"
        self.post_file("context", raw)
        report = self.client.json("report", "uploaded", "context")
        rules = {r["rule"]["lineNumber"]:r for r in report["rankedRules"]}
        self.assertEqual(rules[3]["risk"]["rawScore"], 110)
        self.assertEqual(rules[3]["risk"]["score"], 100)
        self.assertEqual({f["kind"] for f in rules[3]["risk"]["findings"]},
                         {"unrestricted_accept","broad_source","broad_protocol","broad_ports","risky_port"})
        self.assertIn("duplicate", {f["kind"] for f in rules[3]["relatedFindings"]})
        self.assertIn("shadowed", {f["kind"] for f in rules[3]["relatedFindings"]})
        data, _ = self.get(view="investigate", snapshot="uploaded/context", line=3)
        self.assertIn(b"Composite summary", data)
        self.assertIn(b"related rule (context)", data)
        self.assertIn(b"final score capped at 100", data)


if __name__ == "__main__":
    unittest.main(verbosity=2)
