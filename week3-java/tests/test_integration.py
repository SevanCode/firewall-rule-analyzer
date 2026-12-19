"""Automated Java CLI, JSON/ZIP and local Python HTTP integration tests."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from urllib.request import urlopen
from urllib.error import HTTPError
from zipfile import ZipFile
import io
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ui.app import Handler, JavaClient, ThreadingHTTPServer, link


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
        self.assertGreater(priorities[0], priorities[-1])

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
