import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from week2.rules_check import analyze
from week2.person3.exporter import export_report, load_report

class TestExporter(unittest.TestCase):
    def test_roundtrip(self):
        report=analyze(["-A INPUT -p tcp --dport 3389 -j ACCEPT"])
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"output/report.json"
            export_report(report,path)
            loaded=load_report(path)
            self.assertEqual(report,loaded)
            self.assertTrue(loaded["findings"][0]["rule_ids"])
            self.assertTrue(loaded["findings"][0]["why"])

    def test_invalid_report(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"bad.json"; path.write_text("{}")
            with self.assertRaises(ValueError):
                load_report(path)
