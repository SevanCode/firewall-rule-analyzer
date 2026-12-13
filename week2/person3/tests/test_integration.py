import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from week2.rules_check import analyze
from week2.person2.parser import read_rules_file

ROOT=Path(__file__).resolve().parents[3]

class TestIntegration(unittest.TestCase):
    def test_original_sample(self):
        report=analyze(read_rules_file(ROOT/"week2/rules_sample.txt"))
        self.assertEqual(report["summary"]["parsed_rules"],57)
        self.assertEqual(report["summary"]["by_kind"],{"risky_port":2,"conflict":1,"duplicate":2,"shadowed":4,"broad_source":2,"broad_ports":2,"policy_redundant":24})
        self.assertEqual({f["lines"][-1] for f in report["findings"] if f["kind"]=="shadowed"},{36,39,46,62})

    def test_cli(self):
        def run(*args, **kwargs):
            return subprocess.run([sys.executable,"week2/rules_check.py",*args],cwd=ROOT,capture_output=True,text=True,**kwargs)
        with TemporaryDirectory() as tmp:
            output=str(Path(tmp)/"before.json")
            result=run("week2/rules_sample.txt","--export",output,"--summary")
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn("Parsed rules: 57",result.stdout)
            result=run("week2/person3/examples/rules_updated.txt","--compare",output,"--summary")
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn("ANALYSIS COMPARISON",result.stdout)
        result=run("-","--summary",input="-A INPUT -j DROP\n")
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn("Parsed rules: 1",result.stdout)
        self.assertNotEqual(run("missing.txt").returncode,0)
        self.assertNotEqual(run("week2/rules_sample.txt","--port-threshold","-1").returncode,0)
        self.assertEqual(run("week2/rules_sample.txt","--fail-on","high").returncode,3)
