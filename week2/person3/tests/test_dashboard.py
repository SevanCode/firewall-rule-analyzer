import unittest
from week2.rules_check import analyze
from week2.person3.dashboard import render_dashboard

class TestDashboard(unittest.TestCase):
    def test_counts(self):
        report=analyze(["-A INPUT -p tcp --dport 3389 -j ACCEPT","-A INPUT -j DROP"])
        s=report["summary"]
        self.assertEqual(sum(s["by_risk_category"].values()),2)
        self.assertEqual(sum(s["by_rule_type"].values()),2)
        self.assertEqual(sum(s["by_kind"].values()),s["total_findings"])
        self.assertIn("Parsed rules: 2",render_dashboard(report))

    def test_empty(self):
        report=analyze([])
        self.assertIn("Parsed rules: 0",render_dashboard(report))
