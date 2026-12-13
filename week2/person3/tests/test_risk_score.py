import unittest
from week2.rules_check import analyze
from week2.person3.risk_score import load_config, validate_config

class TestRiskScore(unittest.TestCase):
    def test_config(self):
        cfg=load_config()
        cfg["port_threshold"]=-1
        with self.assertRaises(ValueError):
            validate_config(cfg)

    def test_scoring(self):
        report=analyze([":INPUT DROP [0:0]","-A INPUT -p tcp --dport 3389 -j ACCEPT","-A INPUT -s 192.0.2.1 -p tcp --dport 22 -j ACCEPT"])
        self.assertEqual([r["risk_score"] for r in report["ranking"]],[40,0])
        cfg=load_config(); cfg["weights"]["risky_port"]=80
        report=analyze(["-A INPUT -p tcp --dport 3389 -j ACCEPT"],config=cfg)
        self.assertEqual(report["rules"][0]["risk_category"],"HIGH")

    def test_duplicate_identity(self):
        report=analyze(["-A INPUT -j ACCEPT","-A INPUT -j ACCEPT"])
        a,b=report["rules"]
        self.assertNotEqual(a["rule_id"],b["rule_id"])
        self.assertEqual(a["fingerprint"],b["fingerprint"])
