import unittest
from week2.person2.parser import scan
from week2.person1.redundancy import detect_policy_redundancy

class TestRedundancy(unittest.TestCase):
    def test_cases(self):
        cases = [
            ([":INPUT DROP [0:0]", "-A INPUT -p tcp --dport 23 -j DROP"], [2]),
            ([":INPUT DROP [0:0]", "-A INPUT -p tcp --dport 23 -j DROP", "-A INPUT -j ACCEPT"], []),
            ([":INPUT DROP [0:0]", "-A INPUT -p tcp --dport 23 -j DROP", "-A INPUT -p tcp --dport 443 -j ACCEPT"], [2]),
            ([":INPUT DROP [0:0]", "-A INPUT -p tcp --dport 20:100 -j DROP", "-A INPUT -p tcp --dport 80:120 -j ACCEPT"], []),
            ([":OUTPUT ACCEPT [0:0]", "-A OUTPUT -j ACCEPT"], [2]),
            ([":INPUT DROP [0:0]", "-A INPUT -j REJECT"], []),
            (["-A INPUT -j DROP"], []),
            ([":INPUT DROP [0:0]", "-A INPUT -j DROP", "-A INPUT -j LOG"], []),
            ([":INPUT DROP [0:0]", "-A INPUT -j DROP", "unknown"], []),
            ([":INPUT DROP [0:0]", "-A INPUT -i eth+ -j DROP", "-A INPUT -i eth0 -j ACCEPT"], []),
            ([":INPUT DROP [0:0]", "-A INPUT -i eth0 -j DROP", "-A INPUT -i wlan0 -j ACCEPT"], [2]),
            ([], []),
        ]
        for lines, expected in cases:
            with self.subTest(lines=lines):
                rules, policies, skipped = scan(lines)
                self.assertEqual([f.lines[0] for f in detect_policy_redundancy(rules, policies, skipped)],expected)
