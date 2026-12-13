import unittest
from week2.person2.parser import scan
from week2.person1.shadowing import network_covers, detect_shadowing, rule_covers

class TestShadowing(unittest.TestCase):
    def test_networks(self):
        self.assertTrue(network_covers("192.0.2.0/24", "192.0.2.10/32"))
        self.assertFalse(network_covers("192.0.2.0/24", "192.0.3.10/32"))
        self.assertFalse(network_covers("192.0.2.0/24", "2001:db8::/32"))

    def test_cases(self):
        cases = [
            ("-A INPUT -p tcp -j ACCEPT", "-A INPUT -p tcp --dport 22 -j DROP", True),
            ("-A INPUT -p tcp --dport 20:80 -j DROP", "-A INPUT -p tcp --dport 70:100 -j ACCEPT", False),
            ("-A INPUT -p tcp -j ACCEPT", "-A INPUT -p udp -j DROP", False),
            ("-A INPUT -j ACCEPT", "-A OUTPUT -j DROP", False),
            ("-A INPUT -i lo -j ACCEPT", "-A INPUT -j DROP", False),
            ("-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", "-A INPUT -m conntrack --ctstate ESTABLISHED -j DROP", True),
            ("-A INPUT -d 192.0.2.0/24 -j DROP", "-A INPUT -d 192.0.2.10 -j ACCEPT", True),
            ("-A INPUT -j LOG", "-A INPUT -j DROP", False),
            ("-A INPUT -s 192.0.2.0/25,192.0.2.128/25 -j DROP", "-A INPUT -s 192.0.2.0/24 -j ACCEPT", True),
        ]
        for first, second, expected in cases:
            with self.subTest(first=first, second=second):
                rules, _, skipped = scan([first, second])
                self.assertFalse(skipped)
                self.assertEqual(bool(detect_shadowing(rules, skipped)), expected)

    def test_skipped(self):
        rules, _, skipped = scan(["-A INPUT -j ACCEPT", "bad", "-A INPUT -j DROP"])
        self.assertEqual(detect_shadowing(rules, skipped), [])

    def test_scope(self):
        rules, _, _ = scan(["*filter", "-A INPUT -j ACCEPT", "COMMIT", "*nat", "-A INPUT -j DROP", "COMMIT"])
        self.assertFalse(rule_covers(*rules))
