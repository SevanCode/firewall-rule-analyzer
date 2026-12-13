import unittest
from week2.person2.parser import scan
from week2.person1.exposure import detect_broad_exposure, count_ports, count_source_addresses

class TestExposure(unittest.TestCase):
    def kinds(self, line, **kwargs):
        rules, _, skipped = scan([line])
        self.assertFalse(skipped)
        return [f.kind for f in detect_broad_exposure(rules, **kwargs)]

    def test_counts(self):
        self.assertEqual(count_ports(((80,90),(85,100))),21)
        self.assertEqual(count_ports(((30000,40000),)),10001)
        rules, _, _ = scan(["-A INPUT -s 192.0.2.0/24,192.0.2.10/32 -j ACCEPT"])
        self.assertEqual(count_source_addresses(rules[0]),256)

    def test_cases(self):
        cases = [
            ("-A INPUT -j ACCEPT", ["unrestricted_accept"]),
            ("-A INPUT -p tcp --dport 3389 -j ACCEPT", ["broad_source"]),
            ("-A INPUT -s 192.0.2.10 -p tcp --dport 22 -j ACCEPT", []),
            ("-A INPUT -s 192.0.0.0/16 -p udp --dport 53 -j ACCEPT", ["broad_source"]),
            ("-A INPUT -s 192.0.2.10 -p tcp --dport 1:100 -j ACCEPT", []),
            ("-A INPUT -s 192.0.2.10 -p tcp --dport 1:101 -j ACCEPT", ["broad_ports"]),
            ("-A INPUT -s 192.0.2.10 -p tcp -j ACCEPT", ["broad_ports"]),
            ("-A INPUT -i lo -j ACCEPT", []),
            ("-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", []),
            ("-A INPUT -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT", ["broad_source", "broad_protocol"]),
            ("-A INPUT -p icmp -j ACCEPT", ["broad_source"]),
            ("-A INPUT -j DROP", []),
            ("-A OUTPUT -j ACCEPT", []),
        ]
        for line, expected in cases:
            with self.subTest(line=line):
                self.assertEqual(self.kinds(line),expected)

    def test_custom_threshold(self):
        self.assertEqual(self.kinds("-A INPUT -s 192.0.2.0/24 -p tcp --dport 22 -j ACCEPT",source_threshold=256),["broad_source"])

    def test_latent(self):
        rules, _, _ = scan(["-A INPUT -j ACCEPT"])
        finding = detect_broad_exposure(rules,shadowed_lines={1})[0]
        self.assertEqual(finding.severity,"LOW")
        self.assertIn("reachability=shadowed", finding.notes)
