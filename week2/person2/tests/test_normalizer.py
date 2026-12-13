import unittest
from week2.person2.parser import scan
from week2.person2.normalizer import normalize_ports, normalize_address, generate_rule_id

class TestNormalizer(unittest.TestCase):
    def test_address(self):
        self.assertEqual(normalize_address("192.0.2.10"),"192.0.2.10/32")
        self.assertEqual(normalize_address("192.0.2.10/24"),"192.0.2.0/24")

    def test_ranges(self):
        self.assertEqual(normalize_ports("85:100,80:90"),((80,100),))
        self.assertEqual(normalize_ports("443,22,80"),((22,22),(80,80),(443,443)))

    def test_equivalence(self):
        rules,_,skipped = scan(["-A INPUT -p tcp -s 192.0.2.10 --dport 22 -j ACCEPT", "# comment", "--append INPUT --source 192.0.2.10/32 --protocol 6 --destination-port ssh --jump ACCEPT"])
        self.assertFalse(skipped)
        self.assertEqual(generate_rule_id(rules[0]),generate_rule_id(rules[1]))

    def test_difference(self):
        rules,_,skipped=scan(["-A INPUT -d 192.0.2.10 -j ACCEPT","-A INPUT -d 192.0.2.11 -j ACCEPT","-A INPUT -d 192.0.2.10 -j DROP"])
        self.assertFalse(skipped)
        self.assertEqual(len({generate_rule_id(r) for r in rules}),3)

    def test_any_source(self):
        rules,_,_=scan(["-A INPUT -j ACCEPT","-A INPUT -s 0.0.0.0/0 -j ACCEPT"])
        self.assertEqual(generate_rule_id(rules[0]),generate_rule_id(rules[1]))
