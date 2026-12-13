import unittest
from pathlib import Path
from week2.person2.parser import scan, read_rules_file

class TestValidator(unittest.TestCase):
    def test_bad_rules(self):
        for line in ["-A INPUT -p tcp --dport 99999 -j ACCEPT", "-A INPUT -p tcp --dport -j ACCEPT",
                     "-A INPUT -p tcp --dport 100:80 -j ACCEPT", "-A INPUT -s 999.1.1.1 -j ACCEPT",
                     "-A INPUT -s 192.0.2.0/40 -j ACCEPT", "-A INPUT -p tcp --dport 22",
                     "-A INPUT --unknown-option yes -j ACCEPT", "-A INPUT -p tcp --dport 80 ! -s 192.0.2.1 -j ACCEPT",
                     "-A INPUT -j 'ACCEPT", "-A INPUT -p icmp --dport 80 -j ACCEPT", "-F INPUT"]:
            with self.subTest(line=line):
                rules,_,skipped=scan([line,"-A INPUT -j DROP"])
                self.assertEqual(len(rules),1)
                self.assertEqual(len(skipped),1)
                self.assertEqual(skipped[0].line_no,1)

    def test_broken_example(self):
        path=Path(__file__).resolve().parents[1]/"examples/rules_broken.txt"
        rules,_,skipped=scan(read_rules_file(path))
        self.assertEqual((len(rules),len(skipped)),(2,6))

    def test_partial_table(self):
        rules,_,skipped=scan(["*filter","-A INPUT -j ACCEPT"])
        self.assertEqual(len(rules),1)
        self.assertTrue(skipped)
