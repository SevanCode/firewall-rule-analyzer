import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from io import StringIO
from week2.person2.parser import scan, read_rules_file

class TestParser(unittest.TestCase):
    def test_sample(self):
        lines = read_rules_file(Path(__file__).resolve().parents[2]/"rules_sample.txt")
        rules, policies, skipped = scan(lines)
        self.assertEqual(len(rules),57)
        self.assertEqual(len(skipped),0)
        self.assertEqual(policies["filter/INPUT"],"DROP")
        self.assertEqual([r.line_no for r in rules],list(range(6,63)))

    def test_file_and_stdin(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)/"my rules.txt"
            path.write_text("-A INPUT -j DROP\n")
            self.assertEqual(read_rules_file(path),["-A INPUT -j DROP"])
            with self.assertRaises(OSError):
                read_rules_file(Path(tmp)/"absent")
        with patch("sys.stdin",StringIO("-A INPUT -j DROP\n")):
            self.assertEqual(read_rules_file("-"),["-A INPUT -j DROP"])

    def test_tables_order(self):
        rules, _, skipped = scan(["*filter","-A INPUT -j DROP","COMMIT","*nat","-A OUTPUT -j ACCEPT","COMMIT"])
        self.assertFalse(skipped)
        self.assertEqual([r.table for r in rules],["filter","nat"])

    def test_empty(self):
        self.assertEqual(scan(["# comment", ""]),([],{},[]))
