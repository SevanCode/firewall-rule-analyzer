import unittest
from week2.rules_check import analyze
from week2.person3.compare import compare_reports

class TestCompare(unittest.TestCase):
    def test_comment_and_option_order(self):
        a=analyze(["-A INPUT -p tcp --dport 3389 -j ACCEPT"])
        b=analyze(["# new comment","-A INPUT --protocol 6 --destination-port 3389 --jump ACCEPT"])
        diff=compare_reports(a,b)
        for key in ("added_rules","removed_rules","new_findings","resolved_findings","changed_scores","reordered_scopes"):
            self.assertFalse(diff[key])

    def test_edit(self):
        a=analyze(["-A INPUT -p tcp --dport 3389 -j ACCEPT"])
        b=analyze(["-A INPUT -s 192.0.2.1 -p tcp --dport 3389 -j ACCEPT"])
        diff=compare_reports(a,b)
        self.assertEqual((len(diff["added_rules"]),len(diff["removed_rules"]),len(diff["resolved_findings"])),(1,1,2))

    def test_reorder(self):
        lines=["-A INPUT -j ACCEPT","-A INPUT -j DROP"]
        diff=compare_reports(analyze(lines),analyze(lines[::-1]))
        self.assertEqual(diff["reordered_scopes"],["filter/INPUT"])
        self.assertFalse(diff["added_rules"])

    def test_policy(self):
        diff=compare_reports(analyze([":INPUT DROP [0:0]"]),analyze([":INPUT ACCEPT [0:0]"]))
        self.assertEqual(len(diff["policy_changes"]),1)
