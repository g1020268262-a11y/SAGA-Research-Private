"""Regression cases for the actual shared matcher."""
import unittest
from saga.common.contact_policy import aid_specificity, match

SENDER = "alice@example.com:agent"


def rule(pattern, budget):
    return {"pattern": pattern, "budget": budget}


class Policy(unittest.TestCase):
    def test_specific_deny(self):
        self.assertEqual(match([rule("alice@example.com:*", -1), rule("*", 10)], SENDER), -1)

    def test_specific_allow(self):
        self.assertEqual(match([rule(SENDER, 3), rule("*", -1)], SENDER), 3)

    def test_reordered(self):
        for specific, broad in ((-1, 10), (10, -1)):
            with self.subTest(specific=specific):
                self.assertEqual(match([rule("*", broad), rule(SENDER, specific)], SENDER), specific)

    def test_uid_and_name_wildcards(self):
        rules = [rule("*@example.com:ag?nt", 3), rule("*:a*", 10), rule("*", -1)]
        self.assertEqual(match(rules, SENDER), 3)
        self.assertEqual(match(rules, "bob@example.org:abc"), 10)

    def test_first_equal_score_wins(self):
        p, q = "alice@example.com:agen?", "alice@example.com:ag?nt"
        self.assertEqual(aid_specificity(p), aid_specificity(q))
        self.assertEqual(match([rule(p, 4), rule(q, 6)], SENDER), 4)
        self.assertEqual(match([rule(q, 6), rule(p, 4)], SENDER), 6)

    def test_unmatched(self):
        self.assertEqual(match([rule("other@example.com:*", -1)], SENDER), 0)
        self.assertEqual(match([], SENDER), 0)

    def test_invalid_aid(self):
        for aid in ("alice", "missing-at:bot", "a@b:bot:again"):
            with self.subTest(aid=aid):
                self.assertEqual(match([rule("*", 4)], aid), -2)

    def test_zero_precedes_broad_allow(self):
        self.assertEqual(match([rule(SENDER, 0), rule("*", 4)], SENDER), 0)
