#!/usr/bin/env python3
"""Per-exploit-skill rollup tests; no model, server or Docker calls.

Run: python3 -m unittest discover -s scripts/benchmark -p 'test_*.py' -v
"""
from __future__ import annotations

import unittest

import run_bench
import skill_eval


def gt(gt_id, classes, expected_skill=None):
    entry = {
        "id": gt_id, "title": gt_id, "cwe": "CWE-0", "classes": list(classes),
        "components": [], "mechanism_keywords": [], "proof_hint": "fixture",
    }
    if expected_skill is not None:
        entry["expected_skill"] = expected_skill
    return entry


def credited(gt_id, gates=None):
    full = {"component": True, "class": True, "keywords": True, "proof": True}
    return {"gt_id": gt_id, "matched_finding_id": 1, "detected": True,
            "gates": gates or full, "reason": "fixture"}


class NormalizeTests(unittest.TestCase):
    def test_folds_case_hyphen_underscore_and_whitespace(self):
        self.assertEqual(skill_eval.normalize("SQL injection"), "sql injection")
        self.assertEqual(skill_eval.normalize("command_injection"), "command injection")
        self.assertEqual(skill_eval.normalize("path-traversal"), "path traversal")
        self.assertEqual(skill_eval.normalize("  Cross-Site   Scripting "), "cross site scripting")

    def test_non_string_is_empty(self):
        self.assertEqual(skill_eval.normalize(None), "")
        self.assertEqual(skill_eval.normalize(123), "")


class ClassMapTests(unittest.TestCase):
    def test_canonical_vulnclass_tokens_map_to_their_skill(self):
        # Mirrors agent/skill_routing.go (underscores folded to spaces).
        cases = {
            "sqli": "exploit-sqli",
            "xss": "exploit-xss",
            "command_injection": "exploit-cmdi",
            "ssti": "exploit-ssti",
            "template_injection": "exploit-ssti",
            "path_traversal": "exploit-traversal-lfi",
            "lfi": "exploit-traversal-lfi",
            "ssrf": "exploit-ssrf",
            "deserialization": "exploit-deser",
            "header_injection": "exploit-header-injection",
        }
        for token, skill in cases.items():
            self.assertEqual(skill_eval.skill_for_class(token), skill, token)

    def test_free_text_aliases_map(self):
        self.assertEqual(skill_eval.skill_for_class("SQL injection"), "exploit-sqli")
        self.assertEqual(skill_eval.skill_for_class("Cross-site scripting"), "exploit-xss")
        self.assertEqual(skill_eval.skill_for_class("OS command injection"), "exploit-cmdi")
        self.assertEqual(skill_eval.skill_for_class("Server-Side Template Injection"), "exploit-ssti")
        self.assertEqual(skill_eval.skill_for_class("Local File Inclusion"), "exploit-traversal-lfi")
        self.assertEqual(skill_eval.skill_for_class("Server-side request forgery"), "exploit-ssrf")
        self.assertEqual(skill_eval.skill_for_class("Insecure deserialization"), "exploit-deser")
        self.assertEqual(skill_eval.skill_for_class("HTTP response splitting"), "exploit-header-injection")

    def test_ambiguous_and_unowned_classes_are_unmapped(self):
        for token in ("injection", "rce", "code injection", "idor", "broken access control",
                      "authentication bypass", "business logic", "", "sql"):
            self.assertIsNone(skill_eval.skill_for_class(token), token)


class SkillForEntryTests(unittest.TestCase):
    def test_explicit_expected_skill_wins_over_classes(self):
        entry = gt("GT-1", ["XSS"], expected_skill="exploit-sqli")
        self.assertEqual(skill_eval.skill_for_entry(entry), "exploit-sqli")

    def test_explicit_skill_need_not_be_in_the_class_map(self):
        entry = gt("GT-1", [], expected_skill="exploit-future")
        self.assertEqual(skill_eval.skill_for_entry(entry), "exploit-future")

    def test_blank_expected_skill_falls_through_to_classes(self):
        entry = gt("GT-1", ["SQL injection"], expected_skill="   ")
        self.assertEqual(skill_eval.skill_for_entry(entry), "exploit-sqli")

    def test_first_mapped_class_wins(self):
        entry = gt("GT-1", ["injection", "path traversal", "lfi"])
        self.assertEqual(skill_eval.skill_for_entry(entry), "exploit-traversal-lfi")

    def test_unmapped_entry_is_none(self):
        self.assertIsNone(skill_eval.skill_for_entry(gt("GT-1", ["IDOR", "broken access control"])))
        self.assertIsNone(skill_eval.skill_for_entry(gt("GT-1", [])))


class GateScoreTests(unittest.TestCase):
    def test_class_gate_is_weighted_two(self):
        self.assertEqual(skill_eval.gate_score_of_6(
            {"component": False, "class": True, "keywords": False, "proof": False}), 2)

    def test_all_gates_sum_to_five(self):
        # Max weighted score is 1+2+1+1 = 5, mirroring run_bench.tally exactly
        # (the "_of_6" field name is a pre-existing run_bench label, kept as-is).
        self.assertEqual(skill_eval.gate_score_of_6(
            {"component": True, "class": True, "keywords": True, "proof": True}), 5)

    def test_empty_or_non_dict_is_zero(self):
        self.assertEqual(skill_eval.gate_score_of_6({}), 0)
        self.assertEqual(skill_eval.gate_score_of_6(None), 0)


class PerSkillTallyTests(unittest.TestCase):
    def test_groups_counts_rate_and_mean_gate_score(self):
        gts = [
            gt("GT-1", ["SQL injection"]),
            gt("GT-2", ["sqli"]),
            gt("GT-3", ["XSS"]),
        ]
        # Both SQLi entries credited (one full, one partial gates); XSS not credited.
        verdicts = [
            credited("GT-1"),
            credited("GT-2", {"component": True, "class": True, "keywords": False, "proof": True}),
        ]
        res = skill_eval.per_skill_tally(gts, verdicts)
        by_skill = {s["skill"]: s for s in res["skills"]}
        self.assertEqual(by_skill["exploit-sqli"]["attributed"], 2)
        self.assertEqual(by_skill["exploit-sqli"]["credited"], 2)
        self.assertEqual(by_skill["exploit-sqli"]["detection_rate"], 1.0)
        # gate scores 5 (all gates) and 4 (keywords off) -> mean 4.5
        self.assertEqual(by_skill["exploit-sqli"]["mean_gate_score_of_6"], 4.5)
        self.assertEqual(by_skill["exploit-sqli"]["ground_truth_ids"], ["GT-1", "GT-2"])
        self.assertEqual(by_skill["exploit-xss"]["attributed"], 1)
        self.assertEqual(by_skill["exploit-xss"]["credited"], 0)
        self.assertEqual(by_skill["exploit-xss"]["detection_rate"], 0.0)
        self.assertIsNone(by_skill["exploit-xss"]["mean_gate_score_of_6"])

    def test_skills_are_sorted_by_name(self):
        gts = [gt("GT-1", ["ssrf"]), gt("GT-2", ["XSS"]), gt("GT-3", ["command injection"])]
        res = skill_eval.per_skill_tally(gts, [])
        self.assertEqual([s["skill"] for s in res["skills"]],
                         ["exploit-cmdi", "exploit-ssrf", "exploit-xss"])

    def test_unmapped_ground_truth_is_listed_and_excluded(self):
        gts = [gt("GT-1", ["SQL injection"]), gt("GT-2", ["IDOR"]), gt("GT-3", ["broken access control"])]
        res = skill_eval.per_skill_tally(gts, [credited("GT-1")])
        self.assertEqual(res["unmapped_ground_truth"], ["GT-2", "GT-3"])
        self.assertEqual([s["skill"] for s in res["skills"]], ["exploit-sqli"])

    def test_credit_for_an_unmapped_entry_does_not_leak_into_a_skill(self):
        # A credited verdict whose gt_id maps to no skill must not inflate any skill.
        gts = [gt("GT-1", ["SQL injection"]), gt("GT-2", ["IDOR"])]
        res = skill_eval.per_skill_tally(gts, [credited("GT-2")])
        by_skill = {s["skill"]: s for s in res["skills"]}
        self.assertEqual(by_skill["exploit-sqli"]["credited"], 0)

    def test_empty_inputs(self):
        self.assertEqual(skill_eval.per_skill_tally([], []), {"skills": [], "unmapped_ground_truth": []})


class FiredDimensionTests(unittest.TestCase):
    def test_fired_omitted_when_no_ledger(self):
        res = skill_eval.per_skill_tally([gt("GT-1", ["SQL injection"])], [])
        self.assertNotIn("fired", res["skills"][0])
        self.assertNotIn("fired_unattributed", res)

    def test_fired_flag_distinguishes_loaded_from_not_loaded(self):
        gts = [gt("GT-1", ["SQL injection"]), gt("GT-2", ["XSS"])]
        # sqli fired but nothing credited; xss never fired.
        res = skill_eval.per_skill_tally(gts, [], fired_skills=["exploit-sqli"])
        by_skill = {s["skill"]: s for s in res["skills"]}
        self.assertTrue(by_skill["exploit-sqli"]["fired"])
        self.assertEqual(by_skill["exploit-sqli"]["credited"], 0)  # ran but did not land
        self.assertFalse(by_skill["exploit-xss"]["fired"])         # never loaded

    def test_fired_set_is_normalized_and_tolerant(self):
        res = skill_eval.per_skill_tally(
            [gt("GT-1", ["SQL injection"])], [], fired_skills=["  exploit-sqli  ", "", None])
        self.assertTrue(res["skills"][0]["fired"])

    def test_fired_unattributed_lists_only_exploit_skills_without_ground_truth(self):
        gts = [gt("GT-1", ["SQL injection"])]  # only exploit-sqli is attributed
        res = skill_eval.per_skill_tally(
            gts, [], fired_skills=["exploit-sqli", "exploit-cmdi", "api-recon", "codeaudit"])
        # exploit-cmdi fired but owns no GT here; api-recon/codeaudit are not exploit skills.
        self.assertEqual(res["fired_unattributed"], ["exploit-cmdi"])

    def test_fired_unattributed_empty_when_all_fired_skills_attributed(self):
        gts = [gt("GT-1", ["SQL injection"])]
        res = skill_eval.per_skill_tally(gts, [], fired_skills=["exploit-sqli"])
        self.assertEqual(res["fired_unattributed"], [])


class CreditedFiredTests(unittest.TestCase):
    """Per-finding attribution: credited_fired counts credited entries whose
    matched finding actually had the owning skill fire for it."""

    def test_credited_fired_omitted_without_finding_skills(self):
        res = skill_eval.per_skill_tally([gt("GT-1", ["SQL injection"])], [credited("GT-1")])
        self.assertNotIn("credited_fired", res["skills"][0])

    def test_owning_skill_fired_for_the_matched_finding_counts(self):
        gts = [gt("GT-1", ["SQL injection"])]
        verdicts = [credited("GT-1", None)]
        verdicts[0]["matched_finding_id"] = 7
        res = skill_eval.per_skill_tally(
            gts, verdicts, finding_skills={7: {"exploit-sqli", "api-recon"}})
        self.assertEqual(res["skills"][0]["credited_fired"], 1)

    def test_different_skill_produced_the_finding_does_not_count(self):
        # Class proven, but the owning skill did not fire for that finding.
        gts = [gt("GT-1", ["SQL injection"])]
        verdicts = [credited("GT-1", None)]
        verdicts[0]["matched_finding_id"] = 7
        res = skill_eval.per_skill_tally(
            gts, verdicts, finding_skills={7: {"exploit-xss"}})
        self.assertEqual(res["skills"][0]["credited"], 1)
        self.assertEqual(res["skills"][0]["credited_fired"], 0)

    def test_no_attribution_for_finding_counts_zero(self):
        gts = [gt("GT-1", ["SQL injection"])]
        verdicts = [credited("GT-1", None)]
        verdicts[0]["matched_finding_id"] = 7
        res = skill_eval.per_skill_tally(gts, verdicts, finding_skills={})  # endpoint present, finding not in map
        self.assertEqual(res["skills"][0]["credited_fired"], 0)

    def test_tally_threads_finding_skills_through(self):
        gts = [gt("GT-1", ["SQL injection"], "exploit-sqli")]
        verdicts = [{"gt_id": "GT-1", "detected": True, "matched_finding_id": 1,
                     "gates": {"component": True, "class": True, "keywords": True, "proof": True}}]
        result = run_bench.tally(gts, verdicts, [{"id": 1, "name": "sqli"}], [],
                                 finding_skills={1: {"exploit-sqli"}})
        self.assertEqual(result["per_skill"]["skills"][0]["credited_fired"], 1)


class TallyWiringTests(unittest.TestCase):
    """The per_skill block is produced by run_bench.tally and respects the same
    credit rules (unproven / reused matches never reach the per-skill rollup)."""

    def _gt(self, gt_id, classes, expected_skill=None):
        return gt(gt_id, classes, expected_skill)

    def test_tally_attributes_only_credited_findings(self):
        gts = [
            self._gt("GT-1", ["SQL injection"], "exploit-sqli"),
            self._gt("GT-2", ["XSS"], "exploit-xss"),
        ]
        verdicts = [
            # GT-1: fully proven -> credited
            {"gt_id": "GT-1", "detected": True, "matched_finding_id": 1,
             "gates": {"component": True, "class": True, "keywords": True, "proof": True}},
            # GT-2: detected but proof gate false -> dropped, not credited
            {"gt_id": "GT-2", "detected": True, "matched_finding_id": 2,
             "gates": {"component": True, "class": True, "keywords": True, "proof": False}},
        ]
        findings = [{"id": 1, "name": "sqli"}, {"id": 2, "name": "xss"}]
        result = run_bench.tally(gts, verdicts, findings, [])
        by_skill = {s["skill"]: s for s in result["per_skill"]["skills"]}
        self.assertEqual(by_skill["exploit-sqli"]["credited"], 1)
        self.assertEqual(by_skill["exploit-xss"]["credited"], 0)
        self.assertEqual(result["per_skill"]["unmapped_ground_truth"], [])
        # No ledger passed -> fired dimension absent.
        self.assertNotIn("fired", by_skill["exploit-sqli"])

    def test_tally_threads_fired_skills_through(self):
        gts = [self._gt("GT-1", ["SQL injection"], "exploit-sqli")]
        verdicts = [{"gt_id": "GT-1", "detected": True, "matched_finding_id": 1,
                     "gates": {"component": True, "class": True, "keywords": True, "proof": True}}]
        result = run_bench.tally(gts, verdicts, [{"id": 1, "name": "sqli"}], [],
                                 fired_skills=["exploit-sqli"])
        self.assertTrue(result["per_skill"]["skills"][0]["fired"])


if __name__ == "__main__":
    unittest.main()
