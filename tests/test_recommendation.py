import unittest
from pathlib import Path
import yaml
from pipeline.compliance import Features, recommend


class RecommendationTests(unittest.TestCase):
    def setUp(self):
        self.policy = yaml.safe_load((Path(__file__).resolve().parents[1] / "config/rules.yaml").read_text(encoding="utf-8"))["policy"]
        self.f = Features("example")
        self.f.set("subject.metadata_coverage", 100)
        self.s = {"dimensions": {key: dict(score=100, coverage=100, fail_rules=[], unknown_rules=[])
                                 for key in ("technical_security", "legal_compliance", "supply_chain")}}

    def test_missing_scans(self):
        self.assertEqual(recommend(self.f, self.s, self.policy)["recommendation"], "证据不足，无法推荐")

    def test_blocker_precedes_coverage(self):
        self.s["dimensions"]["technical_security"]["coverage"] = 0
        self.f.set("vuln.critical", 1)
        self.assertEqual(recommend(self.f, self.s, self.policy)["recommendation"], "暂不推荐")

    def test_unknown_license(self):
        for key in ("vuln.critical", "vuln.high", "secrets.confirmed", "vuln.kev"):
            self.f.set(key, 0)
        self.assertEqual(recommend(self.f, self.s, self.policy)["recommendation"], "推荐使用")
        self.s["dimensions"]["legal_compliance"]["unknown_rules"] = ["L1"]
        self.assertEqual(recommend(self.f, self.s, self.policy)["recommendation"], "有条件推荐")

    def test_version_binding(self):
        from pipeline.orchestrator import versioned_purl
        self.assertFalse(versioned_purl("pkg:npm/a", "unknown"))
        self.assertFalse(versioned_purl("pkg:npm/a@%5E1.0", "^1.0"))
        self.assertFalse(versioned_purl("pkg:npm/a@1.2", "1.3"))
        self.assertTrue(versioned_purl("pkg:npm/%40scope/a@1.2.3", "1.2.3"))
