import unittest

from app.scoring import compute_score, classify_score
from app.indicators import Finding
from app.config import CLASSIFICATION_BANDS, CATEGORY_CAP, MAX_SCORE


class TestClassificationBands(unittest.TestCase):
    def test_bands_cover_0_to_100_with_no_gaps_or_overlaps(self):
        covered = [False] * 101
        for low, high, _label in CLASSIFICATION_BANDS:
            for i in range(low, high + 1):
                self.assertFalse(covered[i], f"Score {i} covered by more than one band")
                covered[i] = True
        self.assertTrue(all(covered), "Every score 0-100 must map to exactly one classification")

    def test_boundary_values(self):
        self.assertEqual(classify_score(0), "Benign / No Significant Threat Indicators")
        self.assertEqual(classify_score(9), "Benign / No Significant Threat Indicators")
        self.assertEqual(classify_score(10), "Low Risk")
        self.assertEqual(classify_score(29), "Low Risk")
        self.assertEqual(classify_score(30), "Moderate Risk")
        self.assertEqual(classify_score(54), "Moderate Risk")
        self.assertEqual(classify_score(55), "High Risk")
        self.assertEqual(classify_score(79), "High Risk")
        self.assertEqual(classify_score(80), "Critical Risk")
        self.assertEqual(classify_score(100), "Critical Risk")


class TestComputeScore(unittest.TestCase):
    def test_no_findings_scores_zero(self):
        breakdown = compute_score([])
        self.assertEqual(breakdown.total_score, 0)
        self.assertEqual(breakdown.classification, "Benign / No Significant Threat Indicators")

    def test_single_category_never_exceeds_its_cap(self):
        """Regression test for the spec's explicit requirement: a single
        harmless keyword/category must not produce an extreme score."""
        findings = [Finding(category="Social Engineering", title="x", detail="x", severity="low")]
        breakdown = compute_score(findings)
        self.assertLessEqual(breakdown.total_score, CATEGORY_CAP)

    def test_many_findings_in_one_category_do_not_inflate_score(self):
        """10 findings in the SAME category must score the same as 1
        finding in that category -- category presence matters, not count."""
        one_finding = [Finding(category="Credential Harvesting", title="x", detail="x", severity="high")]
        many_findings = [
            Finding(category="Credential Harvesting", title=f"x{i}", detail="x", severity="high")
            for i in range(10)
        ]
        self.assertEqual(compute_score(one_finding).total_score, compute_score(many_findings).total_score)

    def test_multiple_categories_score_higher_than_one(self):
        one_category = [Finding(category="Social Engineering", title="x", detail="x", severity="low")]
        two_categories = one_category + [
            Finding(category="Credential Harvesting", title="y", detail="y", severity="high")
        ]
        self.assertGreater(compute_score(two_categories).total_score, compute_score(one_category).total_score)

    def test_score_never_exceeds_max(self):
        # Every category present at once, to try to push the score as high as possible.
        categories = [
            "Social Engineering", "Credential Harvesting", "Financial Fraud",
            "Suspicious URL", "Sender Anomaly", "Attachment Risk",
        ]
        findings = [Finding(category=c, title="x", detail="x", severity="critical") for c in categories]
        breakdown = compute_score(findings)
        self.assertLessEqual(breakdown.total_score, MAX_SCORE)

    def test_category_scores_recorded_in_breakdown(self):
        findings = [Finding(category="Financial Fraud", title="x", detail="x", severity="high")]
        breakdown = compute_score(findings)
        self.assertIn("Financial Fraud", breakdown.category_scores)
        self.assertEqual(breakdown.categories_present, ["Financial Fraud"])

    def test_unknown_category_does_not_crash(self):
        findings = [Finding(category="Some New Category", title="x", detail="x", severity="medium")]
        breakdown = compute_score(findings)
        self.assertGreaterEqual(breakdown.total_score, 0)

    def test_classification_matches_computed_score(self):
        findings = [
            Finding(category="Credential Harvesting", title="x", detail="x", severity="high"),
            Finding(category="Suspicious URL", title="y", detail="y", severity="medium"),
        ]
        breakdown = compute_score(findings)
        self.assertEqual(breakdown.classification, classify_score(breakdown.total_score))


if __name__ == "__main__":
    unittest.main()
