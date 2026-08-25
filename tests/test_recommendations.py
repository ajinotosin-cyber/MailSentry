import unittest

from app.recommendations import get_recommended_actions, get_investigation_steps
from app.indicators import Finding, CAT_CREDENTIAL_HARVESTING, CAT_FINANCIAL_FRAUD, CAT_ATTACHMENT_RISK


class TestRecommendedActions(unittest.TestCase):
    def test_benign_gets_normal_caution_advice(self):
        actions = get_recommended_actions("Benign / No Significant Threat Indicators", [])
        self.assertTrue(any("normal caution" in a.lower() for a in actions))

    def test_high_risk_advises_no_interaction(self):
        actions = get_recommended_actions("High Risk", [])
        self.assertTrue(any("do not interact" in a.lower() for a in actions))
        self.assertTrue(any("report" in a.lower() for a in actions))

    def test_moderate_risk_is_less_severe_than_high(self):
        moderate = get_recommended_actions("Moderate Risk", [])
        high = get_recommended_actions("High Risk", [])
        self.assertNotEqual(moderate, high)
        self.assertFalse(any("do not interact with any" in a.lower() for a in moderate))

    def test_credential_harvesting_at_high_risk_adds_reset_advice(self):
        findings = [Finding(category=CAT_CREDENTIAL_HARVESTING, title="x", detail="x", severity="high")]
        actions = get_recommended_actions("High Risk", findings)
        self.assertTrue(any("reset" in a.lower() for a in actions))

    def test_credential_harvesting_at_low_risk_does_not_add_reset_advice(self):
        """Reset-password advice should only appear for genuinely high-severity
        situations, not be shown generically regardless of findings."""
        findings = [Finding(category=CAT_CREDENTIAL_HARVESTING, title="x", detail="x", severity="high")]
        actions = get_recommended_actions("Low Risk", findings)
        self.assertFalse(any("reset the affected password" in a.lower() for a in actions))

    def test_financial_fraud_adds_payment_verification_advice(self):
        findings = [Finding(category=CAT_FINANCIAL_FRAUD, title="x", detail="x", severity="high")]
        actions = get_recommended_actions("Moderate Risk", findings)
        self.assertTrue(any("payment" in a.lower() for a in actions))

    def test_attachment_risk_adds_no_open_advice(self):
        findings = [Finding(category=CAT_ATTACHMENT_RISK, title="x", detail="x", severity="critical")]
        actions = get_recommended_actions("High Risk", findings)
        self.assertTrue(any("attachment" in a.lower() for a in actions))

    def test_actions_are_never_empty_for_any_classification(self):
        for classification in (
            "Benign / No Significant Threat Indicators", "Low Risk", "Moderate Risk",
            "High Risk", "Critical Risk",
        ):
            self.assertTrue(get_recommended_actions(classification, []))


class TestInvestigationSteps(unittest.TestCase):
    def test_no_findings_returns_no_steps(self):
        self.assertEqual(get_investigation_steps([]), [])

    def test_url_finding_adds_url_reputation_step(self):
        findings = [Finding(category="Suspicious URL", title="x", detail="x", severity="medium")]
        steps = get_investigation_steps(findings)
        self.assertTrue(any("url" in s.lower() and "reputation" in s.lower() for s in steps))

    def test_credential_finding_adds_auth_log_step(self):
        findings = [Finding(category=CAT_CREDENTIAL_HARVESTING, title="x", detail="x", severity="high")]
        steps = get_investigation_steps(findings)
        self.assertTrue(any("authentication logs" in s.lower() for s in steps))

    def test_steps_only_relevant_to_actual_categories_present(self):
        """A finding in one category should not pull in an investigation
        step that's only relevant to a completely different category."""
        findings = [Finding(category=CAT_ATTACHMENT_RISK, title="x", detail="x", severity="critical")]
        steps = get_investigation_steps(findings)
        self.assertFalse(any("wire transfer" in s.lower() for s in steps))


if __name__ == "__main__":
    unittest.main()
