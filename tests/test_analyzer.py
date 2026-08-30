import unittest

from app.analyzer import analyze_email, EmailInput


class TestAnalyzeEmailEmptyInput(unittest.TestCase):
    def test_fully_empty_input_flagged_as_empty(self):
        result = analyze_email(EmailInput())
        self.assertTrue(result.is_empty_input)
        self.assertIsNone(result.score)

    def test_whitespace_only_input_flagged_as_empty(self):
        result = analyze_email(EmailInput(subject="   ", body="\n\n  "))
        self.assertTrue(result.is_empty_input)

    def test_never_produces_a_score_for_empty_input(self):
        """Regression test for the core honesty requirement: empty input
        must never silently become a fabricated 'Benign' score."""
        result = analyze_email(EmailInput())
        self.assertIsNone(result.score)
        self.assertEqual(result.findings, [])


class TestAnalyzeEmailBenign(unittest.TestCase):
    def test_benign_email_scores_low(self):
        result = analyze_email(EmailInput(
            sender_email="newsletter@github.com", sender_name="GitHub",
            subject="Your weekly digest", body="Here is your weekly summary of activity.",
        ))
        self.assertFalse(result.is_empty_input)
        self.assertEqual(result.score.total_score, 0)
        self.assertEqual(result.findings, [])


class TestAnalyzeEmailRealWorldFalsePositiveRegression(unittest.TestCase):
    """Durable regression guard for a real false positive found in
    production use: a genuine Cowrywise (Nigerian fintech) financial-
    literacy marketing email scored 72/High Risk before this pass, driven
    entirely by three false positives -- 'urgent' inside 'urgent repairs',
    a wa.me click-to-chat link misread as an obfuscated/long URL, and a
    Customer.io sending subdomain misread as a Return-Path mismatch. This
    recreates the essential structure of that real email (condensed) to
    ensure these specific false-positive patterns don't regress."""

    def setUp(self):
        self.result = analyze_email(EmailInput(
            sender_email="noreply@cowrywise.com", sender_name="Ope from Cowrywise",
            subject="How long can you last, Oluwatosin?",
            body=(
                "If your income stopped tomorrow, how long could you keep your life "
                "running? An emergency fund is money set aside for medical bills, "
                "urgent repairs, or unexpected job loss. Start with any amount you're "
                "comfortable with and build from your salary each month. Track your "
                "payment history to build good saving habits. Questions? Chat with us: "
                "https://wa.me/2349030000857?text=I%20would%20like%20to%20know%20how%20"
                "to%20save%20and%20invest%20my%20money%20with%20Cowrywise"
            ),
            raw_headers=(
                "From: Ope from Cowrywise <noreply@cowrywise.com>\n"
                "Return-Path: <bounce@cio47916.cowrywise.com>"
            ),
        ))

    def test_no_longer_classified_as_high_or_critical_risk(self):
        self.assertNotIn(self.result.score.classification, ("High Risk", "Critical Risk"))

    def test_wa_me_link_not_flagged_as_suspicious_url(self):
        self.assertNotIn("Suspicious URL", self.result.score.categories_present)

    def test_return_path_subdomain_not_flagged(self):
        self.assertFalse(any("Return-Path" in f.title for f in self.result.findings))

    def test_social_engineering_not_triggered_by_bare_urgent_repairs(self):
        self.assertNotIn("Social Engineering", self.result.score.categories_present)


class TestAnalyzeEmailBankNotificationFalsePositiveRegression(unittest.TestCase):
    """Durable regression guard for a second real false positive: a
    genuine FCMB (Nigerian bank) debit-alert notification scored 20/Low
    Risk before this fix, driven entirely by the bare word 'password'
    appearing in the bank's own anti-phishing warning boilerplate --
    telling the customer never to share it, not requesting it. This
    exact boilerplate appears in nearly every bank transaction
    notification. Recreates the essential structure of that real email
    (condensed) to ensure this pattern doesn't regress."""

    def setUp(self):
        self.result = analyze_email(EmailInput(
            sender_email="ebusiness@fcmb.com", sender_name="FCMB",
            subject="Debit Alert: XXXXXX3017",
            body=(
                "Dear Customer, this is a summary of a transaction that has occurred "
                "on your account. Date/time: 24-Aug-2026. Account Number: XXXXXX3017. "
                "Description: TRANSFER. Amount: 5,000.00 (NGN). Credit/Debit: Debit. "
                "Current Balance: 364,293.69 (NGN).\n\n"
                "Important Security and Privacy Information: Your FCMBOnline user ID "
                "and password, security answers, card numbers and PIN are private and "
                "should never be disclosed to anyone. FCMB will never ask you for or "
                "direct you to a website that asks for these details.\n\n"
                "If you have reason to suspect any unauthorised activity on your "
                "account please contact us by sending an email to frauddesk@fcmb.com."
            ),
        ))

    def test_classified_as_benign_not_flagged(self):
        self.assertEqual(self.result.score.total_score, 0)
        self.assertEqual(self.result.score.classification, "Benign / No Significant Threat Indicators")

    def test_credential_harvesting_not_triggered_by_anti_phishing_warning(self):
        self.assertNotIn("Credential Harvesting", self.result.score.categories_present)

    def test_no_findings_at_all(self):
        self.assertEqual(self.result.findings, [])


class TestAnalyzeEmailCredentialPhishing(unittest.TestCase):
    def setUp(self):
        self.result = analyze_email(EmailInput(
            sender_email="security-alert@accountverify-support.xyz",
            sender_name="Account Security Team",
            subject="URGENT: Your account will be suspended within 24 hours",
            body=(
                "Dear Customer, verify your identity immediately or your account will be "
                "suspended. Click here to confirm your login: "
                "http://secure-login-verification.top/account/confirm?id=1 "
                "You will need to enter your password."
            ),
        ))

    def test_classified_as_elevated_risk(self):
        self.assertIn(self.result.score.classification, ("Moderate Risk", "High Risk", "Critical Risk"))

    def test_detects_multiple_categories(self):
        self.assertGreaterEqual(len(self.result.score.categories_present), 3)

    def test_extracts_the_url(self):
        self.assertEqual(len(self.result.url_analysis.extracted_urls), 1)

    def test_credential_plus_url_combination_finding_present(self):
        self.assertTrue(any("combined with an embedded link" in f.title for f in self.result.findings))

    def test_investigation_summary_is_non_generic(self):
        self.assertIn("Credential Harvesting", self.result.investigation_summary)

    def test_recommended_actions_scaled_to_severity(self):
        self.assertTrue(any("do not" in a.lower() for a in self.result.recommended_actions))


class TestAnalyzeEmailFinancialFraud(unittest.TestCase):
    def test_bec_email_detects_financial_fraud(self):
        result = analyze_email(EmailInput(
            sender_email="ceo.office@companry-group.com", sender_name="James Whitfield (CEO)",
            subject="Urgent wire transfer needed today",
            body="I need you to process an urgent wire transfer today for a vendor payment.",
        ))
        self.assertIn("Financial Fraud", result.score.categories_present)

    def test_gift_card_bec_scam_end_to_end(self):
        """End-to-end regression test for a real false negative found via
        broader batch testing: a naturally-phrased gift-card BEC scam
        ('purchase SOME gift cards', not the literal 'purchase gift
        cards') previously scored only 12/100 Low Risk with a single
        Social Engineering finding -- Financial Fraud never fired."""
        result = analyze_email(EmailInput(
            sender_email="ceo.wilson@compnay-corp.com", sender_name="Michael Wilson",
            subject="Quick task",
            body=(
                "I need you to purchase some gift cards for a client appreciation event. "
                "Get 5 x $100 Amazon gift cards, scratch off the back, and send me the codes. "
                "This is time sensitive, I need it done within the hour. Keep this between us for now."
            ),
        ))
        self.assertIn("Financial Fraud", result.score.categories_present)
        self.assertGreaterEqual(result.score.total_score, 30)

    def test_bank_detail_change_scam_end_to_end(self):
        """End-to-end regression test: naturally-phrased vendor
        bank-detail-change fraud is correctly identified with the
        specific matched language, not just the generic
        'invoice'/'payment' weak signal."""
        result = analyze_email(EmailInput(
            sender_email="accounts@vendor-supplies.net", sender_name="Vendor Supplies Accounting",
            subject="Updated payment details for outstanding invoice",
            body=(
                "Please note that we have changed our banking details. Kindly update your "
                "records and process the outstanding invoice of $12,400 to our new account "
                "details immediately."
            ),
        ))
        self.assertIn("Financial Fraud", result.score.categories_present)
        fraud_finding = next(f for f in result.findings if f.category == "Financial Fraud")
        self.assertIn("changed our banking details", fraud_finding.matched_terms)


class TestAnalyzeEmailAttachmentRisk(unittest.TestCase):
    def test_risky_attachment_detected(self):
        result = analyze_email(EmailInput(
            subject="Invoice attached", body="Please see attached invoice.",
            attachments="invoice_statement.pdf.exe, report.docm",
        ))
        self.assertIn("Attachment Risk", result.score.categories_present)


class TestAnalyzeEmailWithHeaders(unittest.TestCase):
    def test_header_analysis_only_runs_when_headers_provided(self):
        result_without = analyze_email(EmailInput(body="Hello there, just checking in."))
        self.assertIsNone(result_without.header_analysis)

        result_with = analyze_email(EmailInput(
            body="Hello there, just checking in.",
            raw_headers="From: billing@example.com\nReply-To: attacker@evil.com",
        ))
        self.assertIsNotNone(result_with.header_analysis)
        self.assertTrue(any(f.category == "Header Analysis" for f in result_with.findings))


class TestInputValidation(unittest.TestCase):
    def test_partial_input_with_only_sender_still_analyzes(self):
        result = analyze_email(EmailInput(sender_email="alerts@paypa1.com", sender_name="PayPal"))
        self.assertFalse(result.is_empty_input)

    def test_attachments_only_input_still_analyzes(self):
        result = analyze_email(EmailInput(attachments="invoice.exe"))
        self.assertFalse(result.is_empty_input)
        self.assertIn("Attachment Risk", result.score.categories_present)


if __name__ == "__main__":
    unittest.main()
