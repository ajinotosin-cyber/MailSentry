import unittest

from app.indicators import (
    analyze_social_engineering, analyze_credential_harvesting, analyze_financial_fraud,
    analyze_sender, analyze_attachments,
    CAT_SOCIAL_ENGINEERING, CAT_CREDENTIAL_HARVESTING, CAT_FINANCIAL_FRAUD,
    CAT_SENDER_ANOMALY, CAT_ATTACHMENT_RISK,
)


class TestSocialEngineering(unittest.TestCase):
    def test_detects_urgency_language(self):
        finding = analyze_social_engineering("URGENT: act now", "Please respond immediately.")
        self.assertIsNotNone(finding)
        self.assertEqual(finding.category, CAT_SOCIAL_ENGINEERING)

    def test_returns_none_for_benign_text(self):
        finding = analyze_social_engineering("Weekly digest", "Here is your regular newsletter update.")
        self.assertIsNone(finding)

    def test_word_boundary_avoids_false_positive(self):
        """'won' must not match inside 'wonderful' -- a naive substring
        check would false-positive here."""
        finding = analyze_social_engineering("", "This is a wonderful day for everyone.")
        self.assertIsNone(finding)

    def test_matched_terms_populated(self):
        finding = analyze_social_engineering("Final notice", "")
        self.assertIsNotNone(finding)
        self.assertIn("final notice", finding.matched_terms)

    def test_empty_input_returns_none(self):
        self.assertIsNone(analyze_social_engineering("", ""))

    def test_single_weak_word_alone_does_not_fire(self):
        """Regression test for a real false positive: a genuine Cowrywise
        financial-literacy email scored High Risk almost entirely because
        'urgent' appeared once, inside 'urgent repairs' -- a completely
        ordinary phrase, not social-engineering pressure. A single
        generic/weak keyword match must not be enough on its own."""
        finding = analyze_social_engineering(
            "", "An emergency fund covers medical bills, urgent repairs, or job loss."
        )
        self.assertIsNone(finding)

    def test_two_distinct_weak_words_together_do_fire(self):
        """Two independent weak signals together are a real signal even
        though neither alone is -- e.g. urgency language AND a demand for
        secrecy appearing in the same message."""
        finding = analyze_social_engineering("", "This is urgent and confidential, please act now quietly.")
        self.assertIsNotNone(finding)

    def test_strong_alone_phrase_fires_by_itself(self):
        """A sufficiently specific/rare phrase is a real signal even as
        the only match -- unlike a bare word such as 'urgent'."""
        finding = analyze_social_engineering("", "This is your final warning.")
        self.assertIsNotNone(finding)
        self.assertEqual(finding.matched_terms, ("final warning",))


class TestCredentialHarvesting(unittest.TestCase):
    def test_detects_password_request(self):
        finding = analyze_credential_harvesting("Verify account", "Please enter your password to continue.")
        self.assertIsNotNone(finding)
        self.assertEqual(finding.category, CAT_CREDENTIAL_HARVESTING)
        self.assertEqual(finding.severity, "high")

    def test_detects_otp_request(self):
        finding = analyze_credential_harvesting("", "Enter the one time password sent to your phone.")
        self.assertIsNotNone(finding)

    def test_returns_none_without_credential_language(self):
        finding = analyze_credential_harvesting("Meeting notes", "See you at 3pm tomorrow.")
        self.assertIsNone(finding)

    def test_bare_password_alone_does_not_fire(self):
        """Regression test for a real false positive: a genuine FCMB
        (Nigerian bank) debit-alert email was flagged from the word
        'password' alone, which actually appeared in the bank's own
        anti-phishing warning boilerplate ('your password... should
        never be disclosed to anyone. FCMB will never ask you for...
        these details') -- the opposite of a credential request. This
        exact boilerplate appears in nearly every bank transaction
        notification, so a bare 'password' match must not fire alone."""
        finding = analyze_credential_harvesting(
            "Debit Alert",
            "Your user ID and password, security answers, card numbers and PIN are "
            "private and should never be disclosed to anyone. We will never ask you "
            "for or direct you to a website that asks for these details.",
        )
        self.assertIsNone(finding)

    def test_strong_alone_credential_phrase_fires_by_itself(self):
        """An actual request/action phrase is specific enough to be a
        real signal even alone, unlike a bare noun like 'password'."""
        finding = analyze_credential_harvesting("", "Please reset password to continue.")
        self.assertIsNotNone(finding)
        self.assertIn("reset password", finding.matched_terms)

    def test_two_distinct_credential_terms_together_do_fire(self):
        finding = analyze_credential_harvesting(
            "", "Enter your password and the verification code sent to your phone.",
        )
        self.assertIsNotNone(finding)

    def test_genuine_credential_phishing_sample_still_detected(self):
        """Regression guard: the fix must not weaken detection of an
        actual credential-phishing attempt using multiple distinct
        credential terms."""
        finding = analyze_credential_harvesting(
            "",
            "You will need to enter your password and a verification code sent to your phone.",
        )
        self.assertIsNotNone(finding)


class TestFinancialFraud(unittest.TestCase):
    def test_detects_wire_transfer_language(self):
        finding = analyze_financial_fraud("Urgent payment", "Please process the wire transfer today.")
        self.assertIsNotNone(finding)
        self.assertEqual(finding.category, CAT_FINANCIAL_FRAUD)

    def test_detects_gift_card_and_crypto_language(self):
        finding = analyze_financial_fraud("", "Please send bitcoin to the wallet address below.")
        self.assertIsNotNone(finding)

    def test_executive_impersonation_adds_context(self):
        finding = analyze_financial_fraud("From the CEO", "I need you to process a payment immediately.")
        self.assertIsNotNone(finding)
        self.assertIn("executive", finding.detail.lower())

    def test_single_weak_financial_word_alone_does_not_fire(self):
        """Regression test for the same real false positive: 'payment'
        appearing once in an ordinary sentence about personal finance
        must not fire the whole Financial Fraud category by itself."""
        finding = analyze_financial_fraud("", "Track your monthly payment history to build good habits.")
        self.assertIsNone(finding)

    def test_strong_alone_financial_phrase_fires_by_itself(self):
        finding = analyze_financial_fraud("", "Please wire the funds today.")
        self.assertIsNotNone(finding)
        self.assertIn("wire the funds", finding.matched_terms)

    def test_returns_none_for_unrelated_text(self):
        finding = analyze_financial_fraud("Lunch plans", "Want to grab lunch this week?")
        self.assertIsNone(finding)

    def test_gift_card_scam_pattern_detected(self):
        """Regression test for a real false negative found via broader
        testing: a genuine gift-card BEC scam phrased naturally
        ('purchase SOME gift cards... send me the codes') was not
        detected at all -- the only prior signal was the exact literal
        phrase 'purchase gift cards', which doesn't match natural
        paraphrasing."""
        finding = analyze_financial_fraud(
            "", "I need you to purchase some gift cards, scratch off the back, and send me the codes.",
        )
        self.assertIsNotNone(finding)

    def test_bare_gift_card_mention_alone_does_not_fire(self):
        """The fix for the false negative above must not itself become a
        false positive: legitimate emails routinely mention giving a
        gift card (rewards, birthdays, employee recognition) without
        that being remotely suspicious. 'gift card' is deliberately NOT
        strong-alone -- it only fires combined with a second signal
        (see test_gift_card_scam_pattern_detected)."""
        finding = analyze_financial_fraud("", "Happy birthday! Here is a $25 gift card for you.")
        self.assertIsNone(finding)

    def test_bank_detail_change_natural_phrasing_detected(self):
        """Regression test for a real false negative: a classic vendor
        bank-detail-change BEC scam, phrased naturally ('we have changed
        our banking details'), didn't match any of the original
        STRONG_ALONE phrases, which only covered more formal/different
        wordings ('update our banking details', 'change of bank
        details')."""
        finding = analyze_financial_fraud(
            "", "Please note that we have changed our banking details for future payments.",
        )
        self.assertIsNotNone(finding)
        self.assertIn("changed our banking details", finding.matched_terms)


class TestSenderAnalysis(unittest.TestCase):
    def test_empty_sender_returns_no_findings(self):
        self.assertEqual(analyze_sender("", ""), [])

    def test_authority_name_from_free_provider_flagged(self):
        findings = analyze_sender("security-support@gmail.com", "IT Security Team")
        self.assertTrue(any(f.category == CAT_SENDER_ANOMALY for f in findings))

    def test_legitimate_business_domain_not_flagged_for_authority_name(self):
        findings = analyze_sender("security@company.com", "IT Security Team")
        # company.com is not a free provider, so this specific check shouldn't fire.
        self.assertFalse(any("free email provider" in f.detail.lower() for f in findings))

    def test_security_hyphenated_domain_now_detected(self):
        """Regression test for a real false negative found via broader
        testing: a tech-support-scam domain
        ('windows-defender-security.com') wasn't flagged at all, because
        the hyphenated-domain check only recognized the word 'secure',
        not 'security' -- a different, extremely common word in exactly
        this kind of scam domain."""
        findings = analyze_sender("alert@windows-defender-security.com", "Windows Security Center")
        self.assertTrue(any("hyphenated" in f.title.lower() for f in findings))

    def test_generic_service_hyphenation_not_flagged(self):
        """Regression test for a false positive found while fixing the
        above: broadening the word list to also catch 'security'
        surfaced that 'service' (already in the original list) is too
        generic for this check -- 'customer-service-team.co' is an
        entirely ordinary business domain, not a phishing signal."""
        findings = analyze_sender("support@customer-service-team.co", "Customer Service")
        self.assertFalse(any("hyphenated" in f.title.lower() for f in findings))

    def test_lookalike_domain_detected(self):
        findings = analyze_sender("alerts@paypa1.com", "PayPal")
        self.assertTrue(any("resembles" in f.title.lower() for f in findings))

    def test_exact_brand_domain_not_flagged_as_lookalike(self):
        findings = analyze_sender("service@paypal.com", "PayPal")
        self.assertFalse(any("resembles" in f.title.lower() for f in findings))

    def test_security_hyphenated_domain_flagged(self):
        findings = analyze_sender("alert@account-secure.com", "Support")
        self.assertTrue(any("hyphenated" in f.title.lower() for f in findings))

    def test_malformed_sender_does_not_crash(self):
        # Should not raise even with no '@' in the address.
        findings = analyze_sender("not-an-email", "Someone")
        self.assertEqual(findings, [])


class TestAttachmentAnalysis(unittest.TestCase):
    def test_empty_input_returns_no_findings(self):
        self.assertEqual(analyze_attachments(""), [])
        self.assertEqual(analyze_attachments(None), [])

    def test_risky_extension_detected(self):
        findings = analyze_attachments("invoice.exe")
        self.assertTrue(any(f.category == CAT_ATTACHMENT_RISK for f in findings))
        self.assertTrue(any("executable" in f.title.lower() for f in findings))

    def test_double_extension_detected_as_critical(self):
        findings = analyze_attachments("invoice.pdf.exe")
        double_ext = [f for f in findings if "double-extension" in f.title.lower()]
        self.assertTrue(double_ext)
        self.assertEqual(double_ext[0].severity, "critical")

    def test_macro_enabled_document_detected(self):
        findings = analyze_attachments("report.docm")
        self.assertTrue(any("macro" in f.title.lower() for f in findings))

    def test_archive_detected(self):
        findings = analyze_attachments("files.zip")
        self.assertTrue(any("archive" in f.title.lower() for f in findings))

    def test_password_protected_archive_flagged_differently(self):
        findings = analyze_attachments("files.zip, password: 1234")
        archive_findings = [f for f in findings if "archive" in f.title.lower()]
        self.assertTrue(archive_findings)
        self.assertIn("password-protected", archive_findings[0].title.lower())

    def test_benign_filename_not_flagged(self):
        findings = analyze_attachments("quarterly_report.pdf")
        self.assertEqual(findings, [])

    def test_multiple_attachments_parsed(self):
        findings = analyze_attachments("report.pdf, invoice.exe, notes.docm")
        categories_hit = {f.title for f in findings}
        self.assertTrue(any("executable" in t.lower() for t in categories_hit))
        self.assertTrue(any("macro" in t.lower() for t in categories_hit))


if __name__ == "__main__":
    unittest.main()
