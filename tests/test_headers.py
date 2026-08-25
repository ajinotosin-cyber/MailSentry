import unittest

from app.headers import analyze_headers


class TestHeaderAnalysis(unittest.TestCase):
    def test_empty_headers_returns_empty_result(self):
        result = analyze_headers("")
        self.assertIsNone(result.from_domain)
        self.assertEqual(result.findings, [])

    def test_extracts_from_address_and_domain(self):
        headers = "From: Billing <billing@example.com>\nSubject: Invoice"
        result = analyze_headers(headers)
        self.assertEqual(result.from_address, "billing@example.com")
        self.assertEqual(result.from_domain, "example.com")

    def test_reply_to_mismatch_detected(self):
        headers = "From: Billing <billing@example.com>\nReply-To: attacker@evil.com"
        result = analyze_headers(headers)
        self.assertTrue(any("Reply-To" in f.title for f in result.findings))

    def test_matching_reply_to_not_flagged(self):
        headers = "From: billing@example.com\nReply-To: billing@example.com"
        result = analyze_headers(headers)
        self.assertFalse(any("Reply-To" in f.title for f in result.findings))

    def test_return_path_mismatch_detected(self):
        headers = "From: billing@example.com\nReturn-Path: <bounce@other-domain.com>"
        result = analyze_headers(headers)
        self.assertTrue(any("Return-Path" in f.title for f in result.findings))

    def test_return_path_subdomain_of_from_domain_not_flagged(self):
        """Regression test for a real false positive: a genuine Cowrywise
        marketing email's Return-Path (cio47916.cowrywise.com, a
        Customer.io-style sending subdomain) was previously flagged as
        mismatched even though it's a subdomain of the company's own
        From domain (cowrywise.com), not an unrelated attacker domain."""
        headers = "From: noreply@cowrywise.com\nReturn-Path: <bounce@cio47916.cowrywise.com>"
        result = analyze_headers(headers)
        self.assertFalse(any("Return-Path" in f.title for f in result.findings))

    def test_reply_to_subdomain_of_from_domain_not_flagged(self):
        headers = "From: billing@example.com\nReply-To: support@mail.example.com"
        result = analyze_headers(headers)
        self.assertFalse(any("Reply-To" in f.title for f in result.findings))

    def test_from_domain_subdomain_of_return_path_domain_not_flagged(self):
        """The relatedness check must work in both directions -- From
        being a subdomain of Return-Path is just as legitimate as the
        reverse."""
        headers = "From: alerts@mail.example.com\nReturn-Path: <bounce@example.com>"
        result = analyze_headers(headers)
        self.assertFalse(any("Return-Path" in f.title for f in result.findings))

    def test_genuinely_unrelated_return_path_domain_still_flagged(self):
        """The subdomain exemption must be narrow -- a truly unrelated
        domain (not example.com or any subdomain of it) must still be
        flagged, since that's the actual redirection pattern this check
        exists to catch."""
        headers = "From: billing@realbank.com\nReturn-Path: <bounce@totally-different-domain.ru>"
        result = analyze_headers(headers)
        self.assertTrue(any("Return-Path" in f.title for f in result.findings))

    def test_spf_fail_reported_honestly(self):
        headers = "From: billing@example.com\nAuthentication-Results: spf=fail"
        result = analyze_headers(headers)
        self.assertEqual(result.spf_result, "fail")
        self.assertTrue(any("SPF" in f.title for f in result.findings))

    def test_spf_pass_not_flagged_as_a_finding(self):
        headers = "From: billing@example.com\nAuthentication-Results: spf=pass"
        result = analyze_headers(headers)
        self.assertEqual(result.spf_result, "pass")
        self.assertFalse(any("SPF" in f.title for f in result.findings))

    def test_never_claims_validation_when_absent(self):
        """Critical accuracy requirement: absence of SPF/DKIM/DMARC must
        never be silently treated as a pass, fail, or any other result."""
        headers = "From: billing@example.com\nSubject: Hello"
        result = analyze_headers(headers)
        self.assertIsNone(result.spf_result)
        self.assertIsNone(result.dkim_result)
        self.assertIsNone(result.dmarc_result)
        self.assertIsNotNone(result.parse_note)

    def test_dkim_and_dmarc_extracted_independently(self):
        headers = "From: billing@example.com\nAuthentication-Results: dkim=pass; dmarc=fail"
        result = analyze_headers(headers)
        self.assertEqual(result.dkim_result, "pass")
        self.assertEqual(result.dmarc_result, "fail")

    def test_malformed_headers_do_not_crash(self):
        result = analyze_headers("this is not a real header block at all")
        self.assertIsNone(result.from_domain)


if __name__ == "__main__":
    unittest.main()
