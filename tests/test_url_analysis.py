import unittest

from app.url_analysis import extract_urls, analyze_url_structure, analyze_urls


class TestExtractUrls(unittest.TestCase):
    def test_extracts_single_url(self):
        urls = extract_urls("Click here: https://example.com/path")
        self.assertEqual(urls, ["https://example.com/path"])

    def test_extracts_multiple_urls_preserving_order(self):
        text = "First http://a.com then https://b.com/x"
        urls = extract_urls(text)
        self.assertEqual(urls, ["http://a.com", "https://b.com/x"])

    def test_deduplicates_urls(self):
        text = "http://a.com and again http://a.com"
        self.assertEqual(extract_urls(text), ["http://a.com"])

    def test_strips_trailing_punctuation(self):
        urls = extract_urls("Visit http://example.com/page.")
        self.assertEqual(urls, ["http://example.com/page"])

    def test_no_urls_returns_empty_list(self):
        self.assertEqual(extract_urls("No links in this message at all."), [])

    def test_empty_text_returns_empty_list(self):
        self.assertEqual(extract_urls(""), [])
        self.assertEqual(extract_urls(None), [])


class TestUrlStructuralAnalysis(unittest.TestCase):
    def test_raw_ip_detected(self):
        flags = analyze_url_structure("http://192.168.1.1/login")
        self.assertTrue(flags.is_raw_ip)

    def test_normal_domain_not_flagged_as_ip(self):
        flags = analyze_url_structure("http://example.com/login")
        self.assertFalse(flags.is_raw_ip)

    def test_excessively_long_url_detected(self):
        long_url = "http://example.com/" + "a" * 100
        flags = analyze_url_structure(long_url)
        self.assertTrue(flags.is_excessively_long)

    def test_short_url_not_flagged_as_long(self):
        flags = analyze_url_structure("http://example.com/x")
        self.assertFalse(flags.is_excessively_long)

    def test_many_subdomains_detected(self):
        flags = analyze_url_structure("http://a.b.c.d.e.example.com/x")
        self.assertTrue(flags.has_many_subdomains)

    def test_known_shortener_detected(self):
        flags = analyze_url_structure("http://bit.ly/abc123")
        self.assertTrue(flags.is_known_shortener)

    def test_suspicious_tld_detected(self):
        flags = analyze_url_structure("http://free-prize.xyz/claim")
        self.assertTrue(flags.has_suspicious_tld)

    def test_common_tld_not_flagged_suspicious(self):
        flags = analyze_url_structure("http://example.com/page")
        self.assertFalse(flags.has_suspicious_tld)

    def test_login_keyword_in_url_detected(self):
        flags = analyze_url_structure("http://example.com/account/verify")
        self.assertTrue(flags.has_login_keyword)

    def test_at_symbol_detected(self):
        flags = analyze_url_structure("http://trusted-site.com@evil.com/x")
        self.assertTrue(flags.has_at_symbol)

    def test_heavy_encoding_detected(self):
        flags = analyze_url_structure("http://example.com/%20%2E%2E%2F")
        self.assertTrue(flags.is_heavily_encoded)

    def test_clean_url_has_no_flags(self):
        flags = analyze_url_structure("https://github.com/user/repo")
        self.assertFalse(flags.any_flag)

    def test_known_messaging_deeplink_exempted_from_length_and_encoding_checks(self):
        """Regression test for a real false positive: a genuine Cowrywise
        marketing email's wa.me 'click to chat' link -- a long,
        percent-encoded URL by NORMAL design, since the query string is
        just a pre-filled chat message -- was previously flagged as both
        excessively long and heavily encoded."""
        url = ("https://wa.me/2349030000857?text=I%20would%20like%20to%20know%20how%20to%20"
               "save%20and%20invest%20my%20money%20with%20Cowrywise")
        flags = analyze_url_structure(url)
        self.assertFalse(flags.is_excessively_long)
        self.assertFalse(flags.is_heavily_encoded)
        self.assertFalse(flags.any_flag)

    def test_messaging_deeplink_other_checks_still_apply(self):
        """The length/encoding exemption must be narrow -- a wa.me-style
        domain should still be checked for every other structural
        indicator (e.g. a login keyword deliberately stuffed into the
        path)."""
        flags = analyze_url_structure("https://wa.me/verify-login-account")
        self.assertTrue(flags.has_login_keyword)

    def test_non_messaging_domain_still_flagged_for_length_and_encoding(self):
        """Confirms the exemption is domain-specific, not a general
        loosening of the length/encoding checks."""
        long_encoded_url = "http://example.com/" + "a" * 100 + "?x=" + "%20" * 5
        flags = analyze_url_structure(long_encoded_url)
        self.assertTrue(flags.is_excessively_long)
        self.assertTrue(flags.is_heavily_encoded)


class TestAnalyzeUrls(unittest.TestCase):
    def test_no_urls_returns_empty_result(self):
        result = analyze_urls("No links here.")
        self.assertEqual(result.extracted_urls, [])
        self.assertEqual(result.findings, [])

    def test_suspicious_url_produces_findings(self):
        result = analyze_urls("Verify here: http://192.168.1.1/login/verify?id=1")
        self.assertEqual(len(result.extracted_urls), 1)
        self.assertTrue(result.findings)
        titles = [f.title for f in result.findings]
        self.assertTrue(any("IP" in t for t in titles))

    def test_clean_url_produces_no_findings(self):
        result = analyze_urls("See our repo: https://github.com/user/repo")
        self.assertEqual(result.findings, [])

    def test_findings_reference_the_matching_url(self):
        result = analyze_urls("http://192.168.1.1/x")
        ip_finding = next(f for f in result.findings if "IP" in f.title)
        self.assertIn("http://192.168.1.1/x", ip_finding.matched_terms)


if __name__ == "__main__":
    unittest.main()
