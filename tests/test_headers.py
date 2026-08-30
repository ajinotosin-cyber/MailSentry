import unittest

from app.headers import analyze_headers, parse_received_chain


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

    def test_analyze_headers_populates_received_chain(self):
        """Regression test for a real gap: parse_received_chain() was
        written and fully working, but analyze_headers() never actually
        called it -- result.received_chain was always an empty list
        regardless of what headers were supplied. Confirms the wiring,
        not just the parsing function in isolation."""
        headers = (
            "From: billing@example.com\n"
            "Received: from mail-out.example.com (mail-out.example.com [203.0.113.5])\n"
            "\tby mx.recipient.com (Postfix) with ESMTPS id ABC123\n"
            "\tfor <user@recipient.com>; Mon, 24 Aug 2026 10:00:05 +0000\n"
        )
        result = analyze_headers(headers)
        self.assertEqual(len(result.received_chain), 1)
        self.assertEqual(result.received_chain[0].from_part, "mail-out.example.com (mail-out.example.com [203.0.113.5])")

    def test_analyze_headers_received_chain_empty_when_no_received_headers(self):
        result = analyze_headers("From: billing@example.com\nSubject: Hello")
        self.assertEqual(result.received_chain, [])


class TestParseReceivedChain(unittest.TestCase):
    def test_empty_input_returns_empty_list(self):
        self.assertEqual(parse_received_chain(""), [])

    def test_no_received_headers_returns_empty_list(self):
        self.assertEqual(parse_received_chain("From: a@example.com\nSubject: Hi"), [])

    def test_single_hop_parsed_correctly(self):
        headers = (
            "Received: from mail-out.example.com (mail-out.example.com [203.0.113.5])\n"
            "\tby mx.recipient.com (Postfix) with ESMTPS id ABC123\n"
            "\tfor <user@recipient.com>; Mon, 24 Aug 2026 10:00:05 +0000\n"
        )
        hops = parse_received_chain(headers)
        self.assertEqual(len(hops), 1)
        self.assertEqual(hops[0].index, 1)
        self.assertIn("mail-out.example.com", hops[0].from_part)
        self.assertEqual(hops[0].by_part, "mx.recipient.com")
        self.assertIn("2026", hops[0].timestamp)

    def test_multiple_hops_ordered_newest_first_as_they_appear(self):
        """Each relaying server PREPENDS its own Received line, so the
        order Received headers appear in the raw text is already
        newest-first -- this just confirms that order is preserved, not
        reversed or re-sorted."""
        headers = (
            "Received: from hop-two.example.com (hop-two.example.com [10.0.0.2])\n"
            "\tby final-recipient.com; Mon, 24 Aug 2026 10:00:05 +0000\n"
            "Received: from hop-one.example.com (hop-one.example.com [10.0.0.1])\n"
            "\tby hop-two.example.com; Mon, 24 Aug 2026 10:00:01 +0000\n"
        )
        hops = parse_received_chain(headers)
        self.assertEqual(len(hops), 2)
        self.assertEqual(hops[0].index, 1)
        self.assertIn("hop-two", hops[0].from_part)
        self.assertEqual(hops[1].index, 2)
        self.assertIn("hop-one", hops[1].from_part)

    def test_hop_missing_by_clause_does_not_crash(self):
        headers = "Received: from somehost.example.com; Mon, 24 Aug 2026 10:00:05 +0000\n"
        hops = parse_received_chain(headers)
        self.assertEqual(len(hops), 1)
        self.assertIsNone(hops[0].by_part)

    def test_hop_missing_timestamp_does_not_crash(self):
        headers = "Received: from somehost.example.com by recipient.com\n"
        hops = parse_received_chain(headers)
        self.assertEqual(len(hops), 1)
        self.assertIsNone(hops[0].timestamp)

    def test_malformed_headers_do_not_crash(self):
        try:
            parse_received_chain("not a real header block \x00\x01 at all")
        except Exception as exc:  # pragma: no cover - failure path
            self.fail(f"parse_received_chain raised unexpectedly: {exc}")

    def test_raw_field_preserves_full_normalized_line(self):
        headers = "Received: from a.com\n\tby b.com; Mon, 24 Aug 2026 10:00:05 +0000\n"
        hops = parse_received_chain(headers)
        self.assertIn("from a.com", hops[0].raw)
        self.assertIn("by b.com", hops[0].raw)


if __name__ == "__main__":
    unittest.main()
