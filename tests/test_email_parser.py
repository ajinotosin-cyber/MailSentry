import unittest

from app.email_parser import parse_raw_email


class TestParseRawEmail(unittest.TestCase):
    def test_extracts_sender_subject_body(self):
        raw = (
            'From: "Account Security Team" <security-alert@accountverify-support.xyz>\n'
            "Subject: URGENT: verify your account\n"
            "Content-Type: text/plain; charset=UTF-8\n\n"
            "Dear Customer,\n\nVerify your account now."
        )
        result = parse_raw_email(raw)
        self.assertEqual(result.sender_email, "security-alert@accountverify-support.xyz")
        self.assertEqual(result.sender_name, "Account Security Team")
        self.assertEqual(result.subject, "URGENT: verify your account")
        self.assertIn("Verify your account now.", result.body)

    def test_captures_raw_headers_for_header_analysis_feature(self):
        raw = "From: billing@example.com\nReply-To: attacker@evil.com\nSubject: Invoice\n\nBody text."
        result = parse_raw_email(raw)
        self.assertIn("From: billing@example.com", result.raw_headers)
        self.assertIn("Reply-To: attacker@evil.com", result.raw_headers)

    def test_multipart_plain_text_preferred(self):
        raw = (
            "From: a@example.com\nSubject: Test\n"
            'Content-Type: multipart/alternative; boundary="B"\n\n'
            "--B\nContent-Type: text/plain; charset=UTF-8\n\nPlain text version.\n"
            "--B\nContent-Type: text/html; charset=UTF-8\n\n<p>HTML version.</p>\n--B--\n"
        )
        result = parse_raw_email(raw)
        self.assertIn("Plain text version.", result.body)

    def test_html_only_body_stripped_to_text(self):
        raw = (
            "From: billing@example.com\nSubject: Invoice\n"
            "Content-Type: text/html; charset=UTF-8\n\n"
            "<html><body><p>Please <b>pay</b> now.</p><br>Thanks</body></html>"
        )
        result = parse_raw_email(raw)
        self.assertIn("Please pay now.", result.body)
        self.assertNotIn("<p>", result.body)
        self.assertNotIn("<b>", result.body)

    def test_empty_input_returns_note_and_no_crash(self):
        result = parse_raw_email("")
        self.assertEqual(result.body, "")
        self.assertTrue(result.parse_note)

    def test_none_input_does_not_crash(self):
        result = parse_raw_email(None)
        self.assertTrue(result.parse_note)

    def test_non_email_text_preserved_as_body_not_discarded(self):
        """Critical requirement: if the pasted text isn't a real raw
        email, nothing the user pasted should be silently lost."""
        raw = "just some random text with no headers at all, definitely not an email"
        result = parse_raw_email(raw)
        self.assertIn("just some random text", result.body)

    def test_malformed_input_does_not_raise(self):
        # Should never raise, however garbled the input.
        try:
            parse_raw_email("From: <<<>>>\n\x00\x01Subject:\n\n\ufffd\ufffd")
        except Exception as exc:  # pragma: no cover - failure path
            self.fail(f"parse_raw_email raised unexpectedly: {exc}")

    def test_mime_encoded_subject_decoded(self):
        raw = "From: a@example.com\nSubject: =?UTF-8?B?SGVsbG8gV29ybGQ=?=\n\nBody."
        result = parse_raw_email(raw)
        self.assertEqual(result.subject, "Hello World")

    def test_result_feeds_directly_into_analyzer(self):
        """Integration check: a parsed raw email should produce a usable
        EmailInput for analyzer.analyze_email() without further mapping."""
        from app.analyzer import analyze_email, EmailInput

        raw = (
            "From: security-alert@accountverify-support.xyz\n"
            "Subject: URGENT: verify your account now\n\n"
            "Verify your password immediately or your account will be suspended. "
            "Click here: http://secure-login-verification.top/account/confirm?id=1"
        )
        parsed = parse_raw_email(raw)
        result = analyze_email(EmailInput(
            sender_email=parsed.sender_email, sender_name=parsed.sender_name,
            subject=parsed.subject, body=parsed.body, raw_headers=parsed.raw_headers,
        ))
        self.assertFalse(result.is_empty_input)
        self.assertGreater(result.score.total_score, 0)


if __name__ == "__main__":
    unittest.main()


class TestParsedEmailFeedsIntoUploadFlow(unittest.TestCase):
    """These exercise the same parse_raw_email() function the app.py file
    uploader calls after decoding uploaded bytes -- the uploader itself
    is covered by an AppTest-based check, not unittest, since it needs a
    real Streamlit script context."""

    def test_decoded_eml_bytes_parse_correctly(self):
        raw_bytes = (
            b'From: "Account Security Team" <security-alert@accountverify-support.xyz>\n'
            b"Subject: URGENT: verify your account\n\n"
            b"Verify your account now."
        )
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        result = parse_raw_email(raw_text)
        self.assertEqual(result.sender_email, "security-alert@accountverify-support.xyz")

    def test_non_utf8_bytes_do_not_crash_with_replace_fallback(self):
        raw_bytes = b"From: a@example.com\nSubject: Test \xff\xfe\n\nBody text."
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        result = parse_raw_email(raw_text)  # must not raise
        self.assertEqual(result.sender_email, "a@example.com")
