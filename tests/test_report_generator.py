import io
import unittest

import pypdf

from app.analyzer import analyze_email, EmailInput
from app.report_generator import generate_report_pdf, _safe_text


def _page_count(pdf_bytes: bytes) -> int:
    return len(pypdf.PdfReader(io.BytesIO(pdf_bytes)).pages)


class TestSafeText(unittest.TestCase):
    def test_emoji_replaced_with_placeholder(self):
        self.assertEqual(_safe_text("Sale 🔥 now"), "Sale ? now")

    def test_accented_characters_preserved(self):
        self.assertEqual(_safe_text("José Café"), "José Café")

    def test_smart_quote_replaced(self):
        self.assertEqual(_safe_text("It\u2019s here"), "It?s here")

    def test_none_returns_empty_string(self):
        self.assertEqual(_safe_text(None), "")

    def test_plain_ascii_unchanged(self):
        self.assertEqual(_safe_text("Plain text 123"), "Plain text 123")

    def test_non_string_input_converted_safely(self):
        self.assertEqual(_safe_text(42), "42")


class TestReportGenerator(unittest.TestCase):
    def test_emoji_in_subject_does_not_crash_report_generation(self):
        """Regression test for a real crash: a subject line containing
        emoji (a common real-world pattern in marketing/promotional
        email, e.g. '🔥 Flash Sale!') raised
        fpdf.errors.FPDFUnicodeEncodingException and crashed report
        generation entirely, since the core Helvetica font only supports
        Latin-1/WinAnsi characters. The report must always generate
        successfully; unsupported characters are replaced, not fatal."""
        result = analyze_email(EmailInput(
            sender_email="deals@shop.example.com", sender_name="Shop 🔥 Deals",
            subject="🔥 Flash Sale! Verify your account now to claim your reward 🎉",
            body="Click here to verify your account. Enter your password to continue.",
        ))
        pdf_bytes = generate_report_pdf(result)  # must not raise
        self.assertTrue(pdf_bytes.startswith(b"%PDF"))

    def test_emoji_replaced_not_silently_dropped_or_corrupting_layout(self):
        result = analyze_email(EmailInput(
            sender_email="a@example.com", subject="🔥 Sale", body="Some body text.",
        ))
        pdf_bytes = generate_report_pdf(result)
        text = pypdf.PdfReader(io.BytesIO(pdf_bytes)).pages[0].extract_text()
        self.assertIn("Sale", text)  # the rest of the subject survives intact

    def test_legitimate_accented_characters_preserved(self):
        """The sanitization must not be so aggressive that it mangles
        characters the font DOES actually support -- only genuinely
        unsupported ones should be affected."""
        result = analyze_email(EmailInput(
            sender_email="a@example.com", sender_name="José García",
            subject="Café update", body="Some body text.",
        ))
        pdf_bytes = generate_report_pdf(result)
        text = pypdf.PdfReader(io.BytesIO(pdf_bytes)).pages[0].extract_text()
        self.assertIn("José García", text)
        self.assertIn("Café", text)

    def test_smart_quotes_and_em_dash_do_not_crash(self):
        """Smart quotes and em/en dashes are also outside core Helvetica's
        supported range and previously would have crashed the same way
        as emoji -- common in copy-pasted email content."""
        result = analyze_email(EmailInput(
            sender_email="a@example.com",
            subject="It\u2019s time \u2014 don\u2019t miss out",
            body="Some body text.",
        ))
        pdf_bytes = generate_report_pdf(result)  # must not raise
        self.assertTrue(pdf_bytes.startswith(b"%PDF"))

    def test_limitations_heading_never_orphaned_from_its_content(self):
        """Regression test for a real layout bug: the 'Limitations &
        Disclaimer' heading previously appeared alone at the very bottom
        of a page (via the automatic page break), with the disclaimer
        paragraph itself starting fresh on the following page. The
        heading and its full paragraph must always land on the SAME
        page."""
        result = analyze_email(EmailInput(
            sender_email="security-alert@accountverify-support.xyz",
            sender_name="Account Security Team",
            subject="URGENT: Your account will be suspended within 24 hours",
            body=(
                "Dear Customer, we have detected unusual sign-in activity. Your account "
                "will be suspended within 24 hours unless you verify your identity "
                "immediately. Click here to confirm your login: "
                "http://secure-login-verification.top/account/confirm?id=88213 "
                "You will need to enter your password and a verification code. "
                "Failure to comply will result in permanent account suspension."
            ),
            raw_headers=(
                "From: security-alert@accountverify-support.xyz\n"
                "Reply-To: attacker@totally-different-domain.ru\n"
                "Return-Path: bounce@another-unrelated.net"
            ),
        ))
        pdf_bytes = generate_report_pdf(result)
        reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
        self.assertGreater(len(reader.pages), 1, "This scenario should span multiple pages")

        heading_page = None
        for i, page in enumerate(reader.pages):
            if "Limitations & Disclaimer" in page.extract_text():
                heading_page = i
                break
        self.assertIsNotNone(heading_page, "Limitations & Disclaimer heading not found in report")

        content_on_same_page = "indicator-based pattern detection" in reader.pages[heading_page].extract_text()
        self.assertTrue(
            content_on_same_page,
            "The Limitations & Disclaimer heading appeared without its paragraph on the same page",
        )

    def test_benign_report_generates_one_page(self):
        result = analyze_email(EmailInput(
            sender_email="newsletter@github.com", subject="Digest", body="Weekly summary.",
        ))
        pdf_bytes = generate_report_pdf(result)
        self.assertTrue(pdf_bytes.startswith(b"%PDF"))
        self.assertEqual(_page_count(pdf_bytes), 1)

    def test_high_risk_report_generates_without_error(self):
        result = analyze_email(EmailInput(
            sender_email="security-alert@accountverify-support.xyz",
            subject="URGENT: verify your account",
            body=(
                "Verify your identity immediately or your account will be suspended. "
                "Click here: http://secure-login-verification.top/account/confirm?id=1 "
                "Enter your password to continue."
            ),
            attachments="invoice.pdf.exe",
        ))
        pdf_bytes = generate_report_pdf(result)
        self.assertGreaterEqual(_page_count(pdf_bytes), 1)

    def test_report_text_contains_no_truncated_matched_line(self):
        """Regression test for the real bug found during this pass: a
        stale multi_cell cursor position caused 'Matched: ...' lines to
        render only 1-2 characters before running off the page edge."""
        result = analyze_email(EmailInput(
            sender_email="ceo.office@companry-group.com", sender_name="James Whitfield (CEO)",
            subject="Urgent wire transfer needed today - confidential",
            body=(
                "I need you to process an urgent wire transfer today for a vendor payment. "
                "This is time sensitive and confidential."
            ),
        ))
        pdf_bytes = generate_report_pdf(result)
        text = ""
        reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
        for page in reader.pages:
            text += page.extract_text()
        # A truncated "Matched: u" (single leftover character) would
        # indicate the bug has regressed; the real matched terms are
        # multi-word/multi-character and should appear in full.
        self.assertNotIn("Matched: u\n", text)
        self.assertNotIn("Matched: p\n", text)

    def test_sender_display_name_row_not_truncated(self):
        """Regression test: the Email Information block's second row
        previously rendered off the right edge of the page instead of
        wrapping onto its own line."""
        result = analyze_email(EmailInput(
            sender_email="ceo.office@companry-group.com",
            sender_name="James Whitfield (CEO)",
            subject="Urgent wire transfer needed today",
            body="Please process this payment immediately.",
        ))
        pdf_bytes = generate_report_pdf(result)
        text = pypdf.PdfReader(io.BytesIO(pdf_bytes)).pages[0].extract_text()
        self.assertIn("James Whitfield (CEO)", text)

    def test_empty_input_report_does_not_crash(self):
        result = analyze_email(EmailInput())
        pdf_bytes = generate_report_pdf(result)
        self.assertTrue(pdf_bytes.startswith(b"%PDF"))
        self.assertEqual(_page_count(pdf_bytes), 1)

    def test_report_never_claims_malicious_as_fact(self):
        result = analyze_email(EmailInput(
            sender_email="security-alert@accountverify-support.xyz",
            subject="URGENT verify now",
            body="Verify your password immediately or your account will be suspended.",
        ))
        pdf_bytes = generate_report_pdf(result)
        text = pypdf.PdfReader(io.BytesIO(pdf_bytes)).pages[0].extract_text().lower()
        self.assertNotIn("this email is malicious", text)
        self.assertNotIn("confirmed phishing", text)


if __name__ == "__main__":
    unittest.main()
