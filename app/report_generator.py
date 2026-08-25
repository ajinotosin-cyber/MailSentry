"""
report_generator.py
----------------------
Builds a downloadable PDF security report from an analyzer.AnalysisResult.
Unlike a fixed-length summary card, this report is allowed to flow across
multiple pages -- a real investigative report needs room for full finding
detail text, and truncating that to force a single page would work
against the report's actual purpose. Page breaks are handled by fpdf2's
automatic pagination with a repeating header/footer.

Writes to a real temp file (never the project directory) and cleans up
afterward, mirroring the same pattern used elsewhere in this author's
other projects -- nothing is left behind on disk.
"""

from __future__ import annotations

import os
import tempfile
from datetime import datetime

from fpdf import FPDF
from fpdf.enums import XPos, YPos

from app.analyzer import AnalysisResult

GREEN = (16, 163, 74)
AMBER = (217, 119, 6)
ORANGE = (234, 88, 12)
RED = (185, 28, 28)
DARK_RED = (127, 29, 29)
MUTED = (100, 110, 130)
TEXT = (30, 35, 45)
HEADER_BG = (17, 24, 39)
CARD_BORDER = (203, 213, 225)
CARD_FILL = (248, 250, 252)

PAGE_MARGIN = 15
CONTENT_WIDTH = 210 - (2 * PAGE_MARGIN)

_CLASSIFICATION_COLOR = {
    "Benign / No Significant Threat Indicators": GREEN,
    "Low Risk": GREEN,
    "Moderate Risk": AMBER,
    "High Risk": ORANGE,
    "Critical Risk": RED,
}

_SEVERITY_COLOR = {
    "critical": DARK_RED, "high": RED, "medium": AMBER, "low": GREEN, "info": MUTED,
}


def _safe_text(text) -> str:
    """Sanitizes any string for the PDF's core Helvetica font, which only
    supports Latin-1/WinAnsi characters -- NOT emoji, smart quotes, en/em
    dashes, or most other Unicode. Real email subject lines and content
    commonly contain emoji (e.g. a marketing "🔥 Flash Sale!" subject),
    which previously crashed PDF generation entirely with
    FPDFUnicodeEncodingException. Unsupported characters are replaced
    with '?' so the report always generates, consistent with this
    project's existing "never crash on real-world input" approach (see
    email_parser.py) -- legitimate accented characters (é, ñ, etc.) are
    preserved exactly as-is; only genuinely unsupported characters are
    affected."""
    if text is None:
        return ""
    return str(text).encode("latin-1", errors="replace").decode("latin-1")


class _ReportPDF(FPDF):
    def header(self):
        self.set_fill_color(*HEADER_BG)
        self.rect(0, 0, 210, 22, style="F")
        self.set_xy(PAGE_MARGIN, 6)
        self.set_font("Helvetica", "B", 15)
        self.set_text_color(255, 255, 255)
        self.cell(120, 8, "MailSentry", new_x=XPos.LEFT, new_y=YPos.NEXT)
        self.set_x(PAGE_MARGIN)
        self.set_font("Helvetica", "", 9)
        self.set_text_color(200, 210, 225)
        self.cell(120, 5, "Email Threat Analysis & Phishing Detection", new_x=XPos.LEFT, new_y=YPos.NEXT)
        self.set_text_color(*TEXT)
        self.set_y(28)

    def footer(self):
        self.set_y(-16)
        self.set_draw_color(*CARD_BORDER)
        self.line(PAGE_MARGIN, self.get_y(), 210 - PAGE_MARGIN, self.get_y())
        self.set_y(-13)
        self.set_font("Helvetica", "", 7.5)
        self.set_text_color(*MUTED)
        self.cell(CONTENT_WIDTH / 2, 5, "Indicator-based analysis, not a definitive malware/compromise determination.")
        self.cell(CONTENT_WIDTH / 2, 5, f"Page {self.page_no()}/{{nb}}", align="R")


def _section_heading(pdf: _ReportPDF, text: str, min_content_height: float = 16):
    """Draws a section heading, but first forces a fresh page if there
    isn't enough room left on the current page for the heading AND at
    least `min_content_height` of whatever comes after it. Without this,
    fpdf2's automatic page break can leave a heading stranded alone at
    the very bottom of a page with all of its actual content pushed to
    the next page -- a real layout bug found and fixed during this pass
    (the "Limitations & Disclaimer" heading was appearing with no
    visible text under it, with the disclaimer paragraph itself starting
    fresh on the following page)."""
    heading_block_height = 10.5  # ln(3) + heading cell(7) + divider + gap, approx
    if pdf.will_page_break(heading_block_height + min_content_height):
        pdf.add_page()
    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 11.5)
    pdf.set_text_color(*HEADER_BG)
    pdf.cell(0, 7, text, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_draw_color(*CARD_BORDER)
    pdf.set_line_width(0.3)
    y = pdf.get_y() + 0.5
    pdf.line(PAGE_MARGIN, y, 210 - PAGE_MARGIN, y)
    pdf.set_y(y + 3)
    pdf.set_text_color(*TEXT)


def _body_text(pdf: _ReportPDF, text: str, size: float = 9.5, style: str = ""):
    pdf.set_font("Helvetica", style, size)
    pdf.set_text_color(*TEXT)
    pdf.multi_cell(CONTENT_WIDTH, 5, _safe_text(text), align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def _bullet_list(pdf: _ReportPDF, items: list[str], size: float = 9.5):
    """Renders each item as a single atomic multi_cell call (dash prefixed
    directly into the text) rather than a separate dash-cell + text-cell
    pair. The split approach previously used here had a real pagination
    bug: if fpdf2's auto page break triggered between drawing the dash
    and drawing the text, the text would be positioned using stale
    coordinates captured on the OLD page, sometimes landing far off the
    new page and rendering nothing visible. A single call can't split
    mid-item that way."""
    pdf.set_font("Helvetica", "", size)
    pdf.set_text_color(*TEXT)
    for item in items:
        pdf.multi_cell(CONTENT_WIDTH, 5, f"-  {_safe_text(item)}", align="L", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(0.5)


def generate_report_pdf(result: AnalysisResult) -> bytes:
    pdf = _ReportPDF(format="A4")
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=20)
    pdf.set_margins(PAGE_MARGIN, PAGE_MARGIN, PAGE_MARGIN)
    pdf.add_page()

    generated_at = datetime.now().strftime("%b %d, %Y %H:%M UTC")

    # ---- Email information ----
    _section_heading(pdf, "Email Information")
    info_lines = [
        ("Sender address", result.input.sender_email or "Not provided"),
        ("Sender display name", result.input.sender_name or "Not provided"),
        ("Subject", result.input.subject or "Not provided"),
        ("Attachments referenced", result.input.attachments or "None provided"),
        ("Report generated", generated_at),
    ]
    pdf.set_font("Helvetica", "", 9.5)
    for label, value in info_lines:
        y = pdf.get_y()
        pdf.set_xy(PAGE_MARGIN, y)
        pdf.set_text_color(*MUTED)
        pdf.cell(45, 5.5, label + ":", new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.set_xy(PAGE_MARGIN + 45, y)
        pdf.set_text_color(*TEXT)
        pdf.multi_cell(CONTENT_WIDTH - 45, 5.5, _safe_text(value), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    if result.is_empty_input:
        _section_heading(pdf, "Result")
        _body_text(pdf, "No email content was provided for analysis.")
        return _finalize(pdf)

    # ---- Verdict ----
    _section_heading(pdf, "Threat Verdict", min_content_height=20)
    color = _CLASSIFICATION_COLOR.get(result.score.classification, MUTED)
    pdf.set_font("Helvetica", "B", 15)
    pdf.set_text_color(*color)
    pdf.cell(0, 9, _safe_text(result.score.classification), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(*TEXT)
    pdf.cell(0, 7, f"Threat Score: {result.score.total_score} / 100", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # ---- Key findings ----
    _section_heading(pdf, "Key Findings", min_content_height=14)
    if result.findings:
        _bullet_list(pdf, [f.title for f in result.findings])
    else:
        _body_text(pdf, "No significant indicators were identified during analysis.")

    # ---- Detailed indicator analysis ----
    _section_heading(pdf, "Detailed Indicator Analysis", min_content_height=25)
    if result.findings:
        for finding in result.findings:
            sev_color = _SEVERITY_COLOR.get(finding.severity, MUTED)
            pdf.set_font("Helvetica", "B", 10)
            pdf.set_text_color(*sev_color)
            pdf.cell(0, 6, _safe_text(f"[{finding.severity.upper()}] {finding.title}"),
                     new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_font("Helvetica", "", 9)
            pdf.set_text_color(*TEXT)
            pdf.multi_cell(CONTENT_WIDTH, 4.8, _safe_text(finding.detail), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            if finding.matched_terms:
                pdf.set_font("Helvetica", "I", 8.5)
                pdf.set_text_color(*MUTED)
                terms = ", ".join(str(t) for t in finding.matched_terms[:8])
                pdf.multi_cell(CONTENT_WIDTH, 4.5, _safe_text(f"Matched: {terms}"),
                                new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ln(2)
    else:
        _body_text(pdf, "No indicators were flagged in any analysis category.")

    # ---- URL analysis ----
    if result.url_analysis and result.url_analysis.extracted_urls:
        _section_heading(pdf, "Extracted URLs", min_content_height=10)
        _bullet_list(pdf, result.url_analysis.extracted_urls, size=8.5)

    # ---- Investigation summary ----
    _section_heading(pdf, "Investigation Summary", min_content_height=20)
    _body_text(pdf, result.investigation_summary)

    # ---- Recommended actions ----
    _section_heading(pdf, "Recommended Response Actions", min_content_height=14)
    _bullet_list(pdf, result.recommended_actions)

    # ---- SOC investigation steps ----
    if result.investigation_steps:
        _section_heading(pdf, "For Security Analysts: Suggested Investigation Steps", min_content_height=14)
        _bullet_list(pdf, result.investigation_steps)

    # ---- Limitations ----
    # This text is fixed, so its wrapped height is measured exactly via a
    # dry run (rather than an estimated minimum like the sections above)
    # -- guaranteeing the heading and its ENTIRE paragraph always stay
    # together, never split across a page break.
    disclaimer_text = (
        "This analysis is indicator-based pattern detection, not live threat intelligence. "
        "MailSentry does not query any external reputation or malware-analysis service. A "
        "high score does not constitute proof that this message is malicious, and a low or "
        "zero score does not guarantee the message is safe -- it only reflects that "
        "MailSentry's current checks did not identify recognized patterns. Always follow "
        "your organization's incident-response procedures for suspected phishing or fraud."
    )
    pdf.set_font("Helvetica", "I", 8.5)
    disclaimer_lines = pdf.multi_cell(CONTENT_WIDTH, 5, disclaimer_text, dry_run=True, output="LINES")
    _section_heading(pdf, "Limitations & Disclaimer", min_content_height=len(disclaimer_lines) * 5 + 2)
    _body_text(pdf, disclaimer_text, size=8.5, style="I")

    return _finalize(pdf)


def _finalize(pdf: _ReportPDF) -> bytes:
    fd, tmp_path = tempfile.mkstemp(suffix=".pdf")
    os.close(fd)
    try:
        pdf.output(tmp_path)
        with open(tmp_path, "rb") as f:
            return f.read()
    finally:
        os.remove(tmp_path)
