import streamlit as st

from app.analyzer import analyze_email, EmailInput
from app.config import SAMPLE_EMAILS
from app.email_parser import parse_raw_email
from app.report_generator import generate_report_pdf

st.set_page_config(page_title="MailSentry", page_icon="🛡️", layout="centered")

# ---------------------------------------------------------------------------
# THEME — dark, security-focused, restrained. Color is used semantically
# for risk level (green/amber/orange/red) and NOT decoratively elsewhere,
# per the explicit design direction for this pass -- a deliberate change
# from the previous single-purple-accent theme, which used one bright
# color for every UI element regardless of meaning.
# ---------------------------------------------------------------------------

st.markdown("""
<style>
#MainMenu{ visibility:hidden; }
footer{ visibility:hidden; }

:root{
    --bg1:#0D0D14; --bg2:#17171F; --card:#1C1C26; --card-border:rgba(167,139,250,.14);
    --text:#E7E6EC; --muted:#9CA3AF; --accent:#A78BFA;
    --green:#22C55E; --amber:#F59E0B; --orange:#F97316; --red:#EF4444; --darkred:#B91C1C;
}
.stApp{ background:linear-gradient(180deg, var(--bg1), var(--bg2)); color:var(--text); }
[data-testid="stHeader"]{ background:transparent !important; }
.block-container{ max-width:880px; padding-top:2rem; }

.ms-header{ text-align:center; margin-bottom:6px; }
.ms-title{ font-size:32px; font-weight:700; color:var(--text); margin:0; }
.ms-title span{ color:var(--accent); }
.ms-subtitle{ font-size:14.5px; color:var(--accent); font-weight:600; margin-top:2px; }
.ms-desc{ font-size:13px; color:var(--muted); margin-top:6px; max-width:560px; margin-left:auto; margin-right:auto; }

.ms-disclaimer{
    background:rgba(167,139,250,.07); border:1px solid rgba(167,139,250,.22);
    border-radius:8px; padding:10px 14px; font-size:12px; color:#D8CFFB; margin:16px 0;
}

div[class*="st-key-ms_card"]{
    background:var(--card) !important; border:1px solid var(--card-border) !important;
    border-radius:10px !important; padding:16px 18px !important; margin-bottom:14px;
}

.ms-section-title{ font-size:11.5px; font-weight:700; letter-spacing:.06em; text-transform:uppercase;
    color:var(--muted); margin-bottom:10px; }

.ms-verdict{ font-size:26px; font-weight:800; }
.ms-score-row{ display:flex; align-items:baseline; gap:10px; margin-top:4px; }
.ms-score-value{ font-size:40px; font-weight:800; }
.ms-score-max{ font-size:15px; color:var(--muted); }
.ms-progress-track{ background:#1E293B; border-radius:999px; height:8px; margin-top:12px; overflow:hidden; }
.ms-progress-fill{ height:100%; border-radius:999px; }

.ms-pill{ display:inline-block; padding:2px 10px; border-radius:999px; font-size:11px; font-weight:700;
    text-transform:uppercase; letter-spacing:.03em; margin-right:6px; }

.ms-finding{ border-left:3px solid var(--card-border); padding:8px 0 8px 12px; margin-bottom:8px; }
.ms-finding-title{ font-weight:700; font-size:13.5px; }
.ms-finding-detail{ color:var(--muted); font-size:12.5px; margin-top:3px; }
.ms-finding-matched{ color:var(--muted); font-size:11.5px; margin-top:3px; font-style:italic; }
.ms-category-label{ font-size:11px; font-weight:700; letter-spacing:.05em; text-transform:uppercase;
    color:var(--accent); margin:14px 0 6px 0; }

.ms-footer{ text-align:center; color:var(--muted); font-size:12px; margin-top:32px;
    border-top:1px solid var(--card-border); padding-top:14px; }

.stTextArea textarea, .stTextInput input{
    background:#0D1320 !important; border:1px solid rgba(148,163,184,.22) !important;
    border-radius:8px !important; color:var(--text) !important;
}
.stButton button{ border-radius:8px !important; font-weight:600 !important; }
div[data-testid="column"] .stButton button{ font-size:12.5px !important; }
</style>
""", unsafe_allow_html=True)

st.markdown("""
<div class="ms-header">
    <div class="ms-title">🛡️ <span>MailSentry</span></div>
    <div class="ms-subtitle">Email Threat Analysis &amp; Phishing Detection</div>
    <div class="ms-desc">An explainable, indicator-based analysis platform for suspicious email
    content: what was detected, why it matters, how severe it is, and what to do next.</div>
</div>
""", unsafe_allow_html=True)

st.markdown(
    '<div class="ms-disclaimer">MailSentry performs indicator-based pattern analysis, not live '
    'threat intelligence. A high score does not prove a message is malicious, and a low score '
    'does not guarantee it is safe. Email content is analyzed only in memory for this session and '
    'is not intentionally stored, logged, or transmitted.</div>',
    unsafe_allow_html=True,
)

CLASSIFICATION_COLOR = {
    "Benign / No Significant Threat Indicators": "var(--green)",
    "Low Risk": "var(--green)",
    "Moderate Risk": "var(--amber)",
    "High Risk": "var(--orange)",
    "Critical Risk": "var(--darkred)",
}
SEVERITY_COLOR = {
    "info": "var(--green)", "low": "var(--green)", "medium": "var(--amber)",
    "high": "var(--orange)", "critical": "var(--darkred)",
}

# ---------------------------------------------------------------------------
# INPUT
# ---------------------------------------------------------------------------

with st.container(border=True, key="ms_card_input"):
    st.markdown('<div class="ms-section-title">Analyze an Email</div>', unsafe_allow_html=True)

    st.caption("Only the fields relevant to your case are required — paste the body text at minimum, "
               "or use a sample below to explore the platform.")

    sample_cols = st.columns(4)
    sample_labels = list(SAMPLE_EMAILS.keys())
    for col, label in zip(sample_cols, sample_labels):
        with col:
            if st.button(label, key=f"sample_{label}", width="stretch"):
                sample = SAMPLE_EMAILS[label]
                st.session_state.sender_email_input = sample["sender_email"]
                st.session_state.sender_name_input = sample["sender_name"]
                st.session_state.subject_input = sample["subject"]
                st.session_state.body_input = sample["body"]
                st.session_state.attachments_input = sample["attachments"]

    with st.expander("Upload or paste a full downloaded/forwarded email instead (recommended for quick use)"):
        st.caption("Upload a downloaded .eml file, or paste the raw email exactly as copied from your "
                   "mail client's \"View Source\" / \"Show Original\" option. MailSentry will "
                   "automatically fill in the sender, subject, body, and header fields below for you to "
                   "review before analyzing — nothing is analyzed until you click Analyze Email.")

        def _apply_parsed_email(parsed):
            st.session_state.sender_email_input = parsed.sender_email
            st.session_state.sender_name_input = parsed.sender_name
            st.session_state.subject_input = parsed.subject
            st.session_state.body_input = parsed.body
            st.session_state.headers_input = parsed.raw_headers

        uploaded_email_file = st.file_uploader(
            "Upload a downloaded email file (.eml)", type=["eml", "txt"],
            help="Accepts .eml files and plain-text exports. Outlook .msg files are a different, "
                 "proprietary binary format and are not supported — save or export as .eml first.",
        )
        if uploaded_email_file is not None:
            # Only re-parse when this is genuinely a NEW upload, not on
            # every later rerun of the script (e.g. when Analyze Email is
            # clicked afterward) -- otherwise this would silently
            # overwrite any manual edits the user made to the fields
            # after the initial parse, since Streamlit keeps the
            # uploaded file in session state until it's removed.
            file_fingerprint = (uploaded_email_file.name, uploaded_email_file.size)
            if st.session_state.get("_last_parsed_upload") != file_fingerprint:
                st.session_state._last_parsed_upload = file_fingerprint
                raw_bytes = uploaded_email_file.read()
                raw_text = raw_bytes.decode("utf-8", errors="replace")
                parsed = parse_raw_email(raw_text)
                _apply_parsed_email(parsed)
                if parsed.parse_note:
                    st.info(parsed.parse_note)
                else:
                    st.success(f"Fields below have been filled in from \"{uploaded_email_file.name}\". "
                               f"Review them, then click Analyze Email.")

        st.markdown('<div style="text-align:center; color:var(--muted); font-size:12px; '
                    'margin:10px 0;">— or —</div>', unsafe_allow_html=True)

        raw_email_paste = st.text_area("Raw email content", key="raw_email_paste", height=140,
                                        placeholder="From: ...\nSubject: ...\n\n(message body)...",
                                        label_visibility="collapsed")
        if st.button("Parse & Fill Fields Below"):
            if not raw_email_paste.strip():
                st.warning("Paste the raw email content above first.")
            else:
                parsed = parse_raw_email(raw_email_paste)
                _apply_parsed_email(parsed)
                if parsed.parse_note:
                    st.info(parsed.parse_note)
                else:
                    st.success("Fields below have been filled in from the pasted email. Review them, "
                               "then click Analyze Email.")

    col1, col2 = st.columns(2)
    with col1:
        sender_email = st.text_input("Sender email address", key="sender_email_input",
                                      placeholder="e.g. billing@example.com")
    with col2:
        sender_name = st.text_input("Sender display name", key="sender_name_input",
                                     placeholder="e.g. Billing Department")

    subject = st.text_input("Subject line", key="subject_input", placeholder="Email subject")
    body = st.text_area("Email body", key="body_input", height=180,
                         placeholder="Paste the email content here...")
    attachments = st.text_input("Attachment filenames (comma-separated, optional)",
                                 key="attachments_input", placeholder="e.g. invoice.pdf.exe, report.docm")

    with st.expander("Advanced: Raw Email Header Analysis (optional)"):
        st.caption("Paste raw headers to check for a Reply-To/From mismatch, Return-Path mismatch, "
                   "and any SPF/DKIM/DMARC results actually present in the headers. MailSentry does "
                   "not perform its own SPF/DKIM/DMARC validation — only what's stated in the text "
                   "you provide is reported.")
        raw_headers = st.text_area("Raw headers", key="headers_input", height=100,
                                    placeholder="From: ...\nReply-To: ...\nReturn-Path: ...\nAuthentication-Results: spf=pass; dkim=fail; dmarc=none")

    analyze_clicked = st.button("Analyze Email", type="primary", width="stretch")

if analyze_clicked:
    email_input = EmailInput(
        sender_email=sender_email, sender_name=sender_name, subject=subject,
        body=body, attachments=attachments, raw_headers=raw_headers,
    )
    st.session_state.ms_result = analyze_email(email_input)

result = st.session_state.get("ms_result")

# ---------------------------------------------------------------------------
# RESULTS
# ---------------------------------------------------------------------------

if result is not None:
    if result.is_empty_input:
        st.warning("Provide at least a sender address, subject, body, or attachment list to analyze.")
    else:
        color = CLASSIFICATION_COLOR.get(result.score.classification, "var(--muted)")

        # ---- Verdict + Score ----
        with st.container(border=True, key="ms_card_verdict"):
            st.markdown('<div class="ms-section-title">Threat Verdict</div>', unsafe_allow_html=True)
            st.markdown(f'<div class="ms-verdict" style="color:{color};">{result.score.classification}</div>',
                        unsafe_allow_html=True)
            st.markdown(
                f'<div class="ms-score-row"><span class="ms-score-value" style="color:{color};">'
                f'{result.score.total_score}</span><span class="ms-score-max">/ 100</span></div>'
                f'<div class="ms-progress-track"><div class="ms-progress-fill" '
                f'style="width:{result.score.total_score}%; background:{color};"></div></div>',
                unsafe_allow_html=True,
            )

        # ---- Key Findings ----
        with st.container(border=True, key="ms_card_keyfindings"):
            st.markdown('<div class="ms-section-title">Key Findings</div>', unsafe_allow_html=True)
            if result.findings:
                for f in result.findings:
                    st.markdown(f"- {f.title}")
            else:
                st.write("No significant indicators were identified during analysis.")

        # ---- Detailed Indicator Breakdown (grouped by category) ----
        with st.container(border=True, key="ms_card_detail"):
            st.markdown('<div class="ms-section-title">Detailed Analysis</div>', unsafe_allow_html=True)
            if result.findings:
                categories_seen = []
                by_category = {}
                for f in result.findings:
                    by_category.setdefault(f.category, []).append(f)
                    if f.category not in categories_seen:
                        categories_seen.append(f.category)

                for category in categories_seen:
                    st.markdown(f'<div class="ms-category-label">{category}</div>', unsafe_allow_html=True)
                    for f in by_category[category]:
                        sev_color = SEVERITY_COLOR.get(f.severity, "var(--muted)")
                        matched_html = ""
                        if f.matched_terms:
                            terms = ", ".join(str(t) for t in f.matched_terms[:8])
                            matched_html = f'<div class="ms-finding-matched">Matched: {terms}</div>'
                        st.markdown(
                            f'<div class="ms-finding" style="border-left-color:{sev_color};">'
                            f'<span class="ms-pill" style="background:{sev_color}22; color:{sev_color}; '
                            f'border:1px solid {sev_color}55;">{f.severity}</span>'
                            f'<span class="ms-finding-title">{f.title}</span>'
                            f'<div class="ms-finding-detail">{f.detail}</div>{matched_html}</div>',
                            unsafe_allow_html=True,
                        )
            else:
                st.write("No indicators were flagged in any analysis category.")

            if result.url_analysis and result.url_analysis.extracted_urls:
                st.markdown('<div class="ms-category-label">Extracted URLs</div>', unsafe_allow_html=True)
                for url in result.url_analysis.extracted_urls:
                    st.code(url, language=None)

            if result.header_analysis:
                st.markdown('<div class="ms-category-label">Header Analysis</div>', unsafe_allow_html=True)
                ha = result.header_analysis
                if ha.parse_note:
                    st.caption(ha.parse_note)
                info_bits = []
                if ha.from_domain:
                    info_bits.append(f"From domain: `{ha.from_domain}`")
                if ha.reply_to_domain:
                    info_bits.append(f"Reply-To domain: `{ha.reply_to_domain}`")
                if ha.return_path_domain:
                    info_bits.append(f"Return-Path domain: `{ha.return_path_domain}`")
                for mech, val in (("SPF", ha.spf_result), ("DKIM", ha.dkim_result), ("DMARC", ha.dmarc_result)):
                    if val:
                        info_bits.append(f"{mech} (as stated in headers): `{val}`")
                if info_bits:
                    st.markdown(" &nbsp;|&nbsp; ".join(info_bits), unsafe_allow_html=True)

                if ha.received_chain:
                    with st.expander(f"Received header chain ({len(ha.received_chain)} hop"
                                      f"{'s' if len(ha.received_chain) != 1 else ''}, informational)"):
                        st.caption(
                            "Shown as-is for manual review, newest hop first — not scored and no "
                            "automated verdict is drawn from it. Received headers can be forged by "
                            "an attacker who controls the originating server, and unusual-looking "
                            "routing can also be entirely legitimate (load balancers, forwarding "
                            "rules, mailing list relays)."
                        )
                        for hop in ha.received_chain:
                            label = f"**Hop {hop.index}**"
                            if hop.from_part:
                                label += f" — from `{hop.from_part}`"
                            if hop.by_part:
                                label += f" by `{hop.by_part}`"
                            st.markdown(label)
                            if hop.timestamp:
                                st.caption(hop.timestamp)

        # ---- Investigation Summary ----
        with st.container(border=True, key="ms_card_summary"):
            st.markdown('<div class="ms-section-title">Investigation Summary</div>', unsafe_allow_html=True)
            st.write(result.investigation_summary)

        # ---- Recommended Actions ----
        with st.container(border=True, key="ms_card_actions"):
            st.markdown('<div class="ms-section-title">Recommended Response Actions</div>', unsafe_allow_html=True)
            for action in result.recommended_actions:
                st.markdown(f"- {action}")

            if result.investigation_steps:
                st.markdown('<div class="ms-category-label">For Security Analysts</div>', unsafe_allow_html=True)
                for step in result.investigation_steps:
                    st.markdown(f"- {step}")

        # ---- Export ----
        with st.container(border=True, key="ms_card_export"):
            st.markdown('<div class="ms-section-title">Export Report</div>', unsafe_allow_html=True)
            pdf_bytes = generate_report_pdf(result)
            st.download_button(
                "Download Security Report (PDF)", data=pdf_bytes,
                file_name="mailsentry_report.pdf", mime="application/pdf",
                width="stretch",
            )

# ---------------------------------------------------------------------------
# FOOTER
# ---------------------------------------------------------------------------

st.markdown('<div class="ms-footer">Engineered by Oluwatosin Deborah Ajinomisan</div>',
            unsafe_allow_html=True)
