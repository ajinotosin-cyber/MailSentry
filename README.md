# MailSentry

**Email Threat Analysis & Phishing Detection Platform**

MailSentry is an explainable, indicator-based email security analysis
tool. Paste in suspicious email content — sender, subject, body,
attachments, and optionally raw headers — and it reports whether the
message shows indicators commonly associated with phishing, credential
harvesting, or financial fraud/business email compromise (BEC), how
severe those indicators are, why each one matters, and what to do next.

It is built as a security-analyst decision-support tool, not an
automated verdict machine: every finding names exactly what triggered
it and explains the reasoning, the scoring model is fully documented in
code, and the platform is explicit about what it cannot determine (see
[Limitations](#limitations)).

**Live application:** https://mailsentry-ztmggwy8kfko7bmwcqkbdd.streamlit.app/

---

## Features

- **Upload a downloaded .eml file, or paste a full forwarded email**, and
  have MailSentry automatically extract the sender, subject, body, and
  headers for you — no manual copy-splitting required. Uses Python's
  standard `email` module only (no new dependency), degrades gracefully
  on partial or non-email input, and never discards what you provided.
  (Outlook `.msg` files use a different, proprietary binary format and
  aren't supported — export as `.eml` first.)
- **Six detection categories**, each with word-boundary-aware pattern
  matching (not naive substring search):
  - Social engineering / urgency language
  - Credential and verification-code harvesting attempts
  - Financial fraud / BEC language, including executive-impersonation context
  - Suspicious URL structure (raw IPs, excessive length, many subdomains,
    known shorteners, suspicious TLDs, login/verify keywords in the URL
    path, `@` tricks, heavy percent-encoding)
  - Sender anomalies (authority-sounding display name from a free email
    provider, lookalike domains, security-themed hyphenated domains)
  - Attachment risk (risky executable extensions, double-extension
    disguises, macro-enabled Office documents, password-protected archives)
- **Cross-category correlation**: a credential request combined with a
  structurally suspicious link is flagged as its own, stronger finding —
  one of the most common real phishing patterns.
- **Transparent 0–100 threat score** with a documented weighting model
  and a five-tier classification.
- **Optional raw email-header analysis**: Reply-To/From and
  Return-Path/From mismatches, plus SPF/DKIM/DMARC results *only when
  actually present* in the supplied headers.
- **Investigation summary**, written from the actual findings for this
  specific message, never a generic template.
- **Recommended response actions**, scaled to severity, plus a separate
  set of suggested next steps for a SOC analyst.
- **Downloadable PDF report** with full finding detail, suitable for
  attaching to a ticket or case file.
- **Sample emails** (benign, credential phishing, BEC/payment fraud,
  suspicious attachment) for quick demonstration.

## How It Works

```
EmailInput (sender, subject, body, attachments, optional raw headers)
        │
        ▼
 indicators.py    →  social engineering / credential / financial fraud /
                      sender / attachment findings
 url_analysis.py  →  extracts URLs from the body, evaluates structure
 headers.py       →  (only if raw headers supplied) mismatch + stated
                      SPF/DKIM/DMARC findings
        │
        ▼
 scoring.py       →  category-weighted score (0-100) + classification
        │
        ▼
 recommendations.py → response actions + SOC investigation steps
        │
        ▼
 analyzer.py      →  ties everything into one AnalysisResult
        │
        ▼
 app.py           →  renders the dashboard
 report_generator.py → builds the downloadable PDF
```

`app.py` contains no detection logic itself — it only calls
`analyzer.analyze_email()` and renders the result.

## Threat Scoring

The score is a documented, inspectable weighting (see
`app/scoring.py` and `app/config.py`), not a black box:

- Each **category** that has at least one finding contributes a fixed
  weight, capped so no single category can dominate the score on its
  own — 10 keyword matches in one category score the same as 1 match in
  that category.
- A small bonus is added per **additional** category present beyond the
  first (also capped), reflecting that several independent techniques
  appearing together — urgency language *and* a credential request *and*
  a suspicious link — is a meaningfully stronger signal than any one
  alone.
- This is intentionally designed so a single harmless keyword can never
  push the score into a high-risk range by itself.

## Threat Categories

| Score | Classification |
|---|---|
| 0–9 | Benign / No Significant Threat Indicators |
| 10–29 | Low Risk |
| 30–54 | Moderate Risk |
| 55–79 | High Risk |
| 80–100 | Critical Risk |

## Project Structure

```
MailSentry/
├── app.py                    Streamlit interface (presentation only)
├── requirements.txt
├── README.md
├── .gitignore
├── .streamlit/config.toml     Native dark theme, matched to app.py's CSS
│
├── app/
│   ├── __init__.py
│   ├── config.py               Weights, thresholds, keyword lists, sample emails
│   ├── indicators.py            Social engineering / credential / financial
│   │                          fraud / sender / attachment detection
│   ├── url_analysis.py          URL extraction + structural analysis
│   ├── headers.py               Optional raw email-header analysis
│   ├── email_parser.py           Parses a full pasted/downloaded raw email
│   │                          into the individual form fields
│   ├── scoring.py                Score computation + classification
│   ├── recommendations.py        Response actions + SOC investigation steps
│   ├── analyzer.py               Orchestrates all of the above
│   └── report_generator.py        Downloadable PDF report
│
└── tests/
    ├── __init__.py
    ├── requirements.txt          pypdf, needed only for PDF-content tests
    ├── test_indicators.py
    ├── test_url_analysis.py
    ├── test_headers.py
    ├── test_scoring.py
    ├── test_recommendations.py
    ├── test_analyzer.py
    ├── test_email_parser.py
    └── test_report_generator.py
```

## Installation

```bash
git clone https://github.com/ajinotosin-cyber/MailSentry.git
cd MailSentry
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

No environment variables or API keys are required — MailSentry runs
entirely locally and makes no external service calls.

## Running Locally

```bash
streamlit run app.py
```

## Testing

```bash
pip install -r requirements.txt -r tests/requirements.txt
python -m unittest discover -s tests -v
```

**148 tests, all passing** at the time of this pass, covering: benign
email handling, credential-phishing and BEC detection, urgency-language
detection with a word-boundary false-positive check, suspicious URL
extraction and every individual structural flag, attachment-risk
detection (including double-extension and password-protected-archive
cases), header mismatch and honest SPF/DKIM/DMARC absence handling,
raw-email parsing (plain and multipart/HTML messages, MIME-encoded
subjects, malformed/non-email input handled without data loss), score
boundary/classification-band coverage (every score 0–100 maps to
exactly one classification with no gaps or overlaps), the
single-category-cap and multi-category-bonus scoring rules, empty-input
validation (never silently scored as benign), PDF report generation
including two specific regression tests for layout bugs found and fixed
during this pass, and a durable end-to-end regression test recreating a
real false-positive case (see below) to guard against it recurring.


## Limitations

- **Indicator-based, not live threat intelligence.** MailSentry does not
  query any external reputation, domain-intelligence, or malware-analysis
  service. A high score reflects the presence of known suspicious
  *patterns*, not a confirmed malicious verdict.
- **A low score does not guarantee safety.** It only means none of
  MailSentry's current checks were triggered.
- **URL analysis is structural only.** A domain is never described as
  "malicious" — only as structurally resembling patterns commonly seen
  in phishing URLs.
- **Sender-domain lookalike detection is a light heuristic** (edit
  distance against a small brand list), not a comprehensive
  typosquatting database.
- **Header analysis reports only what is present in the supplied text.**
  MailSentry does not independently perform SPF/DKIM/DMARC validation,
  and never infers a result when the corresponding field is absent from
  the headers provided.
- **Attachment analysis is filename/description-based only.** No file
  content is inspected; nothing here constitutes a malware-analysis result.

## Future Improvements

- Live URL/domain reputation intelligence integration
- Domain registration/WHOIS-based intelligence enrichment
- Deeper email-header enrichment (full `Received` chain parsing)
- Attachment sandbox integration for genuine malware analysis
- SIEM/SOC case-management workflow integration
- Threat-intelligence feed integration for known indicator matching

None of the above are implemented today — they are documented here as
realistic next steps, not existing functionality.

## Author

Engineered by **Oluwatosin Deborah Ajinomisan**
