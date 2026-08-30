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
  actually present* in the supplied headers, plus the full Received
  header chain (hop-by-hop routing) shown as-is for manual review —
  informational only, deliberately no automated verdict is drawn from
  it, since Received headers can be forged by an attacker who controls
  the originating server.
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

**165 tests, all passing** at the time of this pass, covering: benign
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

## Detection Calibration

This is an indicator-based tool, and indicator-based tools have false
positives and false negatives — that's inherent to pattern matching, not
a bug to eliminate entirely. What follows is an honest record of real
cases found (mostly through actually testing real email, not
hypothetical ones) and fixed, kept here so the calibration history is
visible rather than silently absorbed into the code.

**False positives fixed:**
- A genuine Cowrywise (Nigerian fintech) marketing email scored
  72/High Risk, driven by "urgent" inside "urgent repairs," a `wa.me`
  chat link misread as an obfuscated URL, and a Customer.io sending
  subdomain misread as a Return-Path mismatch.
- A genuine FCMB (Nigerian bank) debit-alert email scored 20/Low Risk
  from the bare word "password" — which appeared in the bank's own
  anti-phishing warning telling customers *not* to share it.
- Ordinary hyphenated business domains (e.g. `customer-service-team.co`)
  were flagged as suspicious purely for containing "-service-", which
  is far too generic a word for that signal to be meaningful.
- Legitimate gift-card mentions (rewards programs, birthday emails,
  employee recognition) were flagged as financial fraud after an
  earlier fix over-corrected by making "gift card" fire alone.

**False negatives fixed:**
- A gift-card BEC scam phrased naturally ("purchase **some** gift
  cards... send me the codes") wasn't detected at all — the only
  existing signal was the literal phrase "purchase gift cards," which
  doesn't match natural paraphrasing. Fixed by adding weak keywords for
  the scam's specific *request-and-send* pattern ("send me the codes,"
  "scratch off the back"), which co-occur with "gift card" in an actual
  scam but not in a legitimate one.
- A vendor bank-detail-change scam phrased naturally ("we have
  **changed** our banking details") wasn't recognized as a strong
  signal — only more formal wordings ("update our banking details")
  were covered. Added several natural phrasings.
- A tech-support-scam domain (`windows-defender-security.com`) wasn't
  flagged at all: the hyphenated-domain check recognized "secure" but
  not "security" — a different, very common word in exactly this kind
  of scam domain.

**Reviewed and deliberately left as-is:** a handful of borderline cases
surfaced during testing (a password-reset link scoring a small amount
of Low Risk for containing "verify" in its URL path; an ordinary SaaS
payment receipt scoring Low Risk for mentioning "invoice" and
"payment") were reviewed and kept, since they're honest, low-severity,
non-alarming signals rather than false alarms — the alternative would
be suppressing real signal to make specific test cases look cleaner,
which isn't the same thing as the tool actually being more accurate.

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
- Attachment sandbox integration for genuine malware analysis
- SIEM/SOC case-management workflow integration
- Threat-intelligence feed integration for known indicator matching

None of the above are implemented today — they are documented here as
realistic next steps, not existing functionality.

## Author

Engineered by **Oluwatosin Deborah Ajinomisan**
