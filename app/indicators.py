"""
indicators.py
---------------
Pattern-based detection for MailSentry: social engineering, credential
harvesting, financial fraud / BEC language, sender anomalies, and
attachment risk. Every function here returns Finding objects that name
exactly which terms/patterns matched and explain why the pattern
matters -- never a bare "detected" with no reasoning.

Matching uses word-boundary-aware regex, not naive substring
containment, so short keywords (e.g. "won") don't false-positive inside
unrelated words (e.g. "wonderful").

This module makes no claims beyond what pattern-matching can actually
support: it flags STRUCTURAL indicators, never a verdict like "this
sender is a known attacker" -- see analyzer.py and README for the
project's stated limitations.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from app import config

CAT_SOCIAL_ENGINEERING = "Social Engineering"
CAT_CREDENTIAL_HARVESTING = "Credential Harvesting"
CAT_FINANCIAL_FRAUD = "Financial Fraud"
CAT_SUSPICIOUS_URL = "Suspicious URL"
CAT_SENDER_ANOMALY = "Sender Anomaly"
CAT_ATTACHMENT_RISK = "Attachment Risk"


@dataclass(frozen=True)
class Finding:
    category: str
    title: str
    detail: str
    matched_terms: tuple[str, ...] = field(default_factory=tuple)
    severity: str = "medium"  # "info" | "low" | "medium" | "high" | "critical"


def _find_matches(text: str, phrases: tuple[str, ...]) -> list[str]:
    """Word-boundary-aware, case-insensitive match of each phrase in
    `phrases` against `text`. Handles multi-word phrases (spaces) as well
    as single words, without single short words matching inside unrelated
    longer words."""
    if not text:
        return []
    matches = []
    for phrase in phrases:
        pattern = r"(?<!\w)" + re.escape(phrase) + r"(?!\w)"
        if re.search(pattern, text, re.IGNORECASE):
            matches.append(phrase)
    return matches


# ---------------------------------------------------------------------------
# TEXT-BASED INDICATORS
# ---------------------------------------------------------------------------

def _meets_signal_threshold(matches: list[str], strong_alone: frozenset[str]) -> bool:
    """A category fires when EITHER two or more distinct terms matched,
    OR at least one match is specific/distinctive enough to be a real
    signal entirely on its own (see config.py's STRONG_ALONE sets for
    why this exists -- generic single-word matches like "urgent" or
    "payment" were previously firing a whole category alone)."""
    if len(matches) >= config.MIN_DISTINCT_MATCHES_WITHOUT_STRONG_ALONE:
        return True
    return any(m in strong_alone for m in matches)


def analyze_social_engineering(subject: str, body: str) -> Finding | None:
    combined = f"{subject}\n{body}"
    matches = _find_matches(combined, config.SOCIAL_ENGINEERING_KEYWORDS)
    if not matches:
        return None
    if not _meets_signal_threshold(matches, config.SOCIAL_ENGINEERING_STRONG_ALONE):
        return None
    return Finding(
        category=CAT_SOCIAL_ENGINEERING,
        title="Social engineering / urgency language detected",
        detail=(
            "The message uses language commonly associated with social-engineering "
            "pressure tactics -- urgency, fear of consequences, unusual secrecy "
            "requests, or \"too good to be true\" offers. These techniques are "
            "designed to push a recipient into acting quickly instead of carefully "
            "evaluating the request."
        ),
        matched_terms=tuple(matches[:10]),
        severity="medium",
    )


def analyze_credential_harvesting(subject: str, body: str) -> Finding | None:
    combined = f"{subject}\n{body}"
    matches = _find_matches(combined, config.CREDENTIAL_HARVESTING_KEYWORDS)
    if not matches:
        return None
    if not _meets_signal_threshold(matches, config.CREDENTIAL_HARVESTING_STRONG_ALONE):
        return None
    return Finding(
        category=CAT_CREDENTIAL_HARVESTING,
        title="Credential or verification-code request detected",
        detail=(
            "The message references passwords, login credentials, verification "
            "codes, or account-recovery information. Legitimate services rarely "
            "ask users to provide these details by replying to an email or "
            "through an unsolicited link."
        ),
        matched_terms=tuple(matches[:10]),
        severity="high",
    )


def analyze_financial_fraud(subject: str, body: str) -> Finding | None:
    combined = f"{subject}\n{body}"
    matches = _find_matches(combined, config.FINANCIAL_FRAUD_KEYWORDS)
    exec_matches = _find_matches(combined, config.EXECUTIVE_IMPERSONATION_KEYWORDS)

    all_matches = matches + exec_matches
    if not all_matches:
        return None
    if not _meets_signal_threshold(all_matches, config.FINANCIAL_FRAUD_STRONG_ALONE):
        return None

    detail = (
        "The message references financial transactions, payment changes, or "
        "wire/cryptocurrency transfers -- patterns commonly seen in invoice "
        "fraud, payroll-diversion, and business email compromise (BEC) attempts."
    )
    if exec_matches:
        detail += (
            " It also references an executive role or finance/HR function, "
            "which is a common tactic for impersonating a person of authority "
            "to pressure a payment request."
        )

    return Finding(
        category=CAT_FINANCIAL_FRAUD,
        title="Potential financial fraud / BEC language detected",
        detail=detail,
        matched_terms=tuple(all_matches[:10]),
        severity="high",
    )


# ---------------------------------------------------------------------------
# SENDER ANALYSIS
# ---------------------------------------------------------------------------
# Limitation, stated explicitly wherever this is surfaced in the UI: none
# of this constitutes verified sender authentication. SPF/DKIM/DMARC are
# not evaluated here at all -- see headers.py for the separate, clearly
# labeled raw-header analysis feature, which only reports what's actually
# present in supplied headers.

_BRAND_NAMES = (
    "paypal", "microsoft", "google", "apple", "amazon", "netflix",
    "bankofamerica", "wellsfargo", "chase", "dropbox", "docusign",
    "linkedin", "facebook", "instagram", "coinbase",
)

_AUTHORITY_DISPLAY_NAME_TERMS = (
    "support", "security", "it department", "helpdesk", "help desk",
    "billing", "accounts", "administrator", "admin team", "service team",
    "verification team",
)


def _levenshtein(a: str, b: str) -> int:
    """Minimal edit-distance implementation (no extra dependency) used
    only for a light lookalike-domain heuristic below."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        current = [i] + [0] * len(b)
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            current[j] = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
        previous = current
    return previous[-1]


def analyze_sender(sender_email: str, sender_name: str) -> list[Finding]:
    """Returns zero or more Findings about the SENDER field only. Every
    finding here is a structural observation (domain shape, display-name
    pattern), never a claim that the sender is verified as fraudulent or
    legitimate."""
    findings: list[Finding] = []
    if not sender_email:
        return findings

    domain_match = re.search(r"@([A-Za-z0-9.\-]+)$", sender_email.strip())
    domain = domain_match.group(1).lower() if domain_match else ""
    if not domain:
        return findings

    # Authority-sounding display name from a free/personal email provider.
    name_lower = (sender_name or "").lower()
    if any(term in name_lower for term in _AUTHORITY_DISPLAY_NAME_TERMS) and domain in config.FREE_EMAIL_PROVIDERS:
        findings.append(Finding(
            category=CAT_SENDER_ANOMALY,
            title="Authority-style display name sent from a free email provider",
            detail=(
                f"The display name (\"{sender_name}\") suggests an official department "
                f"or support role, but the message was sent from a free personal "
                f"email domain ({domain}) rather than an organizational domain. "
                f"Legitimate business or security communications are rarely sent "
                f"from personal free-email addresses."
            ),
            matched_terms=(sender_name,),
            severity="high",
        ))

    # Light lookalike-domain heuristic: domain's core label is close (but
    # not identical) to a well-known brand name.
    core_label = domain.split(".")[0]
    for brand in _BRAND_NAMES:
        if core_label == brand:
            continue
        distance = _levenshtein(core_label, brand)
        if 0 < distance <= 2 and len(core_label) >= 4:
            findings.append(Finding(
                category=CAT_SENDER_ANOMALY,
                title="Sender domain structurally resembles a well-known brand",
                detail=(
                    f"The domain \"{domain}\" closely resembles \"{brand}\" but is not "
                    f"an exact match. This structural similarity is sometimes used in "
                    f"lookalike/typosquatting domains, though this is not confirmation "
                    f"that the domain is fraudulent -- only that it warrants closer "
                    f"verification."
                ),
                matched_terms=(domain,),
                severity="high",
            ))
            break  # one lookalike finding is enough; avoid noisy duplicates

    # Hyphenated "security-sounding" domain segments. "service" was
    # deliberately excluded (unlike "support") -- concretely demonstrated
    # to false-positive on ordinary business domains like
    # "customer-service-team.co", and it's generic enough (customer
    # service, food service, etc.) that it doesn't carry the same
    # phishing-specific signal "support" does in practice.
    if re.search(r"-(secure|security|verify|verification|login|signin|account|accounts|"
                 r"support|update|alert|confirm|confirmation|recovery|protect|"
                 r"protection|helpdesk)\b", domain):
        findings.append(Finding(
            category=CAT_SENDER_ANOMALY,
            title="Domain contains a security-themed hyphenated segment",
            detail=(
                f"The domain \"{domain}\" includes a hyphenated segment such as "
                f"\"-secure\" or \"-verify\", a pattern often used in domains "
                f"registered specifically to imitate legitimate account/security "
                f"pages."
            ),
            matched_terms=(domain,),
            severity="medium",
        ))

    return findings


# ---------------------------------------------------------------------------
# ATTACHMENT ANALYSIS
# ---------------------------------------------------------------------------
# Limitation, stated explicitly wherever this is surfaced: this only
# evaluates the filename/description text the user provides. No file
# content is inspected, and nothing here constitutes a malware-analysis
# verdict.

_DOUBLE_EXTENSION_RISKY_PATTERN = re.compile(
    r"\.\w{2,5}\.(exe|scr|bat|cmd|js|vbs|jar|ps1|msi|com|pif|hta|wsf)\b",
    re.IGNORECASE,
)


def analyze_attachments(attachment_info: str) -> list[Finding]:
    findings: list[Finding] = []
    if not attachment_info or not attachment_info.strip():
        return findings

    # Split on commas/semicolons/newlines to handle a list of filenames.
    entries = [e.strip() for e in re.split(r"[,;\n]", attachment_info) if e.strip()]
    lowered_full_text = attachment_info.lower()

    risky_hits = []
    macro_hits = []
    double_ext_hits = []
    archive_hits = []

    for entry in entries:
        entry_lower = entry.lower()
        if _DOUBLE_EXTENSION_RISKY_PATTERN.search(entry_lower):
            double_ext_hits.append(entry)
            continue  # double-extension already implies the risky extension too
        if any(entry_lower.endswith(ext) for ext in config.RISKY_ATTACHMENT_EXTENSIONS):
            risky_hits.append(entry)
        if any(entry_lower.endswith(ext) for ext in config.MACRO_ENABLED_EXTENSIONS):
            macro_hits.append(entry)
        if any(entry_lower.endswith(ext) for ext in config.ARCHIVE_EXTENSIONS):
            archive_hits.append(entry)

    if double_ext_hits:
        findings.append(Finding(
            category=CAT_ATTACHMENT_RISK,
            title="Double-extension filename detected",
            detail=(
                "One or more attachments use a double extension (e.g. "
                "\"invoice.pdf.exe\"), a well-known technique to disguise an "
                "executable file as a harmless document. Windows often hides the "
                "true final extension by default, making this especially deceptive."
            ),
            matched_terms=tuple(double_ext_hits),
            severity="critical",
        ))

    if risky_hits:
        findings.append(Finding(
            category=CAT_ATTACHMENT_RISK,
            title="Potentially risky executable attachment type",
            detail=(
                "One or more attachments use a file extension commonly associated "
                "with executable or script files (e.g. .exe, .scr, .bat, .js, "
                ".vbs). These file types can run code directly and are frequently "
                "used to deliver malware."
            ),
            matched_terms=tuple(risky_hits),
            severity="critical",
        ))

    if macro_hits:
        findings.append(Finding(
            category=CAT_ATTACHMENT_RISK,
            title="Macro-enabled Office document detected",
            detail=(
                "One or more attachments are macro-enabled Office documents "
                "(.docm, .xlsm, .pptm). Malicious macros embedded in Office "
                "documents are a common malware-delivery method, especially when "
                "combined with a request to \"enable macros\" or \"enable content\"."
            ),
            matched_terms=tuple(macro_hits),
            severity="high",
        ))

    if archive_hits:
        password_hint = any(h in lowered_full_text for h in config.PASSWORD_PROTECTED_HINTS)
        findings.append(Finding(
            category=CAT_ATTACHMENT_RISK,
            title="Archive attachment detected" + (" (password-protected)" if password_hint else ""),
            detail=(
                "One or more attachments are compressed archives. Archives can "
                "conceal file types and, when password-protected, can bypass "
                "automated email-gateway malware scanning -- a technique "
                "sometimes used deliberately to evade detection."
                if password_hint else
                "One or more attachments are compressed archives, which can "
                "conceal the true file type of their contents until extracted."
            ),
            matched_terms=tuple(archive_hits),
            severity="high" if password_hint else "medium",
        ))

    return findings
