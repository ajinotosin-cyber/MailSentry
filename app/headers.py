"""
headers.py
------------
Optional, clearly-separated raw email-header analysis (see app.py's
"Advanced: Header Analysis" section). This module only reports what is
ACTUALLY PRESENT in the headers text the user supplies -- it never
claims SPF/DKIM/DMARC passed or failed unless that exact evidence
appears in the supplied text, and it never fabricates an authentication
verdict when headers are absent or incomplete.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import message_from_string

from app.indicators import Finding

CAT_HEADER_ANALYSIS = "Header Analysis"

_EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


@dataclass(frozen=True)
class ReceivedHop:
    """One 'Received:' header, lightly parsed for display. Index 1 is
    the MOST RECENT hop (closest to the recipient); each relaying server
    prepends its own Received line, so the chain reads newest-first."""
    index: int
    from_part: str | None
    by_part: str | None
    timestamp: str | None
    raw: str


@dataclass
class HeaderAnalysisResult:
    from_address: str | None = None
    from_domain: str | None = None
    reply_to_address: str | None = None
    reply_to_domain: str | None = None
    return_path_address: str | None = None
    return_path_domain: str | None = None
    spf_result: str | None = None
    dkim_result: str | None = None
    dmarc_result: str | None = None
    received_chain: list[ReceivedHop] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    parse_note: str | None = None


def _extract_header_value(headers_text: str, header_name: str) -> str | None:
    """Extracts the value of the first line starting with `header_name:`.
    Handles one level of RFC 2822 header folding (a continuation line
    starting with whitespace)."""
    pattern = re.compile(
        rf"^{re.escape(header_name)}:[ \t]*(.+(?:\n[ \t]+.+)*)$",
        re.IGNORECASE | re.MULTILINE,
    )
    match = pattern.search(headers_text)
    if not match:
        return None
    return re.sub(r"\s+", " ", match.group(1)).strip()


def _extract_email_address(value: str | None) -> str | None:
    if not value:
        return None
    match = _EMAIL_PATTERN.search(value)
    return match.group(0) if match else None


def _domain_of(address: str | None) -> str | None:
    if not address or "@" not in address:
        return None
    return address.rsplit("@", 1)[-1].lower()


def _extract_auth_result(headers_text: str, mechanism: str) -> str | None:
    """Looks for a `mechanism=result` token (e.g. `spf=pass`), as commonly
    found in an Authentication-Results header. Returns the raw result
    string exactly as written, or None if the mechanism isn't mentioned
    at all -- absence is reported as absence, never assumed to be a pass
    or a fail."""
    pattern = re.compile(rf"\b{mechanism}=([a-zA-Z]+)", re.IGNORECASE)
    match = pattern.search(headers_text)
    return match.group(1).lower() if match else None


def _is_related_domain(domain_a: str, domain_b: str) -> bool:
    """True if the two domains are identical, or one is a subdomain of
    the other (e.g. 'cio47916.cowrywise.com' is a subdomain of
    'cowrywise.com'). Used to avoid flagging a Reply-To/Return-Path
    domain that differs from the From domain only because it's on a
    subdomain of the SAME organization -- a common, legitimate pattern
    for email-marketing/ESP sending infrastructure (e.g. a Customer.io
    or Mailgun-style sending subdomain) and departmental reply addresses,
    not evidence of redirection to an unrelated, attacker-controlled
    domain. A real Cowrywise marketing email's Return-Path
    (cio47916.cowrywise.com) was previously flagged for exactly this
    reason despite being the company's own domain."""
    if domain_a == domain_b:
        return True
    return domain_a.endswith("." + domain_b) or domain_b.endswith("." + domain_a)


def parse_received_chain(headers_text: str) -> list[ReceivedHop]:
    """Extracts every 'Received:' header, in the order they appear (most
    recent hop first -- each relaying server prepends its own line, per
    RFC 5321/5322).

    Deliberately informational-only: no Finding, no score impact. A
    Received chain is useful context for a human analyst (unusual
    routing, hostname/IP inconsistencies), but reliably distinguishing a
    genuinely suspicious hop from an unusual-but-legitimate one (load
    balancers, forwarding rules, mailing list relays) needs more context
    than header text alone provides -- and Received headers can
    themselves be forged by an attacker who controls the originating
    server, so MailSentry shows the raw chain rather than drawing an
    automated conclusion from it."""
    if not headers_text or not headers_text.strip():
        return []
    try:
        msg = message_from_string(headers_text)
    except Exception:
        return []

    raw_hops = msg.get_all("Received") or []
    hops: list[ReceivedHop] = []
    for i, raw in enumerate(raw_hops, start=1):
        normalized = re.sub(r"\s+", " ", raw).strip()
        from_match = re.search(r"\bfrom\s+(\S+(?:\s+\([^)]*\))?)", normalized, re.IGNORECASE)
        by_match = re.search(r"\bby\s+(\S+)", normalized, re.IGNORECASE)
        timestamp = normalized.rsplit(";", 1)[-1].strip() if ";" in normalized else None
        hops.append(ReceivedHop(
            index=i,
            from_part=from_match.group(1).strip() if from_match else None,
            by_part=by_match.group(1).strip() if by_match else None,
            timestamp=timestamp,
            raw=normalized,
        ))
    return hops


def analyze_headers(headers_text: str) -> HeaderAnalysisResult:
    result = HeaderAnalysisResult()
    if not headers_text or not headers_text.strip():
        return result

    result.from_address = _extract_email_address(_extract_header_value(headers_text, "From"))
    result.reply_to_address = _extract_email_address(_extract_header_value(headers_text, "Reply-To"))
    result.return_path_address = _extract_email_address(_extract_header_value(headers_text, "Return-Path"))

    result.from_domain = _domain_of(result.from_address)
    result.reply_to_domain = _domain_of(result.reply_to_address)
    result.return_path_domain = _domain_of(result.return_path_address)

    result.spf_result = _extract_auth_result(headers_text, "spf")
    result.dkim_result = _extract_auth_result(headers_text, "dkim")
    result.dmarc_result = _extract_auth_result(headers_text, "dmarc")

    result.received_chain = parse_received_chain(headers_text)

    findings: list[Finding] = []

    if (result.reply_to_domain and result.from_domain
            and result.reply_to_domain != result.from_domain
            and not _is_related_domain(result.reply_to_domain, result.from_domain)):
        findings.append(Finding(
            category=CAT_HEADER_ANALYSIS,
            title="Reply-To domain differs from From domain",
            detail=(
                f"The message's From address uses domain \"{result.from_domain}\", but replies "
                f"would be routed to a different, unrelated domain (\"{result.reply_to_domain}\"). "
                f"This mismatch is a common technique to redirect a recipient's reply to an "
                f"attacker-controlled mailbox while the visible sender still looks legitimate."
            ),
            matched_terms=(result.from_domain, result.reply_to_domain),
            severity="high",
        ))

    if (result.return_path_domain and result.from_domain
            and result.return_path_domain != result.from_domain
            and not _is_related_domain(result.return_path_domain, result.from_domain)):
        findings.append(Finding(
            category=CAT_HEADER_ANALYSIS,
            title="Return-Path domain differs from From domain",
            detail=(
                f"The Return-Path domain (\"{result.return_path_domain}\") does not match, and is "
                f"not a subdomain of, the From domain (\"{result.from_domain}\"). This can occur in "
                f"some legitimate bulk-mail setups, but is also a pattern seen in spoofed or relayed "
                f"phishing messages, and warrants closer verification."
            ),
            matched_terms=(result.from_domain, result.return_path_domain),
            severity="medium",
        ))

    for mechanism, value in (("SPF", result.spf_result), ("DKIM", result.dkim_result), ("DMARC", result.dmarc_result)):
        if value and value != "pass":
            findings.append(Finding(
                category=CAT_HEADER_ANALYSIS,
                title=f"{mechanism} result reported as \"{value}\"",
                detail=(
                    f"The supplied headers report a {mechanism} result of \"{value}\" rather than "
                    f"\"pass\". This reflects only what is stated in the headers provided -- "
                    f"MailSentry does not independently verify {mechanism} itself, and a "
                    f"non-pass result here does not by itself confirm the message is fraudulent."
                ),
                matched_terms=(value,),
                severity="medium" if value in ("softfail", "neutral") else "high",
            ))

    if not any([result.spf_result, result.dkim_result, result.dmarc_result]):
        result.parse_note = (
            "No SPF, DKIM, or DMARC authentication results were found in the supplied headers. "
            "MailSentry cannot make any authentication determination without this information "
            "actually being present in the headers you provide."
        )

    result.findings = findings
    return result
