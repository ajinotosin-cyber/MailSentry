"""
analyzer.py
-------------
The single entry point that ties every detection module (indicators,
url_analysis, headers) into one AnalysisResult, then scores it and
generates recommendations. app.py calls analyze_email() and nothing
else from the detection layer directly -- this keeps the Streamlit UI
free of analysis logic, per the project's architecture goal.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.indicators import (
    Finding,
    analyze_social_engineering,
    analyze_credential_harvesting,
    analyze_financial_fraud,
    analyze_sender,
    analyze_attachments,
    CAT_CREDENTIAL_HARVESTING,
)
from app.url_analysis import analyze_urls, UrlAnalysisResult
from app.headers import analyze_headers, HeaderAnalysisResult
from app.scoring import compute_score, ScoreBreakdown
from app.recommendations import get_recommended_actions, get_investigation_steps

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass
class EmailInput:
    sender_email: str = ""
    sender_name: str = ""
    subject: str = ""
    body: str = ""
    attachments: str = ""
    raw_headers: str = ""


@dataclass
class AnalysisResult:
    input: EmailInput
    is_empty_input: bool = False
    findings: list[Finding] = field(default_factory=list)
    url_analysis: UrlAnalysisResult | None = None
    header_analysis: HeaderAnalysisResult | None = None
    score: ScoreBreakdown | None = None
    recommended_actions: list[str] = field(default_factory=list)
    investigation_steps: list[str] = field(default_factory=list)
    investigation_summary: str = ""
    analyzed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


def _build_investigation_summary(findings: list[Finding], classification: str) -> str:
    if not findings:
        return (
            "No indicators commonly associated with phishing, credential harvesting, or "
            "financial fraud were identified in the analyzed content. This does not "
            "guarantee the message is safe -- only that none of MailSentry's current "
            "checks were triggered."
        )

    categories, seen = [], set()
    for f in findings:
        if f.category not in seen:
            categories.append(f.category)
            seen.add(f.category)

    top_findings = sorted(findings, key=lambda f: _SEVERITY_RANK.get(f.severity, 0), reverse=True)[:2]
    detail_bits = "; ".join(f.title[0].lower() + f.title[1:] for f in top_findings)

    sentence1 = f"The analyzed message contains indicators associated with {', '.join(categories)}."
    sentence2 = f"Specifically, {detail_bits}."
    sentence3 = (
        f"Based on the combination of indicators present, this message is classified as "
        f"{classification}."
    )
    if any(f.category == "Suspicious URL" for f in findings):
        sentence3 += " Further verification of the sender and any linked destinations is recommended before taking any requested action."
    else:
        sentence3 += " Further verification of the sender is recommended before taking any requested action."

    return " ".join([sentence1, sentence2, sentence3])


def analyze_email(email_input: EmailInput) -> AnalysisResult:
    """Never raises on empty/partial input -- an all-blank submission
    returns an AnalysisResult with is_empty_input=True rather than a
    fabricated "Benign" verdict for content that was never actually
    analyzed."""
    if not any([
        email_input.subject.strip(), email_input.body.strip(),
        email_input.sender_email.strip(), email_input.attachments.strip(),
    ]):
        return AnalysisResult(input=email_input, is_empty_input=True)

    findings: list[Finding] = []

    social_engineering = analyze_social_engineering(email_input.subject, email_input.body)
    if social_engineering:
        findings.append(social_engineering)

    credential = analyze_credential_harvesting(email_input.subject, email_input.body)
    if credential:
        findings.append(credential)

    fraud = analyze_financial_fraud(email_input.subject, email_input.body)
    if fraud:
        findings.append(fraud)

    findings.extend(analyze_sender(email_input.sender_email, email_input.sender_name))
    findings.extend(analyze_attachments(email_input.attachments))

    url_result = analyze_urls(email_input.body)
    findings.extend(url_result.findings)

    # Explicit combination check requested by the spec: a credential
    # request alongside a structurally suspicious link is one of the
    # most common real-world phishing patterns. This adds an explanatory
    # finding for the combination -- scoring.py counts CATEGORY presence,
    # not finding count, so this enriches the explanation without
    # double-counting the score.
    if credential and url_result.findings:
        findings.append(Finding(
            category=CAT_CREDENTIAL_HARVESTING,
            title="Credential request combined with an embedded link",
            detail=(
                "The message both requests credential-related information and contains a "
                "link with suspicious structural characteristics. This combination -- a "
                "request to verify or confirm something via an embedded link -- is one of "
                "the most common patterns seen in real-world credential-phishing emails."
            ),
            severity="high",
        ))

    header_result = None
    if email_input.raw_headers and email_input.raw_headers.strip():
        header_result = analyze_headers(email_input.raw_headers)
        findings.extend(header_result.findings)

    score = compute_score(findings)
    recommended_actions = get_recommended_actions(score.classification, findings)
    investigation_steps = get_investigation_steps(findings)
    summary = _build_investigation_summary(findings, score.classification)

    return AnalysisResult(
        input=email_input,
        findings=findings,
        url_analysis=url_result,
        header_analysis=header_result,
        score=score,
        recommended_actions=recommended_actions,
        investigation_steps=investigation_steps,
        investigation_summary=summary,
    )
