"""
recommendations.py
---------------------
Generates two distinct outputs from the SAME analysis result:

  1. Recommended response actions -- what the recipient/user should do,
     scaled to the threat classification.
  2. SOC investigation steps -- what a security analyst should check
     next, included only when relevant to the categories actually
     detected (e.g. "check URL reputation" only appears if a URL was
     actually found).

Both are generated from real findings, never a single generic canned
list regardless of content.
"""

from __future__ import annotations

from app.indicators import (
    Finding, CAT_SOCIAL_ENGINEERING, CAT_CREDENTIAL_HARVESTING,
    CAT_FINANCIAL_FRAUD, CAT_SUSPICIOUS_URL, CAT_SENDER_ANOMALY, CAT_ATTACHMENT_RISK,
)
from app.config import CLASSIFICATION_BANDS

BENIGN, LOW, MODERATE, HIGH, CRITICAL = (b[2] for b in CLASSIFICATION_BANDS)


def get_recommended_actions(classification: str, findings: list[Finding]) -> list[str]:
    categories = {f.category for f in findings}
    actions: list[str] = []

    if classification == BENIGN:
        actions.extend([
            "No significant indicators were detected -- exercise normal caution.",
            "Independently verify any unexpected requests through a trusted channel "
            "before acting, even for messages that appear benign.",
        ])
        return actions

    if classification == LOW:
        actions.extend([
            "Exercise normal caution before interacting with any links or requests.",
            "Independently verify unexpected requests through a trusted channel.",
        ])

    elif classification == MODERATE:
        actions.extend([
            "Do not click embedded links until the destination has been verified.",
            "Confirm the sender independently, using a separately known contact "
            "method rather than replying to this message.",
            "Inspect the destination URL directly rather than clicking through.",
            "Report the message if your organization's policy requires it.",
        ])

    else:  # HIGH or CRITICAL
        actions.extend([
            "Do not interact with any links or attachments in this message.",
            "Do not provide credentials, verification codes, or any account "
            "information in response to this message.",
            "Preserve the original email (including headers) for investigation.",
            "Report the message to your security team immediately.",
            "Block or quarantine the sender/message according to organizational procedures.",
        ])

    # Additional actions tied to specific detected categories.
    if CAT_CREDENTIAL_HARVESTING in categories and classification in (HIGH, CRITICAL):
        actions.append("If credentials may already have been entered on a linked site, "
                        "reset the affected password(s) immediately and enable multi-factor "
                        "authentication if not already active.")

    if CAT_FINANCIAL_FRAUD in categories:
        actions.append("Do not act on any payment, invoice, or bank-detail change request "
                        "in this message without independent verbal or in-person confirmation.")

    if CAT_ATTACHMENT_RISK in categories:
        actions.append("Do not open the referenced attachment(s); submit them to your "
                        "organization's malware-analysis process instead of opening directly.")

    return actions


def get_investigation_steps(findings: list[Finding]) -> list[str]:
    categories = {f.category for f in findings}
    if not categories:
        return []

    steps: list[str] = [
        "Validate the sender domain against known-legitimate organizational domains.",
        "Review the full email headers (Return-Path, Received chain, Reply-To) for "
        "inconsistencies with the claimed sender.",
    ]

    if CAT_SUSPICIOUS_URL in categories:
        steps.append("Check the destination URL(s) against your organization's approved "
                      "URL/domain reputation tooling before any user interaction occurs.")

    if CAT_CREDENTIAL_HARVESTING in categories:
        steps.append("Determine whether any user has already interacted with the message "
                      "or entered credentials, and review authentication logs for anomalous "
                      "sign-in activity on the affected account(s).")

    if CAT_FINANCIAL_FRAUD in categories:
        steps.append("Confirm with the finance/accounts team whether any payment or "
                      "bank-detail change request matching this message has been actioned.")

    if CAT_ATTACHMENT_RISK in categories:
        steps.append("Submit the referenced attachment to a sandboxed malware-analysis "
                      "environment rather than opening it directly.")

    if CAT_SENDER_ANOMALY in categories:
        steps.append("Cross-reference the sender domain's registration details and "
                      "compare against the organization's known legitimate domains.")

    steps.append("Search for similar messages sent to other recipients in the organization.")
    steps.append("Block confirmed-malicious indicators (sender, domain, URL) according to "
                  "organizational procedures once verified.")

    return steps
