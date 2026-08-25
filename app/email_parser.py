"""
email_parser.py
------------------
Parses a raw RFC 822 email -- the kind of text you get from "View
Source" / "Show Original" in a mail client, or the contents of a
downloaded .eml file -- into the same fields the manual input form
collects: sender address, sender display name, subject, plain-text
body, and the raw header block (reused directly by headers.py's
existing optional header-analysis feature).

Uses only Python's standard library `email` module -- no new dependency.
This is a convenience parser for the UI, not a strict RFC-822 validator:
it degrades gracefully and returns whatever it CAN extract rather than
raising on malformed, partial, or non-email input. If the pasted text
doesn't look like a raw email at all, it's treated as plain body text
so nothing the user pasted is ever silently discarded.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from email import message_from_string
from email.header import decode_header
from email.message import Message
from email.utils import parseaddr


@dataclass
class ParsedEmail:
    sender_email: str = ""
    sender_name: str = ""
    subject: str = ""
    body: str = ""
    raw_headers: str = ""
    parse_note: str = ""


def _decode_mime_words(value: str) -> str:
    """Decodes MIME-encoded header words (e.g. '=?UTF-8?B?...?=') into
    readable text. Falls back to the original value on any error."""
    if not value:
        return ""
    try:
        parts = decode_header(value)
        return "".join(
            part.decode(encoding or "utf-8", errors="replace") if isinstance(part, bytes) else part
            for part, encoding in parts
        )
    except Exception:
        return value


def _strip_html(html: str) -> str:
    """A small, dependency-free HTML-to-text fallback used only when a
    message has no text/plain part. Strips tags and collapses
    whitespace -- not a full HTML renderer, just enough to get readable
    text out of an HTML-only email body for analysis."""
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", html, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<br\s*/?>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"</p>", "\n\n", text, flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _decode_payload(part: Message) -> str:
    try:
        payload = part.get_payload(decode=True)
        if payload is None:
            return str(part.get_payload())
        charset = part.get_content_charset() or "utf-8"
        return payload.decode(charset, errors="replace")
    except Exception:
        return ""


def _extract_plain_text_body(msg: Message) -> str:
    if not msg.is_multipart():
        text = _decode_payload(msg)
        return _strip_html(text) if msg.get_content_type() == "text/html" else text.strip()

    plain_parts, html_parts = [], []
    for part in msg.walk():
        if part.get_content_maintype() == "multipart":
            continue
        content_type = part.get_content_type()
        # Skip attachments -- only the message body text is relevant here.
        disposition = str(part.get("Content-Disposition", ""))
        if "attachment" in disposition.lower():
            continue
        if content_type == "text/plain":
            plain_parts.append(_decode_payload(part))
        elif content_type == "text/html":
            html_parts.append(_decode_payload(part))

    if plain_parts:
        return "\n".join(p.strip() for p in plain_parts if p.strip()).strip()
    if html_parts:
        return _strip_html(html_parts[0])
    return ""


def parse_raw_email(raw_text: str) -> ParsedEmail:
    """Never raises. Returns a ParsedEmail with whatever could be
    extracted; if the input doesn't look like a raw email at all
    (no recognizable headers), the entire pasted text is preserved as
    the body rather than discarded."""
    raw_text = (raw_text or "").strip()
    if not raw_text:
        return ParsedEmail(parse_note="No content was provided to parse.")

    try:
        msg = message_from_string(raw_text)
    except Exception as exc:
        return ParsedEmail(body=raw_text, parse_note=f"Could not parse this as a raw email ({exc}); "
                                                       f"pasted content was kept as the message body.")

    from_header = msg.get("From", "") or ""
    display_name, sender_email = parseaddr(from_header)
    sender_name = _decode_mime_words(display_name)
    subject = _decode_mime_words(msg.get("Subject", "") or "")
    body = _extract_plain_text_body(msg)
    header_lines = [f"{key}: {value}" for key, value in msg.items()]
    raw_headers = "\n".join(header_lines)

    parse_note = ""
    if not sender_email and not subject and not body and not header_lines:
        # Nothing recognizable was extracted at all -- this wasn't a raw
        # email; treat the whole paste as body text so nothing is lost.
        parse_note = ("This didn't look like a raw email with headers, so it was kept as plain body "
                       "text. You can still fill in the sender and subject fields manually if needed.")
        body = raw_text

    return ParsedEmail(
        sender_email=sender_email, sender_name=sender_name, subject=subject,
        body=body, raw_headers=raw_headers, parse_note=parse_note,
    )
