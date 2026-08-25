"""
url_analysis.py
------------------
Extracts URLs from email body text and evaluates their STRUCTURE for
common phishing patterns (raw IP hosts, excessive length, many
subdomains, login-themed keywords, known shorteners, suspicious TLDs,
'@' tricks, and heavy percent-encoding).

IMPORTANT: this is structural analysis only. MailSentry does not query
any live threat-intelligence or domain-reputation service, so nothing
here claims a domain IS malicious -- only that its structure resembles
patterns commonly seen in phishing URLs. See indicators.Finding.detail
text for how this distinction is worded in every finding produced here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from app import config
from app.indicators import Finding, CAT_SUSPICIOUS_URL

_URL_PATTERN = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
_IPV4_HOST_PATTERN = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
_PERCENT_ENCODING_PATTERN = re.compile(r"%[0-9A-Fa-f]{2}")


def extract_urls(text: str) -> list[str]:
    """Returns every http(s) URL found in `text`, in the order they
    appear, without deduplication removed order (deduplicated but order
    of first appearance preserved)."""
    if not text:
        return []
    seen: dict[str, None] = {}
    for match in _URL_PATTERN.findall(text):
        cleaned = match.rstrip(".,;:!?")
        seen.setdefault(cleaned, None)
    return list(seen.keys())


@dataclass(frozen=True)
class UrlStructuralFlags:
    url: str
    is_raw_ip: bool = False
    is_excessively_long: bool = False
    has_many_subdomains: bool = False
    is_known_shortener: bool = False
    has_suspicious_tld: bool = False
    has_login_keyword: bool = False
    has_at_symbol: bool = False
    is_heavily_encoded: bool = False

    @property
    def any_flag(self) -> bool:
        return any([
            self.is_raw_ip, self.is_excessively_long, self.has_many_subdomains,
            self.is_known_shortener, self.has_suspicious_tld, self.has_login_keyword,
            self.has_at_symbol, self.is_heavily_encoded,
        ])


def analyze_url_structure(url: str) -> UrlStructuralFlags:
    parsed = urlparse(url)
    host = parsed.hostname or ""

    # Legitimate business messaging deep-links (wa.me, t.me, m.me) have
    # long, heavily percent-encoded query strings as their NORMAL format
    # -- a pre-filled chat message, not obfuscation. Only these two
    # heuristics are exempted for these specific domains; every other
    # check below still applies normally.
    is_messaging_deeplink = host in config.KNOWN_MESSAGING_DEEPLINK_DOMAINS

    is_raw_ip = bool(_IPV4_HOST_PATTERN.match(host))
    is_excessively_long = (not is_messaging_deeplink) and len(url) > config.URL_LENGTH_SUSPICIOUS_THRESHOLD
    subdomain_count = max(0, host.count(".") - 1) if host and not is_raw_ip else 0
    has_many_subdomains = subdomain_count > config.URL_SUBDOMAIN_SUSPICIOUS_THRESHOLD
    is_known_shortener = any(host == s or host.endswith("." + s) for s in config.KNOWN_URL_SHORTENERS)
    has_suspicious_tld = any(host.endswith(tld) for tld in config.SUSPICIOUS_TLDS)
    url_lower = url.lower()
    has_login_keyword = any(kw in url_lower for kw in config.URL_LOGIN_KEYWORDS)
    has_at_symbol = "@" in url
    is_heavily_encoded = (not is_messaging_deeplink) and len(_PERCENT_ENCODING_PATTERN.findall(url)) >= 3

    return UrlStructuralFlags(
        url=url, is_raw_ip=is_raw_ip, is_excessively_long=is_excessively_long,
        has_many_subdomains=has_many_subdomains, is_known_shortener=is_known_shortener,
        has_suspicious_tld=has_suspicious_tld, has_login_keyword=has_login_keyword,
        has_at_symbol=has_at_symbol, is_heavily_encoded=is_heavily_encoded,
    )


@dataclass
class UrlAnalysisResult:
    extracted_urls: list[str] = field(default_factory=list)
    flags: list[UrlStructuralFlags] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


_ISSUE_DEFINITIONS: tuple[tuple[str, str, str, str], ...] = (
    # (flag_attr, title, detail, severity)
    ("is_raw_ip", "Raw IP address used as a link",
     "One or more links use a raw numeric IP address instead of a domain name. "
     "Legitimate services almost always link through a named domain; a bare IP "
     "address is a common way to obscure the true destination.", "high"),
    ("has_at_symbol", "'@' symbol found in a URL",
     "One or more links contain an '@' symbol. Everything before an '@' in a "
     "URL is typically ignored by the browser, so this can be used to make a "
     "link display a trusted-looking name while actually navigating elsewhere.", "high"),
    ("is_known_shortener", "URL shortening service detected",
     "One or more links use a known URL-shortening service, which hides the "
     "actual destination domain until the link is clicked.", "medium"),
    ("has_suspicious_tld", "Suspicious top-level domain",
     "One or more links use a top-level domain (e.g. .xyz, .top, .click) that "
     "is disproportionately associated with spam and phishing campaigns, often "
     "due to low registration cost and minimal verification.", "medium"),
    ("has_login_keyword", "Login/verification keyword embedded in URL",
     "One or more links contain words like \"login\", \"verify\", or \"account\" "
     "in the URL path itself -- a common pattern in credential-phishing pages "
     "designed to look legitimate at a glance.", "medium"),
    ("has_many_subdomains", "Excessive subdomain structure",
     "One or more links use an unusually large number of subdomain labels, "
     "sometimes used to bury a suspicious root domain or to make a link look "
     "more legitimate than it is.", "medium"),
    ("is_excessively_long", "Excessively long URL",
     "One or more links are unusually long, which can be used to obscure the "
     "true destination or to embed encoded redirect parameters.", "low"),
    ("is_heavily_encoded", "Heavily percent-encoded URL",
     "One or more links contain multiple percent-encoded characters, which can "
     "be used to obfuscate the true URL from a quick visual check.", "low"),
)


def analyze_urls(text: str) -> UrlAnalysisResult:
    urls = extract_urls(text)
    flags = [analyze_url_structure(u) for u in urls]

    findings: list[Finding] = []
    for flag_attr, title, detail, severity in _ISSUE_DEFINITIONS:
        matching_urls = [f.url for f in flags if getattr(f, flag_attr)]
        if matching_urls:
            findings.append(Finding(
                category=CAT_SUSPICIOUS_URL,
                title=title,
                detail=detail,
                matched_terms=tuple(matching_urls),
                severity=severity,
            ))

    return UrlAnalysisResult(extracted_urls=urls, flags=flags, findings=findings)
