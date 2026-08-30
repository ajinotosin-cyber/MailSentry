"""
config.py
----------
Shared constants for MailSentry's analysis engine: indicator weights,
classification bands, risky attachment extensions, and the sample
emails used by the UI's demo/testing feature.

Kept separate from the detection logic itself so weights and thresholds
can be reviewed and adjusted in one place without touching analysis code.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# SCORING
# ---------------------------------------------------------------------------
# Points awarded per category when at least one indicator in that category
# is detected. Each category also has a maximum contribution cap, so a
# category with many matched keywords doesn't dominate the score on its
# own -- multiple DIFFERENT categories matter more than many hits within
# one category, matching how real social-engineering emails typically
# combine several distinct techniques.

CATEGORY_WEIGHTS: dict[str, int] = {
    "Social Engineering": 12,
    "Credential Harvesting": 20,
    "Financial Fraud": 20,
    "Suspicious URL": 18,
    "Sender Anomaly": 12,
    "Attachment Risk": 20,
}

# Per-category score cap (a category can never contribute more than this,
# no matter how many individual keyword/pattern hits it has).
CATEGORY_CAP: int = 24

# Extra points added per additional matched category beyond the first,
# capped, to reflect that several independent techniques appearing
# together is a stronger signal than any single one alone.
MULTI_CATEGORY_BONUS_PER_EXTRA: int = 4
MULTI_CATEGORY_BONUS_CAP: int = 20

MAX_SCORE: int = 100

# ---------------------------------------------------------------------------
# CLASSIFICATION
# ---------------------------------------------------------------------------
# (low, high, label) -- must fully cover 0-100 with no gaps or overlaps;
# verified by tests/test_scoring.py.

CLASSIFICATION_BANDS: tuple[tuple[int, int, str], ...] = (
    (0, 9, "Benign / No Significant Threat Indicators"),
    (10, 29, "Low Risk"),
    (30, 54, "Moderate Risk"),
    (55, 79, "High Risk"),
    (80, 100, "Critical Risk"),
)

# ---------------------------------------------------------------------------
# TEXT-BASED INDICATOR KEYWORDS
# ---------------------------------------------------------------------------
# Expanded from the project's original keyword lists. Matching is done via
# word-boundary-aware regex in indicators.py (not naive substring
# containment), so e.g. "won" does not match inside "wonderful".

SOCIAL_ENGINEERING_KEYWORDS: tuple[str, ...] = (
    "urgent", "immediately", "act now", "final notice", "final warning",
    "within 24 hours", "expires today", "deadline", "response required",
    "critical update", "last chance", "do not delay", "attention required",
    "time sensitive", "urgent attention", "failure to comply",
    "account suspended", "account locked", "legal action",
    "service terminated", "security breach", "unauthorized access",
    "termination notice", "penalty", "do not tell anyone", "confidential",
    "keep this between us", "dear customer", "dear user", "valued customer",
    "dear client", "account holder", "valued member", "click here",
    "verify now", "confirm now", "claim prize", "free gift",
    "exclusive offer", "reward", "gift card", "winner", "you have won",
    "lottery", "jackpot", "claim your winnings", "guaranteed returns",
    "investment opportunity", "too good to be true", "risk free",
    "microsoft support", "technical support", "virus detected",
    "computer infected", "bypass normal procedure", "skip verification",
)

CREDENTIAL_HARVESTING_KEYWORDS: tuple[str, ...] = (
    "password", "username", "login", "sign in", "verify account",
    "confirm identity", "reset password", "authentication", "credentials",
    "account verification", "secure login", "update credentials",
    "verification code", "one time password", "otp", "pin code",
    "security code", "recovery code", "recovery information",
    "account recovery", "two factor", "2fa code",
)

FINANCIAL_FRAUD_KEYWORDS: tuple[str, ...] = (
    "invoice", "payment", "refund", "wire transfer", "bank transfer",
    "credit card", "debit card", "transaction", "bank account",
    "tax refund", "billing issue", "outstanding balance",
    "update our bank account", "update our banking details",
    "change of bank details", "purchase gift cards", "gift card", "gift cards",
    "send bitcoin", "cryptocurrency payment", "wallet address", "payroll", "salary",
    "direct deposit", "wire the funds", "make payment immediately",
    "urgent payment", "vendor payment", "beneficiary account",
    "changed our bank details", "changed our banking details",
    "changed our bank account", "updated our bank details",
    "updated our banking details", "new bank details", "new banking details",
    "new account details", "our account has changed",
    # Deliberately weak (not strong-alone): these describe the SCAM'S
    # request-and-send pattern specifically, so they co-occur with
    # "gift card"/"gift cards" in an actual gift-card scam ("purchase
    # some gift cards... send me the codes") but essentially never in a
    # legitimate gift-card email, which is about GIVING one to the
    # recipient, not asking them to buy one and send back the codes.
    # This lets the 2-distinct-match threshold tell the two apart
    # without "gift card" alone needing to be a strong-alone trigger,
    # which was flagging ordinary rewards/birthday/recognition emails.
    "send me the codes", "send the codes", "scratch off the back",
    "picture of the card", "redemption code",
)

EXECUTIVE_IMPERSONATION_KEYWORDS: tuple[str, ...] = (
    "ceo", "chief executive officer", "cfo", "chief financial officer",
    "finance director", "hr department", "from the desk of the ceo",
    "on behalf of the ceo", "president of the company",
)

# ---------------------------------------------------------------------------
# "STRONG ALONE" KEYWORDS
# ---------------------------------------------------------------------------
# Most SOCIAL_ENGINEERING_KEYWORDS and FINANCIAL_FRAUD_KEYWORDS entries are
# individually ambiguous -- words like "urgent", "payment", "salary", or
# "confidential" appear constantly in completely ordinary correspondence
# (e.g. "urgent repairs", a bank's own newsletter discussing "payment" and
# "salary"). Firing a whole category from a single such word is a real
# false-positive source: a genuine Cowrywise savings-tips email scored 72
# (High Risk) almost entirely from "urgent" (in "urgent repairs") and
# "payment"/"salary" appearing in ordinary financial-literacy content.
#
# indicators.py now requires EITHER two or more distinct matches within a
# category, OR at least one match against these small, curated sets of
# phrases that are specific and distinctive enough to be a meaningful
# signal even completely alone. This mirrors how a human analyst reads:
# one generic word proves little, but "final notice" or "wire the funds"
# on their own are already a strong tell, and two ordinary-looking signals
# appearing together (e.g. "CEO" + "payment") is a real BEC pattern even
# though neither word alone means anything.

SOCIAL_ENGINEERING_STRONG_ALONE: frozenset[str] = frozenset({
    "final notice", "final warning", "failure to comply", "account suspended",
    "account locked", "legal action", "service terminated", "termination notice",
    "do not tell anyone", "keep this between us", "claim your winnings",
    "you have won", "lottery", "jackpot", "too good to be true",
    "virus detected", "computer infected", "microsoft support",
    "bypass normal procedure", "skip verification",
})

FINANCIAL_FRAUD_STRONG_ALONE: frozenset[str] = frozenset({
    "wire transfer", "bank transfer", "purchase gift cards", "send bitcoin",
    "cryptocurrency payment", "wallet address", "update our bank account",
    "update our banking details", "change of bank details", "wire the funds",
    "beneficiary account", "changed our bank details", "changed our banking details",
    "changed our bank account", "updated our bank details", "updated our banking details",
    "new bank details", "new banking details", "new account details",
    "our account has changed",
})

# CREDENTIAL_HARVESTING_KEYWORDS has the same problem, in a different
# shape: a bare word like "password" appears constantly in a genuine
# bank's own anti-phishing warning boilerplate ("your password... should
# never be disclosed to anyone. [Bank] will never ask you for... these
# details") -- the opposite of a credential REQUEST, but indistinguishable
# from one to plain keyword matching. A real FCMB debit-alert email was
# flagged this way from "password" alone, and this boilerplate appears in
# nearly every bank transaction notification, not just this one message.
# Multi-word phrases that describe an actual request/action (e.g. "reset
# password", "verify account") stay specific enough to fire alone; bare
# nouns that a defensive warning would also naturally contain do not.
CREDENTIAL_HARVESTING_STRONG_ALONE: frozenset[str] = frozenset({
    "verify account", "confirm identity", "reset password",
    "account verification", "secure login", "update credentials",
    "account recovery",
})

MIN_DISTINCT_MATCHES_WITHOUT_STRONG_ALONE = 2

# ---------------------------------------------------------------------------
# URL ANALYSIS
# ---------------------------------------------------------------------------

KNOWN_URL_SHORTENERS: tuple[str, ...] = (
    "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "rb.gy", "t.co", "is.gd",
    "buff.ly", "cutt.ly", "shorte.st", "adf.ly",
)

SUSPICIOUS_TLDS: tuple[str, ...] = (
    ".xyz", ".top", ".click", ".work", ".live", ".zip", ".loan", ".gq",
    ".men", ".review", ".country", ".stream",
)

URL_LOGIN_KEYWORDS: tuple[str, ...] = (
    "login", "signin", "verify", "secure", "account", "update", "confirm",
    "webscr", "billing", "password",
)

# Legitimate business messaging deep-links. Their long, heavily
# percent-encoded query strings (a pre-filled chat message) are the
# NORMAL, expected format for these links, not an obfuscation attempt --
# a real Cowrywise marketing email's wa.me link was previously flagged as
# both "excessively long" and "heavily percent-encoded" for exactly this
# reason. Only the length/encoding heuristics are exempted for these
# domains; every other URL check (raw IP, suspicious TLD, login keywords,
# '@' tricks) still applies normally.
KNOWN_MESSAGING_DEEPLINK_DOMAINS: tuple[str, ...] = (
    "wa.me", "t.me", "m.me",
)

URL_LENGTH_SUSPICIOUS_THRESHOLD = 90
URL_SUBDOMAIN_SUSPICIOUS_THRESHOLD = 3  # more than this many subdomain labels

# ---------------------------------------------------------------------------
# SENDER ANALYSIS
# ---------------------------------------------------------------------------

FREE_EMAIL_PROVIDERS: tuple[str, ...] = (
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com",
    "icloud.com", "mail.com", "proton.me", "protonmail.com", "gmx.com",
    "yandex.com", "zoho.com",
)

# ---------------------------------------------------------------------------
# ATTACHMENT ANALYSIS
# ---------------------------------------------------------------------------

RISKY_ATTACHMENT_EXTENSIONS: tuple[str, ...] = (
    ".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".jar", ".ps1", ".msi",
    ".com", ".pif", ".hta", ".wsf",
)

MACRO_ENABLED_EXTENSIONS: tuple[str, ...] = (".docm", ".xlsm", ".pptm")

ARCHIVE_EXTENSIONS: tuple[str, ...] = (".zip", ".rar", ".7z", ".iso")

PASSWORD_PROTECTED_HINTS: tuple[str, ...] = (
    "password protected", "password-protected", "password:", "pwd:",
    "extraction password", "archive password",
)

# ---------------------------------------------------------------------------
# SAMPLE EMAILS -- for the UI's quick-demo feature
# ---------------------------------------------------------------------------

SAMPLE_EMAILS: dict[str, dict[str, str]] = {
    "Benign email": {
        "sender_email": "newsletter@github.com",
        "sender_name": "GitHub",
        "subject": "Your weekly digest is ready",
        "body": (
            "Hi there,\n\nHere's your weekly summary of activity on repositories "
            "you're watching. You have 3 new pull requests and 5 new issues "
            "since your last visit.\n\nView your dashboard for full details.\n\n"
            "Thanks,\nThe GitHub Team"
        ),
        "attachments": "",
    },
    "Credential phishing attempt": {
        "sender_email": "security-alert@accountverify-support.xyz",
        "sender_name": "Account Security Team",
        "subject": "URGENT: Your account will be suspended within 24 hours",
        "body": (
            "Dear Customer,\n\nWe have detected unusual sign-in activity on your "
            "account. Your account will be suspended within 24 hours unless you "
            "verify your identity immediately.\n\nClick here to confirm your "
            "login and avoid service termination:\n"
            "http://secure-login-verification.top/account/confirm?id=88213\n\n"
            "You will need to enter your password and a verification code sent "
            "to your phone.\n\nFailure to comply will result in permanent "
            "account suspension.\n\nAccount Holder Support Team"
        ),
        "attachments": "",
    },
    "Business email compromise / payment fraud attempt": {
        "sender_email": "ceo.office@companry-group.com",
        "sender_name": "James Whitfield (CEO)",
        "subject": "Urgent wire transfer needed today - confidential",
        "body": (
            "Hi,\n\nI'm currently in a meeting and can't talk, but I need you to "
            "process an urgent wire transfer today for a vendor payment. This is "
            "time sensitive and confidential, so please do not discuss it with "
            "anyone else in the office until it's complete.\n\n"
            "I'll send the updated bank account details for the beneficiary "
            "shortly. Please confirm you're available to process this payment "
            "immediately.\n\nThanks,\nJames"
        ),
        "attachments": "",
    },
    "Suspicious attachment example": {
        "sender_email": "billing@invoice-delivery-service.work",
        "sender_name": "Billing Department",
        "subject": "Outstanding invoice attached - payment required",
        "body": (
            "Dear Account Holder,\n\nPlease find attached your outstanding "
            "invoice. Payment is required immediately to avoid a late penalty. "
            "Enable macros if prompted to view the invoice details correctly.\n\n"
            "Billing Department"
        ),
        "attachments": "invoice_statement.pdf.exe, Q3_report.docm",
    },
}
