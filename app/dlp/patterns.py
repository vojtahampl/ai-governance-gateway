"""
DLP pattern definitions.

Each pattern carries: name, category, severity, compiled regex.

Categories:
  SECRETS               — credentials, tokens, keys          → always block
  PII                   — personal identifiable info         → warn / block by policy
  SENSITIVE_NATIONAL_ID — national identifiers (birth no., IČO) → block (cloud) / warn (local)
  FINANCIAL             — payment / account data             → always block
  INTERNAL              — internal infra / config details    → warn by policy
"""
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class DlpPattern:
    name: str
    category: str   # SECRETS | PII | SENSITIVE_NATIONAL_ID | FINANCIAL | INTERNAL
    severity: str   # high | medium | low
    pattern: re.Pattern


PATTERNS: list[DlpPattern] = [

    # ── SECRETS ──────────────────────────────────────────────────────────────

    # PEM private key header
    DlpPattern(
        "private_key", "SECRETS", "high",
        re.compile(r"-----BEGIN\s+(?:[A-Z ]+\s+)?PRIVATE KEY-----", re.IGNORECASE),
    ),

    # JWT (three base64url segments separated by dots)
    DlpPattern(
        "jwt_token", "SECRETS", "high",
        re.compile(r"eyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}"),
    ),

    # Stripe API key
    DlpPattern(
        "stripe_key", "SECRETS", "high",
        re.compile(r"\bsk_(?:live|test)_[a-zA-Z0-9]{24,}\b"),
    ),

    # GitHub Personal Access Token (classic ghp_ and fine-grained github_pat_)
    DlpPattern(
        "github_pat", "SECRETS", "high",
        re.compile(r"\b(?:ghp_|github_pat_)[a-zA-Z0-9]{20,}\b"),
    ),

    # Slack token
    DlpPattern(
        "slack_token", "SECRETS", "high",
        re.compile(r"\bxox[baprs]-[a-zA-Z0-9\-]{10,}\b"),
    ),

    # Generic API key / secret / token assignment  (key = "value")
    DlpPattern(
        "api_key_assignment", "SECRETS", "high",
        re.compile(
            r"(?:api[_\-]?key|apikey|secret[_\-]?key|client[_\-]?secret|access[_\-]?token"
            r"|auth[_\-]?token|service[_\-]?account)\s*[:=]\s*[\"']?[a-zA-Z0-9_\-\.]{16,}",
            re.IGNORECASE,
        ),
    ),

    # Password in assignment
    DlpPattern(
        "password_assignment", "SECRETS", "high",
        re.compile(r"(?:password|passwd|pwd)\s*[:=]\s*[\"']?\S{6,}", re.IGNORECASE),
    ),

    # Database / message-broker connection string with embedded credentials
    DlpPattern(
        "connection_string", "SECRETS", "high",
        re.compile(
            r"(?:mongodb\+srv?|postgresql|postgres|mysql|redis|amqp|rabbit)://"
            r"[^\s@/]+:[^\s@/]+@\S+",
            re.IGNORECASE,
        ),
    ),

    # Bearer token in HTTP-header-like text
    DlpPattern(
        "bearer_token", "SECRETS", "high",
        re.compile(r"Bearer\s+[a-zA-Z0-9_\-\.]{20,}", re.IGNORECASE),
    ),

    # ── PII ──────────────────────────────────────────────────────────────────

    # E-mail address
    DlpPattern(
        "email", "PII", "medium",
        re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"),
    ),

    # Date formatted DD.MM.YYYY  (common European format)
    DlpPattern(
        "date_dmy", "PII", "medium",
        re.compile(r"\b(?:0[1-9]|[12]\d|3[01])\.(?:0[1-9]|1[0-2])\.\d{4}\b"),
    ),

    # Czech / Slovak mobile phone  (+420 / +421 optional, then 6x/7x prefix)
    DlpPattern(
        "phone_cz_sk", "PII", "medium",
        re.compile(
            r"(?:\+420\s?|\+421\s?)?(?:6[0-9]|7[0-9])\d[\s]?\d{3}[\s]?\d{3}\b"
        ),
    ),

    # Generic international phone  (+CC followed by 7–14 digits / spaces / dashes)
    DlpPattern(
        "phone_international", "PII", "medium",
        re.compile(r"\+\d{1,3}[\s\-]?(?:\d[\s\-]?){7,14}\d\b"),
    ),

    # ── SENSITIVE_NATIONAL_ID ────────────────────────────────────────────────

    # Czech / Slovak birth number  (YYMMDD/XXXX or YYMMDDXXXX)
    DlpPattern(
        "birth_number_cz", "SENSITIVE_NATIONAL_ID", "high",
        re.compile(r"\b\d{6}/\d{3,4}\b"),
    ),

    # Czech IČO  (8-digit company identification number, with keyword context)
    DlpPattern(
        "ico_cz", "SENSITIVE_NATIONAL_ID", "high",
        re.compile(
            r"(?:IČO?|IČO|ico|company.?id(?:entification)?)\s*:?\s*\d{8}\b",
            re.IGNORECASE,
        ),
    ),

    # ── FINANCIAL ────────────────────────────────────────────────────────────

    # IBAN  (2-letter country code, 2 check digits, then up to 30 alphanumeric)
    DlpPattern(
        "iban", "FINANCIAL", "high",
        re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7,26}\b"),
    ),

    # Payment card number  (16 digits with optional spaces or dashes)
    DlpPattern(
        "payment_card", "FINANCIAL", "high",
        re.compile(r"\b(?:\d{4}[\s\-]){3}\d{4}\b"),
    ),

    # Czech bank account number  (prefix-account/bank-code)
    DlpPattern(
        "cz_bank_account", "FINANCIAL", "high",
        re.compile(r"\b\d{1,6}-\d{2,10}/\d{4}\b"),
    ),

    # ── INTERNAL ─────────────────────────────────────────────────────────────

    # RFC 1918 private IPv4  (internal network topology disclosure)
    DlpPattern(
        "internal_ipv4", "INTERNAL", "medium",
        re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
            r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
            r"|192\.168\.\d{1,3}\.\d{1,3})\b"
        ),
    ),
]
