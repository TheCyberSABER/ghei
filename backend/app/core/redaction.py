"""Mandatory Secret Redaction & Non-Reversible Fingerprinting Engine (Module D)."""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Iterable


# Broad defensive scrub patterns for logs, error strings, and context lines
_LOG_SCRUB_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # PEM / OpenSSH / PGP private key blocks
    (
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
            r"[\s\S]*?(?:-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----|$)"
        ),
        "[REDACTED_PRIVATE_KEY_BLOCK]",
    ),
    # GitHub tokens
    (re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"), "gh_****[REDACTED]"),
    # GitLab / npm / PyPI / Slack / Stripe / SendGrid / GCP / AWS / Telegram
    (re.compile(r"\b(glpat-[A-Za-z0-9\-_]{16,})\b"), "glpat-****[REDACTED]"),
    (re.compile(r"\b(npm_[A-Za-z0-9]{20,})\b"), "npm_****[REDACTED]"),
    (re.compile(r"\b(pypi-AgEI[A-Za-z0-9\-_]{20,})\b"), "pypi-****[REDACTED]"),
    (re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{20,})\b"), "xox*-****[REDACTED]"),
    (re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{16,})\b"), "sk_live_****[REDACTED]"),
    (re.compile(r"\b(whsec_[A-Za-z0-9]{16,})\b"), "whsec_****[REDACTED]"),
    (re.compile(r"\b(SG\.[A-Za-z0-9_\-]{12,}\.[A-Za-z0-9_\-]{12,})\b"), "SG.****[REDACTED]"),
    (re.compile(r"\b(AIza[0-9A-Za-z\-_]{25,})\b"), "AIza****[REDACTED]"),
    (re.compile(r"\b((?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16})\b"), "AKIA****[REDACTED]"),
    (re.compile(r"\b([0-9]{8,10}:AA[A-Za-z0-9_\-]{25,})\b"), "[REDACTED_TELEGRAM_TOKEN]"),
    (re.compile(r"(https://api\.telegram\.org/bot)[^/\s]+"), r"\1[REDACTED]"),
    (re.compile(r"(https://(?:discord|discordapp)\.com/api/webhooks/[0-9]+/)[A-Za-z0-9_\-]+"), r"\1[REDACTED]"),
    (re.compile(r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/)[A-Za-z0-9]+"), r"\1[REDACTED]"),
    # Database URI inline passwords
    (
        re.compile(
            r"\b((?:postgres(?:ql)?(?:\+\w+)?|mysql(?:\+\w+)?|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql(?:\+\w+)?)://[^:\s/@\"']+?:)([^@\s/\"']+)(@)"
        ),
        r"\1****\3",
    ),
    # Authorization Bearer / Basic headers
    (re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|token|basic)\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    # Azure AccountKey
    (re.compile(r"(AccountKey=)([A-Za-z0-9+/=]{20,})"), r"\1[REDACTED]"),
    # Hardcoded JWTs
    (re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"), "eyJ****[REDACTED_JWT]"),
)

_DB_URI_PASS_RE = re.compile(
    r"^((?:postgres(?:ql)?(?:\+\w+)?|mysql(?:\+\w+)?|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql(?:\+\w+)?)://[^:\s/@]+?:)([^@\s/]+)(@.+)$"
)


class RedactionEngine:
    """Redacts raw secrets and generates non-reversible HMAC-SHA256 fingerprints."""

    def __init__(self, hmac_secret: str) -> None:
        if not hmac_secret or len(hmac_secret) < 16:
            raise ValueError("HMAC secret must be configured and at least 16 characters long.")
        self._hmac_key = hmac_secret.encode("utf-8")

    def fingerprint(self, secret_value: str, category: str) -> str:
        """Compute a keyed non-reversible HMAC-SHA256 hex digest for deduplication."""
        canonical = f"{category.strip().lower()}:{secret_value.strip()}".encode("utf-8")
        return hmac.new(self._hmac_key, canonical, hashlib.sha256).hexdigest()

    @staticmethod
    def redact_secret(secret_value: str) -> str:
        """Return a safe, minimal preview that never leaks >= 50% or > 8 chars of a secret."""
        if not secret_value:
            return "****"
        cleaned = secret_value.strip()

        if "-----BEGIN " in cleaned and "PRIVATE KEY-----" in cleaned:
            first_line = cleaned.splitlines()[0].strip()
            return f"{first_line} [REDACTED:{len(cleaned)}B]"

        db_match = _DB_URI_PASS_RE.match(cleaned)
        if db_match:
            prefix, pwd, suffix = db_match.groups()
            masked_pwd = RedactionEngine._mask_token(pwd)
            return f"{prefix}{masked_pwd}{suffix}"

        return RedactionEngine._mask_token(cleaned)

    @staticmethod
    def _mask_token(token: str) -> str:
        length = len(token)
        if length <= 4:
            return "****"
        if length <= 8:
            return f"{token[0]}****{token[-1]}"
        if length <= 14:
            return f"{token[:2]}****{token[-2:]}"
        return f"{token[:4]}****{token[-4:]}"

    @classmethod
    def redact_text(cls, text: str, extra_secrets: Iterable[str] = ()) -> str:
        """Scrub explicit secrets and known secret patterns from arbitrary text/logs/context."""
        if not text:
            return text
        sanitized = text

        # Replace longest explicit matches first to avoid partial remnants
        unique_secrets = sorted({s for s in extra_secrets if s and len(s) >= 4}, key=len, reverse=True)
        for secret in unique_secrets:
            if secret in sanitized:
                sanitized = sanitized.replace(secret, cls.redact_secret(secret))

        for pattern, replacement in _LOG_SCRUB_PATTERNS:
            sanitized = pattern.sub(replacement, sanitized)

        return sanitized

    @classmethod
    def mask_setting_value(cls, value: str | None) -> str | None:
        """Mask credential values returned in Settings metadata."""
        if not value:
            return None
        if value.startswith("http://") or value.startswith("https://"):
            return cls.redact_text(value)
        return cls._mask_token(value.strip())
