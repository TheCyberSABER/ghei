"""Unified deterministic Secret Detection Engine (Module B)."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Iterable

from app.core.redaction import RedactionEngine
from app.detection.entropy import find_high_entropy_assignments, shannon_entropy
from app.detection.filters import PlaceholderFilter
from app.detection.gitleaks import GitleaksScanner

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class CompiledRule:
    rule_id: str
    name: str
    category: str
    regex: re.Pattern[str]
    capture_group: int
    severity: str
    keywords: tuple[str, ...]
    min_entropy: float
    enabled: bool = True


@dataclass(frozen=True)
class DetectedSecretCandidate:
    """Redacted detection candidate emitted by SecretDetectionEngine.

    By design, raw secret text is NOT stored on this structure; redaction and
    HMAC-SHA256 fingerprinting occur immediately inside the detection boundary.
    """

    fingerprint: str
    secret_category: str
    rule_id: str
    rule_name: str
    detection_engine: str
    redacted_preview: str
    redacted_context: str
    file_path: str
    line_number: int | None
    entropy_score: float
    base_severity: str
    has_context_keyword: bool
    is_placeholder_suspected: bool
    in_test_or_doc_path: bool
    placeholder_reason: str | None


class SecretDetectionEngine:
    """Combines regex rules, Shannon entropy, placeholder filtering, and Gitleaks."""

    def __init__(
        self,
        rules: Iterable[CompiledRule],
        redactor: RedactionEngine,
        gitleaks_scanner: GitleaksScanner | None = None,
        entropy_threshold: float = 4.2,
        max_file_size_bytes: int = 262_144,
        include_placeholders: bool = False,
    ) -> None:
        self.rules = [r for r in rules if r.enabled]
        self.redactor = redactor
        self.gitleaks_scanner = gitleaks_scanner
        self.entropy_threshold = entropy_threshold
        self.max_file_size_bytes = max_file_size_bytes
        self.include_placeholders = include_placeholders

    @classmethod
    def compile_rules(cls, rule_records: Iterable[object]) -> list[CompiledRule]:
        """Compile ORM or dict rule definitions into executable regex objects."""
        compiled: list[CompiledRule] = []
        for rec in rule_records:
            enabled = bool(getattr(rec, "enabled", True) if not isinstance(rec, dict) else rec.get("enabled", True))
            if not enabled:
                continue
            rule_id = getattr(rec, "rule_id", None) if not isinstance(rec, dict) else rec.get("rule_id")
            pattern = getattr(rec, "pattern", None) if not isinstance(rec, dict) else rec.get("pattern")
            if not rule_id or not pattern:
                continue
            try:
                regex = re.compile(pattern)
            except re.error as exc:
                logger.warning("Skipping invalid regex for rule %s: %s", rule_id, exc)
                continue
            compiled.append(
                CompiledRule(
                    rule_id=str(rule_id),
                    name=str(getattr(rec, "name", rule_id) if not isinstance(rec, dict) else rec.get("name", rule_id)),
                    category=str(getattr(rec, "category", "auth_secret") if not isinstance(rec, dict) else rec.get("category", "auth_secret")),
                    regex=regex,
                    capture_group=int(getattr(rec, "capture_group", 1) if not isinstance(rec, dict) else rec.get("capture_group", 1)),
                    severity=str(getattr(rec, "severity", "MEDIUM") if not isinstance(rec, dict) else rec.get("severity", "MEDIUM")),
                    keywords=tuple(
                        str(k).lower()
                        for k in (getattr(rec, "keywords", []) if not isinstance(rec, dict) else rec.get("keywords", []))
                    ),
                    min_entropy=float(getattr(rec, "min_entropy", 3.0) if not isinstance(rec, dict) else rec.get("min_entropy", 3.0)),
                    enabled=True,
                )
            )
        return compiled

    def scan_file(
        self,
        *,
        file_path: str,
        content: str,
        use_gitleaks: bool = True,
        use_entropy: bool = True,
        rule_ids: set[str] | None = None,
    ) -> list[DetectedSecretCandidate]:
        """Scan text content deterministically and return strictly redacted candidates."""
        if not content or PlaceholderFilter.is_ignored_path(file_path):
            return []
        if len(content.encode("utf-8", errors="ignore")) > self.max_file_size_bytes:
            return []

        in_test_or_doc = PlaceholderFilter.is_test_or_doc_path(file_path)
        active_rules = sorted(
            (r for r in self.rules if rule_ids is None or r.rule_id in rule_ids),
            key=lambda r: (1 if r.rule_id.startswith("generic-") else 0, r.rule_id),
        )

        # Deduplicate multi-rule / multi-engine hits on the same secret & line
        seen_keys: set[tuple[str, int | None]] = set()
        seen_secret_lines: set[tuple[str, int | None]] = set()
        candidates: list[DetectedSecretCandidate] = []
        lines = content.splitlines()

        def _register_candidate(
            *,
            raw_secret: str,
            category: str,
            rule_id: str,
            rule_name: str,
            engine_name: str,
            line_number: int | None,
            context_line: str,
            base_severity: str,
            keywords: tuple[str, ...],
            min_entropy: float,
            entropy_override: float | None = None,
        ) -> None:
            cleaned = raw_secret.strip()
            if len(cleaned) < 6:
                return

            entropy = entropy_override if entropy_override is not None else shannon_entropy(cleaned)
            if entropy < min_entropy and category != "private_key":
                return

            is_placeholder, placeholder_reason = PlaceholderFilter.evaluate_placeholder(cleaned, context_line)
            if is_placeholder and not self.include_placeholders:
                return

            fp = self.redactor.fingerprint(cleaned, category)
            raw_line_fp = self.redactor.fingerprint(cleaned, "_any_")
            dedup_key = (fp, line_number)
            raw_dedup_key = (raw_line_fp, line_number)
            if dedup_key in seen_keys or raw_dedup_key in seen_secret_lines:
                return
            seen_keys.add(dedup_key)
            seen_secret_lines.add(raw_dedup_key)

            ctx_lower = context_line.lower()
            has_kw = any(kw in ctx_lower for kw in keywords) if keywords else False

            redacted_preview = self.redactor.redact_secret(cleaned)
            # Limit context snippet length and ensure all secrets on line are scrubbed
            trimmed_ctx = context_line.strip()[:320]
            redacted_context = self.redactor.redact_text(trimmed_ctx, extra_secrets=[cleaned])

            candidates.append(
                DetectedSecretCandidate(
                    fingerprint=fp,
                    secret_category=category,
                    rule_id=rule_id,
                    rule_name=rule_name,
                    detection_engine=engine_name,
                    redacted_preview=redacted_preview,
                    redacted_context=redacted_context,
                    file_path=file_path,
                    line_number=line_number,
                    entropy_score=entropy,
                    base_severity=base_severity,
                    has_context_keyword=has_kw,
                    is_placeholder_suspected=is_placeholder,
                    in_test_or_doc_path=in_test_or_doc,
                    placeholder_reason=placeholder_reason,
                )
            )

        # 1. Regex rules
        for rule in active_rules:
            for match in rule.regex.finditer(content):
                try:
                    raw_secret = match.group(rule.capture_group)
                except IndexError:
                    raw_secret = match.group(0)
                if not raw_secret:
                    continue
                line_number = content.count("\n", 0, match.start()) + 1
                line_text = lines[line_number - 1] if 0 < line_number <= len(lines) else match.group(0)
                _register_candidate(
                    raw_secret=raw_secret,
                    category=rule.category,
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    engine_name="custom",
                    line_number=line_number,
                    context_line=line_text,
                    base_severity=rule.severity,
                    keywords=rule.keywords,
                    min_entropy=rule.min_entropy,
                )

        # 2. Contextual Shannon entropy analyzer
        if use_entropy:
            for em in find_high_entropy_assignments(content, threshold=self.entropy_threshold):
                _register_candidate(
                    raw_secret=em.value,
                    category="auth_secret",
                    rule_id="entropy-high-assignment",
                    rule_name="High-Entropy Credential Assignment",
                    engine_name="entropy",
                    line_number=em.line_number,
                    context_line=em.line_text,
                    base_severity="MEDIUM",
                    keywords=("secret", "token", "key", "password", "auth", "credential"),
                    min_entropy=self.entropy_threshold,
                    entropy_override=em.entropy,
                )

        # 3. Optional Gitleaks pass
        if use_gitleaks and self.gitleaks_scanner and self.gitleaks_scanner.is_available():
            for gm in self.gitleaks_scanner.scan_content(file_path, content):
                _register_candidate(
                    raw_secret=gm.secret,
                    category=_infer_category_from_gitleaks(gm.rule_id),
                    rule_id=gm.rule_id,
                    rule_name=gm.description,
                    engine_name="gitleaks",
                    line_number=gm.line_number,
                    context_line=gm.line_text,
                    base_severity="HIGH",
                    keywords=("secret", "token", "key", "password"),
                    min_entropy=3.0,
                    entropy_override=gm.entropy,
                )

        return candidates


def _infer_category_from_gitleaks(rule_id: str) -> str:
    rid = rule_id.lower()
    if any(k in rid for k in ("aws", "gcp", "azure", "cloud")):
        return "cloud_credential"
    if "private-key" in rid or "pem" in rid or "rsa" in rid:
        return "private_key"
    if any(k in rid for k in ("postgres", "mysql", "mongo", "redis", "dsn")):
        return "database_uri"
    if "webhook" in rid:
        return "webhook_secret"
    if "password" in rid:
        return "password"
    if "token" in rid or "pat" in rid:
        return "access_token"
    return "api_key"
