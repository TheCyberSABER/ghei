"""Risk assessment scoring and severity classification (Module C)."""

from __future__ import annotations

from dataclasses import dataclass

from app.detection.engine import DetectedSecretCandidate

_BASE_SEVERITY_SCORE = {
    "CRITICAL": 84,
    "HIGH": 68,
    "MEDIUM": 48,
    "LOW": 28,
    "INFORMATIONAL": 12,
}

_CATEGORY_BONUS = {
    "private_key": 8,
    "cloud_credential": 7,
    "database_uri": 6,
    "access_token": 4,
    "api_key": 4,
    "webhook_secret": 3,
    "auth_secret": 2,
    "password": 0,
}

_PROD_PATH_HINTS = (".env", "prod", "production", "credentials", "secrets", "deploy", "terraform", "kubeconfig")


@dataclass(frozen=True)
class RiskAssessment:
    severity: str
    risk_score: int
    confidence: float
    risk_factors: list[str]


class RiskAssessmentEngine:
    """Assigns deterministic severity and confidence without validating credentials."""

    @staticmethod
    def assess(
        candidate: DetectedSecretCandidate,
        *,
        is_duplicate_across_scans: bool = False,
    ) -> RiskAssessment:
        score = _BASE_SEVERITY_SCORE.get(candidate.base_severity, 45)
        confidence = 0.62
        factors: list[str] = [f"Base rule severity: {candidate.base_severity} ({candidate.rule_id})"]

        cat_bonus = _CATEGORY_BONUS.get(candidate.secret_category, 0)
        if cat_bonus:
            score += cat_bonus
            factors.append(f"Category weight ({candidate.secret_category}): +{cat_bonus}")

        if candidate.entropy_score >= 4.5:
            score += 8
            confidence += 0.16
            factors.append(f"High Shannon entropy ({candidate.entropy_score:.2f} bits/char)")
        elif candidate.entropy_score >= 3.8:
            score += 4
            confidence += 0.08
            factors.append(f"Moderate-high Shannon entropy ({candidate.entropy_score:.2f} bits/char)")
        elif candidate.entropy_score < 3.0 and candidate.secret_category != "private_key":
            score -= 12
            confidence -= 0.18
            factors.append(f"Low Shannon entropy ({candidate.entropy_score:.2f} bits/char)")

        if candidate.has_context_keyword:
            score += 5
            confidence += 0.10
            factors.append("Contextual credential keywords present near match")

        lower_path = candidate.file_path.lower()
        if any(hint in lower_path for hint in _PROD_PATH_HINTS):
            score += 7
            confidence += 0.10
            factors.append("Located in configuration or deployment-sensitive path")

        if candidate.in_test_or_doc_path:
            score -= 24
            confidence -= 0.30
            factors.append("Located in test, fixture, example, or documentation path")

        if candidate.is_placeholder_suspected:
            score = min(score, 18)
            confidence = min(confidence, 0.25)
            factors.append(f"Placeholder indicator detected ({candidate.placeholder_reason or 'synthetic'})")

        if is_duplicate_across_scans:
            factors.append("Previously observed fingerprint (deduplicated occurrence)")

        factors.append("Static pattern analysis only — active validity is NOT tested or claimed.")

        clamped_score = max(0, min(100, int(round(score))))
        clamped_conf = round(max(0.05, min(0.99, confidence)), 2)

        if candidate.is_placeholder_suspected:
            severity = "INFORMATIONAL" if clamped_score < 15 else "LOW"
        elif clamped_score >= 82:
            severity = "CRITICAL"
        elif clamped_score >= 64:
            severity = "HIGH"
        elif clamped_score >= 40:
            severity = "MEDIUM"
        elif clamped_score >= 20:
            severity = "LOW"
        else:
            severity = "INFORMATIONAL"

        return RiskAssessment(
            severity=severity,
            risk_score=clamped_score,
            confidence=clamped_conf,
            risk_factors=factors,
        )
