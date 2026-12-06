"""Tests for deterministic detection rules, Shannon entropy, placeholder filtering, and redaction."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from types import SimpleNamespace

import yaml

from app.analysis.risk_engine import RiskAssessmentEngine
from app.core.config import PROJECT_ROOT
from app.core.logging_config import SecretRedactingFilter
from app.core.redaction import RedactionEngine
from app.detection.engine import SecretDetectionEngine
from app.detection.entropy import shannon_entropy
from app.detection.filters import PlaceholderFilter
from app.detection.gitleaks import GitleaksScanner


def _load_default_engine(hmac_secret: str = "unit-test-hmac-secret-key-987654321", include_placeholders: bool = False) -> SecretDetectionEngine:
    rules_path = PROJECT_ROOT / "config" / "rules" / "default_rules.yaml"
    raw = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
    compiled = SecretDetectionEngine.compile_rules(raw["rules"])
    return SecretDetectionEngine(
        rules=compiled,
        redactor=RedactionEngine(hmac_secret),
        gitleaks_scanner=None,
        entropy_threshold=4.2,
        include_placeholders=include_placeholders,
    )


def test_shannon_entropy_distinguishes_random_and_repetitive():
    assert shannon_entropy("aaaaaaaaaaaaaaaaaaaa") == 0.0
    assert shannon_entropy("1234123412341234") < 2.1
    assert shannon_entropy("9fK2mP7xQ4vL8nR1zW5cB3yT6hJ0dG") > 4.4


def test_synthetic_secrets_detected_and_redacted():
    engine = _load_default_engine()

    # Construct synthetic test credentials dynamically so scanners don't treat test file as exposed
    synth_aws_id = "AKIA" + "TEST998877665544"
    synth_aws_secret = "Ab3Cd5Ef7Gh9Ij1Kl3Mn5Op7Qr9St1Uv3Wx5Yz78"
    synth_ghp = "ghp_" + "9xKm2pQr7vLw4nZb8cYt3hJf6dGs1aWu5ePo"
    synth_stripe = "sk_live_" + "51SyntheticTestKey998877665544332211"
    synth_db_pw = "S3cr3tSynthDbPass99!"
    synth_db_uri = f"postgresql://svc_user:{synth_db_pw}@db.internal.example:5432/prod"
    synth_tg = "918273645:AA" + "SyntheticTelegramBotToken12345678"
    synth_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtEstSyNthEtIcKeY\n-----END RSA PRIVATE KEY-----"
    synth_generic = "K9mP3xQ7vL2nR8zW4cB6yT1hJ5dG0fAs"

    sample_file = "\n".join([
        f'AWS_ACCESS_KEY_ID="{synth_aws_id}"',
        f'AWS_SECRET_ACCESS_KEY="{synth_aws_secret}"',
        f'GITHUB_TOKEN={synth_ghp}',
        f'STRIPE_KEY={synth_stripe}',
        f'DATABASE_URL="{synth_db_uri}"',
        f'TELEGRAM_BOT_TOKEN={synth_tg}',
        f'custom_signing_secret = "{synth_generic}"',
        synth_pem,
    ])

    candidates = engine.scan_file(file_path="deploy/production.env", content=sample_file, use_gitleaks=False)
    rule_ids = {c.rule_id for c in candidates}

    assert "aws-access-key-id" in rule_ids
    assert "aws-secret-access-key" in rule_ids
    assert "github-personal-access-token" in rule_ids
    assert "stripe-secret-key" in rule_ids
    assert "database-connection-uri" in rule_ids
    assert "telegram-bot-token" in rule_ids
    assert "private-key-pem-header" in rule_ids
    assert any(c.secret_category == "auth_secret" for c in candidates)

    # Verify mandatory redaction: raw secrets must NEVER appear in preview or context
    raw_secrets = [
        synth_aws_id, synth_aws_secret, synth_ghp, synth_stripe,
        synth_db_pw, synth_tg, synth_generic, "MIIEowIBAAKCAQEAtEstSyNthEtIcKeY",
    ]
    for cand in candidates:
        for raw in raw_secrets:
            assert raw not in cand.redacted_preview
            assert raw not in cand.redacted_context
        assert "****" in cand.redacted_preview or "REDACTED" in cand.redacted_preview


def test_placeholder_values_filtered_and_risk_downgraded():
    engine = _load_default_engine(include_placeholders=False)
    content = "\n".join([
        'AWS_ACCESS_KEY_ID="AKIAIOSFODNN7EXAMPLE"',
        'AWS_SECRET_ACCESS_KEY="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"',
        'API_KEY="${SERVICE_API_KEY}"',
        'JWT_SECRET="changeme_placeholder_secret_value"',
        'DB_PASSWORD="your_password_here_12345"',
        'SESSION_SECRET="aaaaaaaaaaaaaaaaaaaaaaaa"',
        'GHEI_DATABASE_URL="postgresql+psycopg://ghei_user:REPLACE_DB_PASSWORD@postgres:5432/ghei"',
        'DEV_DB="postgres://devuser:password@localhost:5432/devdb"',
    ])
    assert PlaceholderFilter.is_test_or_doc_path(".env.example") is True
    filtered = engine.scan_file(file_path=".env.example", content=content, use_gitleaks=False)
    assert filtered == []

    # When evaluated explicitly for risk scoring, placeholders must be INFORMATIONAL/LOW
    permissive_engine = _load_default_engine(include_placeholders=True)
    candidates = permissive_engine.scan_file(file_path=".env.example", content=content, use_gitleaks=False)
    for cand in candidates:
        assessment = RiskAssessmentEngine.assess(cand)
        assert assessment.severity in ("INFORMATIONAL", "LOW")
        assert assessment.risk_score <= 20
        assert any("NOT tested" in f for f in assessment.risk_factors)


def test_ignored_paths_and_log_filter():
    assert PlaceholderFilter.is_ignored_path("frontend/package-lock.json") is True
    assert PlaceholderFilter.is_ignored_path("node_modules/pkg/index.js") is True
    assert PlaceholderFilter.is_ignored_path("assets/logo.png") is True
    assert PlaceholderFilter.is_ignored_path("backend/config.py") is False

    # Log filter redacts accidental secret output
    secret_ghp = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    record = logging.LogRecord(
        name="ghei.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Token failure for %s and https://api.telegram.org/bot12345678:AAFakeBotTokenHereXYZ/sendMessage",
        args=(secret_ghp,),
        exc_info=None,
    )
    SecretRedactingFilter().filter(record)
    assert secret_ghp not in record.msg
    assert "AAFakeBotTokenHereXYZ" not in record.msg
    assert "[REDACTED]" in record.msg


def test_hmac_fingerprint_key_isolation():
    r1 = RedactionEngine("first-hmac-key-material-123456")
    r2 = RedactionEngine("second-hmac-key-material-654321")
    token = "ghp_" + "SynthTokenValueForHmacTest1234567890"
    fp1 = r1.fingerprint(token, "access_token")
    fp1_again = r1.fingerprint(token, "access_token")
    fp2 = r2.fingerprint(token, "access_token")

    assert fp1 == fp1_again
    assert fp1 != fp2
    assert len(fp1) == 64
    assert token not in fp1


def test_gitleaks_adapter_parses_and_redacts(monkeypatch, tmp_path: Path):
    scanner = GitleaksScanner(binary_path="gitleaks")
    monkeypatch.setattr(scanner, "is_available", lambda: True)

    synth_secret = "glpat-" + "SynthGitLabToken998877665544"

    def fake_run(cmd, **_kwargs):
        report_idx = cmd.index("--report-path") + 1
        report_path = Path(cmd[report_idx])
        report_path.write_text(
            json.dumps([
                {
                    "RuleID": "gitlab-pat",
                    "Description": "GitLab Personal Access Token",
                    "StartLine": 2,
                    "Secret": synth_secret,
                    "Match": f"TOKEN={synth_secret}",
                    "Entropy": 4.3,
                }
            ]),
            encoding="utf-8",
        )
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    monkeypatch.setattr("app.detection.gitleaks.subprocess.run", fake_run)

    engine = SecretDetectionEngine(
        rules=[],
        redactor=RedactionEngine("gitleaks-test-hmac-secret-123456"),
        gitleaks_scanner=scanner,
    )
    candidates = engine.scan_file(
        file_path="ci/deploy.yml",
        content=f"stage: deploy\nTOKEN={synth_secret}\n",
        use_gitleaks=True,
        use_entropy=False,
    )
    assert len(candidates) == 1
    assert candidates[0].detection_engine == "gitleaks"
    assert candidates[0].rule_id == "gitleaks:gitlab-pat"
    assert synth_secret not in candidates[0].redacted_preview
    assert synth_secret not in candidates[0].redacted_context
