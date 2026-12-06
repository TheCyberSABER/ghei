"""End-to-end API, security, scan, deduplication, notification, and export tests."""

from __future__ import annotations

import base64
import csv
import io
import json
import time
from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select, text

from app.core.security import rate_limiter
from app.database.session import get_session_factory
from app.models.entities import AppSetting, Finding


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _build_mock_github_transport(
    *,
    env_secret_ghp: str,
    commit_secret_stripe: str,
    include_env_file: bool = True,
    is_private_repo: bool = False,
) -> httpx.MockTransport:
    env_content = (
        f"APP_ENV=production\n"
        f"GITHUB_DEPLOY_TOKEN={env_secret_ghp}\n"
    )
    readme_content = "Example config: AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/rate_limit":
            return httpx.Response(
                200,
                json={"resources": {"core": {"remaining": 4999, "limit": 5000}, "search": {"remaining": 29}, "code_search": {"remaining": 10}}},
            )
        if path == "/user":
            return httpx.Response(200, json={"login": "ghei-bot"})
        if path == "/search/code":
            if "Authorization" not in request.headers:
                return httpx.Response(401, json={"message": "Requires authentication"})
            return httpx.Response(
                200,
                json={
                    "total_count": 1,
                    "items": [
                        {
                            "path": ".env.prod",
                            "sha": "abc123sha",
                            "repository": {
                                "full_name": "acme-sec/global-hit",
                                "html_url": "https://github.com/acme-sec/global-hit",
                                "default_branch": "main",
                                "private": False,
                            },
                        }
                    ],
                },
            )
        if path == "/repos/acme-sec/demo-app":
            return httpx.Response(
                200,
                json={
                    "full_name": "acme-sec/demo-app",
                    "html_url": "https://github.com/acme-sec/demo-app",
                    "default_branch": "main",
                    "private": is_private_repo,
                },
            )
        if path == "/repos/acme-sec/demo-app/git/trees/main":
            tree = [{"type": "blob", "path": "docs/README.md", "size": len(readme_content)}]
            if include_env_file:
                tree.append({"type": "blob", "path": "config/.env", "size": len(env_content)})
            return httpx.Response(200, json={"tree": tree})
        if path == "/repos/acme-sec/demo-app/contents/config/.env" and include_env_file:
            return httpx.Response(
                200,
                json={"type": "file", "encoding": "base64", "size": len(env_content), "content": _b64(env_content)},
            )
        if path == "/repos/acme-sec/demo-app/contents/docs/README.md":
            return httpx.Response(
                200,
                json={"type": "file", "encoding": "base64", "size": len(readme_content), "content": _b64(readme_content)},
            )
        if path == "/repos/acme-sec/global-hit/contents/.env.prod":
            return httpx.Response(
                200,
                json={"type": "file", "encoding": "base64", "size": len(env_content), "content": _b64(env_content)},
            )
        if path == "/repos/acme-sec/demo-app/commits":
            return httpx.Response(200, json=[{"sha": "commitsha1111"}])
        if path == "/repos/acme-sec/demo-app/commits/commitsha1111":
            return httpx.Response(
                200,
                json={
                    "sha": "commitsha1111",
                    "commit": {"author": {"name": "dev-user"}},
                    "files": [
                        {
                            "filename": "billing/client.py",
                            "patch": f"@@ -1,1 +1,2 @@\n+STRIPE_SECRET_KEY = \"{commit_secret_stripe}\"\n",
                        }
                    ],
                },
            )
        if path == "/graphql":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "repository": {
                            "url": "https://github.com/acme-sec/demo-app",
                            "isPrivate": is_private_repo,
                            "securityPolicyUrl": "https://github.com/acme-sec/demo-app/security/policy",
                            "owner": {"login": "acme-sec", "url": "https://github.com/acme-sec"},
                        }
                    }
                },
            )
        return httpx.Response(404, json={"message": "Not Found"})

    return httpx.MockTransport(handler)


def test_health_dashboard_and_security_headers(client: TestClient):
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["database"] == "ok"
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert health.headers["X-Frame-Options"] == "DENY"
    assert health.headers["Cache-Control"] == "no-store"

    # Dashboard static assets load
    index_resp = client.get("/")
    assert index_resp.status_code == 200
    assert "GitHub Exposure Intelligence" in index_resp.text
    assert client.get("/css/styles.css").status_code == 200
    assert client.get("/js/app.js").status_code == 200

    # Protected APIs reject anonymous requests
    assert client.get("/api/findings").status_code == 401
    assert client.get("/api/targets").status_code == 401
    assert client.get("/api/settings").status_code == 401


def test_cookie_csrf_and_login_rate_limit(client: TestClient):
    # Bad login rejected
    bad = client.post("/api/auth/login", json={"username": "admin", "password": "wrong-password"})
    assert bad.status_code == 401

    # Valid login sets HttpOnly cookie and returns CSRF token
    ok = client.post("/api/auth/login", json={"username": "admin", "password": "TestAdminPass!2026"})
    assert ok.status_code == 200
    csrf = ok.json()["csrf_token"]
    assert "ghei_session" in client.cookies

    # Cookie-authenticated POST without CSRF token must fail with 403
    no_csrf = client.post("/api/targets", json={"target_type": "repo", "identifier": "acme/repo1"})
    assert no_csrf.status_code == 403

    # Cookie-authenticated POST with valid CSRF token succeeds
    with_csrf = client.post(
        "/api/targets",
        headers={"X-CSRF-Token": csrf},
        json={"target_type": "repo", "identifier": "acme/repo1"},
    )
    assert with_csrf.status_code == 201

    # Login rate limiter enforces 429 when burst exceeds auth_rate_limit_per_minute (50 in test settings)
    rate_limiter.reset()
    for _ in range(50):
        client.post("/api/auth/login", json={"username": "admin", "password": "wrong-password"})
    throttled = client.post("/api/auth/login", json={"username": "admin", "password": "wrong-password"})
    assert throttled.status_code == 429


def test_targeted_scan_deduplication_redaction_notifications_and_exports(client: TestClient, auth_headers: dict[str, str]):
    synth_ghp = "ghp_" + "SyntheticEnvToken99887766554433221100"
    synth_stripe = "sk_live_" + "SyntheticCommitStripeKey1234567890"
    synth_gh_pat = "ghp_" + "SyntheticConfiguredGitHubPat1234567890"
    synth_tg_token = "998877665:AA" + "SyntheticTelegramBotToken1234567890"
    synth_discord_hook = "https://discord.com/api/webhooks/123456789012345678/SyntheticDiscordWebhookTokenValueABCDEFG12345678901234567890"

    sent_notifications: list[tuple[str, dict]] = []

    def notify_handler(request: httpx.Request) -> httpx.Response:
        sent_notifications.append((str(request.url), json.loads(request.content.decode("utf-8"))))
        return httpx.Response(200, json={"ok": True})

    client.app.state.github_transport = _build_mock_github_transport(
        env_secret_ghp=synth_ghp,
        commit_secret_stripe=synth_stripe,
        include_env_file=True,
        is_private_repo=False,
    )
    client.app.state.notification_transport = httpx.MockTransport(notify_handler)

    # Configure encrypted secrets via Settings API & verify masking
    put_resp = client.put(
        "/api/settings",
        headers=auth_headers,
        json={
            "github_token": synth_gh_pat,
            "telegram_bot_token": synth_tg_token,
            "telegram_chat_id": "-100999888777",
            "discord_webhook_url": synth_discord_hook,
            "notify_min_severity": "HIGH",
        },
    )
    assert put_resp.status_code == 200
    masked = put_resp.json()
    assert masked["github_token_configured"] is True
    assert synth_gh_pat not in json.dumps(masked)
    assert synth_tg_token not in json.dumps(masked)
    assert synth_discord_hook not in json.dumps(masked)

    # Verify DB stores encrypted values, not plaintext tokens
    with get_session_factory()() as db:
        gh_row = db.get(AppSetting, "github_token")
        assert gh_row is not None
        assert gh_row.encrypted_value
        assert synth_gh_pat not in gh_row.encrypted_value

    # Test GitHub & synthetic Notification test endpoints
    gh_test = client.post("/api/settings/github/test", headers=auth_headers)
    assert gh_test.status_code == 200 and gh_test.json()["ok"] is True
    notif_test = client.post("/api/settings/notifications/test", headers=auth_headers)
    assert notif_test.status_code == 200
    assert notif_test.json()["telegram"]["sent"] is True
    assert notif_test.json()["discord"]["sent"] is True
    sent_notifications.clear()

    # Add target and run Targeted Scan #1
    tgt_resp = client.post(
        "/api/targets",
        headers=auth_headers,
        json={"target_type": "repo", "identifier": "acme-sec/demo-app"},
    )
    assert tgt_resp.status_code == 201
    target_id = tgt_resp.json()["id"]

    scan1 = client.post(
        "/api/scans/targeted",
        headers=auth_headers,
        json={"target_ids": [target_id], "scan_commits": True},
    )
    assert scan1.status_code == 202
    scan1_id = scan1.json()["id"]

    scan1_detail = client.get(f"/api/scans/{scan1_id}", headers=auth_headers).json()
    assert scan1_detail["status"] == "completed"
    assert scan1_detail["findings_new"] == 2
    assert scan1_detail["files_scanned"] >= 1
    assert scan1_detail["commits_scanned"] == 1

    # Verify notifications sent and contain NO raw secrets
    assert len(sent_notifications) >= 2
    serialized_notifs = json.dumps(sent_notifications)
    assert synth_ghp not in serialized_notifs
    assert synth_stripe not in serialized_notifs
    assert "Responsible Disclosure" in serialized_notifs

    # Verify findings list, redaction, and no placeholder from docs/README.md
    findings_resp = client.get("/api/findings", headers=auth_headers)
    assert findings_resp.status_code == 200
    findings_data = findings_resp.json()
    assert findings_data["total"] == 2
    assert synth_ghp not in findings_resp.text
    assert synth_stripe not in findings_resp.text

    # Verify database rows contain NO raw secrets
    with get_session_factory()() as db:
        db_findings = db.scalars(select(Finding)).all()
        assert len(db_findings) == 2
        for f in db_findings:
            assert synth_ghp not in f.redacted_preview
            assert synth_ghp not in f.redacted_context
            assert synth_stripe not in f.redacted_preview
            assert synth_stripe not in f.redacted_context

    # Run Targeted Scan #2 with .env removed -> findings must NOT be deleted, and commit/existing findings deduplicate
    client.app.state.github_transport = _build_mock_github_transport(
        env_secret_ghp=synth_ghp,
        commit_secret_stripe=synth_stripe,
        include_env_file=False,
        is_private_repo=False,
    )
    scan2 = client.post(
        "/api/scans/targeted",
        headers=auth_headers,
        json={"target_ids": [target_id], "scan_commits": True},
    )
    assert scan2.status_code == 202
    scan2_detail = client.get(f"/api/scans/{scan2.json()['id']}", headers=auth_headers).json()
    assert scan2_detail["status"] == "completed"
    assert scan2_detail["findings_new"] == 0
    # Checkpoint prevents re-scanning already scanned commitsha1111, AND existing findings are never deleted!
    assert client.get("/api/findings", headers=auth_headers).json()["total"] == 2

    # Test triage update + CSV formula injection protection + JSON/CSV export
    first_id = findings_data["items"][0]["id"]
    patch_resp = client.patch(
        f"/api/findings/{first_id}",
        headers=auth_headers,
        json={"status": "acknowledged", "resolution_note": "=HYPERLINK(\"http://evil\", \"Reviewed\")"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "acknowledged"

    csv_resp = client.get("/api/reports/export?format=csv", headers=auth_headers)
    assert csv_resp.status_code == 200
    assert synth_ghp not in csv_resp.text
    assert synth_stripe not in csv_resp.text
    rows = list(csv.DictReader(io.StringIO(csv_resp.text)))
    assert len(rows) == 2
    ack_row = next(r for r in rows if r["id"] == first_id)
    assert ack_row["resolution_note"].startswith("'=HYPERLINK")

    json_resp = client.get("/api/reports/export?format=json", headers=auth_headers)
    assert json_resp.status_code == 200
    assert json_resp.json()["count"] == 2
    assert synth_ghp not in json_resp.text

    summary_resp = client.get("/api/reports/summary", headers=auth_headers)
    assert summary_resp.status_code == 200
    assert summary_resp.json()["total_findings"] == 2
    assert summary_resp.json()["acknowledged_findings"] == 1


def test_private_repo_requires_explicit_authorization_and_global_scan(client: TestClient, auth_headers: dict[str, str]):
    synth_ghp = "ghp_" + "SyntheticGlobalScanToken11223344556677"
    client.app.state.github_transport = _build_mock_github_transport(
        env_secret_ghp=synth_ghp,
        commit_secret_stripe="sk_live_UnusedHere",
        include_env_file=True,
        is_private_repo=True,
    )

    # Without allow_private=True, private repo scan fails safely
    scan_denied = client.post(
        "/api/scans/targeted",
        headers=auth_headers,
        json={"ad_hoc_targets": [{"target_type": "repo", "identifier": "acme-sec/demo-app", "allow_private": False}]},
    )
    assert scan_denied.status_code == 202
    denied_detail = client.get(f"/api/scans/{scan_denied.json()['id']}", headers=auth_headers).json()
    assert denied_detail["status"] == "failed"

    # Global Discovery without GitHub token fails cleanly documenting /search/code auth requirement
    global_no_auth = client.post(
        "/api/scans/global",
        headers=auth_headers,
        json={"queries": ['filename:.env.prod "GITHUB_DEPLOY_TOKEN"'], "max_files_to_fetch": 5},
    )
    assert global_no_auth.status_code == 202
    assert client.get(f"/api/scans/{global_no_auth.json()['id']}", headers=auth_headers).json()["status"] == "failed"

    # Configure token -> Global Discovery succeeds & Authorized Private Target succeeds
    client.put("/api/settings", headers=auth_headers, json={"github_token": "ghp_ValidTestToken1234567890abcdef"})

    global_ok = client.post(
        "/api/scans/global",
        headers=auth_headers,
        json={"queries": ['filename:.env.prod "GITHUB_DEPLOY_TOKEN"'], "max_files_to_fetch": 5},
    )
    assert global_ok.status_code == 202
    global_detail = client.get(f"/api/scans/{global_ok.json()['id']}", headers=auth_headers).json()
    assert global_detail["status"] == "completed"
    assert global_detail["findings_new"] == 1

    # Running Global Discovery again deduplicates exact same repo+path+fingerprint -> previously_observed
    global_repeat = client.post(
        "/api/scans/global",
        headers=auth_headers,
        json={"queries": ['filename:.env.prod "GITHUB_DEPLOY_TOKEN"'], "max_files_to_fetch": 5},
    )
    repeat_detail = client.get(f"/api/scans/{global_repeat.json()['id']}", headers=auth_headers).json()
    assert repeat_detail["status"] == "completed"
    assert repeat_detail["findings_deduplicated"] == 1
    findings = client.get("/api/findings?status=previously_observed", headers=auth_headers).json()
    assert findings["total"] == 1

    # Authorized private target succeeds
    priv_ok = client.post(
        "/api/scans/targeted",
        headers=auth_headers,
        json={
            "ad_hoc_targets": [
                {
                    "target_type": "repo",
                    "identifier": "acme-sec/demo-app",
                    "allow_private": True,
                    "authorization_note": "Authorized internal test",
                }
            ]
        },
    )
    assert client.get(f"/api/scans/{priv_ok.json()['id']}", headers=auth_headers).json()["status"] == "completed"


def test_custom_rule_and_scan_cancel(client: TestClient, auth_headers: dict[str, str]):
    rule_resp = client.post(
        "/api/rules",
        headers=auth_headers,
        json={
            "rule_id": "custom-acme-key",
            "name": "Acme Internal Key",
            "category": "api_key",
            "pattern": r"\b(ACME_[A-Za-z0-9]{20})\b",
            "severity": "HIGH",
        },
    )
    assert rule_resp.status_code == 201
    toggle = client.patch("/api/rules/custom-acme-key", headers=auth_headers, json={"enabled": False})
    assert toggle.status_code == 200 and toggle.json()["enabled"] is False

    # Create a queued scan directly via orchestrator and cancel it
    from app.core.config import get_settings
    from app.schemas.scans import GlobalScanRequest
    from app.services.scan_service import ScanOrchestrator

    with get_session_factory()() as db:
        s_orch = ScanOrchestrator(session_factory=get_session_factory(), settings=get_settings())
        scan = s_orch.create_global_scan(db, GlobalScanRequest(queries=["test"]), actor="admin")

    cancel = client.post(f"/api/scans/{scan.id}/cancel", headers=auth_headers)
    assert cancel.status_code == 200
    assert cancel.json()["status"] == "cancelled"


def _build_rate_limit_transport(
    *,
    env_secret_ghp: str,
    fail_mode: str = "once",
    reset_offset_seconds: int = 1,
    retry_after_header: str = "20",
    requested_paths: list[str] | None = None,
) -> httpx.MockTransport:
    env_content = f"APP_ENV=production\nGITHUB_DEPLOY_TOKEN={env_secret_ghp}\n"
    notes_content = "Safe documentation file with no credentials.\n"
    state = {"notes_429_count": 0, "allow_notes": False}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if requested_paths is not None:
            requested_paths.append(path)
        if path == "/graphql":
            return httpx.Response(
                200,
                json={"data": {"repository": {"securityPolicyUrl": None, "owner": {"url": "https://github.com/acme-sec"}}}},
            )
        if path == "/repos/acme-sec/rl-repo":
            return httpx.Response(
                200,
                json={
                    "full_name": "acme-sec/rl-repo",
                    "html_url": "https://github.com/acme-sec/rl-repo",
                    "default_branch": "main",
                    "private": False,
                },
            )
        if path == "/repos/acme-sec/rl-repo/git/trees/main":
            return httpx.Response(
                200,
                json={
                    "tree": [
                        {"type": "blob", "path": "config/.env", "size": len(env_content)},
                        {"type": "blob", "path": "docs/notes.txt", "size": len(notes_content)},
                    ]
                },
            )
        if path == "/repos/acme-sec/rl-repo/contents/config/.env":
            return httpx.Response(
                200,
                json={"type": "file", "encoding": "base64", "size": len(env_content), "content": _b64(env_content)},
            )
        if path == "/repos/acme-sec/rl-repo/contents/docs/notes.txt":
            if not state["allow_notes"]:
                state["notes_429_count"] += 1
                if fail_mode == "once":
                    state["allow_notes"] = True
                return httpx.Response(
                    429,
                    headers={
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Reset": str(int(time.time()) + reset_offset_seconds),
                        "Retry-After": retry_after_header,
                    },
                    json={"message": "API rate limit exceeded"},
                )
            return httpx.Response(
                200,
                json={"type": "file", "encoding": "base64", "size": len(notes_content), "content": _b64(notes_content)},
            )
        return httpx.Response(404, json={"message": f"Unmocked path: {path}"})

    transport = httpx.MockTransport(handler)
    transport._test_state = state  # type: ignore[attr-defined]
    return transport


def test_auto_resume_on_rate_limit_preserves_checkpoint_and_completes(
    client: TestClient, auth_headers: dict[str, str], monkeypatch
):
    from app.core.config import reset_settings_cache

    monkeypatch.setenv("GHEI_RATE_LIMIT_RESUME_BUFFER_SECONDS", "0")
    reset_settings_cache()

    synth_ghp = "ghp_" + "SyntheticAutoResumeToken112233445566"
    requested_paths: list[str] = []
    client.app.state.github_transport = _build_rate_limit_transport(
        env_secret_ghp=synth_ghp,
        fail_mode="once",
        reset_offset_seconds=1,
        retry_after_header="20",
        requested_paths=requested_paths,
    )

    resp = client.post(
        "/api/scans/targeted",
        headers=auth_headers,
        json={
            "ad_hoc_targets": [{"target_type": "repo", "identifier": "acme-sec/rl-repo"}],
            "scan_commits": False,
            "auto_resume_on_rate_limit": True,
            "max_resume_attempts": 2,
        },
    )
    assert resp.status_code == 202
    scan_id = resp.json()["id"]

    initial = client.get(f"/api/scans/{scan_id}", headers=auth_headers).json()
    assert initial["status"] in ("waiting_rate_limit", "queued", "running", "completed")
    assert initial["auto_resume_on_rate_limit"] is True

    deadline = time.monotonic() + 8.0
    final_detail = initial
    while time.monotonic() < deadline and final_detail["status"] != "completed":
        time.sleep(0.15)
        final_detail = client.get(f"/api/scans/{scan_id}", headers=auth_headers).json()

    assert final_detail["status"] == "completed"
    assert final_detail["resume_attempts"] == 1
    assert final_detail["findings_new"] == 1
    assert final_detail["files_scanned"] == 2
    assert requested_paths.count("/repos/acme-sec/rl-repo/contents/config/.env") == 1
    assert requested_paths.count("/repos/acme-sec/rl-repo/contents/docs/notes.txt") == 2


def test_cancel_waiting_rate_limit_scan(client: TestClient, auth_headers: dict[str, str]):
    synth_ghp = "ghp_" + "SyntheticWaitCancelToken112233445566"
    client.app.state.github_transport = _build_rate_limit_transport(
        env_secret_ghp=synth_ghp,
        fail_mode="until_unblocked",
        reset_offset_seconds=120,
        retry_after_header="120",
    )

    resp = client.post(
        "/api/scans/targeted",
        headers=auth_headers,
        json={
            "ad_hoc_targets": [{"target_type": "repo", "identifier": "acme-sec/rl-repo"}],
            "scan_commits": False,
            "auto_resume_on_rate_limit": True,
            "max_resume_attempts": 3,
        },
    )
    assert resp.status_code == 202
    scan_id = resp.json()["id"]

    waiting = client.get(f"/api/scans/{scan_id}", headers=auth_headers).json()
    assert waiting["status"] == "waiting_rate_limit"
    assert waiting["next_resume_at"] is not None

    cancel = client.post(f"/api/scans/{scan_id}/cancel", headers=auth_headers)
    assert cancel.status_code == 200
    cancelled = cancel.json()
    assert cancelled["status"] == "cancelled"
    assert cancelled["next_resume_at"] is None


def test_manual_resume_from_rate_limited_scan(client: TestClient, auth_headers: dict[str, str]):
    synth_ghp = "ghp_" + "SyntheticManualResumeToken112233445566"
    requested_paths: list[str] = []
    transport = _build_rate_limit_transport(
        env_secret_ghp=synth_ghp,
        fail_mode="until_unblocked",
        reset_offset_seconds=120,
        retry_after_header="120",
        requested_paths=requested_paths,
    )
    client.app.state.github_transport = transport

    resp = client.post(
        "/api/scans/targeted",
        headers=auth_headers,
        json={
            "ad_hoc_targets": [{"target_type": "repo", "identifier": "acme-sec/rl-repo"}],
            "scan_commits": False,
            "auto_resume_on_rate_limit": False,
        },
    )
    assert resp.status_code == 202
    scan_id = resp.json()["id"]

    paused = client.get(f"/api/scans/{scan_id}", headers=auth_headers).json()
    assert paused["status"] == "rate_limited"
    assert paused["files_scanned"] == 1

    # Unblock GitHub API and manually resume from checkpoint
    transport._test_state["allow_notes"] = True  # type: ignore[attr-defined]
    resumed = client.post(f"/api/scans/{scan_id}/resume", headers=auth_headers)
    assert resumed.status_code == 202

    detail = client.get(f"/api/scans/{scan_id}", headers=auth_headers).json()
    assert detail["status"] == "completed"
    assert detail["resume_attempts"] == 1
    assert detail["files_scanned"] == 2
    assert detail["findings_new"] == 1
    assert requested_paths.count("/repos/acme-sec/rl-repo/contents/config/.env") == 1

    # Completed scans cannot be resumed again
    conflict = client.post(f"/api/scans/{scan_id}/resume", headers=auth_headers)
    assert conflict.status_code == 409


def test_additive_schema_migration_adds_rate_limit_columns(tmp_path: Path):
    from app.database.session import _ensure_schema_columns

    legacy_db = tmp_path / "legacy.db"
    engine = create_engine(f"sqlite:///{legacy_db.as_posix()}", future=True)
    with engine.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE scans ("
                "id VARCHAR(36) PRIMARY KEY, "
                "scan_mode VARCHAR(32) NOT NULL, "
                "status VARCHAR(32) NOT NULL)"
            )
        )
    _ensure_schema_columns(engine)
    cols = {col["name"] for col in inspect(engine).get_columns("scans")}
    assert {
        "auto_resume_on_rate_limit",
        "rate_limit_reset_at",
        "next_resume_at",
        "resume_attempts",
        "max_resume_attempts",
        "resume_state",
    }.issubset(cols)
    engine.dispose()


def test_bounty_sync_parse_import_and_scan_with_disclosure_link(
    client: TestClient, auth_headers: dict[str, str]
):
    synth_bounty_ghp = "ghp_" + "SyntheticBountyRepoToken998877665544"
    env_content = f"APP_ENV=staging\nSERVICE_TOKEN={synth_bounty_ghp}\n"

    feed_state = {"drop_extra_h1": False}

    def bounty_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/hackerone_data.json"):
            in_scope = [
                {
                    "asset_identifier": "https://github.com/omacom/omarchy/tree/main",
                    "asset_type": "SOURCE_CODE",
                    "eligible_for_bounty": True,
                    "eligible_for_submission": True,
                    "max_severity": "critical",
                },
                {
                    "asset_identifier": "https://github.com/blocked-sub/not-eligible",
                    "asset_type": "SOURCE_CODE",
                    "eligible_for_bounty": False,
                    "eligible_for_submission": False,
                },
            ]
            if not feed_state["drop_extra_h1"]:
                in_scope.append(
                    {
                        "asset_identifier": "https://github.com/omacom/temp-scope",
                        "asset_type": "SOURCE_CODE",
                        "eligible_for_bounty": True,
                        "eligible_for_submission": True,
                    }
                )
            return httpx.Response(
                200,
                json=[
                    {
                        "name": "Omarchy",
                        "handle": "omarchy",
                        "url": "https://hackerone.com/omarchy",
                        "offers_bounties": True,
                        "submission_state": "open",
                        "targets": {
                            "in_scope": in_scope,
                            "out_of_scope": [
                                {
                                    "asset_identifier": "https://github.com/secret-oos/do-not-scan",
                                    "asset_type": "SOURCE_CODE",
                                }
                            ],
                        },
                    }
                ],
            )
        if url.endswith("/bugcrowd_data.json"):
            return httpx.Response(
                200,
                json=[
                    {
                        "name": "Aiven Managed Bug Bounty",
                        "url": "https://bugcrowd.com/engagements/aiven-mbb-og",
                        "max_payout": 25000,
                        "targets": {
                            "in_scope": [
                                {"type": "other", "target": "https://github.com/Aiven-Open", "uri": "https://github.com/Aiven-Open"}
                            ],
                            "out_of_scope": [{"target": "https://github.com/aiven-oos/excluded"}],
                        },
                    }
                ],
            )
        if url == "https://bounty-feed.example/immunefi.json":
            return httpx.Response(
                200,
                text="Programs:\n- https://github.com/defi-proto/vault-contracts.git\n",
            )
        return httpx.Response(404, json={"message": "Not found"})

    def github_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/repos/omacom/omarchy":
            return httpx.Response(
                200,
                json={
                    "full_name": "omacom/omarchy",
                    "html_url": "https://github.com/omacom/omarchy",
                    "default_branch": "main",
                    "private": False,
                },
            )
        if path == "/repos/omacom/omarchy/git/trees/main":
            return httpx.Response(200, json={"tree": [{"type": "blob", "path": "config/.env", "size": len(env_content)}]})
        if path == "/repos/omacom/omarchy/contents/config/.env":
            return httpx.Response(
                200,
                json={"type": "file", "encoding": "base64", "size": len(env_content), "content": _b64(env_content)},
            )
        if path == "/orgs/Aiven-Open/repos":
            return httpx.Response(404, json={"message": "Not Found"})
        if path == "/users/Aiven-Open/repos":
            return httpx.Response(200, json=[])
        return httpx.Response(404, json={"message": f"Unmocked path: {path}"})

    client.app.state.bounty_transport = httpx.MockTransport(bounty_handler)
    client.app.state.github_transport = httpx.MockTransport(github_handler)

    sync_resp = client.post(
        "/api/bounties/sync",
        headers=auth_headers,
        json={
            "platforms": ["hackerone", "bugcrowd"],
            "custom_feed_url": "https://bounty-feed.example/immunefi.json",
            "custom_platform": "immunefi",
            "custom_program_name": "DeFi Protocol",
        },
    )
    assert sync_resp.status_code == 200
    sync_data = sync_resp.json()
    assert set(sync_data["platforms_synced"]) == {"hackerone", "bugcrowd", "immunefi"}
    assert sync_data["assets_upserted"] == 4

    assets_resp = client.get("/api/bounties/assets", headers=auth_headers)
    assert assets_resp.status_code == 200
    idents = {item["identifier"] for item in assets_resp.json()["items"]}
    assert "omacom/omarchy" in idents
    assert "Aiven-Open" in idents
    assert "defi-proto/vault-contracts" in idents
    assert "secret-oos/do-not-scan" not in idents
    assert "aiven-oos/excluded" not in idents
    assert "blocked-sub/not-eligible" not in idents

    # Re-sync marks removed HackerOne assets out of scope automatically
    feed_state["drop_extra_h1"] = True
    resync = client.post(
        "/api/bounties/sync",
        headers=auth_headers,
        json={"platforms": ["hackerone"]},
    )
    assert resync.status_code == 200
    h1_after = client.get("/api/bounties/assets?platform=hackerone", headers=auth_headers).json()["items"]
    assert [i["identifier"] for i in h1_after] == ["omacom/omarchy"]

    # Import & scan omacom/omarchy + verify org->user 404 fallback on Aiven-Open in same batch
    omarchy_asset_id = h1_after[0]["id"]
    aiven_assets = client.get("/api/bounties/assets?platform=bugcrowd", headers=auth_headers).json()["items"]
    aiven_asset_id = aiven_assets[0]["id"]

    scan_resp = client.post(
        "/api/bounties/scan",
        headers=auth_headers,
        json={
            "asset_ids": [omarchy_asset_id, aiven_asset_id],
            "scan_commits": False,
            "auto_resume_on_rate_limit": True,
        },
    )
    assert scan_resp.status_code == 202
    scan_detail = client.get(f"/api/scans/{scan_resp.json()['id']}", headers=auth_headers).json()
    assert scan_detail["status"] == "completed"
    assert scan_detail["findings_new"] == 1

    # Finding automatically gets HackerOne program URL in disclosure_channel.security_policy_url
    findings = client.get("/api/findings?repository=omacom/omarchy", headers=auth_headers).json()["items"]
    assert len(findings) == 1
    assert synth_bounty_ghp not in json.dumps(findings[0])
    assert findings[0]["disclosure_channel"]["security_policy_url"] == "https://hackerone.com/omarchy"


def test_custom_bounty_import_and_ssrf_url_blocking(client: TestClient, auth_headers: dict[str, str]):
    imp = client.post(
        "/api/bounties/import-custom",
        headers=auth_headers,
        json={
            "platform": "code4rena",
            "program_name": "Acme Protocol Audit",
            "program_url": "https://code4rena.com/audits/acme",
            "offers_bounties": True,
            "max_bounty": "USDC 50000",
            "scope_text": (
                "In Scope:\n"
                "- https://github.com/acme-bounty/core/tree/main/contracts\n"
                "- git@github.com:acme-bounty/sdk.git\n"
                "org:acme-org\n"
                "Out of Scope:\n"
                "acme/excluded-repo\n"
                "https://github.com/acme/excluded-by-url\n"
            ),
        },
    )
    assert imp.status_code == 201
    data = imp.json()
    idents = {a["identifier"] for a in data["assets"]}
    assert idents == {"acme-bounty/core", "acme-bounty/sdk", "acme-org"}

    # Private / metadata / loopback URLs must be rejected for custom feeds
    for bad_url in ("http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:8000/secret", "ftp://example.com/a"):
        bad = client.post(
            "/api/bounties/sync",
            headers=auth_headers,
            json={"platforms": [], "custom_feed_url": bad_url},
        )
        assert bad.status_code == 400


def test_live_monitor_endpoint_returns_events_rate_limit_and_findings(
    client: TestClient, auth_headers: dict[str, str]
):
    client.cookies.clear()
    unauth = client.get("/api/scans/live")
    assert unauth.status_code == 401

    synth_ghp = "ghp_" + "SyntheticLiveMonitorToken9988776655"
    client.app.state.github_transport = _build_rate_limit_transport(
        env_secret_ghp=synth_ghp,
        fail_mode="until_unblocked",
        reset_offset_seconds=180,
        retry_after_header="180",
    )

    resp = client.post(
        "/api/scans/targeted",
        headers=auth_headers,
        json={
            "ad_hoc_targets": [{"target_type": "repo", "identifier": "acme-sec/rl-repo"}],
            "scan_commits": False,
            "auto_resume_on_rate_limit": True,
            "max_resume_attempts": 2,
        },
    )
    assert resp.status_code == 202
    scan_id = resp.json()["id"]

    live_resp = client.get("/api/scans/live", headers=auth_headers)
    assert live_resp.status_code == 200
    live = live_resp.json()
    assert synth_ghp not in json.dumps(live)
    assert live["summary"]["active_count"] == 1
    assert live["summary"]["waiting_rate_limit_count"] == 1
    assert live["github_rate_limit"]["remaining"] == 0
    assert len(live["active_scans"]) == 1
    assert live["active_scans"][0]["id"] == scan_id
    assert live["active_scans"][0]["seconds_until_resume"] > 0
    assert len(live["active_scans"][0]["events"]) >= 2
    assert len(live["feed_events"]) >= 2
    assert len(live["recent_findings"]) >= 1
    assert live["recent_findings"][0]["repository_full_name"] == "acme-sec/rl-repo"

    # Cancelling moves scan out of active_scans into recent_scans cleanly
    cancel = client.post(f"/api/scans/{scan_id}/cancel", headers=auth_headers)
    assert cancel.status_code == 200

    live_after = client.get("/api/scans/live", headers=auth_headers).json()
    assert live_after["summary"]["active_count"] == 0
    assert len(live_after["active_scans"]) == 0
    assert any(s["id"] == scan_id and s["status"] == "cancelled" for s in live_after["recent_scans"])

    # Direct source_url & commit_url are exposed on Findings, Live Monitor, Overview alerts, and CSV exports
    assert live["recent_findings"][0]["source_url"] == "https://github.com/acme-sec/rl-repo/blob/HEAD/config/.env#L2"
    finding_items = client.get("/api/findings", headers=auth_headers).json()["items"]
    assert finding_items[0]["source_url"] == "https://github.com/acme-sec/rl-repo/blob/HEAD/config/.env#L2"
    assert finding_items[0]["commit_url"] is None

    summary = client.get("/api/reports/summary", headers=auth_headers).json()
    assert summary["recent_alerts"][0]["source_url"] == "https://github.com/acme-sec/rl-repo/blob/HEAD/config/.env#L2"

    csv_export = client.get("/api/reports/export?format=csv", headers=auth_headers)
    assert csv_export.status_code == 200
    assert "source_url" in csv_export.text.splitlines()[0]
    assert "https://github.com/acme-sec/rl-repo/blob/HEAD/config/.env#L2" in csv_export.text

    from app.findings.service import build_finding_source_urls

    c_file_url, c_diff_url = build_finding_source_urls(
        repository_url="https://github.com/acme-sec/demo",
        repository_full_name="acme-sec/demo",
        file_path="my dir/config.env",
        line_number=4,
        commit_sha="deadbeef1234",
    )
    assert c_file_url == "https://github.com/acme-sec/demo/blob/deadbeef1234/my%20dir/config.env"
    assert c_diff_url == "https://github.com/acme-sec/demo/commit/deadbeef1234"
