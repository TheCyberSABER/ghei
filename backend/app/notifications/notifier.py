"""Safe notification formatting and dispatch for Telegram and Discord."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from app.core.redaction import RedactionEngine
from app.findings.service import build_finding_source_urls
from app.models.entities import Finding

logger = logging.getLogger(__name__)

_SEVERITY_RANK = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFORMATIONAL": 1,
}


def meets_severity_threshold(severity: str, min_severity: str) -> bool:
    return _SEVERITY_RANK.get(severity.upper(), 0) >= _SEVERITY_RANK.get(min_severity.upper(), 4)


def format_finding_telegram_text(finding: Finding) -> str:
    """Format a strictly redacted Telegram alert message for a finding."""
    disclosure_url = (finding.disclosure_channel or {}).get(
        "security_policy_url",
        f"https://github.com/{finding.repository_full_name}/security/policy",
    )
    source_url, commit_url = build_finding_source_urls(
        repository_url=finding.repository_url,
        repository_full_name=finding.repository_full_name,
        file_path=finding.file_path,
        line_number=finding.line_number,
        commit_sha=finding.commit_sha,
    )
    detected_iso = finding.detected_at.isoformat() if finding.detected_at else "unknown"
    line_suffix = f":{finding.line_number}" if finding.line_number else ""
    commit_line = f"Commit Diff: {commit_url}\n" if commit_url else ""
    body = (
        f"[GHEI] {finding.severity} Potential Exposure Detected\n"
        f"Finding ID: {finding.id}\n"
        f"Repository: {finding.repository_full_name}\n"
        f"File: {finding.file_path}{line_suffix}\n"
        f"Source URL: {source_url}\n"
        f"{commit_line}"
        f"Category: {finding.secret_category} ({finding.rule_id})\n"
        f"Detected At: {detected_iso}\n"
        f"Redacted Preview: {finding.redacted_preview}\n"
        f"Responsible Disclosure: Review manually before outreach; do NOT test credential. "
        f"Security policy: {disclosure_url}"
    )
    return RedactionEngine.redact_text(body)


def format_finding_discord_payload(finding: Finding) -> dict[str, Any]:
    """Format a strictly redacted Discord webhook embed payload."""
    disclosure_url = (finding.disclosure_channel or {}).get(
        "security_policy_url",
        f"https://github.com/{finding.repository_full_name}/security/policy",
    )
    source_url, _ = build_finding_source_urls(
        repository_url=finding.repository_url,
        repository_full_name=finding.repository_full_name,
        file_path=finding.file_path,
        line_number=finding.line_number,
        commit_sha=finding.commit_sha,
    )
    detected_iso = finding.detected_at.isoformat() if finding.detected_at else "unknown"
    color_map = {
        "CRITICAL": 0xDC2626,
        "HIGH": 0xEA580C,
        "MEDIUM": 0xD97706,
        "LOW": 0x2563EB,
        "INFORMATIONAL": 0x64748B,
    }
    return {
        "username": "GHEI Security Monitor",
        "embeds": [
            {
                "title": f"[{finding.severity}] Potential Secret Exposure ({finding.secret_category})",
                "color": color_map.get(finding.severity, 0x64748B),
                "fields": [
                    {"name": "Finding ID", "value": finding.id, "inline": True},
                    {"name": "Severity / Score", "value": f"{finding.severity} ({finding.risk_score}/100)", "inline": True},
                    {"name": "Repository", "value": finding.repository_full_name, "inline": False},
                    {"name": "File Path", "value": f"{finding.file_path}:{finding.line_number or '?'}\n{source_url}", "inline": False},
                    {"name": "Redacted Preview", "value": f"`{RedactionEngine.redact_text(finding.redacted_preview)}`", "inline": False},
                    {"name": "Detected At", "value": detected_iso, "inline": True},
                    {
                        "name": "Responsible Disclosure Guidance",
                        "value": (
                            f"Manual review required. Never attempt credential validation. "
                            f"Policy: {disclosure_url}"
                        ),
                        "inline": False,
                    },
                ],
            }
        ],
    }


class NotificationDispatcher:
    """Dispatches redacted alerts to Telegram Bot API and optional Discord webhooks."""

    def __init__(
        self,
        *,
        telegram_bot_token: str = "",
        telegram_chat_id: str = "",
        discord_webhook_url: str = "",
        min_severity: str = "HIGH",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.telegram_bot_token = telegram_bot_token.strip()
        self.telegram_chat_id = telegram_chat_id.strip()
        self.discord_webhook_url = discord_webhook_url.strip()
        self.min_severity = min_severity.upper()
        self._transport = transport

    @property
    def telegram_enabled(self) -> bool:
        return bool(self.telegram_bot_token and self.telegram_chat_id)

    @property
    def discord_enabled(self) -> bool:
        return bool(self.discord_webhook_url)

    async def notify_finding(self, finding: Finding) -> dict[str, bool]:
        """Send finding notification if severity meets configured threshold."""
        if not meets_severity_threshold(finding.severity, self.min_severity):
            return {"telegram": False, "discord": False}

        results = {"telegram": False, "discord": False}
        async with httpx.AsyncClient(timeout=10.0, transport=self._transport) as client:
            if self.telegram_enabled:
                text = format_finding_telegram_text(finding)
                results["telegram"], _ = await self._send_telegram(client, text)
            if self.discord_enabled:
                payload = format_finding_discord_payload(finding)
                results["discord"], _ = await self._send_discord(client, payload)
        return results

    async def send_test_alert(self) -> dict[str, Any]:
        """Dispatch a synthetic test notification containing zero real credentials."""
        results: dict[str, Any] = {
            "telegram": {"configured": self.telegram_enabled, "sent": False, "error": None},
            "discord": {"configured": self.discord_enabled, "sent": False, "error": None},
        }
        async with httpx.AsyncClient(timeout=10.0, transport=self._transport) as client:
            if self.telegram_enabled:
                msg = (
                    "[GHEI] Test Alert\n"
                    "Finding ID: TEST-0000\n"
                    "Repository: example-org/synthetic-repo\n"
                    "File: config/example.env:1\n"
                    "Category: api_key (synthetic-test)\n"
                    "Severity: INFORMATIONAL\n"
                    "Redacted Preview: test****0000\n"
                    "Responsible Disclosure: Synthetic notification connectivity check."
                )
                tg_ok, tg_err = await self._send_telegram(client, msg)
                results["telegram"]["sent"] = tg_ok
                results["telegram"]["error"] = tg_err

            if self.discord_enabled:
                payload = {
                    "username": "GHEI Security Monitor",
                    "embeds": [
                        {
                            "title": "[INFORMATIONAL] GHEI Synthetic Test Notification",
                            "description": "Connectivity check passed. No real credentials included.",
                            "color": 0x2563EB,
                        }
                    ],
                }
                dc_ok, dc_err = await self._send_discord(client, payload)
                results["discord"]["sent"] = dc_ok
                results["discord"]["error"] = dc_err
        return results

    async def _send_telegram(self, client: httpx.AsyncClient, text: str) -> tuple[bool, str | None]:
        url = f"https://api.telegram.org/bot{self.telegram_bot_token}/sendMessage"
        try:
            resp = await client.post(
                url,
                json={
                    "chat_id": self.telegram_chat_id,
                    "text": RedactionEngine.redact_text(text),
                    "disable_web_page_preview": True,
                },
            )
            if resp.status_code >= 400:
                detail = f"HTTP {resp.status_code}"
                try:
                    desc = resp.json().get("description")
                    if desc:
                        detail = f"HTTP {resp.status_code}: {RedactionEngine.redact_text(str(desc))}"
                except ValueError:
                    pass
                logger.warning("Telegram notification returned %s", detail)
                return False, detail
            return True, None
        except httpx.HTTPError as exc:
            err_name = type(exc).__name__
            logger.warning("Telegram notification failed: %s", err_name)
            return False, err_name

    async def _send_discord(self, client: httpx.AsyncClient, payload: dict[str, Any]) -> tuple[bool, str | None]:
        try:
            resp = await client.post(self.discord_webhook_url, json=payload)
            if resp.status_code >= 400:
                detail = f"HTTP {resp.status_code}"
                logger.warning("Discord webhook returned %s", detail)
                return False, detail
            return True, None
        except httpx.HTTPError as exc:
            err_name = type(exc).__name__
            logger.warning("Discord notification failed: %s", err_name)
            return False, err_name
