"""On-demand Global Discovery and Targeted Monitoring scan orchestrator."""

from __future__ import annotations

import asyncio
from collections import deque
import hashlib
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.collectors.github_client import (
    GitHubAPIError,
    GitHubAuthError,
    GitHubClient,
    GitHubRateLimitError,
)
from app.core.config import Settings
from app.core.redaction import RedactionEngine
from app.detection.engine import SecretDetectionEngine
from app.detection.filters import PlaceholderFilter
from app.detection.gitleaks import GitleaksScanner
from app.findings.service import FindingService, build_finding_source_urls
from app.models.entities import (
    AuditLog,
    BugBountyAsset,
    BugBountyProgram,
    DetectionRule,
    Finding,
    Scan,
    ScanCheckpoint,
    ScanMode,
    ScanStatus,
    Target,
    TargetType,
)
from app.notifications.notifier import NotificationDispatcher
from app.schemas.scans import (
    GitHubRateLimitRead,
    GlobalScanRequest,
    LiveFindingItemRead,
    LiveMonitorResponse,
    LiveMonitorSummaryRead,
    LiveScanItemRead,
    ScanLiveEventRead,
    TargetedScanRequest,
)
from app.services.settings_service import RuntimeConfig, SettingsService

logger = logging.getLogger(__name__)

# Active in-memory scan task registry for cooperative cancellation and clean shutdown
_active_tasks: dict[str, asyncio.Task[None]] = {}
_cancel_events: dict[str, asyncio.Event] = {}
_resume_tasks: dict[str, asyncio.Task[None]] = {}
_scan_clients: dict[str, GitHubClient] = {}
_scan_events: dict[str, deque[dict[str, Any]]] = {}
_global_feed_events: deque[dict[str, Any]] = deque(maxlen=50)
_latest_github_rate_limit: dict[str, Any] = {
    "remaining": None,
    "limit": None,
    "reset_at": None,
    "updated_at": None,
}


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _record_scan_event(scan_id: str, message: str, *, level: str = "info") -> None:
    safe_msg = RedactionEngine.redact_text(message)[:320]
    ts = _utcnow()
    entry = {"timestamp": ts, "level": level, "message": safe_msg}
    buf = _scan_events.get(scan_id)
    if buf is None:
        if len(_scan_events) >= 50:
            oldest_key = next(iter(_scan_events))
            _scan_events.pop(oldest_key, None)
        buf = deque(maxlen=60)
        _scan_events[scan_id] = buf
    buf.append(entry)
    _global_feed_events.append(
        {
            "scan_id": scan_id,
            "timestamp": ts.isoformat(),
            "level": level,
            "message": safe_msg,
        }
    )


def _record_rate_limit_snapshot(rate_state: Any) -> None:
    if rate_state is None:
        return
    if rate_state.remaining is None and rate_state.limit is None and rate_state.reset_epoch is None:
        return
    reset_at = (
        datetime.fromtimestamp(rate_state.reset_epoch, tz=timezone.utc)
        if rate_state.reset_epoch is not None
        else _latest_github_rate_limit.get("reset_at")
    )
    _latest_github_rate_limit["remaining"] = rate_state.remaining
    _latest_github_rate_limit["limit"] = rate_state.limit
    _latest_github_rate_limit["reset_at"] = reset_at
    _latest_github_rate_limit["updated_at"] = _utcnow()

_HIGH_PRIORITY_FILES = (
    ".env",
    "config",
    "secret",
    "credential",
    "settings",
    "docker-compose",
    "terraform",
    "tfvars",
    "npmrc",
    "pypirc",
    "netrc",
    "kubeconfig",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".ini",
    ".py",
    ".js",
    ".ts",
    ".go",
    ".rb",
    ".java",
)

_PATCH_ADDED_LINE_RE = re.compile(r"^\+(?!\+\+)(.*)$")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _priority_score(path: str) -> int:
    lower = path.lower()
    for idx, marker in enumerate(_HIGH_PRIORITY_FILES):
        if marker in lower:
            return idx
    return len(_HIGH_PRIORITY_FILES) + 1


def _extract_added_lines_from_patch(patch: str) -> str:
    """Reconstruct added lines from a unified git diff patch for scanning."""
    added = []
    for line in patch.splitlines():
        m = _PATCH_ADDED_LINE_RE.match(line)
        if m:
            added.append(m.group(1))
    return "\n".join(added)


class ScanCancelledError(Exception):
    """Raised internally when cooperative cancellation is triggered."""


class ScanOrchestrator:
    """Coordinates on-demand Global Discovery and Targeted Monitoring scans."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session],
        settings: Settings,
        github_transport: httpx.AsyncBaseTransport | None = None,
        notification_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.session_factory = session_factory
        self.settings = settings
        self.github_transport = github_transport
        self.notification_transport = notification_transport

    def create_global_scan(
        self,
        db: Session,
        request: GlobalScanRequest,
        *,
        actor: str,
        ip_address: str | None = None,
    ) -> Scan:
        scan = Scan(
            scan_mode=ScanMode.GLOBAL.value,
            status=ScanStatus.QUEUED.value,
            config_snapshot=request.model_dump(),
            target_ids=[],
            auto_resume_on_rate_limit=request.auto_resume_on_rate_limit,
            max_resume_attempts=request.max_resume_attempts,
            resume_state={},
            progress_message="Queued for on-demand global discovery",
            created_by=actor,
        )
        db.add(scan)
        db.flush()
        db.add(
            AuditLog(
                actor=actor,
                action="scan.start.global",
                resource_type="scan",
                resource_id=scan.id,
                details={
                    "query_count": len(request.queries),
                    "max_files": request.max_files_to_fetch,
                    "auto_resume_on_rate_limit": request.auto_resume_on_rate_limit,
                },
                ip_address=ip_address,
            )
        )
        db.commit()
        db.refresh(scan)
        _record_scan_event(scan.id, scan.progress_message, level="info")
        return scan

    def create_targeted_scan(
        self,
        db: Session,
        request: TargetedScanRequest,
        *,
        actor: str,
        ip_address: str | None = None,
    ) -> Scan:
        scan = Scan(
            scan_mode=ScanMode.TARGETED.value,
            status=ScanStatus.QUEUED.value,
            config_snapshot=request.model_dump(),
            target_ids=list(request.target_ids),
            auto_resume_on_rate_limit=request.auto_resume_on_rate_limit,
            max_resume_attempts=request.max_resume_attempts,
            resume_state={},
            progress_message="Queued for on-demand targeted scan",
            created_by=actor,
        )
        db.add(scan)
        db.flush()
        db.add(
            AuditLog(
                actor=actor,
                action="scan.start.targeted",
                resource_type="scan",
                resource_id=scan.id,
                details={
                    "target_ids": list(request.target_ids),
                    "ad_hoc_count": len(request.ad_hoc_targets),
                    "auto_resume_on_rate_limit": request.auto_resume_on_rate_limit,
                },
                ip_address=ip_address,
            )
        )
        db.commit()
        db.refresh(scan)
        _record_scan_event(scan.id, scan.progress_message, level="info")
        return scan

    def launch_background_scan(self, scan_id: str) -> None:
        """Spawn an async task to execute an already-queued scan."""
        cancel_event = asyncio.Event()
        _cancel_events[scan_id] = cancel_event
        task = asyncio.create_task(self.execute_scan(scan_id, cancel_event=cancel_event))
        _active_tasks[scan_id] = task
        task.add_done_callback(
            lambda finished_task: _active_tasks.pop(scan_id, None)
            if _active_tasks.get(scan_id) is finished_task
            else None
        )
        task.add_done_callback(
            lambda _t, ev=cancel_event: _cancel_events.pop(scan_id, None)
            if _cancel_events.get(scan_id) is ev and scan_id not in _resume_tasks
            else None
        )

    @staticmethod
    def request_cancel(db: Session, scan: Scan, *, actor: str, ip_address: str | None = None) -> Scan:
        scan.cancel_requested = True
        if scan.status in (ScanStatus.QUEUED.value, ScanStatus.WAITING_RATE_LIMIT.value):
            was_waiting = scan.status == ScanStatus.WAITING_RATE_LIMIT.value
            scan.status = ScanStatus.CANCELLED.value
            scan.next_resume_at = None
            scan.progress_message = (
                "Cancelled while waiting for GitHub rate-limit reset"
                if was_waiting
                else "Cancelled prior to execution"
            )
            scan.completed_at = _utcnow()
        else:
            scan.progress_message = "Cancellation requested; stopping safely..."
        ev = _cancel_events.get(scan.id)
        if ev is not None:
            ev.set()

        db.add(
            AuditLog(
                actor=actor,
                action="scan.cancel",
                resource_type="scan",
                resource_id=scan.id,
                details={"status": scan.status},
                ip_address=ip_address,
            )
        )
        db.commit()
        db.refresh(scan)
        _record_scan_event(scan.id, scan.progress_message, level="warn")
        return scan

    async def execute_scan(self, scan_id: str, cancel_event: asyncio.Event | None = None) -> None:
        """Execute a queued scan safely with checkpoints, redaction, and error handling."""
        if cancel_event is None:
            cancel_event = _cancel_events.setdefault(scan_id, asyncio.Event())
        try:
            await self._execute_scan_inner(scan_id, cancel_event)
        finally:
            if _cancel_events.get(scan_id) is cancel_event and scan_id not in _resume_tasks:
                _cancel_events.pop(scan_id, None)

    async def _execute_scan_inner(self, scan_id: str, cancel_event: asyncio.Event) -> None:
        with self.session_factory() as db:
            scan = db.get(Scan, scan_id)
            if scan is None or scan.status == ScanStatus.CANCELLED.value or scan.cancel_requested:
                if scan is not None and scan.status != ScanStatus.CANCELLED.value:
                    scan.status = ScanStatus.CANCELLED.value
                    scan.completed_at = _utcnow()
                    scan.progress_message = "Scan cancelled cleanly prior to execution"
                    db.commit()
                return
            scan.status = ScanStatus.RUNNING.value
            if scan.started_at is None:
                scan.started_at = _utcnow()
            scan.next_resume_at = None
            scan.error_message = None
            scan.progress_message = (
                f"Resuming scan from checkpoint (attempt {scan.resume_attempts}/{scan.max_resume_attempts})..."
                if scan.resume_attempts > 0
                else "Initializing scan engine..."
            )
            db.commit()
            _record_scan_event(scan.id, scan.progress_message, level="info")

            runtime_cfg = SettingsService.resolve_runtime_config(db, self.settings)
            rule_rows = db.scalars(select(DetectionRule).where(DetectionRule.enabled.is_(True))).all()
            compiled_rules = SecretDetectionEngine.compile_rules(rule_rows)
            scan_mode = scan.scan_mode
            config_snapshot = dict(scan.config_snapshot or {})
            target_ids = list(scan.target_ids or [])

        redactor = RedactionEngine(self.settings.hmac_secret)
        gitleaks = (
            GitleaksScanner(self.settings.gitleaks_path, self.settings.gitleaks_config_path)
            if runtime_cfg.enable_gitleaks and config_snapshot.get("use_gitleaks", True)
            else None
        )
        engine = SecretDetectionEngine(
            rules=compiled_rules,
            redactor=redactor,
            gitleaks_scanner=gitleaks,
            entropy_threshold=runtime_cfg.entropy_threshold,
            max_file_size_bytes=runtime_cfg.max_file_size_bytes,
        )
        notifier = NotificationDispatcher(
            telegram_bot_token=runtime_cfg.telegram_bot_token,
            telegram_chat_id=runtime_cfg.telegram_chat_id,
            discord_webhook_url=runtime_cfg.discord_webhook_url,
            min_severity=runtime_cfg.notify_min_severity,
            transport=self.notification_transport,
        )

        try:
            async with GitHubClient(
                token=runtime_cfg.github_token,
                base_url=runtime_cfg.github_api_url,
                max_retries=self.settings.github_max_retries,
                rate_limit_max_wait_seconds=self.settings.github_rate_limit_max_wait_seconds,
                timeout_seconds=self.settings.github_request_timeout_seconds,
                transport=self.github_transport,
            ) as client:
                _scan_clients[scan_id] = client
                try:
                    if scan_mode == ScanMode.GLOBAL.value:
                        await self._run_global_discovery(
                            scan_id=scan_id,
                            client=client,
                            engine=engine,
                            notifier=notifier,
                            runtime_cfg=runtime_cfg,
                            config_snapshot=config_snapshot,
                            cancel_event=cancel_event,
                        )
                    else:
                        await self._run_targeted_scan(
                            scan_id=scan_id,
                            client=client,
                            engine=engine,
                            notifier=notifier,
                            runtime_cfg=runtime_cfg,
                            config_snapshot=config_snapshot,
                            target_ids=target_ids,
                            cancel_event=cancel_event,
                        )
                finally:
                    _record_rate_limit_snapshot(client.last_rate_limit)
                    _scan_clients.pop(scan_id, None)

            with self.session_factory() as db:
                scan = db.get(Scan, scan_id)
                if scan and scan.status == ScanStatus.RUNNING.value:
                    scan.status = ScanStatus.COMPLETED.value
                    scan.completed_at = _utcnow()
                    scan.next_resume_at = None
                    scan.error_message = None
                    scan.resume_state = {}
                    scan.progress_message = (
                        f"Completed: {scan.files_scanned} files, {scan.commits_scanned} commits, "
                        f"{scan.findings_new} new findings ({scan.findings_deduplicated} deduplicated)"
                    )
                    db.commit()
                    _record_scan_event(scan.id, scan.progress_message, level="success")

        except ScanCancelledError:
            with self.session_factory() as db:
                scan = db.get(Scan, scan_id)
                if scan:
                    scan.status = ScanStatus.CANCELLED.value
                    scan.completed_at = _utcnow()
                    scan.progress_message = "Scan cancelled cleanly by operator"
                    db.commit()
                    _record_scan_event(scan.id, scan.progress_message, level="warn")

        except GitHubRateLimitError as exc:
            scheduled_resume = False
            with self.session_factory() as db:
                scan = db.get(Scan, scan_id)
                if scan:
                    if scan.cancel_requested or cancel_event.is_set():
                        scan.status = ScanStatus.CANCELLED.value
                        scan.next_resume_at = None
                        scan.completed_at = _utcnow()
                        scan.error_message = RedactionEngine.redact_text(str(exc))
                        scan.progress_message = "Scan cancelled safely on rate-limit pause"
                    elif scan.auto_resume_on_rate_limit and scan.resume_attempts < scan.max_resume_attempts:
                        reset_dt, target_dt = self._compute_rate_limit_resume_times(
                            exc, self.settings.rate_limit_resume_buffer_seconds
                        )
                        scan.status = ScanStatus.WAITING_RATE_LIMIT.value
                        scan.rate_limit_reset_at = reset_dt
                        scan.next_resume_at = target_dt
                        scan.completed_at = None
                        scan.error_message = RedactionEngine.redact_text(str(exc))
                        scan.progress_message = (
                            f"GitHub API rate limit reached; auto-resume scheduled for "
                            f"{target_dt.strftime('%H:%M:%S UTC')} "
                            f"(attempt {scan.resume_attempts + 1}/{scan.max_resume_attempts})"
                        )
                        db.commit()
                        _record_scan_event(scan.id, scan.progress_message, level="warn")
                        self._schedule_rate_limit_resume(scan_id, target_dt)
                        scheduled_resume = True
                    else:
                        if exc.reset_epoch is not None:
                            scan.rate_limit_reset_at = datetime.fromtimestamp(exc.reset_epoch, tz=timezone.utc)
                        scan.status = ScanStatus.RATE_LIMITED.value
                        scan.next_resume_at = None
                        scan.completed_at = _utcnow()
                        scan.error_message = RedactionEngine.redact_text(str(exc))
                        scan.progress_message = (
                            f"Paused due to GitHub API rate limit after {scan.resume_attempts} auto-resume attempt(s); checkpoint preserved"
                            if scan.auto_resume_on_rate_limit and scan.resume_attempts > 0
                            else "Paused due to GitHub API rate limit; checkpoint preserved"
                        )
                    if not scheduled_resume:
                        db.commit()
                        _record_scan_event(scan.id, scan.progress_message, level="warn")

        except (GitHubAPIError, Exception) as exc:
            logger.exception("Scan %s failed cleanly", scan_id)
            with self.session_factory() as db:
                scan = db.get(Scan, scan_id)
                if scan:
                    scan.status = ScanStatus.FAILED.value
                    scan.completed_at = _utcnow()
                    scan.error_message = RedactionEngine.redact_text(str(exc))[:1000]
                    scan.progress_message = "Scan failed; see sanitized error message"
                    db.commit()
                    _record_scan_event(scan.id, scan.progress_message, level="error")

    def _check_cancelled(self, scan_id: str, cancel_event: asyncio.Event | None) -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelledError()
        with self.session_factory() as db:
            scan = db.get(Scan, scan_id)
            if scan is not None and scan.cancel_requested:
                raise ScanCancelledError()

    def _update_progress(self, scan_id: str, message: str, **counters: int) -> None:
        client = _scan_clients.get(scan_id)
        if client is not None:
            _record_rate_limit_snapshot(client.last_rate_limit)
        with self.session_factory() as db:
            scan = db.get(Scan, scan_id)
            if scan is None:
                return
            scan.progress_message = message[:512]
            for field_name, delta in counters.items():
                setattr(scan, field_name, int(getattr(scan, field_name) or 0) + delta)
            db.commit()
        level = "finding" if counters.get("findings_new") else "info"
        _record_scan_event(scan_id, message, level=level)

    def _upsert_checkpoint(
        self,
        checkpoint_key: str,
        *,
        last_commit_sha: str | None = None,
        last_cursor: str | None = None,
        last_page: int = 1,
        metadata_json: dict[str, Any] | None = None,
    ) -> None:
        with self.session_factory() as db:
            cp = db.scalar(select(ScanCheckpoint).where(ScanCheckpoint.checkpoint_key == checkpoint_key))
            if cp is None:
                cp = ScanCheckpoint(
                    checkpoint_key=checkpoint_key,
                    last_commit_sha=last_commit_sha,
                    last_cursor=last_cursor,
                    last_page=last_page,
                    metadata_json=metadata_json or {},
                )
                db.add(cp)
            else:
                if last_commit_sha is not None:
                    cp.last_commit_sha = last_commit_sha
                if last_cursor is not None:
                    cp.last_cursor = last_cursor
                cp.last_page = last_page
                if metadata_json is not None:
                    cp.metadata_json = metadata_json
            db.commit()

    async def _run_global_discovery(
        self,
        *,
        scan_id: str,
        client: GitHubClient,
        engine: SecretDetectionEngine,
        notifier: NotificationDispatcher,
        runtime_cfg: RuntimeConfig,
        config_snapshot: dict[str, Any],
        cancel_event: asyncio.Event | None,
    ) -> None:
        queries: list[str] = list(config_snapshot.get("queries") or [])
        max_per_query = int(config_snapshot.get("max_results_per_query", 20))
        max_files_total = int(config_snapshot.get("max_files_to_fetch", 40))
        rule_ids = set(config_snapshot["rule_ids"]) if config_snapshot.get("rule_ids") else None
        use_gitleaks = bool(config_snapshot.get("use_gitleaks", True))
        use_entropy = bool(config_snapshot.get("use_entropy", True))
        notify_enabled = bool(config_snapshot.get("notify_on_findings", True))

        if not client.is_authenticated:
            raise GitHubAuthError(
                "Global Code Search requires a configured GitHub token (/search/code does not permit anonymous requests). "
                "Configure GHEI_GITHUB_TOKEN in Settings or run Targeted Monitoring against public repositories."
            )

        state = self._get_resume_state(scan_id)
        discovered_files: list[dict[str, Any]] = list(state.get("discovered_files") or [])
        seen_paths: set[tuple[str, str]] = {
            (item["repo_full_name"], item["path"])
            for item in discovered_files
            if item.get("repo_full_name") and item.get("path")
        }
        processed_file_keys: set[str] = set(state.get("processed_file_keys") or [])
        search_done: bool = bool(state.get("search_done", False))

        if not search_done:
            start_query_index = int(state.get("query_index", 0))
            resume_page = int(state.get("query_page", 1))
            resume_collected = int(state.get("collected_for_query", 0))

            for q_idx in range(start_query_index, len(queries)):
                self._check_cancelled(scan_id, cancel_event)
                if len(discovered_files) >= max_files_total:
                    break

                query = queries[q_idx]
                q_hash = hashlib.sha256(query.encode("utf-8")).hexdigest()[:16]
                cp_key = f"global:query:{q_hash}"
                self._update_progress(scan_id, f"Searching GitHub Code API for query [{q_hash}]")

                page = resume_page if q_idx == start_query_index else 1
                collected_for_query = resume_collected if q_idx == start_query_index else 0
                while collected_for_query < max_per_query and len(discovered_files) < max_files_total:
                    self._check_cancelled(scan_id, cancel_event)
                    per_page = min(100, max_per_query - collected_for_query)
                    payload, has_next = await client.search_code(query, page=page, per_page=per_page)
                    items = payload.get("items", [])
                    if not items:
                        state["query_index"] = q_idx + 1
                        state["query_page"] = 1
                        state["collected_for_query"] = 0
                        self._save_resume_state(scan_id, state)
                        break

                    for item in items:
                        repo_obj = item.get("repository") or {}
                        full_name = repo_obj.get("full_name")
                        path = item.get("path")
                        if not full_name or not path or repo_obj.get("private"):
                            continue
                        key = (full_name, path)
                        if key in seen_paths:
                            continue
                        seen_paths.add(key)
                        discovered_files.append(
                            {
                                "repo_full_name": full_name,
                                "repo_url": repo_obj.get("html_url") or f"https://github.com/{full_name}",
                                "default_branch": repo_obj.get("default_branch"),
                                "path": path,
                                "sha": item.get("sha"),
                            }
                        )
                        collected_for_query += 1
                        self._update_progress(scan_id, f"Discovered {len(discovered_files)} candidate files", items_discovered=1)
                        if len(discovered_files) >= max_files_total or collected_for_query >= max_per_query:
                            break

                    self._upsert_checkpoint(
                        cp_key,
                        last_cursor=item_cursor if (item_cursor := discovered_files[-1]["sha"] if discovered_files else None) else None,
                        last_page=page,
                        metadata_json={"query_hash": q_hash, "total_count": payload.get("total_count", 0)},
                    )
                    finished_query = not has_next or page >= 10 or collected_for_query >= max_per_query
                    state["discovered_files"] = discovered_files
                    state["query_index"] = q_idx + 1 if (finished_query or len(discovered_files) >= max_files_total) else q_idx
                    state["query_page"] = 1 if (finished_query or len(discovered_files) >= max_files_total) else page + 1
                    state["collected_for_query"] = 0 if (finished_query or len(discovered_files) >= max_files_total) else collected_for_query
                    self._save_resume_state(scan_id, state)
                    if finished_query:
                        break
                    page += 1

            state["discovered_files"] = discovered_files
            state["search_done"] = True
            self._save_resume_state(scan_id, state)

        disclosure_cache: dict[str, dict[str, Any]] = dict(state.get("disclosure_cache") or {})
        for entry in discovered_files:
            self._check_cancelled(scan_id, cancel_event)
            full_name = entry["repo_full_name"]
            file_path = entry["path"]
            file_key = f"{full_name}:{file_path}"
            if file_key in processed_file_keys:
                continue
            if "/" not in full_name:
                processed_file_keys.add(file_key)
                state["processed_file_keys"] = sorted(processed_file_keys)
                self._save_resume_state(scan_id, state)
                continue
            owner, repo_name = full_name.split("/", 1)
            if PlaceholderFilter.is_ignored_path(file_path):
                processed_file_keys.add(file_key)
                state["processed_file_keys"] = sorted(processed_file_keys)
                self._save_resume_state(scan_id, state)
                continue

            self._update_progress(scan_id, f"Scanning {full_name}:{file_path}")
            content = await client.get_file_content(
                owner,
                repo_name,
                file_path,
                ref=entry.get("default_branch"),
                max_bytes=runtime_cfg.max_file_size_bytes,
            )
            if content is None:
                processed_file_keys.add(file_key)
                state["processed_file_keys"] = sorted(processed_file_keys)
                self._save_resume_state(scan_id, state)
                continue

            self._update_progress(scan_id, f"Analyzing {full_name}:{file_path}", files_scanned=1)
            if full_name not in disclosure_cache:
                gql = await client.get_disclosure_metadata_graphql(owner, repo_name)
                gql_meta_entry = dict(gql or {})
                if not gql_meta_entry.get("securityPolicyUrl"):
                    bounty_url = self._resolve_bounty_disclosure_url(full_name, owner)
                    if bounty_url:
                        gql_meta_entry["securityPolicyUrl"] = bounty_url
                disclosure_cache[full_name] = gql_meta_entry
                state["disclosure_cache"] = disclosure_cache
                self._save_resume_state(scan_id, state)
            gql_meta = disclosure_cache[full_name]

            await self._process_candidates(
                scan_id=scan_id,
                engine=engine,
                notifier=notifier,
                repo_full_name=full_name,
                repo_url=entry["repo_url"],
                is_private_repo=False,
                file_path=file_path,
                content=content,
                commit_sha=None,
                commit_author=None,
                security_policy_url=gql_meta.get("securityPolicyUrl"),
                owner_url=(gql_meta.get("owner") or {}).get("url"),
                use_gitleaks=use_gitleaks,
                use_entropy=use_entropy,
                rule_ids=rule_ids,
                notify_enabled=notify_enabled,
            )
            processed_file_keys.add(file_key)
            state["processed_file_keys"] = sorted(processed_file_keys)
            self._save_resume_state(scan_id, state)

    async def _run_targeted_scan(
        self,
        *,
        scan_id: str,
        client: GitHubClient,
        engine: SecretDetectionEngine,
        notifier: NotificationDispatcher,
        runtime_cfg: RuntimeConfig,
        config_snapshot: dict[str, Any],
        target_ids: list[str],
        cancel_event: asyncio.Event | None,
    ) -> None:
        scan_commits = bool(config_snapshot.get("scan_commits", True))
        max_commits = int(config_snapshot.get("max_commits_per_repo", 15))
        max_files_per_repo = int(config_snapshot.get("max_files_per_repo", 60))
        rule_ids = set(config_snapshot["rule_ids"]) if config_snapshot.get("rule_ids") else None
        use_gitleaks = bool(config_snapshot.get("use_gitleaks", True))
        use_entropy = bool(config_snapshot.get("use_entropy", True))
        notify_enabled = bool(config_snapshot.get("notify_on_findings", True))
        ad_hoc_raw = list(config_snapshot.get("ad_hoc_targets") or [])

        targets_to_scan: list[dict[str, Any]] = []
        with self.session_factory() as db:
            if target_ids:
                db_targets = db.scalars(select(Target).where(Target.id.in_(target_ids), Target.enabled.is_(True))).all()
            elif not ad_hoc_raw:
                db_targets = db.scalars(select(Target).where(Target.enabled.is_(True))).all()
            else:
                db_targets = []

            for t in db_targets:
                targets_to_scan.append(
                    {
                        "id": t.id,
                        "target_type": t.target_type,
                        "identifier": t.identifier,
                        "allow_private": t.allow_private,
                        "scan_commits": t.scan_commits and scan_commits,
                        "max_commits": min(t.max_commits, max_commits),
                    }
                )

        for ah in ad_hoc_raw:
            targets_to_scan.append(
                {
                    "id": None,
                    "target_type": ah["target_type"],
                    "identifier": ah["identifier"],
                    "allow_private": bool(ah.get("allow_private", False)),
                    "scan_commits": bool(ah.get("scan_commits", True)) and scan_commits,
                    "max_commits": min(int(ah.get("max_commits", max_commits)), max_commits),
                }
            )

        if not targets_to_scan:
            raise ValueError("No enabled targets or ad-hoc targets provided for targeted scan.")

        state = self._get_resume_state(scan_id)
        discovery_done: bool = bool(state.get("discovery_done", False))
        discovered_target_indices: set[int] = set(state.get("discovered_target_indices") or [])
        saved_repos = list(state.get("discovered_repos") or [])
        repos_to_scan: list[tuple[dict[str, Any], dict[str, Any]]] = [
            (item["target"], item["repo"]) for item in saved_repos
        ]
        seen_repos: set[str] = {repo["full_name"] for _, repo in repos_to_scan if repo.get("full_name")}

        if not discovery_done:
            for tgt_idx, tgt in enumerate(targets_to_scan):
                if tgt_idx in discovered_target_indices:
                    continue
                self._check_cancelled(scan_id, cancel_event)
                t_type = tgt["target_type"]
                ident = tgt["identifier"]
                allow_private = tgt["allow_private"]

                if allow_private and not client.is_authenticated:
                    raise GitHubAuthError(
                        f"Target '{ident}' has allow_private=True, which requires an authorized GitHub token."
                    )

                discovered_repos: list[dict[str, Any]] = []
                if t_type == TargetType.REPO.value:
                    owner, repo_name = ident.split("/", 1)
                    repo_data = await client.get_repository(owner, repo_name)
                    if repo_data.get("private") and not allow_private:
                        raise GitHubAuthError(
                            f"Repository '{ident}' is private and target allow_private is disabled."
                        )
                    discovered_repos.append(repo_data)
                elif t_type == TargetType.USER.value:
                    page = 1
                    while page <= 5:
                        batch, has_next = await client.list_user_repositories(ident, page=page, per_page=50)
                        discovered_repos.extend(batch)
                        if not has_next:
                            break
                        page += 1
                    if allow_private and client.is_authenticated:
                        auth_batch, _ = await client.list_authenticated_repositories(page=1, per_page=100)
                        for r in auth_batch:
                            if (r.get("owner") or {}).get("login", "").lower() == ident.lower():
                                discovered_repos.append(r)
                elif t_type == TargetType.ORG.value:
                    page = 1
                    while page <= 5:
                        batch, has_next = await client.list_org_repositories(ident, page=page, per_page=50)
                        discovered_repos.extend(batch)
                        if not has_next:
                            break
                        page += 1

                for repo_data in discovered_repos:
                    full_name = repo_data.get("full_name")
                    if not full_name or full_name in seen_repos:
                        continue
                    if repo_data.get("private") and not allow_private:
                        continue
                    seen_repos.add(full_name)
                    compact_repo = {
                        "full_name": full_name,
                        "default_branch": repo_data.get("default_branch") or "main",
                        "html_url": repo_data.get("html_url") or f"https://github.com/{full_name}",
                        "private": bool(repo_data.get("private", False)),
                    }
                    repos_to_scan.append((tgt, compact_repo))
                    saved_repos.append({"target": tgt, "repo": compact_repo})
                    self._update_progress(scan_id, f"Discovered repository {full_name}", items_discovered=1)

                discovered_target_indices.add(tgt_idx)
                state["discovered_repos"] = saved_repos
                state["discovered_target_indices"] = sorted(discovered_target_indices)
                self._save_resume_state(scan_id, state)

            state["discovery_done"] = True
            self._save_resume_state(scan_id, state)

        completed_repos: set[str] = set(state.get("completed_repos") or [])
        gql_cache: dict[str, dict[str, Any]] = dict(state.get("gql_cache") or {})
        repo_blobs: dict[str, list[str]] = dict(state.get("repo_blobs") or {})
        scanned_repo_files: dict[str, list[str]] = dict(state.get("scanned_repo_files") or {})
        repo_commits: dict[str, list[dict[str, Any]]] = dict(state.get("repo_commits") or {})
        scanned_repo_commits: dict[str, list[str]] = dict(state.get("scanned_repo_commits") or {})

        for tgt, repo_data in repos_to_scan:
            self._check_cancelled(scan_id, cancel_event)
            full_name = repo_data["full_name"]
            if full_name in completed_repos:
                continue
            owner, repo_name = full_name.split("/", 1)
            default_branch = repo_data.get("default_branch") or "main"
            repo_url = repo_data.get("html_url") or f"https://github.com/{full_name}"
            is_private = bool(repo_data.get("private", False))

            if full_name not in gql_cache:
                gql_meta = dict(await client.get_disclosure_metadata_graphql(owner, repo_name) or {})
                if not gql_meta.get("securityPolicyUrl"):
                    bounty_url = self._resolve_bounty_disclosure_url(full_name, owner)
                    if bounty_url:
                        gql_meta["securityPolicyUrl"] = bounty_url
                gql_cache[full_name] = gql_meta
                state["gql_cache"] = gql_cache
                self._save_resume_state(scan_id, state)
            else:
                gql_meta = gql_cache[full_name]
            security_policy_url = gql_meta.get("securityPolicyUrl")
            owner_url = (gql_meta.get("owner") or {}).get("url")

            if full_name not in repo_blobs:
                self._update_progress(scan_id, f"Listing file tree for {full_name}")
                try:
                    tree_entries = await client.get_repo_tree(owner, repo_name, default_branch)
                except GitHubAPIError:
                    tree_entries = []

                blobs = [
                    entry for entry in tree_entries
                    if entry.get("type") == "blob"
                    and entry.get("path")
                    and not PlaceholderFilter.is_ignored_path(entry["path"])
                    and int(entry.get("size") or 0) <= runtime_cfg.max_file_size_bytes
                ]
                blobs.sort(key=lambda item: _priority_score(item["path"]))
                repo_blobs[full_name] = [blob["path"] for blob in blobs[:max_files_per_repo]]
                state["repo_blobs"] = repo_blobs
                self._save_resume_state(scan_id, state)

            done_files = set(scanned_repo_files.get(full_name) or [])
            for file_path in repo_blobs[full_name]:
                if file_path in done_files:
                    continue
                self._check_cancelled(scan_id, cancel_event)
                content = await client.get_file_content(
                    owner,
                    repo_name,
                    file_path,
                    ref=default_branch,
                    max_bytes=runtime_cfg.max_file_size_bytes,
                )
                if content is None:
                    done_files.add(file_path)
                    scanned_repo_files[full_name] = sorted(done_files)
                    state["scanned_repo_files"] = scanned_repo_files
                    self._save_resume_state(scan_id, state)
                    continue
                self._update_progress(scan_id, f"Scanning {full_name}:{file_path}", files_scanned=1)
                await self._process_candidates(
                    scan_id=scan_id,
                    engine=engine,
                    notifier=notifier,
                    repo_full_name=full_name,
                    repo_url=repo_url,
                    is_private_repo=is_private,
                    file_path=file_path,
                    content=content,
                    commit_sha=None,
                    commit_author=None,
                    security_policy_url=security_policy_url,
                    owner_url=owner_url,
                    use_gitleaks=use_gitleaks,
                    use_entropy=use_entropy,
                    rule_ids=rule_ids,
                    notify_enabled=notify_enabled,
                )
                done_files.add(file_path)
                scanned_repo_files[full_name] = sorted(done_files)
                state["scanned_repo_files"] = scanned_repo_files
                self._save_resume_state(scan_id, state)

            # Inspect recent commits incrementally using ScanCheckpoint
            if tgt["scan_commits"] and tgt["max_commits"] > 0:
                cp_key = f"targeted:repo:{full_name}"
                with self.session_factory() as db:
                    cp = db.scalar(select(ScanCheckpoint).where(ScanCheckpoint.checkpoint_key == cp_key))
                    prev_sha = cp.last_commit_sha if cp else None

                if full_name not in repo_commits:
                    try:
                        commits_raw, _ = await client.list_commits(
                            owner, repo_name, sha=default_branch, per_page=tgt["max_commits"]
                        )
                    except GitHubAPIError:
                        commits_raw = []
                    repo_commits[full_name] = [
                        {"sha": c.get("sha")} for c in commits_raw if c.get("sha")
                    ]
                    state["repo_commits"] = repo_commits
                    self._save_resume_state(scan_id, state)

                commits = repo_commits[full_name]
                newest_sha = commits[0].get("sha") if commits else prev_sha
                done_commits = set(scanned_repo_commits.get(full_name) or [])
                for c_summary in commits:
                    self._check_cancelled(scan_id, cancel_event)
                    sha = c_summary.get("sha")
                    if not sha or sha == prev_sha:
                        break
                    if sha in done_commits:
                        continue
                    commit_detail = await client.get_commit(owner, repo_name, sha)
                    self._update_progress(scan_id, f"Scanning commit {full_name}@{sha[:8]}", commits_scanned=1)
                    author = ((commit_detail.get("commit") or {}).get("author") or {}).get("name")
                    for changed in commit_detail.get("files", []):
                        c_path = changed.get("filename")
                        patch = changed.get("patch")
                        if not c_path or not patch or PlaceholderFilter.is_ignored_path(c_path):
                            continue
                        added_text = _extract_added_lines_from_patch(patch)
                        if not added_text:
                            continue
                        await self._process_candidates(
                            scan_id=scan_id,
                            engine=engine,
                            notifier=notifier,
                            repo_full_name=full_name,
                            repo_url=repo_url,
                            is_private_repo=is_private,
                            file_path=c_path,
                            content=added_text,
                            commit_sha=sha,
                            commit_author=author,
                            security_policy_url=security_policy_url,
                            owner_url=owner_url,
                            use_gitleaks=use_gitleaks,
                            use_entropy=use_entropy,
                            rule_ids=rule_ids,
                            notify_enabled=notify_enabled,
                        )
                    done_commits.add(sha)
                    scanned_repo_commits[full_name] = sorted(done_commits)
                    state["scanned_repo_commits"] = scanned_repo_commits
                    self._save_resume_state(scan_id, state)
                if newest_sha:
                    self._upsert_checkpoint(
                        cp_key,
                        last_commit_sha=newest_sha,
                        metadata_json={"branch": default_branch, "last_scan_id": scan_id},
                    )

            completed_repos.add(full_name)
            state["completed_repos"] = sorted(completed_repos)
            repo_blobs.pop(full_name, None)
            scanned_repo_files.pop(full_name, None)
            repo_commits.pop(full_name, None)
            scanned_repo_commits.pop(full_name, None)
            state["repo_blobs"] = repo_blobs
            state["scanned_repo_files"] = scanned_repo_files
            state["repo_commits"] = repo_commits
            state["scanned_repo_commits"] = scanned_repo_commits
            self._save_resume_state(scan_id, state)

            if tgt["id"]:
                with self.session_factory() as db:
                    db_t = db.get(Target, tgt["id"])
                    if db_t:
                        db_t.last_scanned_at = _utcnow()
                        db.commit()

    async def _process_candidates(
        self,
        *,
        scan_id: str,
        engine: SecretDetectionEngine,
        notifier: NotificationDispatcher,
        repo_full_name: str,
        repo_url: str,
        is_private_repo: bool,
        file_path: str,
        content: str,
        commit_sha: str | None,
        commit_author: str | None,
        security_policy_url: str | None,
        owner_url: str | None,
        use_gitleaks: bool,
        use_entropy: bool,
        rule_ids: set[str] | None,
        notify_enabled: bool,
    ) -> None:
        candidates = engine.scan_file(
            file_path=file_path,
            content=content,
            use_gitleaks=use_gitleaks,
            use_entropy=use_entropy,
            rule_ids=rule_ids,
        )
        if not candidates:
            return

        to_notify_ids: list[str] = []
        new_count = 0
        dedup_count = 0

        with self.session_factory() as db:
            for cand in candidates:
                finding, is_new, should_notify = FindingService.record_candidate(
                    db,
                    candidate=cand,
                    scan_id=scan_id,
                    repo_full_name=repo_full_name,
                    repo_url=repo_url,
                    is_private_repo=is_private_repo,
                    commit_sha=commit_sha,
                    commit_author=commit_author,
                    security_policy_url=security_policy_url,
                    owner_url=owner_url,
                )
                if is_new:
                    new_count += 1
                else:
                    dedup_count += 1
                if should_notify and notify_enabled:
                    to_notify_ids.append(finding.id)
            db.commit()

        if new_count or dedup_count:
            self._update_progress(
                scan_id,
                f"Recorded findings in {repo_full_name}:{file_path}",
                findings_new=new_count,
                findings_deduplicated=dedup_count,
            )

        for fid in to_notify_ids:
            with self.session_factory() as db:
                finding = db.get(Finding, fid)
                if finding is None:
                    continue
                res = await notifier.notify_finding(finding)
                if res.get("telegram") or res.get("discord"):
                    finding.notified_at = _utcnow()
                    db.commit()

    def _resolve_bounty_disclosure_url(self, repo_full_name: str, owner: str) -> str | None:
        with self.session_factory() as db:
            row = db.execute(
                select(BugBountyProgram.program_url)
                .join(BugBountyAsset, BugBountyAsset.program_id == BugBountyProgram.id)
                .where(
                    BugBountyAsset.in_scope.is_(True),
                    BugBountyProgram.program_url != "",
                    func.lower(BugBountyAsset.identifier).in_([repo_full_name.lower(), owner.lower()]),
                )
                .order_by(BugBountyProgram.offers_bounties.desc(), BugBountyProgram.last_synced_at.desc())
            ).first()
            return str(row[0]) if row and row[0] else None

    def _get_resume_state(self, scan_id: str) -> dict[str, Any]:
        with self.session_factory() as db:
            scan = db.get(Scan, scan_id)
            if scan is None or not isinstance(scan.resume_state, dict):
                return {}
            return dict(scan.resume_state)

    def _save_resume_state(self, scan_id: str, state: dict[str, Any]) -> None:
        with self.session_factory() as db:
            scan = db.get(Scan, scan_id)
            if scan is None:
                return
            scan.resume_state = dict(state)
            db.commit()

    @staticmethod
    def _compute_rate_limit_resume_times(
        exc: GitHubRateLimitError, buffer_seconds: int
    ) -> tuple[datetime, datetime]:
        now = _utcnow()
        buffer = max(0, int(buffer_seconds))
        if exc.reset_epoch is not None:
            reset_dt = datetime.fromtimestamp(exc.reset_epoch, tz=timezone.utc)
        else:
            reset_dt = now + timedelta(seconds=max(1, int(exc.wait_seconds or 60)))
        target_dt = reset_dt + timedelta(seconds=buffer)
        if target_dt <= now:
            target_dt = now + timedelta(seconds=1)
        return reset_dt, target_dt

    def _schedule_rate_limit_resume(self, scan_id: str, target_dt: datetime) -> None:
        existing = _resume_tasks.get(scan_id)
        if existing is not None and not existing.done():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            logger.debug("No running event loop to schedule auto-resume for scan %s", scan_id)
            return

        waiter_event = asyncio.Event()
        _cancel_events[scan_id] = waiter_event
        task = loop.create_task(self._wait_and_resume_scan(scan_id, target_dt, waiter_event))
        _resume_tasks[scan_id] = task

    async def _wait_and_resume_scan(
        self,
        scan_id: str,
        target_dt: datetime,
        waiter_event: asyncio.Event,
    ) -> None:
        should_launch = False
        try:
            if target_dt.tzinfo is None:
                target_dt = target_dt.replace(tzinfo=timezone.utc)
            delay = max(0.0, (target_dt - _utcnow()).total_seconds())
            if delay > 0:
                try:
                    await asyncio.wait_for(waiter_event.wait(), timeout=delay)
                    return
                except asyncio.TimeoutError:
                    pass

            if waiter_event.is_set():
                return

            with self.session_factory() as db:
                scan = db.get(Scan, scan_id)
                if scan is None or scan.status != ScanStatus.WAITING_RATE_LIMIT.value:
                    return
                if scan.cancel_requested:
                    scan.status = ScanStatus.CANCELLED.value
                    scan.next_resume_at = None
                    scan.completed_at = _utcnow()
                    scan.progress_message = "Cancelled while waiting for GitHub rate-limit reset"
                    db.commit()
                    return

                scan.resume_attempts += 1
                scan.status = ScanStatus.QUEUED.value
                scan.next_resume_at = None
                scan.progress_message = (
                    f"GitHub rate limit reset; resuming scan "
                    f"(attempt {scan.resume_attempts}/{scan.max_resume_attempts})..."
                )
                db.add(
                    AuditLog(
                        actor=scan.created_by,
                        action="scan.auto_resume",
                        resource_type="scan",
                        resource_id=scan.id,
                        details={
                            "resume_attempt": scan.resume_attempts,
                            "max_resume_attempts": scan.max_resume_attempts,
                        },
                    )
                )
                db.commit()
                should_launch = True
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.exception("Auto-resume waiter failed for scan %s: %s", scan_id, exc)
        finally:
            if _resume_tasks.get(scan_id) is asyncio.current_task():
                _resume_tasks.pop(scan_id, None)
            if _cancel_events.get(scan_id) is waiter_event:
                _cancel_events.pop(scan_id, None)

        if should_launch:
            self.launch_background_scan(scan_id)

    @staticmethod
    def manual_resume(db: Session, scan: Scan, *, actor: str, ip_address: str | None = None) -> Scan:
        ev = _cancel_events.pop(scan.id, None)
        if ev is not None:
            ev.set()
        waiter = _resume_tasks.pop(scan.id, None)
        if waiter is not None and not waiter.done():
            waiter.cancel()

        scan.cancel_requested = False
        scan.resume_attempts += 1
        scan.status = ScanStatus.QUEUED.value
        scan.next_resume_at = None
        scan.completed_at = None
        scan.error_message = None
        scan.progress_message = f"Manually resuming scan from checkpoint (attempt {scan.resume_attempts})..."
        db.add(
            AuditLog(
                actor=actor,
                action="scan.resume",
                resource_type="scan",
                resource_id=scan.id,
                details={"resume_attempt": scan.resume_attempts},
                ip_address=ip_address,
            )
        )
        db.commit()
        db.refresh(scan)
        _record_scan_event(scan.id, scan.progress_message, level="info")
        return scan

    def resume_pending_rate_limit_scans(self) -> int:
        """Re-arm any scans left in waiting_rate_limit across server restarts."""
        scheduled = 0
        now = _utcnow()
        with self.session_factory() as db:
            pending = db.scalars(
                select(Scan).where(Scan.status == ScanStatus.WAITING_RATE_LIMIT.value)
            ).all()
            for scan in pending:
                if scan.cancel_requested:
                    scan.status = ScanStatus.CANCELLED.value
                    scan.next_resume_at = None
                    scan.completed_at = now
                    scan.progress_message = "Cancelled prior to rate-limit resume"
                    continue
                target_dt = scan.next_resume_at or (
                    now + timedelta(seconds=max(1, self.settings.rate_limit_resume_buffer_seconds))
                )
                if target_dt.tzinfo is None:
                    target_dt = target_dt.replace(tzinfo=timezone.utc)
                self._schedule_rate_limit_resume(scan.id, target_dt)
                scheduled += 1
            db.commit()
        return scheduled

    @staticmethod
    def _to_live_scan_item(scan: Scan, now: datetime) -> LiveScanItemRead:
        started = _as_utc(scan.started_at) or _as_utc(scan.created_at) or now
        end_ref = _as_utc(scan.completed_at) or now
        elapsed = max(0.0, (end_ref - started).total_seconds())
        files_per_min = (
            round((scan.files_scanned / elapsed) * 60.0, 1)
            if elapsed >= 1.0 and scan.files_scanned > 0
            else 0.0
        )

        next_res = _as_utc(scan.next_resume_at)
        secs_until_resume = None
        if scan.status == ScanStatus.WAITING_RATE_LIMIT.value and next_res is not None:
            secs_until_resume = max(0, int((next_res - now).total_seconds()))

        buf = list(_scan_events.get(scan.id) or [])
        if buf:
            events = [
                ScanLiveEventRead(
                    timestamp=item["timestamp"],
                    level=item["level"],
                    message=item["message"],
                )
                for item in buf[-25:]
            ]
        else:
            events = [
                ScanLiveEventRead(
                    timestamp=started,
                    level=(
                        "warn"
                        if scan.status in ("failed", "rate_limited", "waiting_rate_limit", "cancelled")
                        else "info"
                    ),
                    message=scan.progress_message,
                )
            ]

        return LiveScanItemRead(
            id=scan.id,
            scan_mode=scan.scan_mode,
            status=scan.status,
            progress_message=scan.progress_message,
            items_discovered=scan.items_discovered,
            files_scanned=scan.files_scanned,
            commits_scanned=scan.commits_scanned,
            findings_new=scan.findings_new,
            findings_deduplicated=scan.findings_deduplicated,
            error_message=scan.error_message,
            auto_resume_on_rate_limit=scan.auto_resume_on_rate_limit,
            rate_limit_reset_at=_as_utc(scan.rate_limit_reset_at),
            next_resume_at=next_res,
            seconds_until_resume=secs_until_resume,
            resume_attempts=scan.resume_attempts,
            max_resume_attempts=scan.max_resume_attempts,
            elapsed_seconds=round(elapsed, 1),
            files_per_minute=files_per_min,
            created_at=_as_utc(scan.created_at) or now,
            started_at=_as_utc(scan.started_at),
            completed_at=_as_utc(scan.completed_at),
            events=events,
        )

    @classmethod
    def get_live_monitor_snapshot(
        cls,
        db: Session,
        *,
        recent_limit: int = 8,
        findings_limit: int = 12,
    ) -> LiveMonitorResponse:
        """Build real-time live scan monitor payload combining DB telemetry, event logs, and rate limits."""
        now = _utcnow()
        active_statuses = [
            ScanStatus.RUNNING.value,
            ScanStatus.QUEUED.value,
            ScanStatus.WAITING_RATE_LIMIT.value,
        ]
        active_rows = db.scalars(
            select(Scan).where(Scan.status.in_(active_statuses)).order_by(Scan.created_at.asc())
        ).all()
        recent_rows = db.scalars(
            select(Scan)
            .where(Scan.status.notin_(active_statuses))
            .order_by(Scan.created_at.desc())
            .limit(recent_limit)
        ).all()
        finding_rows = db.scalars(
            select(Finding).order_by(Finding.last_seen_at.desc()).limit(findings_limit)
        ).all()

        active_items = [cls._to_live_scan_item(s, now) for s in active_rows]
        recent_items = [cls._to_live_scan_item(s, now) for s in recent_rows]

        running_count = sum(1 for s in active_rows if s.status == ScanStatus.RUNNING.value)
        queued_count = sum(1 for s in active_rows if s.status == ScanStatus.QUEUED.value)
        waiting_count = sum(1 for s in active_rows if s.status == ScanStatus.WAITING_RATE_LIMIT.value)

        feed_events = list(_global_feed_events)[-30:]
        if not feed_events:
            for s in [*active_items, *recent_items[:4]]:
                ts = (s.completed_at or s.started_at or s.created_at).isoformat()
                feed_events.append(
                    {
                        "scan_id": s.id,
                        "timestamp": ts,
                        "level": (
                            "warn"
                            if s.status in ("failed", "rate_limited", "waiting_rate_limit")
                            else "info"
                        ),
                        "message": f"[{s.scan_mode}] {s.progress_message}",
                    }
                )

        recent_findings_list: list[LiveFindingItemRead] = []
        for f in finding_rows:
            src_url, c_url = build_finding_source_urls(
                repository_url=f.repository_url,
                repository_full_name=f.repository_full_name,
                file_path=f.file_path,
                line_number=f.line_number,
                commit_sha=f.commit_sha,
            )
            recent_findings_list.append(
                LiveFindingItemRead(
                    id=f.id,
                    severity=f.severity,
                    risk_score=f.risk_score,
                    secret_category=f.secret_category,
                    repository_full_name=f.repository_full_name,
                    repository_url=f.repository_url,
                    file_path=f.file_path,
                    line_number=f.line_number,
                    commit_sha=f.commit_sha,
                    redacted_preview=f.redacted_preview,
                    source_url=src_url,
                    commit_url=c_url,
                    status=f.status,
                    last_seen_at=_as_utc(f.last_seen_at) or now,
                )
            )

        return LiveMonitorResponse(
            server_time=now,
            summary=LiveMonitorSummaryRead(
                active_count=len(active_rows),
                running_count=running_count,
                queued_count=queued_count,
                waiting_rate_limit_count=waiting_count,
                active_items_discovered=sum(s.items_discovered for s in active_rows),
                active_files_scanned=sum(s.files_scanned for s in active_rows),
                active_commits_scanned=sum(s.commits_scanned for s in active_rows),
                active_findings_new=sum(s.findings_new for s in active_rows),
            ),
            github_rate_limit=GitHubRateLimitRead(
                remaining=_latest_github_rate_limit.get("remaining"),
                limit=_latest_github_rate_limit.get("limit"),
                reset_at=_latest_github_rate_limit.get("reset_at"),
                updated_at=_latest_github_rate_limit.get("updated_at"),
            ),
            active_scans=active_items,
            recent_scans=recent_items,
            recent_findings=recent_findings_list,
            feed_events=feed_events,
        )


async def shutdown_background_tasks() -> None:
    """Cancel active scan tasks and rate-limit waiters cleanly during shutdown."""
    for ev in list(_cancel_events.values()):
        ev.set()
    tasks = [t for t in (*_resume_tasks.values(), *_active_tasks.values()) if not t.done()]
    for task in tasks:
        task.cancel()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
    _resume_tasks.clear()
    _active_tasks.clear()
    _cancel_events.clear()
