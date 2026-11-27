"""On-demand Global Discovery and Targeted Monitoring scan orchestrator."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy import select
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
from app.findings.service import FindingService
from app.models.entities import (
    AuditLog,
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
from app.schemas.scans import GlobalScanRequest, TargetedScanRequest
from app.services.settings_service import RuntimeConfig, SettingsService

logger = logging.getLogger(__name__)

# Active in-memory scan task registry for cooperative cancellation and clean shutdown
_active_tasks: dict[str, asyncio.Task[None]] = {}
_cancel_events: dict[str, asyncio.Event] = {}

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
                details={"query_count": len(request.queries), "max_files": request.max_files_to_fetch},
                ip_address=ip_address,
            )
        )
        db.commit()
        db.refresh(scan)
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
                },
                ip_address=ip_address,
            )
        )
        db.commit()
        db.refresh(scan)
        return scan

    def launch_background_scan(self, scan_id: str) -> None:
        """Spawn an async task to execute an already-queued scan."""
        cancel_event = asyncio.Event()
        _cancel_events[scan_id] = cancel_event
        task = asyncio.create_task(self.execute_scan(scan_id, cancel_event=cancel_event))
        _active_tasks[scan_id] = task
        task.add_done_callback(lambda _t: _active_tasks.pop(scan_id, None))
        task.add_done_callback(lambda _t: _cancel_events.pop(scan_id, None))

    @staticmethod
    def request_cancel(db: Session, scan: Scan, *, actor: str, ip_address: str | None = None) -> Scan:
        scan.cancel_requested = True
        if scan.status == ScanStatus.QUEUED.value:
            scan.status = ScanStatus.CANCELLED.value
            scan.progress_message = "Cancelled prior to execution"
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
        return scan

    async def execute_scan(self, scan_id: str, cancel_event: asyncio.Event | None = None) -> None:
        """Execute a queued scan safely with checkpoints, redaction, and error handling."""
        if cancel_event is None:
            cancel_event = _cancel_events.setdefault(scan_id, asyncio.Event())
        try:
            await self._execute_scan_inner(scan_id, cancel_event)
        finally:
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
            scan.started_at = _utcnow()
            scan.progress_message = "Initializing scan engine..."
            db.commit()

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

            with self.session_factory() as db:
                scan = db.get(Scan, scan_id)
                if scan and scan.status == ScanStatus.RUNNING.value:
                    scan.status = ScanStatus.COMPLETED.value
                    scan.completed_at = _utcnow()
                    scan.progress_message = (
                        f"Completed: {scan.files_scanned} files, {scan.commits_scanned} commits, "
                        f"{scan.findings_new} new findings ({scan.findings_deduplicated} deduplicated)"
                    )
                    db.commit()

        except ScanCancelledError:
            with self.session_factory() as db:
                scan = db.get(Scan, scan_id)
                if scan:
                    scan.status = ScanStatus.CANCELLED.value
                    scan.completed_at = _utcnow()
                    scan.progress_message = "Scan cancelled cleanly by operator"
                    db.commit()

        except GitHubRateLimitError as exc:
            with self.session_factory() as db:
                scan = db.get(Scan, scan_id)
                if scan:
                    scan.status = ScanStatus.RATE_LIMITED.value
                    scan.completed_at = _utcnow()
                    scan.error_message = RedactionEngine.redact_text(str(exc))
                    scan.progress_message = "Paused due to GitHub API rate limit; checkpoint preserved"
                    db.commit()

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

    def _check_cancelled(self, scan_id: str, cancel_event: asyncio.Event | None) -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelledError()
        with self.session_factory() as db:
            scan = db.get(Scan, scan_id)
            if scan is not None and scan.cancel_requested:
                raise ScanCancelledError()

    def _update_progress(self, scan_id: str, message: str, **counters: int) -> None:
        with self.session_factory() as db:
            scan = db.get(Scan, scan_id)
            if scan is None:
                return
            scan.progress_message = message[:512]
            for field_name, delta in counters.items():
                setattr(scan, field_name, int(getattr(scan, field_name) or 0) + delta)
            db.commit()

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

        discovered_files: list[dict[str, Any]] = []
        seen_paths: set[tuple[str, str]] = set()

        for query in queries:
            self._check_cancelled(scan_id, cancel_event)
            if len(discovered_files) >= max_files_total:
                break

            q_hash = hashlib.sha256(query.encode("utf-8")).hexdigest()[:16]
            cp_key = f"global:query:{q_hash}"
            self._update_progress(scan_id, f"Searching GitHub Code API for query [{q_hash}]")

            page = 1
            collected_for_query = 0
            while collected_for_query < max_per_query and len(discovered_files) < max_files_total:
                self._check_cancelled(scan_id, cancel_event)
                per_page = min(100, max_per_query - collected_for_query)
                payload, has_next = await client.search_code(query, page=page, per_page=per_page)
                items = payload.get("items", [])
                if not items:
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
                if not has_next or page >= 10:
                    break
                page += 1

        disclosure_cache: dict[str, dict[str, Any]] = {}
        for entry in discovered_files:
            self._check_cancelled(scan_id, cancel_event)
            full_name = entry["repo_full_name"]
            if "/" not in full_name:
                continue
            owner, repo_name = full_name.split("/", 1)
            file_path = entry["path"]
            if PlaceholderFilter.is_ignored_path(file_path):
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
                continue

            self._update_progress(scan_id, f"Analyzing {full_name}:{file_path}", files_scanned=1)
            if full_name not in disclosure_cache:
                gql = await client.get_disclosure_metadata_graphql(owner, repo_name)
                disclosure_cache[full_name] = gql or {}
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

        repos_to_scan: list[tuple[dict[str, Any], dict[str, Any]]] = []
        seen_repos: set[str] = set()

        for tgt in targets_to_scan:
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
                repos_to_scan.append((tgt, repo_data))
                self._update_progress(scan_id, f"Discovered repository {full_name}", items_discovered=1)

        for tgt, repo_data in repos_to_scan:
            self._check_cancelled(scan_id, cancel_event)
            full_name = repo_data["full_name"]
            owner, repo_name = full_name.split("/", 1)
            default_branch = repo_data.get("default_branch") or "main"
            repo_url = repo_data.get("html_url") or f"https://github.com/{full_name}"
            is_private = bool(repo_data.get("private", False))

            gql_meta = await client.get_disclosure_metadata_graphql(owner, repo_name) or {}
            security_policy_url = gql_meta.get("securityPolicyUrl")
            owner_url = (gql_meta.get("owner") or {}).get("url")

            # Scan default branch repository tree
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

            for blob in blobs[:max_files_per_repo]:
                self._check_cancelled(scan_id, cancel_event)
                file_path = blob["path"]
                content = await client.get_file_content(
                    owner,
                    repo_name,
                    file_path,
                    ref=default_branch,
                    max_bytes=runtime_cfg.max_file_size_bytes,
                )
                if content is None:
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

            # Inspect recent commits incrementally using ScanCheckpoint
            if tgt["scan_commits"] and tgt["max_commits"] > 0:
                cp_key = f"targeted:repo:{full_name}"
                with self.session_factory() as db:
                    cp = db.scalar(select(ScanCheckpoint).where(ScanCheckpoint.checkpoint_key == cp_key))
                    prev_sha = cp.last_commit_sha if cp else None

                try:
                    commits, _ = await client.list_commits(
                        owner, repo_name, sha=default_branch, per_page=tgt["max_commits"]
                    )
                except GitHubAPIError:
                    commits = []
                newest_sha = commits[0].get("sha") if commits else prev_sha
                for c_summary in commits:
                    self._check_cancelled(scan_id, cancel_event)
                    sha = c_summary.get("sha")
                    if not sha or sha == prev_sha:
                        break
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
                if newest_sha:
                    self._upsert_checkpoint(
                        cp_key,
                        last_commit_sha=newest_sha,
                        metadata_json={"branch": default_branch, "last_scan_id": scan_id},
                    )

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
