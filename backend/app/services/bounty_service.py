"""Bug bounty program scope synchronization, parsing, and target import service."""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import socket
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.core.redaction import RedactionEngine
from app.models.entities import AuditLog, BugBountyAsset, BugBountyProgram, Target
from app.schemas.bounties import (
    BountyAssetListResponse,
    BountyAssetRead,
    BountyCustomImportRequest,
    BountyCustomImportResponse,
    BountyImportTargetsRequest,
    BountyImportTargetsResponse,
    BountyPlatformStatsRead,
    BountyProgramListResponse,
    BountyProgramRead,
    BountySyncRequest,
    BountySyncResponse,
)
from app.schemas.targets import GITHUB_OWNER_RE, GITHUB_REPO_RE

logger = logging.getLogger(__name__)

BUILTIN_BOUNTY_FEEDS: dict[str, dict[str, str]] = {
    "hackerone": {
        "display_name": "HackerOne",
        "url": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json",
    },
    "bugcrowd": {
        "display_name": "Bugcrowd",
        "url": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/bugcrowd_data.json",
    },
    "intigriti": {
        "display_name": "Intigriti",
        "url": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/intigriti_data.json",
    },
    "yeswehack": {
        "display_name": "YesWeHack",
        "url": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/yeswehack_data.json",
    },
}

_GITHUB_URL_RE = re.compile(
    r"(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9_.*-]+(?:/[A-Za-z0-9_.*-]+)*)",
    re.IGNORECASE,
)
_RAW_GITHUB_URL_RE = re.compile(
    r"https?://raw\.githubusercontent\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:/[^\s\"'\])<>,]*)?",
    re.IGNORECASE,
)
_GITHUB_SSH_RE = re.compile(
    r"git@github\.com:([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?(?:[\s/,#?)\"'\]]|$)",
    re.IGNORECASE,
)
_EXPLICIT_LINE_TARGET_RE = re.compile(
    r"^(?:(repo|org|user):)?([A-Za-z0-9][A-Za-z0-9-]*(?:/[A-Za-z0-9._-]+)?)$",
    re.IGNORECASE,
)

_RESERVED_GITHUB_ROOTS = {
    "about",
    "account",
    "advisories",
    "apps",
    "collections",
    "contact",
    "customer-stories",
    "dashboard",
    "enterprise",
    "events",
    "explore",
    "features",
    "gist",
    "issues",
    "join",
    "login",
    "logout",
    "marketplace",
    "new",
    "notifications",
    "organizations",
    "pricing",
    "pulls",
    "readme",
    "search",
    "security",
    "sessions",
    "settings",
    "signup",
    "site",
    "sponsors",
    "stars",
    "team",
    "topics",
    "trending",
    "watching",
}

_NON_REPO_SEGMENTS = {
    "*",
    "repositories",
    "repos",
    "projects",
    "packages",
    "people",
    "teams",
    "sponsors",
    "security",
}

_PRIMARY_ASSET_KEYS = (
    "asset_identifier",
    "target",
    "uri",
    "endpoint",
    "url",
    "repo",
    "repository",
    "identifier",
    "name",
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _slugify(text: str, *, max_len: int = 180) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.strip().lower()).strip("-")
    return (slug or "program")[:max_len]


def _format_bounty_amount(val: Any) -> str | None:
    if val is None or val == "":
        return None
    if isinstance(val, dict):
        num = val.get("value")
        cur = val.get("currency")
        if num is None:
            return None
        return f"{cur} {num}".strip() if cur else str(num)
    return str(val)[:64]


def _is_unsafe_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_custom_feed_url(url: str, *, resolve_dns: bool = True) -> str:
    """Validate that a user-provided scope feed URL uses HTTPS/HTTP safely without SSRF."""
    parsed = urlsplit(url.strip())
    if parsed.scheme not in ("https", "http"):
        raise ValueError("Custom scope feed URL must start with https:// or http://.")
    if parsed.username or parsed.password:
        raise ValueError("Custom scope feed URL must not include embedded credentials.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("Custom scope feed URL must contain a valid hostname.")
    if host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".internal")):
        raise ValueError("Local or internal hostnames are not permitted for custom scope feeds.")
    if _is_unsafe_ip(host):
        raise ValueError("Private, loopback, or link-local IP addresses are not permitted.")
    if resolve_dns:
        try:
            addr_info = socket.getaddrinfo(host, None)
            for item in addr_info:
                if item[4] and _is_unsafe_ip(str(item[4][0])):
                    raise ValueError("Resolved feed host points to a private or non-public IP address.")
        except OSError:
            # Let the outbound HTTP client surface clear DNS/network errors cleanly
            pass
    return parsed.geturl()


def extract_github_targets_from_text(text: str, *, allow_bare_lines: bool = False) -> list[tuple[str, str, str]]:
    """Extract normalized (target_type, identifier, raw_match) tuples for GitHub assets.

    Strictly validates against GitHub owner and repository formats and ignores GitHub meta paths.
    """
    if not text:
        return []

    # Filter out lines under explicit "Out of Scope" section headers across all extraction modes
    filtered_lines: list[str] = []
    in_out_of_scope_section = False
    for raw_line in text.splitlines():
        header_probe = re.sub(r"^[#*\-•\s]+", "", raw_line).rstrip(": ").lower()
        if header_probe in ("out of scope", "out-of-scope", "excluded scope", "exclusions"):
            in_out_of_scope_section = True
            continue
        if header_probe in ("in scope", "in-scope", "scope", "eligible targets"):
            in_out_of_scope_section = False
            continue
        if not in_out_of_scope_section:
            filtered_lines.append(raw_line)
    effective_text = "\n".join(filtered_lines)
    if not effective_text.strip():
        return []

    found: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add_candidate(t_type: str, ident: str, raw: str) -> None:
        cleaned = ident.strip().strip("/")
        if t_type == "repo":
            if not GITHUB_REPO_RE.match(cleaned) or ".." in cleaned:
                return
        elif t_type in ("org", "user"):
            if not GITHUB_OWNER_RE.match(cleaned):
                return
        else:
            return
        key = (t_type, cleaned.lower())
        if key not in seen:
            seen.add(key)
            found.append((t_type, cleaned, raw.strip()[:512]))

    # 1. git@github.com:owner/repo(.git)
    for m in _GITHUB_SSH_RE.finditer(effective_text):
        ident = m.group(1).removesuffix(".git")
        add_candidate("repo", ident, m.group(0))

    # 2. raw.githubusercontent.com/owner/repo/...
    for m in _RAW_GITHUB_URL_RE.finditer(effective_text):
        ident = m.group(1).removesuffix(".git")
        add_candidate("repo", ident, m.group(0))

    # 3. github.com/<owner>[/<repo>[/...]]
    for m in _GITHUB_URL_RE.finditer(effective_text):
        path = m.group(1).strip("/")
        segs = [s for s in path.split("/") if s and s != "*"]
        if not segs:
            continue
        root_lower = segs[0].lower()
        if root_lower == "orgs" and len(segs) >= 2:
            add_candidate("org", segs[1], m.group(0))
            continue
        if root_lower == "users" and len(segs) >= 2:
            add_candidate("user", segs[1], m.group(0))
            continue
        if root_lower in _RESERVED_GITHUB_ROOTS:
            continue
        if len(segs) == 1 or segs[1].lower() in _NON_REPO_SEGMENTS or "*" in segs[1]:
            add_candidate("org", segs[0], m.group(0))
        else:
            repo_name = segs[1].removesuffix(".git")
            add_candidate("repo", f"{segs[0]}/{repo_name}", m.group(0))

    # 4. Explicit standalone lines like "repo:owner/name", "org:name", "user:login", or "owner/name"
    if allow_bare_lines:
        for raw_line in effective_text.splitlines():
            line = raw_line.strip().lstrip("-*• ").strip()
            if not line:
                continue
            # Also match explicit line syntax only on short single-token lines
            if " " in line or "\t" in line or "://" in line:
                continue
            line_clean = line.removesuffix(".git").strip("/")
            m_line = _EXPLICIT_LINE_TARGET_RE.match(line_clean)
            if not m_line:
                continue
            prefix = (m_line.group(1) or "").lower()
            ident = m_line.group(2)
            if "/" in ident:
                add_candidate("repo", ident, line)
            elif prefix in ("org", "user"):
                add_candidate(prefix, ident, line)

    return found


def _extract_assets_from_in_scope_item(item: Any) -> list[dict[str, Any]]:
    """Extract normalized GitHub target dicts from a single in-scope entry."""
    if isinstance(item, str):
        extracted = extract_github_targets_from_text(item, allow_bare_lines=True)
        return [
            {
                "target_type": t_type,
                "identifier": ident,
                "raw_identifier": raw,
                "asset_type": "SOURCE_CODE",
                "eligible_for_bounty": True,
                "max_severity": None,
                "instruction": None,
            }
            for t_type, ident, raw in extracted
        ]

    if not isinstance(item, dict):
        return []

    if item.get("eligible_for_submission") is False or item.get("in_scope") is False:
        return []

    asset_type = str(item.get("asset_type") or item.get("type") or "SOURCE_CODE")[:64]
    eligible = bool(item.get("eligible_for_bounty", True))
    max_sev = str(item.get("max_severity") or "")[:32] or None
    instruction_raw = item.get("instruction") or item.get("description")
    instruction = str(instruction_raw).strip()[:2000] if instruction_raw else None

    candidate_texts: list[str] = []
    for key in _PRIMARY_ASSET_KEYS:
        val = item.get(key)
        if isinstance(val, str) and val.strip():
            candidate_texts.append(val.strip())

    # Allow bare owner/repo when asset_identifier itself is formatted cleanly as SOURCE_CODE
    allow_bare = asset_type.upper() == "SOURCE_CODE"
    extracted_all: list[tuple[str, str, str]] = []
    seen_local: set[tuple[str, str]] = set()

    for txt in candidate_texts:
        for t_type, ident, raw in extract_github_targets_from_text(txt, allow_bare_lines=allow_bare):
            k = (t_type, ident.lower())
            if k not in seen_local:
                seen_local.add(k)
                extracted_all.append((t_type, ident, raw))

    # Only scan instruction/description text for direct github.com links when primary fields yielded none
    # and the instruction does not warn against scanning GitHub
    if not extracted_all and instruction and "github.com" in instruction.lower():
        if "github itself is out" not in instruction.lower():
            for t_type, ident, raw in extract_github_targets_from_text(instruction, allow_bare_lines=False):
                k = (t_type, ident.lower())
                if k not in seen_local:
                    seen_local.add(k)
                    extracted_all.append((t_type, ident, raw))

    return [
        {
            "target_type": t_type,
            "identifier": ident,
            "raw_identifier": raw,
            "asset_type": asset_type,
            "eligible_for_bounty": eligible,
            "max_severity": max_sev,
            "instruction": instruction,
        }
        for t_type, ident, raw in extracted_all
    ]


def _normalize_program_record(
    platform: str,
    raw: dict[str, Any],
    *,
    source_url: str | None = None,
) -> dict[str, Any] | None:
    """Normalize a program object from HackerOne, Bugcrowd, Intigriti, YesWeHack, or custom JSON."""
    name = str(raw.get("name") or raw.get("handle") or raw.get("id") or "").strip()
    if not name:
        return None

    handle_raw = raw.get("handle") or raw.get("company_handle") or raw.get("id") or _slugify(name)
    program_handle = str(handle_raw).strip()[:191]
    if not program_handle or program_handle == "0":
        program_handle = _slugify(name)

    program_url = str(raw.get("url") or raw.get("program_url") or "").strip()[:512]
    if not program_url and platform == "yeswehack" and raw.get("id"):
        program_url = f"https://yeswehack.com/programs/{raw['id']}"
    elif not program_url and platform == "hackerone" and program_handle:
        program_url = f"https://hackerone.com/{program_handle}"

    min_b = _format_bounty_amount(raw.get("min_bounty"))
    max_b = _format_bounty_amount(raw.get("max_bounty") if "max_bounty" in raw else raw.get("max_payout"))

    if "offers_bounties" in raw:
        offers_bounties = bool(raw.get("offers_bounties"))
    elif max_b is not None:
        digits = re.sub(r"[^0-9.]", "", max_b)
        try:
            offers_bounties = float(digits) > 0 if digits else True
        except ValueError:
            offers_bounties = True
    else:
        offers_bounties = True

    if raw.get("disabled") is True:
        submission_state = "disabled"
    else:
        raw_state = raw.get("submission_state") or raw.get("status")
        if raw_state:
            submission_state = str(raw_state).strip().lower()[:32]
        elif raw.get("public") is False:
            submission_state = "private"
        else:
            submission_state = "open"

    managed = bool(raw.get("managed_program") or raw.get("managed_by_bugcrowd") or raw.get("managed") or False)

    # Strictly read ONLY in_scope items (never targets.out_of_scope)
    targets_block = raw.get("targets")
    if isinstance(targets_block, dict):
        in_scope_raw = list(targets_block.get("in_scope") or [])
    elif isinstance(raw.get("in_scope"), list):
        in_scope_raw = list(raw.get("in_scope") or [])
    elif isinstance(targets_block, list):
        in_scope_raw = list(targets_block)
    else:
        in_scope_raw = []

    assets: list[dict[str, Any]] = []
    seen_targets: set[tuple[str, str]] = set()
    for item in in_scope_raw:
        for asset in _extract_assets_from_in_scope_item(item):
            key = (asset["target_type"], asset["identifier"].lower())
            if key in seen_targets:
                continue
            seen_targets.add(key)
            assets.append(asset)

    if not assets:
        return None

    return {
        "platform": platform,
        "program_handle": program_handle,
        "name": name[:255],
        "program_url": program_url,
        "offers_bounties": offers_bounties,
        "min_bounty": min_b,
        "max_bounty": max_b,
        "submission_state": submission_state,
        "managed": managed,
        "source_url": source_url[:512] if source_url else None,
        "assets": assets,
    }


def parse_feed_payload(
    *,
    platform: str,
    raw_text: str,
    source_url: str,
    fallback_program_name: str | None = None,
) -> tuple[int, list[dict[str, Any]]]:
    """Parse structured JSON or unstructured text/markdown scope feed into normalized program records."""
    stripped = raw_text.lstrip()
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            parsed = json.loads(raw_text)
        except ValueError:
            parsed = None
        if parsed is not None:
            items: list[Any]
            if isinstance(parsed, list):
                items = parsed
            elif isinstance(parsed, dict):
                if isinstance(parsed.get("programs"), list):
                    items = parsed["programs"]
                elif isinstance(parsed.get("results"), list):
                    items = parsed["results"]
                elif "targets" in parsed or "in_scope" in parsed:
                    items = [parsed]
                else:
                    items = []
            else:
                items = []

            if items:
                normalized: list[dict[str, Any]] = []
                for entry in items:
                    if not isinstance(entry, dict):
                        continue
                    rec = _normalize_program_record(platform, entry, source_url=source_url)
                    if rec is not None:
                        normalized.append(rec)
                return len(items), normalized

    # Fallback: plain text / HTML / Markdown / JSON snippet containing GitHub URLs
    extracted = extract_github_targets_from_text(raw_text, allow_bare_lines=False)
    if not extracted:
        return 1, []
    prog_name = (fallback_program_name or f"{platform} custom scope").strip()[:255]
    return 1, [
        {
            "platform": platform,
            "program_handle": _slugify(f"{prog_name}-{urlsplit(source_url).netloc}"),
            "name": prog_name,
            "program_url": source_url[:512],
            "offers_bounties": True,
            "min_bounty": None,
            "max_bounty": None,
            "submission_state": "open",
            "managed": False,
            "source_url": source_url[:512],
            "assets": [
                {
                    "target_type": t_type,
                    "identifier": ident,
                    "raw_identifier": raw,
                    "asset_type": "SOURCE_CODE",
                    "eligible_for_bounty": True,
                    "max_severity": None,
                    "instruction": "Extracted from custom bug bounty scope URL",
                }
                for t_type, ident, raw in extracted
            ],
        }
    ]


class BugBountyService:
    """Manages syncing public bug bounty scopes, custom imports, and GHEI target linking."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session],
        settings: Settings,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.session_factory = session_factory
        self.settings = settings
        self.transport = transport

    async def fetch_feed(self, url: str) -> str:
        """Fetch scope feed text with safe headers and bounded redirects."""
        async with httpx.AsyncClient(
            timeout=self.settings.bounty_request_timeout_seconds,
            transport=self.transport,
            follow_redirects=True,
            headers={"User-Agent": "GHEI-Defensive-Scanner/1.0"},
        ) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            return resp.text

    def _upsert_programs(self, db: Session, platform: str, records: list[dict[str, Any]]) -> int:
        if not records:
            return 0
        now = _utcnow()
        existing_progs = {
            p.program_handle: p
            for p in db.scalars(select(BugBountyProgram).where(BugBountyProgram.platform == platform)).all()
        }
        target_map = {
            (t.target_type, t.identifier.lower()): t.id
            for t in db.scalars(select(Target)).all()
        }

        assets_upserted = 0
        for rec in records:
            handle = rec["program_handle"]
            prog = existing_progs.get(handle)
            if prog is None:
                prog = BugBountyProgram(
                    platform=platform,
                    program_handle=handle,
                    name=rec["name"],
                    program_url=rec["program_url"],
                    offers_bounties=rec["offers_bounties"],
                    min_bounty=rec["min_bounty"],
                    max_bounty=rec["max_bounty"],
                    submission_state=rec["submission_state"],
                    managed=rec["managed"],
                    source_url=rec["source_url"],
                    last_synced_at=now,
                )
                db.add(prog)
                db.flush()
                existing_progs[handle] = prog
            else:
                prog.name = rec["name"]
                prog.program_url = rec["program_url"]
                prog.offers_bounties = rec["offers_bounties"]
                prog.min_bounty = rec["min_bounty"]
                prog.max_bounty = rec["max_bounty"]
                prog.submission_state = rec["submission_state"]
                prog.managed = rec["managed"]
                prog.source_url = rec["source_url"]
                prog.last_synced_at = now

            existing_assets = {
                (a.target_type, a.identifier.lower()): a
                for a in db.scalars(select(BugBountyAsset).where(BugBountyAsset.program_id == prog.id)).all()
            }
            active_keys: set[tuple[str, str]] = set()
            for item in rec["assets"]:
                a_key = (item["target_type"], item["identifier"].lower())
                active_keys.add(a_key)
                linked_target_id = target_map.get(a_key)
                asset = existing_assets.get(a_key)
                if asset is None:
                    asset = BugBountyAsset(
                        program_id=prog.id,
                        platform=platform,
                        raw_identifier=item["raw_identifier"],
                        target_type=item["target_type"],
                        identifier=item["identifier"],
                        asset_type=item["asset_type"],
                        eligible_for_bounty=item["eligible_for_bounty"],
                        max_severity=item["max_severity"],
                        instruction=item["instruction"],
                        in_scope=True,
                        target_id=linked_target_id,
                        last_seen_at=now,
                    )
                    db.add(asset)
                    existing_assets[a_key] = asset
                else:
                    asset.raw_identifier = item["raw_identifier"]
                    asset.identifier = item["identifier"]
                    asset.asset_type = item["asset_type"]
                    asset.eligible_for_bounty = item["eligible_for_bounty"]
                    asset.max_severity = item["max_severity"]
                    asset.instruction = item["instruction"]
                    asset.in_scope = True
                    asset.last_seen_at = now
                    if asset.target_id is None and linked_target_id is not None:
                        asset.target_id = linked_target_id
                assets_upserted += 1

            # Mark previously synced assets that vanished from current in_scope list as out-of-scope
            for prev_key, prev_asset in existing_assets.items():
                if prev_key not in active_keys:
                    prev_asset.in_scope = False

        db.flush()
        return assets_upserted

    async def sync_feeds(
        self,
        db: Session,
        request: BountySyncRequest,
        *,
        actor: str,
        ip_address: str | None = None,
    ) -> BountySyncResponse:
        """Fetch and synchronize bug bounty feeds for configured platforms and/or a custom URL."""
        feed_jobs: list[tuple[str, str, str | None]] = []
        for plat in request.platforms:
            info = BUILTIN_BOUNTY_FEEDS.get(plat)
            if info:
                feed_jobs.append((plat, info["url"], None))

        if request.custom_feed_url:
            validated_url = validate_custom_feed_url(
                request.custom_feed_url,
                resolve_dns=self.transport is None,
            )
            feed_jobs.append((request.custom_platform, validated_url, request.custom_program_name))

        platforms_synced: list[str] = []
        programs_scanned = 0
        programs_with_github = 0
        assets_upserted = 0
        errors: list[str] = []

        for plat, url, fallback_name in feed_jobs:
            try:
                raw_text = await self.fetch_feed(url)
                scanned_count, records = parse_feed_payload(
                    platform=plat,
                    raw_text=raw_text,
                    source_url=url,
                    fallback_program_name=fallback_name,
                )
                upserted = self._upsert_programs(db, plat, records)
                platforms_synced.append(plat)
                programs_scanned += scanned_count
                programs_with_github += len(records)
                assets_upserted += upserted
            except Exception as exc:
                safe_err = RedactionEngine.redact_text(f"{plat}: {exc}")
                logger.warning("Bug bounty sync failed for %s: %s", plat, safe_err)
                errors.append(safe_err)

        db.add(
            AuditLog(
                actor=actor,
                action="bounty.sync",
                resource_type="bounty_scope",
                resource_id=",".join(platforms_synced) or None,
                details={
                    "platforms_synced": platforms_synced,
                    "programs_scanned": programs_scanned,
                    "programs_with_github": programs_with_github,
                    "assets_upserted": assets_upserted,
                    "errors": errors,
                },
                ip_address=ip_address,
            )
        )
        db.commit()

        return BountySyncResponse(
            platforms_synced=platforms_synced,
            programs_scanned=programs_scanned,
            programs_with_github=programs_with_github,
            assets_upserted=assets_upserted,
            errors=errors,
        )

    def import_custom_scope(
        self,
        db: Session,
        request: BountyCustomImportRequest,
        *,
        actor: str,
        ip_address: str | None = None,
    ) -> BountyCustomImportResponse:
        """Parse custom bug bounty scope text/URLs and store as a trackable program + GitHub assets."""
        extracted = extract_github_targets_from_text(request.scope_text, allow_bare_lines=True)
        if not extracted:
            raise ValueError(
                "No valid GitHub repositories or organizations found in scope text. "
                "Include github.com URLs (e.g. https://github.com/org/repo) or owner/repo lines."
            )

        handle = _slugify(request.program_name)
        prog_url = (request.program_url or "").strip()[:512]
        record = {
            "platform": request.platform,
            "program_handle": handle,
            "name": request.program_name.strip()[:255],
            "program_url": prog_url,
            "offers_bounties": request.offers_bounties,
            "min_bounty": None,
            "max_bounty": request.max_bounty.strip()[:64] if request.max_bounty else None,
            "submission_state": request.submission_state.strip().lower()[:32],
            "managed": False,
            "source_url": prog_url or None,
            "assets": [
                {
                    "target_type": t_type,
                    "identifier": ident,
                    "raw_identifier": raw,
                    "asset_type": "SOURCE_CODE",
                    "eligible_for_bounty": request.offers_bounties,
                    "max_severity": None,
                    "instruction": "Imported from custom bug bounty program scope",
                }
                for t_type, ident, raw in extracted
            ],
        }
        upserted = self._upsert_programs(db, request.platform, [record])
        prog = db.scalar(
            select(BugBountyProgram).where(
                BugBountyProgram.platform == request.platform,
                BugBountyProgram.program_handle == handle,
            )
        )
        assert prog is not None
        assets_rows = db.scalars(
            select(BugBountyAsset)
            .where(BugBountyAsset.program_id == prog.id, BugBountyAsset.in_scope.is_(True))
            .order_by(BugBountyAsset.identifier.asc())
        ).all()

        db.add(
            AuditLog(
                actor=actor,
                action="bounty.import_custom",
                resource_type="bounty_program",
                resource_id=prog.id,
                details={
                    "platform": prog.platform,
                    "program_name": prog.name,
                    "assets_extracted": upserted,
                },
                ip_address=ip_address,
            )
        )
        db.commit()

        return BountyCustomImportResponse(
            program=BountyProgramRead(
                id=prog.id,
                platform=prog.platform,
                program_handle=prog.program_handle,
                name=prog.name,
                program_url=prog.program_url,
                offers_bounties=prog.offers_bounties,
                min_bounty=prog.min_bounty,
                max_bounty=prog.max_bounty,
                submission_state=prog.submission_state,
                managed=prog.managed,
                github_asset_count=len(assets_rows),
                last_synced_at=prog.last_synced_at,
            ),
            assets=[self._to_asset_read(a, prog) for a in assets_rows],
            assets_extracted=len(assets_rows),
        )

    @staticmethod
    def _to_asset_read(asset: BugBountyAsset, prog: BugBountyProgram) -> BountyAssetRead:
        return BountyAssetRead(
            id=asset.id,
            program_id=asset.program_id,
            platform=asset.platform,
            program_name=prog.name,
            program_handle=prog.program_handle,
            program_url=prog.program_url,
            offers_bounties=prog.offers_bounties,
            max_bounty=prog.max_bounty,
            submission_state=prog.submission_state,
            raw_identifier=asset.raw_identifier,
            target_type=asset.target_type,
            identifier=asset.identifier,
            asset_type=asset.asset_type,
            eligible_for_bounty=asset.eligible_for_bounty,
            max_severity=asset.max_severity,
            instruction=asset.instruction,
            target_id=asset.target_id,
            last_seen_at=asset.last_seen_at,
        )

    def get_platform_stats(self, db: Session) -> list[BountyPlatformStatsRead]:
        prog_rows = db.execute(
            select(
                BugBountyProgram.platform,
                func.count(BugBountyProgram.id),
                func.max(BugBountyProgram.last_synced_at),
            ).group_by(BugBountyProgram.platform)
        ).all()
        asset_rows = db.execute(
            select(
                BugBountyAsset.platform,
                func.count(BugBountyAsset.id),
            )
            .where(BugBountyAsset.in_scope.is_(True))
            .group_by(BugBountyAsset.platform)
        ).all()

        prog_map = {row[0]: (int(row[1]), row[2]) for row in prog_rows}
        asset_map = {row[0]: int(row[1]) for row in asset_rows}

        all_platforms = list(BUILTIN_BOUNTY_FEEDS.keys())
        for plat in sorted(prog_map.keys()):
            if plat not in BUILTIN_BOUNTY_FEEDS:
                all_platforms.append(plat)

        out: list[BountyPlatformStatsRead] = []
        for plat in all_platforms:
            builtin = BUILTIN_BOUNTY_FEEDS.get(plat)
            p_cnt, last_sync = prog_map.get(plat, (0, None))
            a_cnt = asset_map.get(plat, 0)
            out.append(
                BountyPlatformStatsRead(
                    platform=plat,
                    display_name=builtin["display_name"] if builtin else plat.replace("_", " ").title(),
                    is_builtin=builtin is not None,
                    feed_url=builtin["url"] if builtin else None,
                    programs_count=p_cnt,
                    assets_count=a_cnt,
                    last_synced_at=last_sync,
                )
            )
        return out

    def list_programs(
        self,
        db: Session,
        *,
        platform: str | None = None,
        search: str | None = None,
        bounty_only: bool = False,
        open_only: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> BountyProgramListResponse:
        asset_counts = (
            select(
                BugBountyAsset.program_id.label("pid"),
                func.count(BugBountyAsset.id).label("cnt"),
            )
            .where(BugBountyAsset.in_scope.is_(True))
            .group_by(BugBountyAsset.program_id)
            .subquery()
        )
        stmt = (
            select(BugBountyProgram, func.coalesce(asset_counts.c.cnt, 0))
            .join(asset_counts, BugBountyProgram.id == asset_counts.c.pid)
        )
        if platform:
            stmt = stmt.where(BugBountyProgram.platform == platform.strip().lower())
        if bounty_only:
            stmt = stmt.where(BugBountyProgram.offers_bounties.is_(True))
        if open_only:
            stmt = stmt.where(BugBountyProgram.submission_state == "open")
        if search:
            q = f"%{search.strip()}%"
            stmt = stmt.where(or_(BugBountyProgram.name.ilike(q), BugBountyProgram.program_handle.ilike(q)))

        total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
        rows = db.execute(
            stmt.order_by(BugBountyProgram.offers_bounties.desc(), BugBountyProgram.name.asc())
            .limit(limit)
            .offset(offset)
        ).all()

        return BountyProgramListResponse(
            total=total,
            items=[
                BountyProgramRead(
                    id=p.id,
                    platform=p.platform,
                    program_handle=p.program_handle,
                    name=p.name,
                    program_url=p.program_url,
                    offers_bounties=p.offers_bounties,
                    min_bounty=p.min_bounty,
                    max_bounty=p.max_bounty,
                    submission_state=p.submission_state,
                    managed=p.managed,
                    github_asset_count=int(cnt),
                    last_synced_at=p.last_synced_at,
                )
                for p, cnt in rows
            ],
        )

    def _build_asset_query(
        self,
        *,
        asset_ids: list[str] | None = None,
        platform: str | None = None,
        program_id: str | None = None,
        target_type: str | None = None,
        search: str | None = None,
        bounty_only: bool = False,
        open_only: bool = False,
    ):
        stmt = (
            select(BugBountyAsset, BugBountyProgram)
            .join(BugBountyProgram, BugBountyAsset.program_id == BugBountyProgram.id)
            .where(BugBountyAsset.in_scope.is_(True))
        )
        if asset_ids:
            stmt = stmt.where(BugBountyAsset.id.in_(asset_ids))
        if platform:
            stmt = stmt.where(BugBountyAsset.platform == platform.strip().lower())
        if program_id:
            stmt = stmt.where(BugBountyAsset.program_id == program_id)
        if target_type:
            stmt = stmt.where(BugBountyAsset.target_type == target_type.strip().lower())
        if bounty_only:
            stmt = stmt.where(
                BugBountyAsset.eligible_for_bounty.is_(True),
                BugBountyProgram.offers_bounties.is_(True),
            )
        if open_only:
            stmt = stmt.where(BugBountyProgram.submission_state == "open")
        if search:
            q = f"%{search.strip()}%"
            stmt = stmt.where(
                or_(
                    BugBountyAsset.identifier.ilike(q),
                    BugBountyProgram.name.ilike(q),
                    BugBountyProgram.program_handle.ilike(q),
                )
            )
        return stmt

    def list_assets(
        self,
        db: Session,
        *,
        platform: str | None = None,
        program_id: str | None = None,
        target_type: str | None = None,
        search: str | None = None,
        bounty_only: bool = False,
        open_only: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> BountyAssetListResponse:
        stmt = self._build_asset_query(
            platform=platform,
            program_id=program_id,
            target_type=target_type,
            search=search,
            bounty_only=bounty_only,
            open_only=open_only,
        )
        total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
        rows = db.execute(
            stmt.order_by(
                BugBountyProgram.offers_bounties.desc(),
                BugBountyProgram.name.asc(),
                BugBountyAsset.identifier.asc(),
            )
            .limit(limit)
            .offset(offset)
        ).all()
        return BountyAssetListResponse(
            total=total,
            items=[self._to_asset_read(asset, prog) for asset, prog in rows],
        )

    def resolve_and_import_targets(
        self,
        db: Session,
        request: BountyImportTargetsRequest,
        *,
        actor: str,
        ip_address: str | None = None,
        action_name: str = "bounty.import_targets",
    ) -> BountyImportTargetsResponse:
        """Import selected or filtered in-scope bug bounty GitHub assets into monitored targets."""
        stmt = self._build_asset_query(
            asset_ids=request.asset_ids or None,
            platform=None if request.asset_ids else request.platform,
            program_id=None if request.asset_ids else request.program_id,
            bounty_only=False if request.asset_ids else request.bounty_only,
            open_only=False if request.asset_ids else request.open_only,
        ).order_by(BugBountyProgram.name.asc(), BugBountyAsset.identifier.asc())

        if not request.asset_ids:
            stmt = stmt.limit(request.limit)

        rows = db.execute(stmt).all()
        if not rows:
            raise ValueError("No matching in-scope GitHub bug bounty targets found.")

        existing_targets = {
            (t.target_type, t.identifier.lower()): t
            for t in db.scalars(select(Target)).all()
        }

        created_count = 0
        existing_count = 0
        target_ids: list[str] = []
        seen_target_ids: set[str] = set()

        for asset, prog in rows:
            key = (asset.target_type, asset.identifier.lower())
            tgt = existing_targets.get(key)
            note = f"Bug bounty in-scope [{prog.platform}] {prog.name}"
            if prog.program_url:
                note = f"{note} ({prog.program_url})"

            if tgt is None:
                tgt = Target(
                    target_type=asset.target_type,
                    identifier=asset.identifier,
                    display_name=f"[{prog.platform}] {prog.name}: {asset.identifier}"[:255],
                    enabled=True,
                    allow_private=False,
                    authorization_note=note[:1000],
                    scan_commits=request.scan_commits,
                    max_commits=request.max_commits,
                )
                db.add(tgt)
                db.flush()
                existing_targets[key] = tgt
                created_count += 1
            else:
                if not tgt.authorization_note:
                    tgt.authorization_note = note[:1000]
                existing_count += 1

            asset.target_id = tgt.id
            if tgt.id not in seen_target_ids:
                seen_target_ids.add(tgt.id)
                target_ids.append(tgt.id)

        db.add(
            AuditLog(
                actor=actor,
                action=action_name,
                resource_type="target",
                resource_id=target_ids[0] if len(target_ids) == 1 else None,
                details={
                    "targets_created": created_count,
                    "targets_existing": existing_count,
                    "target_count": len(target_ids),
                    "platform": request.platform,
                },
                ip_address=ip_address,
            )
        )
        db.commit()

        return BountyImportTargetsResponse(
            targets_created=created_count,
            targets_existing=existing_count,
            target_ids=target_ids,
        )

    def delete_program(
        self,
        db: Session,
        program_id: str,
        *,
        actor: str,
        ip_address: str | None = None,
    ) -> bool:
        prog = db.get(BugBountyProgram, program_id)
        if prog is None:
            return False
        name = prog.name
        platform = prog.platform
        db.delete(prog)
        db.add(
            AuditLog(
                actor=actor,
                action="bounty.program.delete",
                resource_type="bounty_program",
                resource_id=program_id,
                details={"platform": platform, "name": name},
                ip_address=ip_address,
            )
        )
        db.commit()
        return True
