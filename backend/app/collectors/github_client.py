"""GitHub REST & GraphQL client with rate-limit awareness, retries, and pagination."""

from __future__ import annotations

import asyncio
import base64
import logging
import random
import re
import time
from dataclasses import dataclass
from typing import Any

import httpx

from app.core.redaction import RedactionEngine

logger = logging.getLogger(__name__)

_LINK_NEXT_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


class GitHubAPIError(Exception):
    """Base error raised for GitHub API failures (sanitized)."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(RedactionEngine.redact_text(message))
        self.status_code = status_code


class GitHubAuthError(GitHubAPIError):
    """Raised when authentication is required or credentials lack permission."""


class GitHubRateLimitError(GitHubAPIError):
    """Raised when GitHub primary or secondary rate limits exceed safe wait bounds."""

    def __init__(self, message: str, reset_epoch: int | None = None, wait_seconds: int = 60) -> None:
        super().__init__(message, status_code=429)
        self.reset_epoch = reset_epoch
        self.wait_seconds = wait_seconds


@dataclass(frozen=True)
class RateLimitState:
    remaining: int | None
    limit: int | None
    reset_epoch: int | None


class GitHubClient:
    """Async GitHub REST + GraphQL client built over httpx."""

    def __init__(
        self,
        *,
        token: str = "",
        base_url: str = "https://api.github.com",
        max_retries: int = 3,
        rate_limit_max_wait_seconds: int = 15,
        timeout_seconds: float = 20.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._token = token.strip()
        self.max_retries = max(0, max_retries)
        self.rate_limit_max_wait_seconds = max(0, rate_limit_max_wait_seconds)
        self.last_rate_limit = RateLimitState(remaining=None, limit=None, reset_epoch=None)

        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "GHEI-Defensive-Scanner/1.0",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"

        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            headers=headers,
            timeout=timeout_seconds,
            transport=transport,
            follow_redirects=False,
        )

    async def __aenter__(self) -> "GitHubClient":
        return self

    async def __aexit__(self, *_args: object) -> None:
        await self.close()

    async def close(self) -> None:
        await self._client.aclose()

    @property
    def is_authenticated(self) -> bool:
        return bool(self._token)

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> httpx.Response:
        attempt = 0
        while True:
            try:
                resp = await self._client.request(method, path, params=params, json=json_body)
            except httpx.TransportError as exc:
                if attempt >= self.max_retries:
                    raise GitHubAPIError(f"Network error contacting GitHub API: {type(exc).__name__}") from exc
                await asyncio.sleep(self._backoff_seconds(attempt))
                attempt += 1
                continue

            self._update_rate_limit_state(resp)

            if resp.status_code == 401:
                raise GitHubAuthError(
                    "GitHub API rejected credentials or requires authentication for this endpoint.",
                    status_code=401,
                )

            if resp.status_code in (403, 429):
                is_rate_limit = (
                    resp.status_code == 429
                    or resp.headers.get("X-RateLimit-Remaining") == "0"
                    or "Retry-After" in resp.headers
                    or "rate limit" in resp.text.lower()
                )
                if is_rate_limit:
                    wait_seconds = self._compute_rate_limit_wait(resp)
                    if attempt < self.max_retries and wait_seconds <= self.rate_limit_max_wait_seconds:
                        logger.info("GitHub rate limit reached; sleeping %ss before retry", wait_seconds)
                        await asyncio.sleep(max(1, wait_seconds))
                        attempt += 1
                        continue
                    reset_val = self._parse_int(resp.headers.get("X-RateLimit-Reset"))
                    raise GitHubRateLimitError(
                        f"GitHub API rate limit exceeded (retry in ~{wait_seconds}s).",
                        reset_epoch=reset_val,
                        wait_seconds=wait_seconds,
                    )
                if resp.status_code == 403:
                    raise GitHubAuthError(
                        "Access forbidden by GitHub API (missing scope or repository permissions).",
                        status_code=403,
                    )

            if resp.status_code in (500, 502, 503, 504):
                if attempt < self.max_retries:
                    await asyncio.sleep(self._backoff_seconds(attempt))
                    attempt += 1
                    continue
                raise GitHubAPIError(
                    f"GitHub API returned transient server error HTTP {resp.status_code}.",
                    status_code=resp.status_code,
                )

            if resp.status_code >= 400:
                detail = self._safe_error_message(resp)
                raise GitHubAPIError(f"GitHub API error HTTP {resp.status_code}: {detail}", status_code=resp.status_code)

            return resp

    def _update_rate_limit_state(self, resp: httpx.Response) -> None:
        self.last_rate_limit = RateLimitState(
            remaining=self._parse_int(resp.headers.get("X-RateLimit-Remaining")),
            limit=self._parse_int(resp.headers.get("X-RateLimit-Limit")),
            reset_epoch=self._parse_int(resp.headers.get("X-RateLimit-Reset")),
        )

    def _compute_rate_limit_wait(self, resp: httpx.Response) -> int:
        retry_after = self._parse_int(resp.headers.get("Retry-After"))
        if retry_after is not None:
            return max(1, retry_after)
        reset_epoch = self._parse_int(resp.headers.get("X-RateLimit-Reset"))
        if reset_epoch is not None:
            delta = reset_epoch - int(time.time())
            return max(1, delta)
        return 60

    @staticmethod
    def _backoff_seconds(attempt: int) -> float:
        return min(30.0, (0.75 * (2**attempt)) + random.uniform(0.05, 0.35))

    @staticmethod
    def _parse_int(value: str | None) -> int | None:
        if value is None:
            return None
        try:
            return int(value.strip())
        except ValueError:
            return None

    @staticmethod
    def _safe_error_message(resp: httpx.Response) -> str:
        try:
            data = resp.json()
            msg = str(data.get("message") or resp.reason_phrase or "Request failed")
        except ValueError:
            msg = resp.text[:200] or resp.reason_phrase or "Request failed"
        return RedactionEngine.redact_text(msg)

    @staticmethod
    def has_next_page(resp: httpx.Response) -> bool:
        link = resp.headers.get("Link", "")
        return bool(_LINK_NEXT_RE.search(link))

    async def test_connection(self) -> dict[str, Any]:
        """Verify GitHub API connectivity and return safe account/rate-limit metadata."""
        rate_resp = await self._request("GET", "/rate_limit")
        rate_data = rate_resp.json()
        login = None
        if self.is_authenticated:
            user_resp = await self._request("GET", "/user")
            login = user_resp.json().get("login")
        core = rate_data.get("resources", {}).get("core", {})
        search = rate_data.get("resources", {}).get("search", {})
        code_search = rate_data.get("resources", {}).get("code_search", {})
        return {
            "authenticated": self.is_authenticated,
            "login": login,
            "core_remaining": core.get("remaining"),
            "core_limit": core.get("limit"),
            "search_remaining": search.get("remaining"),
            "code_search_remaining": code_search.get("remaining"),
        }

    async def search_code(self, query: str, *, page: int = 1, per_page: int = 30) -> tuple[dict[str, Any], bool]:
        if not self.is_authenticated:
            raise GitHubAuthError(
                "GitHub Code Search (/search/code) requires an authenticated GitHub token.",
                status_code=401,
            )
        resp = await self._request(
            "GET",
            "/search/code",
            params={"q": query, "page": page, "per_page": min(100, max(1, per_page))},
        )
        return resp.json(), self.has_next_page(resp)

    async def search_repositories(self, query: str, *, page: int = 1, per_page: int = 30) -> tuple[dict[str, Any], bool]:
        resp = await self._request(
            "GET",
            "/search/repositories",
            params={"q": query, "page": page, "per_page": min(100, max(1, per_page))},
        )
        return resp.json(), self.has_next_page(resp)

    async def get_repository(self, owner: str, repo: str) -> dict[str, Any]:
        resp = await self._request("GET", f"/repos/{owner}/{repo}")
        return resp.json()

    async def list_user_repositories(self, username: str, *, page: int = 1, per_page: int = 50) -> tuple[list[dict[str, Any]], bool]:
        resp = await self._request(
            "GET",
            f"/users/{username}/repos",
            params={"type": "owner", "sort": "updated", "page": page, "per_page": min(100, per_page)},
        )
        return resp.json(), self.has_next_page(resp)

    async def list_org_repositories(self, org: str, *, page: int = 1, per_page: int = 50) -> tuple[list[dict[str, Any]], bool]:
        try:
            resp = await self._request(
                "GET",
                f"/orgs/{org}/repos",
                params={"type": "all" if self.is_authenticated else "public", "sort": "updated", "page": page, "per_page": min(100, per_page)},
            )
            return resp.json(), self.has_next_page(resp)
        except GitHubAPIError as exc:
            if exc.status_code == 404:
                return await self.list_user_repositories(org, page=page, per_page=per_page)
            raise

    async def list_authenticated_repositories(self, *, page: int = 1, per_page: int = 50) -> tuple[list[dict[str, Any]], bool]:
        """List repositories visible to the authenticated token (only when allow_private is enabled)."""
        if not self.is_authenticated:
            return [], False
        resp = await self._request(
            "GET",
            "/user/repos",
            params={"visibility": "all", "sort": "updated", "page": page, "per_page": min(100, per_page)},
        )
        return resp.json(), self.has_next_page(resp)

    async def list_commits(self, owner: str, repo: str, *, sha: str | None = None, per_page: int = 20, page: int = 1) -> tuple[list[dict[str, Any]], bool]:
        params: dict[str, Any] = {"per_page": min(100, max(1, per_page)), "page": page}
        if sha:
            params["sha"] = sha
        resp = await self._request("GET", f"/repos/{owner}/{repo}/commits", params=params)
        return resp.json(), self.has_next_page(resp)

    async def get_commit(self, owner: str, repo: str, sha: str) -> dict[str, Any]:
        resp = await self._request("GET", f"/repos/{owner}/{repo}/commits/{sha}")
        return resp.json()

    async def get_repo_tree(self, owner: str, repo: str, branch: str) -> list[dict[str, Any]]:
        resp = await self._request(
            "GET",
            f"/repos/{owner}/{repo}/git/trees/{branch}",
            params={"recursive": "1"},
        )
        data = resp.json()
        return list(data.get("tree", []))

    async def get_file_content(
        self,
        owner: str,
        repo: str,
        file_path: str,
        *,
        ref: str | None = None,
        max_bytes: int = 262_144,
    ) -> str | None:
        params = {"ref": ref} if ref else None
        resp = await self._request("GET", f"/repos/{owner}/{repo}/contents/{file_path.lstrip('/')}", params=params)
        data = resp.json()
        if not isinstance(data, dict) or data.get("type") != "file":
            return None
        size = int(data.get("size") or 0)
        if size > max_bytes:
            return None
        encoding = data.get("encoding")
        raw_content = data.get("content")
        if encoding == "base64" and isinstance(raw_content, str):
            try:
                decoded = base64.b64decode(raw_content, validate=False)
                if b"\x00" in decoded[:2048]:
                    return None  # Binary file
                return decoded.decode("utf-8", errors="replace")
            except Exception:
                return None
        return None

    async def get_disclosure_metadata_graphql(self, owner: str, repo: str) -> dict[str, Any] | None:
        """Fetch repository security policy & owner contact metadata via GraphQL when authenticated."""
        if not self.is_authenticated:
            return None
        query = """
        query RepoDisclosureInfo($owner: String!, $name: String!) {
          repository(owner: $owner, name: $name) {
            url
            isPrivate
            securityPolicyUrl
            isSecurityPolicyEnabled
            owner {
              login
              url
            }
          }
        }
        """
        try:
            resp = await self._request(
                "POST",
                "/graphql",
                json_body={"query": query, "variables": {"owner": owner, "name": repo}},
            )
            payload = resp.json()
            if payload.get("errors"):
                return None
            return payload.get("data", {}).get("repository")
        except GitHubAPIError:
            return None
