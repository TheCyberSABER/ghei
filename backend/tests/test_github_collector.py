"""Tests for GitHub REST/GraphQL client pagination, retries, and rate-limit handling."""

from __future__ import annotations

import time

import httpx
import pytest

from app.collectors.github_client import GitHubAuthError, GitHubClient, GitHubRateLimitError


@pytest.mark.asyncio
async def test_github_client_retries_transient_503_and_paginates():
    calls = {"repos": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/users/acme/repos":
            calls["repos"] += 1
            if calls["repos"] == 1:
                return httpx.Response(503, json={"message": "Service Unavailable"})
            page = request.url.params.get("page", "1")
            if page == "1":
                return httpx.Response(
                    200,
                    json=[{"full_name": "acme/one", "private": False}],
                    headers={"Link": '<https://api.github.com/users/acme/repos?page=2>; rel="next"'},
                )
            return httpx.Response(200, json=[{"full_name": "acme/two", "private": False}])
        return httpx.Response(404, json={"message": "Not Found"})

    transport = httpx.MockTransport(handler)
    async with GitHubClient(token="ghp_TestAuthHeaderNotReal1234567890", max_retries=2, transport=transport) as client:
        page1, has_next = await client.list_user_repositories("acme", page=1)
        assert has_next is True
        assert page1[0]["full_name"] == "acme/one"
        page2, has_next2 = await client.list_user_repositories("acme", page=2)
        assert has_next2 is False
        assert page2[0]["full_name"] == "acme/two"
    assert calls["repos"] == 3


@pytest.mark.asyncio
async def test_github_client_rate_limit_exceeded_raises_cleanly():
    future_reset = int(time.time()) + 300

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            json={"message": "API rate limit exceeded"},
            headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(future_reset)},
        )

    transport = httpx.MockTransport(handler)
    async with GitHubClient(
        token="ghp_TestAuthHeaderNotReal1234567890",
        max_retries=2,
        rate_limit_max_wait_seconds=5,
        transport=transport,
    ) as client:
        with pytest.raises(GitHubRateLimitError) as exc_info:
            await client.search_code("filename:.env")
        assert exc_info.value.wait_seconds > 5


@pytest.mark.asyncio
async def test_github_client_unauthenticated_code_search_blocked():
    transport = httpx.MockTransport(lambda _req: httpx.Response(200, json={}))
    async with GitHubClient(token="", transport=transport) as client:
        with pytest.raises(GitHubAuthError):
            await client.search_code("filename:.env")


@pytest.mark.asyncio
async def test_github_client_graphql_disclosure_metadata():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/graphql":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "repository": {
                            "url": "https://github.com/acme/web",
                            "isPrivate": False,
                            "securityPolicyUrl": "https://github.com/acme/web/security/policy",
                            "isSecurityPolicyEnabled": True,
                            "owner": {"login": "acme", "url": "https://github.com/acme"},
                        }
                    }
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    async with GitHubClient(token="ghp_TestAuthHeaderNotReal1234567890", transport=transport) as client:
        meta = await client.get_disclosure_metadata_graphql("acme", "web")
        assert meta is not None
        assert meta["securityPolicyUrl"] == "https://github.com/acme/web/security/policy"
