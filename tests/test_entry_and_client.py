"""Unit tests for Cloudflare Worker entrypoint (entry.py) and ClickUpClient."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

# Stub Cloudflare Workers SDK for local unit testing
_workers_stub = types.ModuleType("workers")


class _StubResponse:
    def __init__(self, body=None, status: int = 200, headers: dict | None = None) -> None:
        self.body = body
        self.status = status
        self.headers = headers or {}


class _StubWorkerEntrypoint:
    env: object = None


_workers_stub.Response = _StubResponse
_workers_stub.WorkerEntrypoint = _StubWorkerEntrypoint
sys.modules.setdefault("workers", _workers_stub)

import httpx
import pytest

import entry
from services.clickup_client import ClickUpClient
from utils.errors import InvalidInputError, NotFoundError, PermissionDeniedError, RateLimitError, UpstreamAPIError


class _FakeHeaders:
    def __init__(self, data: dict[str, str] | None = None) -> None:
        self._data = {k.lower(): v for k, v in (data or {}).items()}

    def get(self, key: str, default=None):
        return self._data.get(key.lower(), default)


class _FakeRequest:
    def __init__(self, method: str, url: str, body: str = "", headers: dict[str, str] | None = None) -> None:
        self.method = method
        self.url = url
        self._body = body
        self.headers = _FakeHeaders(headers)

    async def text(self) -> str:
        return self._body


class _FakeEnv:
    def __init__(self, *, mcp_token: str = "secret", clickup_token: str = "pk_test", allow_unauth: str = "") -> None:
        self.MCP_AUTH_TOKEN = mcp_token
        self.CLICKUP_API_TOKEN = clickup_token
        self.ALLOW_UNAUTHENTICATED = allow_unauth


async def test_entry_options_204_has_no_body():
    worker = entry.Default()
    worker.env = _FakeEnv()
    resp = await worker.fetch(_FakeRequest("OPTIONS", "https://example.com/mcp"))
    assert resp.status == 204
    assert resp.body is None


async def test_entry_health_and_root_url_parsing():
    worker = entry.Default()
    worker.env = _FakeEnv()
    health = await worker.fetch(_FakeRequest("GET", "https://example.com/health/"))
    assert health.status == 200
    assert json.loads(health.body)["status"] == "ok"

    root_404 = await worker.fetch(_FakeRequest("GET", "https://example.com"))
    assert root_404.status == 404


async def test_entry_auth_fail_closed_and_case_insensitive_bearer():
    worker = entry.Default()
    worker.env = _FakeEnv(mcp_token="")
    resp = await worker.fetch(_FakeRequest("GET", "https://example.com/mcp"))
    assert resp.status == 401

    worker.env = _FakeEnv(mcp_token="secret")
    ok = await worker.fetch(
        _FakeRequest("GET", "https://example.com/mcp", headers={"Authorization": "bearer secret"})
    )
    assert ok.status == 200
    assert "Mcp-Session-Id" in ok.headers

    ok_query = await worker.fetch(_FakeRequest("GET", "https://example.com/mcp?token=secret"))
    assert ok_query.status == 200

    bad_query = await worker.fetch(_FakeRequest("GET", "https://example.com/mcp?token=wrong"))
    assert bad_query.status == 401

    ok_path = await worker.fetch(_FakeRequest("GET", "https://example.com/mcp/secret"))
    assert ok_path.status == 200

    bad_path = await worker.fetch(_FakeRequest("GET", "https://example.com/mcp/wrong"))
    assert bad_path.status == 401


async def test_entry_malformed_json_and_notification_and_batch():
    worker = entry.Default()
    worker.env = _FakeEnv()
    headers = {"Authorization": "Bearer secret"}

    bad_json = await worker.fetch(_FakeRequest("POST", "https://example.com/mcp", body="{bad", headers=headers))
    assert bad_json.status == 400
    assert json.loads(bad_json.body)["error"]["code"] == -32700

    notif = await worker.fetch(
        _FakeRequest(
            "POST",
            "https://example.com/mcp",
            body=json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            headers=headers,
        )
    )
    assert notif.status == 202
    assert notif.body is None

    batch = await worker.fetch(
        _FakeRequest(
            "POST",
            "https://example.com/mcp",
            body=json.dumps([{"jsonrpc": "2.0", "id": 1, "method": "ping"}]),
            headers=headers,
        )
    )
    assert batch.status == 200
    parsed = json.loads(batch.body)
    assert isinstance(parsed, list) and parsed[0]["id"] == 1


async def test_clickup_client_status_mapping_and_retries(monkeypatch):
    attempts = {"count": 0}

    async def fake_sleep(_delay: float) -> None:
        return None

    monkeypatch.setattr("services.clickup_client.asyncio.sleep", fake_sleep)

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if request.url.path.endswith("/retry-ok"):
            if attempts["count"] < 2:
                return httpx.Response(429, headers={"Retry-After": "not-a-number"}, json={"err": "rate limit"})
            return httpx.Response(200, json={"ok": True})
        if request.url.path.endswith("/400"):
            return httpx.Response(400, json={"err": "bad"})
        if request.url.path.endswith("/401"):
            return httpx.Response(401, json={"err": "denied"})
        if request.url.path.endswith("/404"):
            return httpx.Response(404, json={"err": "missing"})
        if request.url.path.endswith("/429"):
            return httpx.Response(429, json={"err": "still limited"})
        return httpx.Response(503, json={"err": "unavailable"})

    transport = httpx.MockTransport(handler)
    client = ClickUpClient("pk_test")
    async with httpx.AsyncClient(transport=transport) as mock_http:
        client._client = mock_http
        assert await client.request("GET", "/retry-ok") == {"ok": True}
        with pytest.raises(InvalidInputError):
            await client.request("GET", "/400")
        with pytest.raises(PermissionDeniedError):
            await client.request("GET", "/401")
        with pytest.raises(NotFoundError):
            await client.request("GET", "/404")
        with pytest.raises(RateLimitError):
            await client.request("GET", "/429", max_retries=0)
        with pytest.raises(UpstreamAPIError):
            await client.request("GET", "/503", max_retries=1)


async def test_clickup_client_workers_fetch_path(monkeypatch):
    captured: list[tuple[str, str, str | None]] = []

    class _FakeFetchResp:
        def __init__(self, status: int, body: str) -> None:
            self.status = status
            self._body = body
            self.headers = _FakeHeaders()

        async def text(self) -> str:
            return self._body

    async def fake_fetch(url: str, *, method: str, headers: dict, body: str | None = None):
        captured.append((method, url, body))
        return _FakeFetchResp(200, json.dumps({"teams": [{"id": "t1"}]}))

    monkeypatch.setattr(_workers_stub, "fetch", fake_fetch, raising=False)
    client = ClickUpClient("pk_test")
    async with client:
        res = await client.request("GET", "/team", params={"include_closed": "false"})
    assert res == {"teams": [{"id": "t1"}]}
    assert captured[0][0] == "GET"
    assert "include_closed=false" in captured[0][1]
