"""Unit tests for token encryption, PKCE, D1Store, OAuth 2.1, and multi-admin /mcp routing."""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import sys
import types
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

# Ensure workers stub exists before importing entry
if "workers" not in sys.modules:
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
    sys.modules["workers"] = _workers_stub

import pytest

import entry
from services.crypto import decrypt_token, encrypt_token, verify_pkce_s256


class _SQLiteD1Stmt:
    def __init__(self, conn: sqlite3.Connection, sql: str) -> None:
        self._conn = conn
        self._sql = sql
        self._params: tuple = ()

    def bind(self, *params):
        self._params = params
        return self

    async def first(self):
        cur = self._conn.execute(self._sql, self._params)
        row = cur.fetchone()
        return dict(row) if row is not None else None

    async def run(self):
        self._conn.execute(self._sql, self._params)
        self._conn.commit()


class _SQLiteD1Mock:
    def __init__(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        schema = (Path(__file__).resolve().parents[1] / "migrations" / "0001_init.sql").read_text(encoding="utf-8")
        self.conn.executescript(schema)

    def prepare(self, sql: str):
        return _SQLiteD1Stmt(self.conn, sql)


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


class _OAuthEnv:
    def __init__(self, db: _SQLiteD1Mock, *, allowed_emails: str = "") -> None:
        self.DB = db
        self.ENCRYPTION_KEY = "super-secret-master-key-for-tests"
        self.CLICKUP_OAUTH_CLIENT_ID = "cu_client_id"
        self.CLICKUP_OAUTH_CLIENT_SECRET = "cu_client_secret"
        self.ALLOWED_ADMIN_EMAILS = allowed_emails
        self.MCP_AUTH_TOKEN = ""
        self.CLICKUP_API_TOKEN = ""


def test_crypto_encrypt_decrypt_and_pkce():
    blob = encrypt_token("cu_access_123", "master_key")
    assert blob.startswith("v1:")
    assert decrypt_token(blob, "master_key") == "cu_access_123"

    tampered = blob[:-2] + ("AA" if not blob.endswith("AA") else "BB")
    with pytest.raises(ValueError):
        decrypt_token(tampered, "master_key")

    verifier = "test-pkce-verifier-string-123456"
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    assert verify_pkce_s256(verifier, challenge) is True
    assert verify_pkce_s256("wrong", challenge) is False


async def test_full_multi_admin_oauth_and_mcp_dispatch(monkeypatch):
    db = _SQLiteD1Mock()
    worker = entry.Default()
    worker.env = _OAuthEnv(db)

    # 1. Discovery endpoints + 401 WWW-Authenticate
    pr = await worker.fetch(_FakeRequest("GET", "https://mcp.example.com/.well-known/oauth-protected-resource"))
    assert pr.status == 200
    assert json.loads(pr.body)["resource"] == "https://mcp.example.com/mcp"

    as_meta = await worker.fetch(_FakeRequest("GET", "https://mcp.example.com/.well-known/oauth-authorization-server"))
    assert as_meta.status == 200
    assert json.loads(as_meta.body)["registration_endpoint"] == "https://mcp.example.com/oauth/register"

    unauth = await worker.fetch(_FakeRequest("POST", "https://mcp.example.com/mcp", body='{"jsonrpc":"2.0","id":1,"method":"ping"}'))
    assert unauth.status == 401
    assert "resource_metadata=" in unauth.headers.get("WWW-Authenticate", "")

    # 2. Dynamic Client Registration
    reg = await worker.fetch(
        _FakeRequest(
            "POST",
            "https://mcp.example.com/oauth/register",
            body=json.dumps({"client_name": "ChatGPT", "redirect_uris": ["https://chatgpt.com/aip/callback"]}),
        )
    )
    assert reg.status == 201
    client_id = json.loads(reg.body)["client_id"]

    # Helper to run full OAuth flow for a given admin
    async def connect_admin(cu_user_id: str, email: str, cu_token: str) -> str:
        verifier = f"verifier-{cu_user_id}-1234567890"
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()

        auth_resp = await worker.fetch(
            _FakeRequest(
                "GET",
                f"https://mcp.example.com/oauth/authorize?response_type=code&client_id={client_id}"
                f"&redirect_uri=https://chatgpt.com/aip/callback&state=st_{cu_user_id}"
                f"&code_challenge={challenge}&code_challenge_method=S256",
            )
        )
        assert auth_resp.status == 302
        cu_loc = urlparse(auth_resp.headers["Location"])
        oauth_state = parse_qs(cu_loc.query)["state"][0]

        async def fake_http_json(method: str, url: str, *, headers=None, json_body=None):
            if url == "https://api.clickup.com/api/v2/oauth/token":
                return 200, {"access_token": cu_token}
            if url == "https://api.clickup.com/api/v2/user":
                return 200, {"user": {"id": cu_user_id, "username": f"Admin {cu_user_id}", "email": email}}
            return 404, {}

        monkeypatch.setattr("services.oauth._http_json", fake_http_json)

        cb_resp = await worker.fetch(
            _FakeRequest("GET", f"https://mcp.example.com/oauth/clickup/callback?code=cu_code_{cu_user_id}&state={oauth_state}")
        )
        assert cb_resp.status == 302
        chatgpt_loc = urlparse(cb_resp.headers["Location"])
        mcp_code = parse_qs(chatgpt_loc.query)["code"][0]

        tok_resp = await worker.fetch(
            _FakeRequest(
                "POST",
                "https://mcp.example.com/oauth/token",
                body=f"grant_type=authorization_code&code={mcp_code}&client_id={client_id}&redirect_uri=https://chatgpt.com/aip/callback&code_verifier={verifier}",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
        )
        assert tok_resp.status == 200
        return json.loads(tok_resp.body)["access_token"]

    admin1_bearer = await connect_admin("101", "admin1@company.com", "cu_secret_admin1")
    admin2_bearer = await connect_admin("102", "admin2@company.com", "cu_secret_admin2")

    # 3. Verify /mcp resolves each admin's own ClickUp token
    used_tokens: list[str] = []

    async def fake_handle_mcp(payload: dict, *, clickup_token: str):
        used_tokens.append(clickup_token)
        return {"jsonrpc": "2.0", "id": payload.get("id"), "result": {"ok": True}}

    monkeypatch.setattr("entry.handle_mcp_request", fake_handle_mcp)

    r1 = await worker.fetch(
        _FakeRequest(
            "POST",
            "https://mcp.example.com/mcp",
            body='{"jsonrpc":"2.0","id":1,"method":"ping"}',
            headers={"Authorization": f"Bearer {admin1_bearer}"},
        )
    )
    r2 = await worker.fetch(
        _FakeRequest(
            "POST",
            "https://mcp.example.com/mcp",
            body='{"jsonrpc":"2.0","id":2,"method":"ping"}',
            headers={"Authorization": f"Bearer {admin2_bearer}"},
        )
    )
    assert r1.status == 200 and r2.status == 200
    assert used_tokens == ["cu_secret_admin1", "cu_secret_admin2"]
