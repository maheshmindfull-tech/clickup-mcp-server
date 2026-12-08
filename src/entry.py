"""Cloudflare Python Worker entrypoint for ClickUp MCP Server (Streamable HTTP + OAuth 2.1)."""

from __future__ import annotations

import json
import uuid
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from workers import Response, WorkerEntrypoint

from mcp.server import handle_mcp_request
from services.auth import AuthError, validate_bearer_token
from services.d1_store import D1Store
from services.oauth import (
    OAuthError,
    authorization_server_metadata,
    handle_authorize,
    handle_clickup_callback,
    handle_register,
    handle_token_exchange,
    protected_resource_metadata,
)
from utils.errors import ClickUpMCPError


def _cors_headers(origin: str = "*") -> dict[str, str]:
    return {
        "Access-Control-Allow-Origin": origin,
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization, Mcp-Session-Id",
        "Access-Control-Expose-Headers": "Mcp-Session-Id, WWW-Authenticate",
    }


def _json_response(
    payload: Any,
    status: int = 200,
    headers: dict[str, str] | None = None,
    *,
    cors_origin: str = "*",
) -> Response:
    base_headers = {"Content-Type": "application/json", **_cors_headers(cors_origin)}
    if headers:
        base_headers.update(headers)
    return Response(json.dumps(payload), status=status, headers=base_headers)


def _empty_response(
    status: int = 204,
    headers: dict[str, str] | None = None,
    *,
    cors_origin: str = "*",
) -> Response:
    base_headers = _cors_headers(cors_origin)
    if headers:
        base_headers.update(headers)
    return Response(None, status=status, headers=base_headers)


def _redirect_response(location: str, *, cors_origin: str = "*") -> Response:
    return Response(None, status=302, headers={"Location": location, **_cors_headers(cors_origin)})


def _extract_path(url: str) -> str:
    parsed = urlparse(url)
    path = parsed.path.rstrip("/")
    return path or "/"


def _base_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return ""


def _extract_bearer(auth_header: str | None) -> str | None:
    if not auth_header:
        return None
    scheme, sep, token = auth_header.strip().partition(" ")
    if sep and scheme.lower() == "bearer" and token.strip():
        return token.strip()
    return None


class Default(WorkerEntrypoint):
    """Cloudflare Worker entrypoint handling /health, OAuth 2.1, and /mcp (Streamable HTTP)."""

    def _get_d1_store(self) -> D1Store | None:
        db = getattr(self.env, "DB", None)
        enc_key = str(getattr(self.env, "ENCRYPTION_KEY", "") or "").strip()
        if db is not None and enc_key:
            return D1Store(db, enc_key)
        return None

    async def fetch(self, request: Any) -> Response:
        method = str(getattr(request, "method", "GET")).upper()
        url = str(getattr(request, "url", ""))
        path = _extract_path(url)
        base_url = _base_url(url)
        query = parse_qs(urlparse(url).query)
        cors_origin = str(getattr(self.env, "CORS_ALLOW_ORIGIN", "*") or "*")
        store = self._get_d1_store()
        clickup_client_id = str(getattr(self.env, "CLICKUP_OAUTH_CLIENT_ID", "") or "").strip()
        clickup_client_secret = str(getattr(self.env, "CLICKUP_OAUTH_CLIENT_SECRET", "") or "").strip()
        oauth_enabled = bool(store and clickup_client_id and clickup_client_secret)

        if method == "OPTIONS":
            return _empty_response(status=204, cors_origin=cors_origin)

        if path == "/health" and method == "GET":
            return _json_response(
                {
                    "status": "ok",
                    "service": "clickup-mcp-cloudflare",
                    "runtime": "cloudflare-python-workers",
                    "clickup_token_configured": bool(getattr(self.env, "CLICKUP_API_TOKEN", "")),
                    "mcp_auth_configured": bool(getattr(self.env, "MCP_AUTH_TOKEN", "")),
                    "d1_configured": store is not None,
                    "oauth_configured": oauth_enabled,
                },
                cors_origin=cors_origin,
            )

        if path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp") and method == "GET":
            return _json_response(protected_resource_metadata(base_url), cors_origin=cors_origin)

        if path == "/.well-known/oauth-authorization-server" and method == "GET":
            return _json_response(authorization_server_metadata(base_url), cors_origin=cors_origin)

        if path == "/oauth/register" and method == "POST":
            if not store:
                return _json_response({"error": "server_error", "error_description": "D1/ENCRYPTION_KEY not configured."}, status=500, cors_origin=cors_origin)
            try:
                raw_body = await request.text()
                body = json.loads(raw_body) if raw_body else {}
                client = await handle_register(store, body)
                return _json_response(client, status=201, cors_origin=cors_origin)
            except OAuthError as exc:
                return _json_response(exc.to_dict(), status=exc.status, cors_origin=cors_origin)
            except Exception as exc:
                return _json_response({"error": "invalid_request", "error_description": str(exc)}, status=400, cors_origin=cors_origin)

        if path == "/oauth/authorize" and method == "GET":
            if not oauth_enabled or not store:
                return _json_response({"error": "server_error", "error_description": "OAuth is not configured."}, status=500, cors_origin=cors_origin)
            try:
                redirect_to = await handle_authorize(
                    store,
                    query=query,
                    base_url=base_url,
                    clickup_client_id=clickup_client_id,
                )
                return _redirect_response(redirect_to, cors_origin=cors_origin)
            except OAuthError as exc:
                return _json_response(exc.to_dict(), status=exc.status, cors_origin=cors_origin)

        if path == "/oauth/clickup/callback" and method == "GET":
            if not oauth_enabled or not store:
                return _json_response({"error": "server_error", "error_description": "OAuth is not configured."}, status=500, cors_origin=cors_origin)
            try:
                raw_allowed = str(getattr(self.env, "ALLOWED_ADMIN_EMAILS", "") or "").strip()
                allowed_emails = {e.strip().lower() for e in raw_allowed.split(",") if e.strip()} if raw_allowed else None
                redirect_to = await handle_clickup_callback(
                    store,
                    query=query,
                    clickup_client_id=clickup_client_id,
                    clickup_client_secret=clickup_client_secret,
                    allowed_emails=allowed_emails,
                )
                return _redirect_response(redirect_to, cors_origin=cors_origin)
            except OAuthError as exc:
                return _json_response(exc.to_dict(), status=exc.status, cors_origin=cors_origin)

        if path == "/oauth/token" and method == "POST":
            if not store:
                return _json_response({"error": "server_error", "error_description": "D1/ENCRYPTION_KEY not configured."}, status=500, cors_origin=cors_origin)
            try:
                raw_body = await request.text()
                ctype = request.headers.get("Content-Type") if hasattr(request, "headers") else ""
                token_payload = await handle_token_exchange(store, raw_body=raw_body, content_type=ctype or "")
                return _json_response(
                    token_payload,
                    status=200,
                    headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
                    cors_origin=cors_origin,
                )
            except OAuthError as exc:
                return _json_response(exc.to_dict(), status=exc.status, cors_origin=cors_origin)

        is_mcp_path = path == "/mcp" or path.startswith("/mcp/")
        if is_mcp_path:
            auth_header = request.headers.get("Authorization") if hasattr(request, "headers") else None
            if not auth_header:
                if path.startswith("/mcp/") and len(path) > 5:
                    auth_header = f"Bearer {unquote(path[5:])}"
                else:
                    query_token = (query.get("token") or [None])[0]
                    if query_token:
                        auth_header = f"Bearer {query_token}"

            bearer_token = _extract_bearer(auth_header)
            clickup_token = ""

            if bearer_token and store is not None:
                admin_ctx = await store.resolve_admin_clickup_token(bearer_token)
                if admin_ctx:
                    clickup_token = str(admin_ctx["clickup_token"])

            if not clickup_token:
                try:
                    allow_unauth = str(getattr(self.env, "ALLOW_UNAUTHENTICATED", "")).strip().lower() in (
                        "1",
                        "true",
                        "yes",
                    )
                    validate_bearer_token(
                        auth_header,
                        getattr(self.env, "MCP_AUTH_TOKEN", None),
                        allow_unauthenticated=allow_unauth,
                    )
                    clickup_token = str(getattr(self.env, "CLICKUP_API_TOKEN", "") or "")
                except AuthError as exc:
                    auth_headers: dict[str, str] = {}
                    if oauth_enabled and base_url:
                        auth_headers["WWW-Authenticate"] = (
                            f'Bearer resource_metadata="{base_url}/.well-known/oauth-protected-resource"'
                        )
                    return _json_response(
                        {"ok": False, "error_code": "AUTH_FAILED", "message": str(exc)},
                        status=401,
                        headers=auth_headers,
                        cors_origin=cors_origin,
                    )

            session_id = (
                request.headers.get("Mcp-Session-Id") if hasattr(request, "headers") else None
            ) or str(uuid.uuid4())
            session_headers = {"Mcp-Session-Id": session_id}

            if method == "GET":
                return _json_response(
                    {
                        "name": "clickup-mcp-server",
                        "transport": "streamable-http",
                        "endpoint": "/mcp",
                        "status": "ready",
                    },
                    headers=session_headers,
                    cors_origin=cors_origin,
                )

            if method != "POST":
                return _json_response(
                    {"ok": False, "message": "Method not allowed"},
                    status=405,
                    cors_origin=cors_origin,
                )

            try:
                raw_body = await request.text()
                if not raw_body or not raw_body.strip():
                    return _json_response(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32600, "message": "Invalid Request: empty request body."},
                        },
                        status=400,
                        cors_origin=cors_origin,
                    )
                rpc_payload = json.loads(raw_body)
            except json.JSONDecodeError as exc:
                return _json_response(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": f"Parse error: {exc.msg}"},
                    },
                    status=400,
                    cors_origin=cors_origin,
                )

            try:
                if isinstance(rpc_payload, list):
                    if not rpc_payload:
                        return _json_response(
                            {
                                "jsonrpc": "2.0",
                                "id": None,
                                "error": {"code": -32600, "message": "Invalid Request: empty batch."},
                            },
                            status=400,
                            cors_origin=cors_origin,
                        )
                    responses = []
                    for item in rpc_payload:
                        if not isinstance(item, dict):
                            responses.append(
                                {
                                    "jsonrpc": "2.0",
                                    "id": None,
                                    "error": {"code": -32600, "message": "Invalid Request: batch item must be an object."},
                                }
                            )
                        else:
                            res = await handle_mcp_request(item, clickup_token=clickup_token)
                            if res is not None:
                                responses.append(res)
                    if not responses:
                        return _empty_response(status=202, headers=session_headers, cors_origin=cors_origin)
                    return _json_response(responses, status=200, headers=session_headers, cors_origin=cors_origin)

                if not isinstance(rpc_payload, dict):
                    return _json_response(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32600, "message": "Invalid Request: JSON body must be an object."},
                        },
                        status=400,
                        cors_origin=cors_origin,
                    )

                result = await handle_mcp_request(rpc_payload, clickup_token=clickup_token)
                if result is None:
                    return _empty_response(status=202, headers=session_headers, cors_origin=cors_origin)
                return _json_response(result, status=200, headers=session_headers, cors_origin=cors_origin)
            except ClickUpMCPError as exc:
                return _json_response(
                    {
                        "jsonrpc": "2.0",
                        "id": rpc_payload.get("id") if isinstance(rpc_payload, dict) else None,
                        "error": {"code": -32000, "message": exc.message, "data": exc.to_dict()},
                    },
                    status=400,
                    headers=session_headers,
                    cors_origin=cors_origin,
                )
            except Exception as exc:
                return _json_response(
                    {
                        "jsonrpc": "2.0",
                        "id": rpc_payload.get("id") if isinstance(rpc_payload, dict) else None,
                        "error": {"code": -32603, "message": str(exc)},
                    },
                    status=500,
                    headers=session_headers,
                    cors_origin=cors_origin,
                )

        return _json_response({"ok": False, "message": "Not Found"}, status=404, cors_origin=cors_origin)
