"""Cloudflare Python Worker entrypoint for ClickUp MCP Server."""

from __future__ import annotations

import json
import uuid
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from workers import Response, WorkerEntrypoint

from mcp.server import handle_mcp_request
from services.auth import AuthError, validate_bearer_token
from utils.errors import ClickUpMCPError


def _cors_headers(origin: str = "*") -> dict[str, str]:
    return {
        "Access-Control-Allow-Origin": origin,
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization, Mcp-Session-Id",
        "Access-Control-Expose-Headers": "Mcp-Session-Id",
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


def _extract_path(url: str) -> str:
    parsed = urlparse(url)
    path = parsed.path.rstrip("/")
    return path or "/"


class Default(WorkerEntrypoint):
    """Cloudflare Worker entrypoint handling /health and /mcp (Streamable HTTP)."""

    async def fetch(self, request: Any) -> Response:
        method = str(getattr(request, "method", "GET")).upper()
        url = str(getattr(request, "url", ""))
        path = _extract_path(url)
        cors_origin = str(getattr(self.env, "CORS_ALLOW_ORIGIN", "*") or "*")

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
                },
                cors_origin=cors_origin,
            )

        is_mcp_path = path == "/mcp" or path.startswith("/mcp/")
        if is_mcp_path:
            try:
                auth_header = request.headers.get("Authorization") if hasattr(request, "headers") else None
                if not auth_header:
                    if path.startswith("/mcp/") and len(path) > 5:
                        auth_header = f"Bearer {unquote(path[5:])}"
                    else:
                        query_token = (parse_qs(urlparse(url).query).get("token") or [None])[0]
                        if query_token:
                            auth_header = f"Bearer {query_token}"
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
            except AuthError as exc:
                return _json_response(
                    {"ok": False, "error_code": "AUTH_FAILED", "message": str(exc)},
                    status=401,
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

            clickup_token = str(getattr(self.env, "CLICKUP_API_TOKEN", "") or "")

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
