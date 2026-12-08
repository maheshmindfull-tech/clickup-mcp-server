"""OAuth 2.1 authorization server (PKCE + DCR) and ClickUp OAuth 2.0 broker."""

from __future__ import annotations

import json
import secrets
from typing import Any
from urllib.parse import parse_qs, urlencode

from services.crypto import verify_pkce_s256
from services.d1_store import D1Store


class OAuthError(Exception):
    """Raised when an OAuth 2.1 or ClickUp OAuth step fails."""

    def __init__(self, error: str, description: str, status: int = 400) -> None:
        super().__init__(description)
        self.error = error
        self.description = description
        self.status = status

    def to_dict(self) -> dict[str, str]:
        return {"error": self.error, "error_description": self.description}


async def _http_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    req_headers = {"Content-Type": "application/json", **(headers or {})}
    try:
        from workers import fetch as workers_fetch
    except ImportError:
        workers_fetch = None

    if workers_fetch is not None:
        body_str = json.dumps(json_body) if json_body is not None else None
        if body_str is not None:
            resp = await workers_fetch(url, method=method, headers=req_headers, body=body_str)
        else:
            resp = await workers_fetch(url, method=method, headers=req_headers)
        text = await resp.text()
        data = json.loads(text) if text else {}
        return int(resp.status), data

    import httpx

    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.request(method, url, headers=req_headers, json=json_body)
        data = resp.json() if resp.content else {}
        return resp.status_code, data


def protected_resource_metadata(base_url: str) -> dict[str, Any]:
    return {
        "resource": f"{base_url}/mcp",
        "authorization_servers": [base_url],
        "bearer_methods_supported": ["header"],
    }


def authorization_server_metadata(base_url: str) -> dict[str, Any]:
    return {
        "issuer": base_url,
        "authorization_endpoint": f"{base_url}/oauth/authorize",
        "token_endpoint": f"{base_url}/oauth/token",
        "registration_endpoint": f"{base_url}/oauth/register",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
    }


async def handle_register(store: D1Store, body: dict[str, Any]) -> dict[str, Any]:
    redirect_uris = body.get("redirect_uris")
    if not isinstance(redirect_uris, list) or not redirect_uris or not all(isinstance(u, str) and u for u in redirect_uris):
        raise OAuthError("invalid_client_metadata", "'redirect_uris' must be a non-empty list of URLs.")
    client_name = str(body.get("client_name") or "MCP Client")
    client_id = f"mcp_{secrets.token_urlsafe(16)}"
    await store.register_client(client_id, client_name, redirect_uris)
    return {
        "client_id": client_id,
        "client_name": client_name,
        "redirect_uris": redirect_uris,
        "token_endpoint_auth_method": "none",
    }


async def handle_authorize(
    store: D1Store,
    *,
    query: dict[str, list[str]],
    base_url: str,
    clickup_client_id: str,
) -> str:
    if not clickup_client_id:
        raise OAuthError("server_error", "CLICKUP_OAUTH_CLIENT_ID is not configured.", status=500)

    client_id = (query.get("client_id") or [""])[0]
    redirect_uri = (query.get("redirect_uri") or [""])[0]
    response_type = (query.get("response_type") or [""])[0]
    client_state = (query.get("state") or [""])[0]
    code_challenge = (query.get("code_challenge") or [""])[0]
    code_challenge_method = (query.get("code_challenge_method") or ["S256"])[0]

    if response_type != "code":
        raise OAuthError("unsupported_response_type", "Only response_type=code is supported.")
    if not client_id or not redirect_uri:
        raise OAuthError("invalid_request", "Missing client_id or redirect_uri.")
    if not code_challenge or code_challenge_method != "S256":
        raise OAuthError("invalid_request", "PKCE S256 code_challenge is required.")

    client = await store.get_client(client_id)
    if not client or redirect_uri not in client.get("redirect_uris", []):
        raise OAuthError("invalid_client", "Unknown client_id or unregistered redirect_uri.")

    oauth_state = secrets.token_urlsafe(24)
    await store.save_pending_auth(
        state=oauth_state,
        client_id=client_id,
        redirect_uri=redirect_uri,
        client_state=client_state,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
    )

    cb_url = f"{base_url}/oauth/clickup/callback"
    params = urlencode({"client_id": clickup_client_id, "redirect_uri": cb_url, "state": oauth_state})
    return f"https://app.clickup.com/api?{params}"


async def handle_clickup_callback(
    store: D1Store,
    *,
    query: dict[str, list[str]],
    clickup_client_id: str,
    clickup_client_secret: str,
    allowed_emails: set[str] | None = None,
) -> str:
    error = (query.get("error") or [""])[0]
    if error:
        raise OAuthError("access_denied", f"ClickUp authorization denied: {error}", status=403)

    clickup_code = (query.get("code") or [""])[0]
    oauth_state = (query.get("state") or [""])[0]
    if not clickup_code or not oauth_state:
        raise OAuthError("invalid_request", "Missing ClickUp code or state.")

    pending = await store.pop_pending_auth(oauth_state)
    if not pending:
        raise OAuthError("invalid_request", "OAuth state expired or invalid.")

    status, token_res = await _http_json(
        "POST",
        "https://api.clickup.com/api/v2/oauth/token",
        json_body={
            "client_id": clickup_client_id,
            "client_secret": clickup_client_secret,
            "code": clickup_code,
        },
    )
    access_token = token_res.get("access_token") if status < 400 else None
    if not access_token:
        raise OAuthError("server_error", "Failed to exchange ClickUp authorization code.", status=502)

    u_status, user_res = await _http_json(
        "GET",
        "https://api.clickup.com/api/v2/user",
        headers={"Authorization": access_token},
    )
    user = user_res.get("user") if u_status < 400 and isinstance(user_res, dict) else None
    if not user or not user.get("id"):
        raise OAuthError("server_error", "Failed to retrieve ClickUp user profile.", status=502)

    email = str(user.get("email") or "").strip().lower()
    if allowed_emails and email not in allowed_emails:
        raise OAuthError("access_denied", "Your ClickUp account is not in ALLOWED_ADMIN_EMAILS.", status=403)

    admin_id = await store.upsert_admin_and_token(
        clickup_user_id=str(user["id"]),
        username=str(user.get("username") or ""),
        email=email,
        access_token=access_token,
    )

    mcp_code = secrets.token_urlsafe(24)
    await store.save_auth_code(
        code=mcp_code,
        admin_id=admin_id,
        client_id=str(pending["client_id"]),
        redirect_uri=str(pending["redirect_uri"]),
        code_challenge=str(pending["code_challenge"]),
        code_challenge_method=str(pending["code_challenge_method"]),
    )

    redirect_params: dict[str, str] = {"code": mcp_code}
    if pending.get("client_state"):
        redirect_params["state"] = str(pending["client_state"])
    sep = "&" if "?" in str(pending["redirect_uri"]) else "?"
    return f"{pending['redirect_uri']}{sep}{urlencode(redirect_params)}"


async def handle_token_exchange(store: D1Store, *, raw_body: str, content_type: str) -> dict[str, Any]:
    if "application/json" in (content_type or "").lower():
        data = json.loads(raw_body) if raw_body else {}
        params = {k: str(v) for k, v in data.items() if v is not None}
    else:
        parsed = parse_qs(raw_body or "")
        params = {k: v[0] for k, v in parsed.items() if v}

    if params.get("grant_type") != "authorization_code":
        raise OAuthError("unsupported_grant_type", "Only grant_type=authorization_code is supported.")

    code = params.get("code", "")
    client_id = params.get("client_id", "")
    redirect_uri = params.get("redirect_uri", "")
    code_verifier = params.get("code_verifier", "")

    if not code or not code_verifier:
        raise OAuthError("invalid_request", "Missing code or code_verifier.")

    record = await store.pop_auth_code(code)
    if not record:
        raise OAuthError("invalid_grant", "Authorization code is invalid or expired.")
    if client_id and record["client_id"] != client_id:
        raise OAuthError("invalid_grant", "client_id mismatch.")
    if redirect_uri and record["redirect_uri"] != redirect_uri:
        raise OAuthError("invalid_grant", "redirect_uri mismatch.")
    if not verify_pkce_s256(code_verifier, str(record["code_challenge"])):
        raise OAuthError("invalid_grant", "PKCE code_verifier verification failed.")

    access_token = f"cu_mcp_{secrets.token_urlsafe(32)}"
    ttl = await store.save_access_token(
        token=access_token,
        admin_id=str(record["admin_id"]),
        client_id=str(record["client_id"]),
    )
    return {"access_token": access_token, "token_type": "Bearer", "expires_in": ttl}
