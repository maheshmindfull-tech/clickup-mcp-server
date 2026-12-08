"""Cloudflare D1 storage layer for multi-admin OAuth clients, sessions, and ClickUp credentials."""

from __future__ import annotations

import json
import time
from typing import Any

from services.crypto import decrypt_token, encrypt_token, hash_token


def _to_py_dict(row: Any) -> dict[str, Any] | None:
    if row is None:
        return None
    if hasattr(row, "to_py"):
        converted = row.to_py()
        return dict(converted) if converted is not None else None
    return dict(row)


class D1Store:
    """Async repository wrapping Cloudflare D1 binding (`env.DB`)."""

    def __init__(self, db: Any, encryption_key: str) -> None:
        self.db = db
        self.encryption_key = encryption_key

    async def _first(self, sql: str, *params: Any) -> dict[str, Any] | None:
        stmt = self.db.prepare(sql).bind(*params) if params else self.db.prepare(sql)
        row = await stmt.first()
        return _to_py_dict(row)

    async def _run(self, sql: str, *params: Any) -> None:
        stmt = self.db.prepare(sql).bind(*params) if params else self.db.prepare(sql)
        await stmt.run()

    async def register_client(self, client_id: str, client_name: str, redirect_uris: list[str]) -> None:
        now = int(time.time())
        await self._run(
            "INSERT INTO oauth_clients (client_id, client_name, redirect_uris, created_at) VALUES (?, ?, ?, ?)",
            client_id,
            client_name,
            json.dumps(redirect_uris),
            now,
        )

    async def get_client(self, client_id: str) -> dict[str, Any] | None:
        row = await self._first(
            "SELECT client_id, client_name, redirect_uris, created_at FROM oauth_clients WHERE client_id = ?",
            client_id,
        )
        if row and isinstance(row.get("redirect_uris"), str):
            row["redirect_uris"] = json.loads(row["redirect_uris"])
        return row

    async def save_pending_auth(
        self,
        *,
        state: str,
        client_id: str,
        redirect_uri: str,
        client_state: str,
        code_challenge: str,
        code_challenge_method: str,
        ttl_seconds: int = 600,
    ) -> None:
        expires_at = int(time.time()) + ttl_seconds
        await self._run(
            """
            INSERT INTO oauth_pending
                (state, client_id, redirect_uri, client_state, code_challenge, code_challenge_method, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            state,
            client_id,
            redirect_uri,
            client_state,
            code_challenge,
            code_challenge_method,
            expires_at,
        )

    async def pop_pending_auth(self, state: str) -> dict[str, Any] | None:
        row = await self._first("SELECT * FROM oauth_pending WHERE state = ?", state)
        if not row:
            return None
        await self._run("DELETE FROM oauth_pending WHERE state = ?", state)
        if int(row.get("expires_at", 0)) < int(time.time()):
            return None
        return row

    async def upsert_admin_and_token(
        self,
        *,
        clickup_user_id: str,
        username: str,
        email: str,
        access_token: str,
    ) -> str:
        now = int(time.time())
        admin_id = f"cu_{clickup_user_id}"
        existing = await self._first("SELECT id, status FROM admins WHERE clickup_user_id = ?", clickup_user_id)
        if existing:
            admin_id = str(existing["id"])
            await self._run(
                "UPDATE admins SET username = ?, email = ?, updated_at = ? WHERE id = ?",
                username,
                email,
                now,
                admin_id,
            )
        else:
            await self._run(
                """
                INSERT INTO admins (id, clickup_user_id, username, email, role, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'admin', 'active', ?, ?)
                """,
                admin_id,
                clickup_user_id,
                username,
                email,
                now,
                now,
            )

        encrypted = encrypt_token(access_token, self.encryption_key)
        await self._run(
            """
            INSERT INTO clickup_credentials (admin_id, encrypted_access_token, token_status, connected_at, updated_at)
            VALUES (?, ?, 'active', ?, ?)
            ON CONFLICT(admin_id) DO UPDATE SET
                encrypted_access_token = excluded.encrypted_access_token,
                token_status = 'active',
                updated_at = excluded.updated_at
            """,
            admin_id,
            encrypted,
            now,
            now,
        )
        return admin_id

    async def save_auth_code(
        self,
        *,
        code: str,
        admin_id: str,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str,
        ttl_seconds: int = 300,
    ) -> None:
        expires_at = int(time.time()) + ttl_seconds
        await self._run(
            """
            INSERT INTO oauth_codes
                (code, admin_id, client_id, redirect_uri, code_challenge, code_challenge_method, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            code,
            admin_id,
            client_id,
            redirect_uri,
            code_challenge,
            code_challenge_method,
            expires_at,
        )

    async def pop_auth_code(self, code: str) -> dict[str, Any] | None:
        row = await self._first("SELECT * FROM oauth_codes WHERE code = ?", code)
        if not row:
            return None
        await self._run("DELETE FROM oauth_codes WHERE code = ?", code)
        if int(row.get("expires_at", 0)) < int(time.time()):
            return None
        return row

    async def save_access_token(
        self,
        *,
        token: str,
        admin_id: str,
        client_id: str,
        ttl_seconds: int = 86400 * 30,
    ) -> int:
        now = int(time.time())
        expires_at = now + ttl_seconds
        await self._run(
            """
            INSERT INTO oauth_tokens (token_hash, admin_id, client_id, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            hash_token(token),
            admin_id,
            client_id,
            expires_at,
            now,
        )
        return ttl_seconds

    async def resolve_admin_clickup_token(self, bearer_token: str) -> dict[str, Any] | None:
        row = await self._first(
            """
            SELECT
                a.id AS admin_id,
                a.username AS username,
                a.email AS email,
                a.role AS role,
                a.status AS admin_status,
                c.encrypted_access_token AS encrypted_access_token,
                c.token_status AS token_status,
                t.expires_at AS expires_at
            FROM oauth_tokens t
            JOIN admins a ON a.id = t.admin_id
            JOIN clickup_credentials c ON c.admin_id = a.id
            WHERE t.token_hash = ?
            """,
            hash_token(bearer_token),
        )
        if not row:
            return None
        if row.get("admin_status") != "active" or row.get("token_status") != "active":
            return None
        if int(row.get("expires_at", 0)) < int(time.time()):
            return None
        clickup_token = decrypt_token(str(row["encrypted_access_token"]), self.encryption_key)
        return {
            "admin_id": row["admin_id"],
            "username": row.get("username", ""),
            "email": row.get("email", ""),
            "role": row.get("role", "admin"),
            "clickup_token": clickup_token,
        }
