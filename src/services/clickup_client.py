"""Centralized async ClickUp REST API v2/v3 client using HTTPX."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode

if TYPE_CHECKING:
    import httpx

from utils.errors import (
    InvalidInputError,
    NotFoundError,
    PermissionDeniedError,
    RateLimitError,
    UpstreamAPIError,
)


class ClickUpClient:
    """Async HTTP client for ClickUp v2 and v3 endpoints with retry & rate-limit handling."""

    BASE_V2 = "https://api.clickup.com/api/v2"
    BASE_V3 = "https://api.clickup.com/api/v3"

    def __init__(self, api_token: str, timeout: float = 20.0) -> None:
        if not api_token:
            raise PermissionDeniedError("CLICKUP_API_TOKEN secret is not configured.")
        self.api_token = api_token
        self.timeout = timeout
        self._client: httpx.AsyncClient | None = None

    async def __aenter__(self) -> ClickUpClient:
        try:
            from workers import fetch as workers_fetch
        except ImportError:
            workers_fetch = None
        if workers_fetch is None and self._client is None:
            import httpx

            self._client = httpx.AsyncClient(timeout=self.timeout)
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    @staticmethod
    def _parse_retry_after(header_value: str | None, attempt: int) -> float:
        if header_value:
            try:
                return min(max(float(header_value), 0.1), 3.0)
            except ValueError:
                pass
        return min(1.0 * (2**attempt), 3.0)

    def _build_url(self, path: str, api_version: str = "v2", params: dict[str, Any] | None = None) -> str:
        base = self.BASE_V3 if api_version == "v3" else self.BASE_V2
        clean = path if path.startswith("/") else f"/{path}"
        url = f"{base}{clean}"
        if params:
            filtered = {k: v for k, v in params.items() if v is not None}
            if filtered:
                url = f"{url}?{urlencode(filtered, doseq=True)}"
        return url

    def _raise_for_status_parts(self, code: int, text: str) -> None:
        if 200 <= code < 300:
            return
        try:
            body: Any = json.loads(text)
            msg = body.get("err") or body.get("error") or body.get("message") or text
        except Exception:
            body = text
            msg = text
        if code == 400:
            raise InvalidInputError(f"ClickUp rejected request: {msg}", details=body)
        if code in (401, 403):
            raise PermissionDeniedError(f"ClickUp denied access: {msg}", details=body)
        if code == 404:
            raise NotFoundError(f"ClickUp resource not found: {msg}", details=body)
        if code == 429:
            raise RateLimitError(f"ClickUp rate limit exceeded: {msg}", details=body)
        raise UpstreamAPIError(f"ClickUp API error ({code}): {msg}", details=body)

    async def _send_with_workers_fetch(
        self,
        workers_fetch: Any,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        json_body: dict[str, Any] | None,
        max_retries: int,
    ) -> Any:
        transient_statuses = {429, 502, 503, 504}
        body_str = json.dumps(json_body) if json_body is not None else None
        for attempt in range(max_retries + 1):
            try:
                if body_str is not None:
                    resp = await workers_fetch(url, method=method.upper(), headers=headers, body=body_str)
                else:
                    resp = await workers_fetch(url, method=method.upper(), headers=headers)
            except Exception as exc:
                if attempt < max_retries:
                    await asyncio.sleep(min(1.0 * (2**attempt), 3.0))
                    continue
                raise UpstreamAPIError(f"ClickUp API network error: {exc}") from exc

            status = int(resp.status)
            if status in transient_statuses and attempt < max_retries:
                retry_hdr = resp.headers.get("Retry-After") if hasattr(resp, "headers") else None
                delay = self._parse_retry_after(retry_hdr, attempt)
                await asyncio.sleep(delay)
                continue

            text = await resp.text()
            self._raise_for_status_parts(status, text)
            if not text:
                return {}
            return json.loads(text)
        return {}

    def _raise_for_status(self, response: httpx.Response) -> None:
        if response.is_success:
            return
        self._raise_for_status_parts(response.status_code, response.text)

    async def _send_with_client(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        params: dict[str, Any] | None,
        json_body: dict[str, Any] | None,
        max_retries: int,
    ) -> Any:
        import httpx

        transient_statuses = {429, 502, 503, 504}
        for attempt in range(max_retries + 1):
            try:
                resp = await client.request(method.upper(), url, headers=headers, params=params, json=json_body)
            except httpx.TimeoutException as exc:
                if attempt < max_retries:
                    await asyncio.sleep(min(1.0 * (2**attempt), 3.0))
                    continue
                raise UpstreamAPIError(f"ClickUp API request timed out: {exc}") from exc
            except httpx.RequestError as exc:
                if attempt < max_retries:
                    await asyncio.sleep(min(1.0 * (2**attempt), 3.0))
                    continue
                raise UpstreamAPIError(f"ClickUp API network error: {exc}") from exc

            if resp.status_code in transient_statuses and attempt < max_retries:
                delay = self._parse_retry_after(resp.headers.get("Retry-After"), attempt)
                await asyncio.sleep(delay)
                continue

            self._raise_for_status(resp)
            if not resp.content:
                return {}
            return resp.json()
        return {}

    async def request(
        self,
        method: str,
        path: str,
        *,
        api_version: str = "v2",
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        max_retries: int = 2,
    ) -> Any:
        headers = {"Authorization": self.api_token, "Content-Type": "application/json"}

        if self._client is not None:
            url = self._build_url(path, api_version=api_version)
            return await self._send_with_client(
                self._client,
                method,
                url,
                headers=headers,
                params=params,
                json_body=json_body,
                max_retries=max_retries,
            )

        try:
            from workers import fetch as workers_fetch
        except ImportError:
            workers_fetch = None

        if workers_fetch is not None:
            url = self._build_url(path, api_version=api_version, params=params)
            return await self._send_with_workers_fetch(
                workers_fetch,
                method,
                url,
                headers=headers,
                json_body=json_body,
                max_retries=max_retries,
            )

        import httpx

        url = self._build_url(path, api_version=api_version)
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            return await self._send_with_client(
                client,
                method,
                url,
                headers=headers,
                params=params,
                json_body=json_body,
                max_retries=max_retries,
            )
