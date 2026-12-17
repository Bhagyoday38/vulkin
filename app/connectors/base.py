import asyncio
import hashlib
import json
import logging
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import httpx
from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)


class ConnectorResponseError(Exception):
    """Raised when a provider returns a successful but invalid response."""


@dataclass(slots=True)
class ConnectorResult:
    source: str
    fetched_at: datetime
    data: dict[str, Any] | list[Any] | None
    raw_metadata: dict[str, Any]
    error: str | None = None


class BaseIntelConnector(ABC):
    _throttle_locks: dict[str, asyncio.Lock] = {}
    _last_request_at: dict[str, float] = {}

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self._client: httpx.AsyncClient | None = None
        self._redis: Redis | None = None

    @property
    @abstractmethod
    def source(self) -> str:
        raise NotImplementedError

    @abstractmethod
    async def fetch_data(self, cve_id: str) -> dict[str, Any] | list[Any] | None:
        raise NotImplementedError

    async def collect(self, cve_id: str) -> ConnectorResult:
        try:
            data = await self.fetch_data(cve_id)
        except (httpx.HTTPError, json.JSONDecodeError, ConnectorResponseError) as exc:
            message = f"{type(exc).__name__}: {exc}"
            logger.warning("%s lookup failed for %s: %s", self.source, cve_id, message)
            return ConnectorResult(
                source=self.source,
                fetched_at=datetime.now(timezone.utc),
                data=None,
                raw_metadata={},
                error=message,
            )
        return ConnectorResult(
            source=self.source,
            fetched_at=datetime.now(timezone.utc),
            data=data,
            raw_metadata={},
        )

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                verify=self.settings.verify_ssl,
                trust_env=True,
                timeout=self.settings.http_timeout_seconds,
                headers={"User-Agent": "cve-intel/0.1.0"},
            )
        return self._client

    async def _get_redis(self) -> Redis:
        if self._redis is None:
            self._redis = Redis.from_url(self.settings.redis_url, decode_responses=True)
        return self._redis

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None
        if self._redis is not None:
            await self._redis.aclose()
            self._redis = None

    async def get_json(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        ttl_seconds: int | None = None,
        throttle_seconds: float = 0,
        throttle_key: str | None = None,
    ) -> Any:
        return await self._request_json(
            "GET",
            url,
            params=params,
            headers=headers,
            ttl_seconds=ttl_seconds,
            throttle_seconds=throttle_seconds,
            throttle_key=throttle_key,
        )

    async def post_json(
        self,
        url: str,
        *,
        json_body: dict[str, Any],
        headers: dict[str, str] | None = None,
        ttl_seconds: int | None = None,
    ) -> Any:
        return await self._request_json(
            "POST",
            url,
            json_body=json_body,
            headers=headers,
            ttl_seconds=ttl_seconds,
        )

    async def post_form(
        self,
        url: str,
        *,
        form_data: dict[str, Any],
        headers: dict[str, str] | None = None,
        ttl_seconds: int | None = None,
    ) -> Any:
        return await self._request_json(
            "POST",
            url,
            form_data=form_data,
            headers=headers,
            ttl_seconds=ttl_seconds,
        )

    async def _request_json(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        form_data: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        ttl_seconds: int | None = None,
        throttle_seconds: float = 0,
        throttle_key: str | None = None,
    ) -> Any:
        cache_key = self._cache_key(method, url, params, json_body, form_data)
        cached = await self._cache_get(cache_key)
        if cached is not None:
            return cached

        client = await self._get_client()
        for attempt in range(self.settings.http_max_retries + 1):
            if throttle_seconds > 0:
                await self._throttle(throttle_seconds, throttle_key)
            try:
                response = await client.request(
                    method,
                    url,
                    params=params,
                    json=json_body,
                    data=form_data,
                    headers=headers,
                )
                if response.status_code == 429 or response.status_code >= 500:
                    if attempt < self.settings.http_max_retries:
                        await asyncio.sleep(self._retry_delay(response, attempt))
                        continue
                response.raise_for_status()
                payload = response.json()
                await self._cache_set(
                    cache_key,
                    payload,
                    ttl_seconds if ttl_seconds is not None else self.settings.cache_ttl_seconds,
                )
                return payload
            except (httpx.TimeoutException, httpx.NetworkError):
                if attempt >= self.settings.http_max_retries:
                    raise
                await asyncio.sleep(self._retry_delay(None, attempt))
        raise RuntimeError(f"Request retry loop ended unexpectedly for {url}")

    def _retry_delay(self, response: httpx.Response | None, attempt: int) -> float:
        if response is not None:
            retry_after = response.headers.get("Retry-After")
            if retry_after is not None:
                try:
                    return max(0.0, float(retry_after))
                except ValueError:
                    pass
        return self.settings.http_retry_backoff_seconds * (2**attempt)

    async def _throttle(self, interval: float, key: str | None = None) -> None:
        throttle_key = key or self.source
        lock = self._throttle_locks.setdefault(throttle_key, asyncio.Lock())
        async with lock:
            now = time.monotonic()
            elapsed = now - self._last_request_at.get(throttle_key, 0)
            if elapsed < interval:
                await asyncio.sleep(interval - elapsed)
            self._last_request_at[throttle_key] = time.monotonic()

    @staticmethod
    def _cache_key(
        method: str,
        url: str,
        params: dict[str, Any] | None,
        json_body: dict[str, Any] | None,
        form_data: dict[str, Any] | None,
    ) -> str:
        request = json.dumps(
            {
                "method": method,
                "url": url,
                "params": params,
                "body": json_body,
                "form": form_data,
            },
            sort_keys=True,
            default=str,
        )
        digest = hashlib.sha256(request.encode("utf-8")).hexdigest()
        return f"cve-intel:{digest}"

    async def _cache_get(self, key: str) -> Any | None:
        try:
            raw = await (await self._get_redis()).get(key)
        except RedisError as exc:
            logger.warning("Redis cache read failed: %s", exc)
            return None
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            logger.warning("Ignoring invalid cached JSON for key %s: %s", key, exc)
            return None

    async def _cache_set(self, key: str, payload: Any, ttl_seconds: int) -> None:
        try:
            await (await self._get_redis()).set(
                key,
                json.dumps(payload, separators=(",", ":"), default=str),
                ex=ttl_seconds,
            )
        except RedisError as exc:
            logger.warning("Redis cache write failed: %s", exc)

