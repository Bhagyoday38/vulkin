import ipaddress
import json
import logging
import re
from abc import abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.connectors.base import BaseIntelConnector

logger = logging.getLogger(__name__)


class IndicatorType(StrEnum):
    IP = "IP"
    DOMAIN = "Domain"
    FILE_HASH = "FileHash"
    URL = "URL"


@dataclass(slots=True)
class IndicatorResult:
    source: str
    fetched_at: datetime
    data: dict[str, Any] | list[Any] | None
    error: str | None = None
    enabled: bool = True
    supported: bool = True


def detect_indicator_type(value: str) -> IndicatorType:
    candidate = value.strip()
    try:
        ipaddress.ip_address(candidate)
        return IndicatorType.IP
    except ValueError:
        pass
    if re.fullmatch(r"[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}", candidate):
        return IndicatorType.FILE_HASH
    parsed = urlsplit(candidate if "://" in candidate else "")
    if parsed.scheme in {"http", "https"} and parsed.hostname:
        return IndicatorType.URL
    domain = candidate.rstrip(".")
    if len(domain) <= 253 and re.fullmatch(
        r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}",
        domain,
    ):
        return IndicatorType.DOMAIN
    raise ValueError("Indicator must be an IP, domain, HTTP(S) URL, or MD5/SHA1/SHA256 hash")


class IndicatorConnector(BaseIntelConnector):
    @property
    @abstractmethod
    def supported_types(self) -> set[IndicatorType]:
        raise NotImplementedError

    @abstractmethod
    def is_enabled(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    async def fetch_indicator(
        self,
        indicator: str,
        indicator_type: IndicatorType,
    ) -> dict[str, Any] | list[Any] | None:
        raise NotImplementedError

    async def fetch_data(self, cve_id: str) -> dict[str, Any] | None:
        raise NotImplementedError("Indicator connectors use fetch_indicator")

    async def investigate(
        self,
        indicator: str,
        indicator_type: IndicatorType,
    ) -> IndicatorResult:
        if indicator_type not in self.supported_types:
            return IndicatorResult(self.source, datetime.now(timezone.utc), None, supported=False)
        if not self.is_enabled():
            return IndicatorResult(self.source, datetime.now(timezone.utc), None, enabled=False)
        try:
            data = await self.fetch_indicator(indicator, indicator_type)
        except (httpx.HTTPError, json.JSONDecodeError) as exc:
            message = f"{type(exc).__name__}: {exc}"
            logger.warning("%s indicator lookup failed: %s", self.source, message)
            return IndicatorResult(
                self.source,
                datetime.now(timezone.utc),
                None,
                error=message,
            )
        return IndicatorResult(self.source, datetime.now(timezone.utc), data)
