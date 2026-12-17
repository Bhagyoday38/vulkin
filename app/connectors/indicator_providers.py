import base64
from typing import Any
from urllib.parse import quote, urlsplit

from app.connectors.indicator_base import IndicatorConnector, IndicatorType


class VirusTotalConnector(IndicatorConnector):
    @property
    def source(self) -> str:
        return "virustotal"

    @property
    def supported_types(self) -> set[IndicatorType]:
        return set(IndicatorType)

    def is_enabled(self) -> bool:
        return bool(self.settings.virustotal_api_key)

    async def fetch_indicator(self, indicator: str, indicator_type: IndicatorType) -> dict[str, Any]:
        resource = {
            IndicatorType.IP: "ip_addresses",
            IndicatorType.DOMAIN: "domains",
            IndicatorType.FILE_HASH: "files",
            IndicatorType.URL: "urls",
        }[indicator_type]
        identifier = indicator
        if indicator_type == IndicatorType.URL:
            identifier = base64.urlsafe_b64encode(indicator.encode()).decode().rstrip("=")
        return await self.get_json(
            f"https://www.virustotal.com/api/v3/{resource}/{quote(identifier, safe='')}",
            headers={"x-apikey": self.settings.virustotal_api_key or ""},
        )


class AbuseIPDBConnector(IndicatorConnector):
    @property
    def source(self) -> str:
        return "abuseipdb"

    @property
    def supported_types(self) -> set[IndicatorType]:
        return {IndicatorType.IP}

    def is_enabled(self) -> bool:
        return bool(self.settings.abuseipdb_api_key)

    async def fetch_indicator(self, indicator: str, indicator_type: IndicatorType) -> dict[str, Any]:
        return await self.get_json(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": indicator, "maxAgeInDays": 90},
            headers={
                "Key": self.settings.abuseipdb_api_key or "",
                "Accept": "application/json",
            },
        )


class GreyNoiseConnector(IndicatorConnector):
    @property
    def source(self) -> str:
        return "greynoise"

    @property
    def supported_types(self) -> set[IndicatorType]:
        return {IndicatorType.IP}

    def is_enabled(self) -> bool:
        return bool(self.settings.greynoise_api_key)

    async def fetch_indicator(self, indicator: str, indicator_type: IndicatorType) -> dict[str, Any]:
        return await self.get_json(
            f"https://api.greynoise.io/v3/community/{quote(indicator, safe='')}",
            headers={"key": self.settings.greynoise_api_key or ""},
        )


class ShodanConnector(IndicatorConnector):
    @property
    def source(self) -> str:
        return "shodan"

    @property
    def supported_types(self) -> set[IndicatorType]:
        return {IndicatorType.IP}

    def is_enabled(self) -> bool:
        return bool(self.settings.shodan_api_key)

    async def fetch_indicator(self, indicator: str, indicator_type: IndicatorType) -> dict[str, Any]:
        return await self.get_json(
            f"https://api.shodan.io/shodan/host/{quote(indicator, safe='')}",
            params={"key": self.settings.shodan_api_key},
        )


class MalwareBazaarConnector(IndicatorConnector):
    @property
    def source(self) -> str:
        return "malwarebazaar"

    @property
    def supported_types(self) -> set[IndicatorType]:
        return {IndicatorType.FILE_HASH}

    def is_enabled(self) -> bool:
        return True

    async def fetch_indicator(self, indicator: str, indicator_type: IndicatorType) -> dict[str, Any]:
        headers = {}
        if self.settings.malwarebazaar_api_key:
            headers["Auth-Key"] = self.settings.malwarebazaar_api_key
        return await self.post_form(
            "https://mb-api.abuse.ch/api/v1/",
            form_data={"query": "get_info", "hash": indicator},
            headers=headers,
        )


class ThreatFoxConnector(IndicatorConnector):
    @property
    def source(self) -> str:
        return "threatfox"

    @property
    def supported_types(self) -> set[IndicatorType]:
        return set(IndicatorType)

    def is_enabled(self) -> bool:
        return True

    async def fetch_indicator(self, indicator: str, indicator_type: IndicatorType) -> dict[str, Any]:
        headers = {}
        if self.settings.threatfox_api_key:
            headers["Auth-Key"] = self.settings.threatfox_api_key
        return await self.post_form(
            "https://threatfox-api.abuse.ch/api/v1/",
            form_data={"query": "search_ioc", "search_term": indicator},
            headers=headers,
        )


class URLScanConnector(IndicatorConnector):
    @property
    def source(self) -> str:
        return "urlscan"

    @property
    def supported_types(self) -> set[IndicatorType]:
        return {IndicatorType.DOMAIN, IndicatorType.URL}

    def is_enabled(self) -> bool:
        return bool(self.settings.urlscan_api_key)

    async def fetch_indicator(self, indicator: str, indicator_type: IndicatorType) -> dict[str, Any]:
        value = urlsplit(indicator).hostname if indicator_type == IndicatorType.URL else indicator
        return await self.get_json(
            "https://urlscan.io/api/v1/search/",
            params={"q": f"domain:{value}"},
            headers={"api-key": self.settings.urlscan_api_key or ""},
        )


class CirclConnector(IndicatorConnector):
    @property
    def source(self) -> str:
        return "circl-hashlookup"

    @property
    def supported_types(self) -> set[IndicatorType]:
        return {IndicatorType.FILE_HASH}

    def is_enabled(self) -> bool:
        return True

    async def fetch_indicator(self, indicator: str, indicator_type: IndicatorType) -> dict[str, Any]:
        algorithm = {32: "md5", 40: "sha1", 64: "sha256"}[len(indicator)]
        return await self.get_json(
            f"https://hashlookup.circl.lu/lookup/{algorithm}/{indicator}"
        )


class CertificateTransparencyConnector(IndicatorConnector):
    @property
    def source(self) -> str:
        return "crt.sh"

    @property
    def supported_types(self) -> set[IndicatorType]:
        return {IndicatorType.DOMAIN}

    def is_enabled(self) -> bool:
        return True

    async def fetch_indicator(self, indicator: str, indicator_type: IndicatorType) -> list[Any]:
        return await self.get_json(
            "https://crt.sh/",
            params={"q": f"%.{indicator}", "output": "json"},
            ttl_seconds=3600,
        )


def indicator_connectors(settings):
    return [
        VirusTotalConnector(settings),
        AbuseIPDBConnector(settings),
        GreyNoiseConnector(settings),
        ShodanConnector(settings),
        MalwareBazaarConnector(settings),
        ThreatFoxConnector(settings),
        URLScanConnector(settings),
        CirclConnector(settings),
        CertificateTransparencyConnector(settings),
    ]
