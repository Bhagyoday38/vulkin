from typing import Any
from datetime import datetime

from app.connectors.base import BaseIntelConnector


class NvdConnector(BaseIntelConnector):
    @property
    def source(self) -> str:
        return "nvd"

    async def fetch_data(self, cve_id: str) -> dict[str, Any] | None:
        headers = {}
        if self.settings.nvd_api_key:
            headers["apiKey"] = self.settings.nvd_api_key
        return await self.get_json(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"cveId": cve_id},
            headers=headers,
            throttle_seconds=self.settings.nvd_request_interval_seconds,
            throttle_key="nvd",
        )

    async def fetch_recent(
        self,
        start: datetime,
        end: datetime,
        limit: int = 100,
    ) -> dict[str, Any]:
        headers = {}
        if self.settings.nvd_api_key:
            headers["apiKey"] = self.settings.nvd_api_key
        return await self.get_json(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={
                "pubStartDate": start.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                "pubEndDate": end.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                "resultsPerPage": min(max(limit, 1), 100),
            },
            headers=headers,
            ttl_seconds=900,
            throttle_seconds=self.settings.nvd_request_interval_seconds,
            throttle_key="nvd",
        )

