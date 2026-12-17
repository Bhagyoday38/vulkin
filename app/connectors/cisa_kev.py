from typing import Any

from app.connectors.base import BaseIntelConnector


class CisaKevConnector(BaseIntelConnector):
    @property
    def source(self) -> str:
        return "cisa-kev"

    async def fetch_data(self, cve_id: str) -> dict[str, Any] | None:
        vulnerabilities = await self.fetch_all()
        return next(
            (item for item in vulnerabilities if item.get("cveID", "").upper() == cve_id),
            None,
        )

    async def fetch_all(self) -> list[dict[str, Any]]:
        feed = await self.get_json(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            ttl_seconds=3600,
        )
        return feed.get("vulnerabilities", [])

