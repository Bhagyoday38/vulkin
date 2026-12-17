from typing import Any

from app.connectors.base import BaseIntelConnector


class CveOrgConnector(BaseIntelConnector):
    @property
    def source(self) -> str:
        return "cve.org"

    async def fetch_data(self, cve_id: str) -> dict[str, Any] | None:
        return await self.get_json(f"https://cveawg.mitre.org/api/cve/{cve_id}")

