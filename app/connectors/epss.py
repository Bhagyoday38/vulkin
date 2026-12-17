from typing import Any

from app.connectors.base import BaseIntelConnector


class EpssConnector(BaseIntelConnector):
    @property
    def source(self) -> str:
        return "first-epss"

    async def fetch_data(self, cve_id: str) -> dict[str, Any] | None:
        return await self.get_json(
            "https://api.first.org/data/v1/epss",
            params={"cve": cve_id},
        )

