from typing import Any

from app.connectors.base import BaseIntelConnector


class MsrcConnector(BaseIntelConnector):
    @property
    def source(self) -> str:
        return "microsoft-msrc"

    async def fetch_data(self, cve_id: str) -> dict[str, Any] | list[Any] | None:
        return await self.get_json(
            f"https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/{cve_id}",
            headers={"Accept": "application/json"},
        )

