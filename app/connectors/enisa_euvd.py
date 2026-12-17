from typing import Any

from app.connectors.base import BaseIntelConnector


class EnisaEuvdConnector(BaseIntelConnector):
    @property
    def source(self) -> str:
        return "enisa-euvd"

    async def fetch_data(self, cve_id: str) -> dict[str, Any] | list[Any] | None:
        return await self.get_json(
            "https://euvdservices.enisa.europa.eu/api/search",
            params={"text": cve_id},
        )

