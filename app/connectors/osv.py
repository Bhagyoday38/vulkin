from urllib.parse import quote
from typing import Any

import httpx

from app.connectors.base import BaseIntelConnector


class OsvConnector(BaseIntelConnector):
    @property
    def source(self) -> str:
        return "osv.dev"

    async def fetch_data(self, cve_id: str) -> dict[str, Any] | None:
        url = f"https://api.osv.dev/v1/vulns/{quote(cve_id, safe='')}"
        try:
            return await self.get_json(url)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return None
            raise

