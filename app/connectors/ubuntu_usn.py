from typing import Any

from app.connectors.base import BaseIntelConnector


class UbuntuUsnConnector(BaseIntelConnector):
    @property
    def source(self) -> str:
        return "ubuntu-usn"

    async def fetch_data(self, cve_id: str) -> dict[str, Any] | None:
        return await self.get_json(f"https://ubuntu.com/security/cves/{cve_id}.json")

