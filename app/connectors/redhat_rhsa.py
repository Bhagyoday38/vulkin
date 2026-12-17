from typing import Any

from app.connectors.base import BaseIntelConnector


class RedHatRhsaConnector(BaseIntelConnector):
    @property
    def source(self) -> str:
        return "redhat-rhsa"

    async def fetch_data(self, cve_id: str) -> dict[str, Any] | None:
        return await self.get_json(
            f"https://access.redhat.com/hydra/rest/securitydata/cve/{cve_id}.json"
        )

