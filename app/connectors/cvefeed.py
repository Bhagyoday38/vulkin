from typing import Any
from urllib.parse import quote

import httpx

from app.connectors.base import BaseIntelConnector, ConnectorResponseError


class CveFeedConnector(BaseIntelConnector):
    @property
    def source(self) -> str:
        return "cvefeed.io"

    async def fetch_data(self, cve_id: str) -> dict[str, Any] | None:
        url = f"https://cvefeed.io/api/vulnerability/{quote(cve_id, safe='')}/"
        try:
            data = await self.get_json(
                url,
                throttle_seconds=self.settings.cvefeed_request_interval_seconds,
                throttle_key="cvefeed.io",
            )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return None
            raise

        if not isinstance(data, dict) or not isinstance(data.get("id"), str):
            raise ConnectorResponseError("CVEFeed returned an invalid vulnerability response")
        if data["id"].upper() != cve_id.upper():
            raise ConnectorResponseError("CVEFeed returned a different CVE identifier")
        return data
