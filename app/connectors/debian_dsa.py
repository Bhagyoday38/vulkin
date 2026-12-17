from typing import Any

from app.connectors.base import BaseIntelConnector


class DebianDsaConnector(BaseIntelConnector):
    @property
    def source(self) -> str:
        return "debian-dsa"

    async def fetch_data(self, cve_id: str) -> dict[str, Any] | None:
        feed = await self.get_json(
            "https://security-tracker.debian.org/tracker/data/json",
            ttl_seconds=3600,
        )
        matches = {}
        for package_name, package_data in feed.items():
            if cve_id in package_data:
                matches[package_name] = package_data[cve_id]
        return {"cve_id": cve_id, "packages": matches} if matches else None

