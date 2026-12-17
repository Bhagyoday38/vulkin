from typing import Any

from app.connectors.base import BaseIntelConnector


class GitHubAdvisoryConnector(BaseIntelConnector):
    @property
    def source(self) -> str:
        return "github-advisory"

    async def fetch_data(self, cve_id: str) -> list[Any] | None:
        headers = {"Accept": "application/vnd.github+json"}
        if self.settings.github_token:
            headers["Authorization"] = f"Bearer {self.settings.github_token}"
        return await self.get_json(
            "https://api.github.com/advisories",
            params={"cve_id": cve_id},
            headers=headers,
        )

