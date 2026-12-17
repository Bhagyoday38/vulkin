import asyncio
import unittest

import httpx

from app.connectors.cvefeed import CveFeedConnector
from app.core.config import Settings


class CveFeedConnectorTests(unittest.TestCase):
    def test_fetches_public_cve_record_with_provider_throttle(self) -> None:
        async def run() -> None:
            settings = Settings.model_construct(cvefeed_request_interval_seconds=4.1)
            connector = CveFeedConnector(settings)
            payload = {"id": "CVE-2024-3094", "description": "XZ vulnerability"}
            calls = []

            async def get_json(url: str, **kwargs: object) -> dict[str, str]:
                calls.append((url, kwargs))
                return payload

            connector.get_json = get_json
            result = await connector.fetch_data("CVE-2024-3094")

            self.assertEqual(result, payload)
            self.assertEqual(
                calls,
                [(
                    "https://cvefeed.io/api/vulnerability/CVE-2024-3094/",
                    {"throttle_seconds": 4.1, "throttle_key": "cvefeed.io"},
                )],
            )

        asyncio.run(run())

    def test_not_found_is_a_valid_no_result(self) -> None:
        async def run() -> None:
            connector = CveFeedConnector(
                Settings.model_construct(cvefeed_request_interval_seconds=4.1)
            )
            request = httpx.Request(
                "GET",
                "https://cvefeed.io/api/vulnerability/CVE-2024-9999/",
            )
            response = httpx.Response(404, request=request)

            async def get_json(*args: object, **kwargs: object) -> None:
                raise httpx.HTTPStatusError(
                    "not found",
                    request=request,
                    response=response,
                )

            connector.get_json = get_json
            self.assertIsNone(await connector.fetch_data("CVE-2024-9999"))

        asyncio.run(run())

    def test_invalid_provider_payload_is_attributed_as_an_error(self) -> None:
        async def run() -> None:
            connector = CveFeedConnector(
                Settings.model_construct(cvefeed_request_interval_seconds=4.1)
            )

            async def get_json(*args: object, **kwargs: object) -> dict[str, str]:
                return {"id": "CVE-2024-0001"}

            connector.get_json = get_json
            result = await connector.collect("CVE-2024-3094")

            self.assertIsNone(result.data)
            self.assertEqual(
                result.error,
                "ConnectorResponseError: CVEFeed returned a different CVE identifier",
            )

        asyncio.run(run())
