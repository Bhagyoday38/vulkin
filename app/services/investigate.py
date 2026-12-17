import asyncio
import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.indicator_base import IndicatorType, detect_indicator_type
from app.connectors.indicator_providers import indicator_connectors
from app.core.config import Settings, get_settings
from app.models import IndicatorInvestigation

CVE_PATTERN = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,}\b", re.IGNORECASE)


def _find_cves(value: Any) -> set[str]:
    found = set()
    if isinstance(value, dict):
        for item in value.values():
            found.update(_find_cves(item))
    elif isinstance(value, list):
        for item in value:
            found.update(_find_cves(item))
    elif isinstance(value, str):
        found.update(match.upper() for match in CVE_PATTERN.findall(value))
    return found


async def investigate_indicator(
    indicator: str,
    session: AsyncSession,
    indicator_type: str | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    normalized = indicator.strip()
    detected_type = IndicatorType(indicator_type) if indicator_type else detect_indicator_type(normalized)
    if detected_type == IndicatorType.IP:
        import ipaddress

        normalized = str(ipaddress.ip_address(normalized))
    config = settings or get_settings()
    connectors = indicator_connectors(config)
    try:
        results = list(
            await asyncio.gather(
                *(connector.investigate(normalized, detected_type) for connector in connectors)
            )
        )
    finally:
        for connector in connectors:
            await connector.close()

    cves = sorted({cve for result in results for cve in _find_cves(result.data)})
    positive = sum(
        result.data is not None
        for result in results
        if result.enabled and result.supported and result.error is None
    )
    enabled_sources = sum(result.enabled and result.supported for result in results)
    report = {
        "indicator": normalized,
        "indicator_type": detected_type.value,
        "investigated_at": datetime.now(timezone.utc).isoformat(),
        "reputation": {
            "sources_with_matches": positive,
            "sources_queried": enabled_sources,
            "summary": "Matches found" if positive else "No matches reported by enabled sources",
        },
        "associated_cves": cves,
        "sources": [
            {
                "source": result.source,
                "enabled": result.enabled,
                "supported": result.supported,
                "fetched_at": result.fetched_at.isoformat(),
                "data": result.data,
                "error": result.error,
            }
            for result in results
        ],
    }
    session.add(
        IndicatorInvestigation(
            indicator=normalized,
            indicator_type=detected_type.value,
            report=report,
        )
    )
    await session.commit()
    return report
