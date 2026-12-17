import asyncio
import re
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors import (
    CisaKevConnector,
    CveOrgConnector,
    CveFeedConnector,
    EnisaEuvdConnector,
    EpssConnector,
    GitHubAdvisoryConnector,
    NvdConnector,
    OsvConnector,
)
from app.connectors.base import BaseIntelConnector, ConnectorResult
from app.core.config import Settings, get_settings
from app.models import CveRecord, SearchHistory, SourceEvidence

CVE_ID_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")


def normalize_cve_id(cve_id: str) -> str:
    normalized = cve_id.strip().upper()
    if not CVE_ID_PATTERN.fullmatch(normalized):
        raise ValueError("CVE ID must match CVE-YYYY-NNNN or CVE-YYYY-NNNNN...")
    return normalized


def _nvd_cve_data(data: dict | list | None) -> dict | None:
    if not isinstance(data, dict):
        return None
    vulnerabilities = data.get("vulnerabilities")
    if isinstance(vulnerabilities, list) and vulnerabilities:
        item = vulnerabilities[0]
        if isinstance(item, dict):
            cve = item.get("cve")
            return cve if isinstance(cve, dict) else None
    return None


def _cvss_and_summary(data: dict | list | None) -> tuple[float | None, str | None]:
    cve = _nvd_cve_data(data)
    if cve is None and isinstance(data, dict):
        cve = data
    if cve is None:
        return None, None

    summary = None
    descriptions = cve.get("descriptions")
    if isinstance(descriptions, list):
        for description in descriptions:
            if (
                isinstance(description, dict)
                and description.get("lang") == "en"
                and isinstance(description.get("value"), str)
                and description["value"]
            ):
                summary = description["value"]
                break
        if summary is None:
            summary = next(
                (
                    description["value"]
                    for description in descriptions
                    if isinstance(description, dict)
                    and isinstance(description.get("value"), str)
                    and description["value"]
                ),
                None,
            )
    if summary is None:
        summary = _cvefeed_summary(cve)

    metrics = cve.get("metrics", {})
    scores: list[float] = []
    if isinstance(metrics, dict):
        for metric_name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_values = metrics.get(metric_name, [])
            if not isinstance(metric_values, list):
                continue
            for metric in metric_values:
                if not isinstance(metric, dict):
                    continue
                cvss_data = metric.get("cvssData")
                score = cvss_data.get("baseScore") if isinstance(cvss_data, dict) else None
                if isinstance(score, (int, float)) and 0 <= score <= 10:
                    scores.append(float(score) * 10)
    direct_score = cve.get("cvss_score")
    if isinstance(direct_score, (int, float)) and 0 <= direct_score <= 10:
        scores.append(float(direct_score) * 10)
    return (max(scores) if scores else None), summary


def _vendor_product(data: dict | list | None) -> tuple[str | None, str | None]:
    cve = _nvd_cve_data(data)
    if cve is None and isinstance(data, dict):
        cve = data
    if cve is None:
        return None, None
    configurations = cve.get("configurations", [])
    if not isinstance(configurations, list):
        configurations = []
    for configuration in configurations:
        if not isinstance(configuration, dict):
            continue
        nodes = configuration.get("nodes", [])
        if not isinstance(nodes, list):
            continue
        for node in nodes:
            if not isinstance(node, dict):
                continue
            matches = node.get("cpeMatch", [])
            if not isinstance(matches, list):
                continue
            for match in matches:
                if not isinstance(match, dict):
                    continue
                criteria = match.get("criteria", "")
                if not isinstance(criteria, str):
                    continue
                fields = criteria.split(":")
                if len(fields) >= 6 and fields[0] == "cpe" and fields[1] == "2.3":
                    vendor, product = fields[3], fields[4]
                    if vendor != "*" and product != "*":
                        return vendor.replace("\\:", ":"), product.replace("\\:", ":")
    affected_products = cve.get("affected_products", [])
    if isinstance(affected_products, list):
        for item in affected_products:
            if not isinstance(item, dict):
                continue
            vendor_data = item.get("vendor")
            vendor = vendor_data.get("name") if isinstance(vendor_data, dict) else None
            product = item.get("name")
            if (
                isinstance(vendor, str)
                and vendor.strip()
                and isinstance(product, str)
                and product.strip()
            ):
                return vendor, product
    return None, None


def _cvefeed_summary(data: dict | list | None) -> str | None:
    if not isinstance(data, dict):
        return None
    for key in ("description", "title"):
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _epss_probability(data: dict | list | None) -> float | None:
    if not isinstance(data, dict):
        return None
    entries = data.get("data", [])
    if not entries or not isinstance(entries[0], dict):
        return None
    try:
        value = float(entries[0]["epss"])
    except (KeyError, TypeError, ValueError):
        return None
    return min(max(value, 0.0), 1.0)


def _baseline_score(
    cvss_score: float | None,
    epss_score: float | None,
    is_kev: bool,
) -> float:
    signals = [
        score
        for score in (
            cvss_score,
            epss_score * 100 if epss_score is not None else None,
        )
        if score is not None
    ]
    if is_kev:
        signals.append(100.0)
    return round(max(signals, default=0.0), 2)


def _priority(score: float) -> str:
    if score >= 90:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def _connectors(settings: Settings) -> list[BaseIntelConnector]:
    return [
        NvdConnector(settings),
        CveOrgConnector(settings),
        EpssConnector(settings),
        CisaKevConnector(settings),
        OsvConnector(settings),
        CveFeedConnector(settings),
        GitHubAdvisoryConnector(settings),
        EnisaEuvdConnector(settings),
    ]


async def lookup_cve(
    cve_id: str,
    session: AsyncSession,
    settings: Settings | None = None,
) -> dict:
    normalized_id = normalize_cve_id(cve_id)
    active_settings = settings or get_settings()
    connectors = _connectors(active_settings)
    try:
        results = await _collect_all(connectors, normalized_id)
    finally:
        for connector in connectors:
            await connector.close()

    by_source = {result.source: result for result in results}
    cvss_score, summary = _cvss_and_summary(by_source["nvd"].data)
    vendor, product = _vendor_product(by_source["nvd"].data)
    cvefeed_data = by_source["cvefeed.io"].data
    cvefeed_score, cvefeed_summary = _cvss_and_summary(cvefeed_data)
    if cvss_score is None:
        cvss_score = cvefeed_score
    if summary is None:
        summary = cvefeed_summary
    if vendor is None or product is None:
        feed_vendor, feed_product = _vendor_product(cvefeed_data)
        vendor = vendor or feed_vendor
        product = product or feed_product
    epss_score = _epss_probability(by_source["first-epss"].data)
    is_kev = by_source["cisa-kev"].data is not None
    risk_score = _baseline_score(cvss_score, epss_score, is_kev)
    priority = _priority(risk_score)
    fetched_at = datetime.now(timezone.utc)

    record = await session.get(CveRecord, normalized_id)
    if record is None:
        record = CveRecord(cve_id=normalized_id)
        session.add(record)
    record.summary = summary
    record.vendor = vendor
    record.product = product
    record.cvss_score = cvss_score
    record.epss_score = epss_score
    record.is_kev = is_kev
    record.risk_score = risk_score
    record.priority = priority
    record.last_fetched_at = fetched_at

    evidence_rows = []
    for result in results:
        evidence = SourceEvidence(
            cve_id=normalized_id,
            source=result.source,
            fetched_at=result.fetched_at,
            data=result.data,
            raw_metadata=result.raw_metadata,
            error=result.error,
        )
        session.add(evidence)
        evidence_rows.append(evidence)
    from app.services.scoring import _score_record, load_risk_policy

    scoring = _score_record(evidence_rows, load_risk_policy(active_settings))
    risk_score = scoring["risk_score"]
    priority = scoring["priority"]
    record.risk_score = risk_score
    record.priority = priority
    record.confidence_score = scoring["confidence_score"]
    record.patch_now = scoring["patch_now"]
    record.is_kev = scoring["is_kev"]
    record.scoring_metadata = {
        "signals": scoring["signals"],
        "boosters": scoring["boosters"],
        "source_agreement": scoring["source_agreement"],
        "freshness": scoring["freshness"],
    }
    session.add(
        SearchHistory(
            cve_id=normalized_id,
            risk_score=risk_score,
            sources_queried=[result.source for result in results],
        )
    )
    await session.commit()

    return {
        "cve_id": normalized_id,
        "summary": summary,
        "vendor": vendor,
        "product": product,
        "cvss_score": cvss_score,
        "epss_score": epss_score,
        "is_kev": is_kev,
        "risk_score": risk_score,
        "priority": priority,
        "confidence_score": scoring["confidence_score"],
        "patch_now": scoring["patch_now"],
        "scoring_metadata": record.scoring_metadata,
        "fetched_at": fetched_at,
        "sources": results,
    }


async def _collect_all(
    connectors: list[BaseIntelConnector],
    cve_id: str,
) -> list[ConnectorResult]:
    return list(
        await asyncio.gather(
            *(connector.collect(cve_id) for connector in connectors)
        )
    )

