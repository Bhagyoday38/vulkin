import asyncio
import hashlib
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.connectors.cisa_kev import CisaKevConnector
from app.connectors.epss import EpssConnector
from app.connectors.github_advisory import GitHubAdvisoryConnector
from app.connectors.nvd import NvdConnector
from app.core.config import Settings, get_settings
from app.models import CveRecord, IntelSnapshot, SourceEvidence
from app.services.intel import _cvss_and_summary, _epss_probability, _vendor_product

logger = logging.getLogger(__name__)


async def _snapshot(
    session,
    source: str,
    cve_id: str | None,
    data: dict | list,
) -> bool:
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)
    content_hash = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    previous = await session.scalar(
        select(IntelSnapshot)
        .where(
            IntelSnapshot.source == source,
            IntelSnapshot.cve_id == cve_id,
        )
        .order_by(desc(IntelSnapshot.observed_at))
        .limit(1)
    )
    changed = previous is None or previous.content_hash != content_hash
    session.add(
        IntelSnapshot(
            cve_id=cve_id,
            source=source,
            content_hash=content_hash,
            previous_hash=previous.content_hash if previous else None,
            changed=changed,
            data=data,
        )
    )
    return changed


async def sync_landscape(
    session_factory: async_sessionmaker,
    settings: Settings | None = None,
) -> dict[str, int]:
    config = settings or get_settings()
    now = datetime.now(timezone.utc)
    counts = {"new_cves": 0, "kev_entries": 0, "epss_snapshots": 0}
    nvd = NvdConnector(config)
    kev = CisaKevConnector(config)
    epss = EpssConnector(config)
    github = GitHubAdvisoryConnector(config)
    try:
        recent = await nvd.fetch_recent(now - timedelta(days=1), now, limit=100)
        kev_records = await kev.fetch_all()
        async with session_factory() as session:
            for entry in recent.get("vulnerabilities", []):
                cve = entry.get("cve", {})
                cve_id = cve.get("id")
                if not cve_id:
                    continue
                score, summary = _cvss_and_summary({"vulnerabilities": [entry]})
                vendor, product = _vendor_product({"vulnerabilities": [entry]})
                record = await session.get(CveRecord, cve_id)
                if record is None:
                    session.add(
                        CveRecord(
                            cve_id=cve_id,
                            summary=summary,
                            vendor=vendor,
                            product=product,
                            cvss_score=score,
                            risk_score=score or 0,
                            priority="High" if score and score >= 70 else "Medium" if score and score >= 40 else "Low",
                        )
                    )
                    counts["new_cves"] += 1
                else:
                    record.summary = summary or record.summary
                    record.vendor = vendor or record.vendor
                    record.product = product or record.product
                await _snapshot(session, "nvd-feed", cve_id, entry)
                session.add(
                    SourceEvidence(
                        cve_id=cve_id,
                        source="nvd",
                        fetched_at=now,
                        data={"vulnerabilities": [entry]},
                        raw_metadata={"feed": "recent-publications"},
                    )
                )
            recent_ids = [
                entry.get("cve", {}).get("id")
                for entry in recent.get("vulnerabilities", [])
                if entry.get("cve", {}).get("id")
            ]
            github_limit = 100 if config.github_token else 20
            semaphore = asyncio.Semaphore(5)

            async def fetch_advisory(cve_id: str):
                async with semaphore:
                    return cve_id, await github.collect(cve_id)

            for cve_id, result in await asyncio.gather(
                *(fetch_advisory(cve_id) for cve_id in recent_ids[:github_limit])
            ):
                if result.error or not result.data:
                    continue
                serialized = json.dumps(result.data, sort_keys=True, default=str).lower()
                if not any(term in serialized for term in ("proof of concept", "weaponized", "public exploit")):
                    continue
                await _snapshot(session, "github-advisory", cve_id, result.data)
                session.add(
                    SourceEvidence(
                        cve_id=cve_id,
                        source="github-advisory",
                        fetched_at=result.fetched_at,
                        data=result.data,
                        raw_metadata={"feed": "public-exploit-monitor"},
                    )
                )
            for entry in kev_records:
                cve_id = entry.get("cveID")
                if not cve_id:
                    continue
                record = await session.get(CveRecord, cve_id)
                if record is None:
                    record = CveRecord(cve_id=cve_id)
                    session.add(record)
                record.is_kev = True
                record.risk_score = 100
                record.priority = "Critical"
                record.patch_now = True
                await _snapshot(session, "cisa-kev", cve_id, entry)
                session.add(
                    SourceEvidence(
                        cve_id=cve_id,
                        source="cisa-kev",
                        fetched_at=now,
                        data=entry,
                        raw_metadata={"feed": "known-exploited-vulnerabilities"},
                    )
                )
                counts["kev_entries"] += 1

            tracked_ids = (
                await session.scalars(
                    select(CveRecord.cve_id).order_by(CveRecord.risk_score.desc()).limit(100)
                )
            ).all()
            if tracked_ids:
                epss_data = await epss.get_json(
                    "https://api.first.org/data/v1/epss",
                    params={"cve": ",".join(tracked_ids)},
                    ttl_seconds=900,
                )
                entries = epss_data.get("data", [])
                for entry in entries:
                    cve_id = entry.get("cve")
                    if not cve_id:
                        continue
                    await _snapshot(session, "first-epss", cve_id, entry)
                    session.add(
                        SourceEvidence(
                            cve_id=cve_id,
                            source="first-epss",
                            fetched_at=now,
                            data={"data": [entry]},
                            raw_metadata={"feed": "tracked-risk-scores"},
                        )
                    )
                    record = await session.get(CveRecord, cve_id)
                    if record:
                        record.epss_score = _epss_probability({"data": [entry]})
                    counts["epss_snapshots"] += 1
            await session.commit()
    finally:
        await nvd.close()
        await kev.close()
        await epss.close()
        await github.close()
    logger.info("Landscape sync complete: %s", counts)
    return counts


async def landscape_summary(session) -> dict[str, Any]:
    records = (await session.scalars(select(CveRecord))).all()
    recent_snapshots = (
        await session.scalars(
            select(IntelSnapshot).where(
                IntelSnapshot.observed_at >= datetime.now(timezone.utc) - timedelta(days=7)
            )
        )
    ).all()
    return {
        "total_cves": len(records),
        "kev_count": sum(record.is_kev for record in records),
        "critical_count": sum(record.priority == "Critical" for record in records),
        "recent_changes": sum(snapshot.changed for snapshot in recent_snapshots),
        "snapshots_last_7_days": len(recent_snapshots),
    }


async def epss_movers(session, limit: int = 25) -> list[dict[str, Any]]:
    ids = (
        await session.scalars(
            select(IntelSnapshot.cve_id)
            .where(IntelSnapshot.source == "first-epss", IntelSnapshot.cve_id.is_not(None))
            .distinct()
        )
    ).all()
    movers = []
    for cve_id in ids:
        history = (
            await session.scalars(
                select(IntelSnapshot)
                .where(IntelSnapshot.source == "first-epss", IntelSnapshot.cve_id == cve_id)
                .order_by(desc(IntelSnapshot.observed_at))
                .limit(2)
            )
        ).all()
        if len(history) < 2:
            continue
        current = _epss_probability({"data": [history[0].data]})
        previous = _epss_probability({"data": [history[1].data]})
        if current is None or previous is None:
            continue
        movers.append(
            {
                "cve_id": cve_id,
                "previous": previous,
                "current": current,
                "delta": round(current - previous, 6),
            }
        )
    return sorted(movers, key=lambda item: item["delta"], reverse=True)[:limit]


async def weekly_digest(session) -> dict[str, Any]:
    since = datetime.now(timezone.utc) - timedelta(days=7)
    changes = (
        await session.scalars(
            select(IntelSnapshot)
            .where(IntelSnapshot.observed_at >= since, IntelSnapshot.changed.is_(True))
            .order_by(desc(IntelSnapshot.observed_at))
            .limit(200)
        )
    ).all()
    movers = await epss_movers(session, limit=10)
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "changes": [
            {"cve_id": item.cve_id, "source": item.source, "observed_at": item.observed_at.isoformat()}
            for item in changes
        ],
        "epss_movers": movers,
    }
    lines = ["# Weekly Vulnerability Intelligence Digest", "", f"Generated: {report['generated_at']}", "", "## Intelligence changes"]
    lines.extend(
        f"- {change['cve_id'] or 'Feed'} ({change['source']}) at {change['observed_at']}"
        for change in report["changes"]
    )
    lines.extend(["", "## Top EPSS increases"])
    lines.extend(
        f"- {item['cve_id']}: {item['previous']:.4f} -> {item['current']:.4f} (delta {item['delta']:+.4f})"
        for item in movers
    )
    report["markdown"] = "\n".join(lines)
    return report
