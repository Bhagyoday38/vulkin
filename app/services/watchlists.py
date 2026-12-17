import hashlib
import json
import logging
import smtplib
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import Settings, get_settings
from app.models import (
    CveRecord,
    DecisionLedger,
    DependencyScan,
    IntelSnapshot,
    SourceEvidence,
    Watchlist,
)
from app.notifications.dispatch import dispatch_notification

logger = logging.getLogger(__name__)
WATCHLIST_TYPES = {"vendor", "product", "package", "CVE-ID"}


async def create_watchlist(
    session,
    name: str,
    item_type: str,
    item_value: str,
) -> Watchlist:
    if item_type not in WATCHLIST_TYPES:
        raise ValueError(f"item_type must be one of {sorted(WATCHLIST_TYPES)}")
    normalized = item_value.strip()
    if not normalized:
        raise ValueError("item_value cannot be empty")
    if item_type == "CVE-ID":
        from app.services.intel import normalize_cve_id

        normalized = normalize_cve_id(normalized)
    if item_type == "package" and not normalized.startswith("pkg:"):
        raise ValueError("package watchlist values must be PURLs")
    item = Watchlist(name=name, item_type=item_type, item_value=normalized)
    session.add(item)
    await session.commit()
    await session.refresh(item)
    return item


async def stale_decisions(session) -> list[DecisionLedger]:
    now = datetime.now(timezone.utc)
    return list(
        (
            await session.scalars(
                select(DecisionLedger)
                .where(
                    DecisionLedger.expires_at.is_not(None),
                    DecisionLedger.expires_at <= now,
                    DecisionLedger.status.in_(("Accepted", "Scheduled")),
                )
                .order_by(DecisionLedger.expires_at)
            )
        ).all()
    )


def _event_key(event: dict[str, Any]) -> str:
    encoded = json.dumps(event, sort_keys=True, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:64]


async def collect_alerts(session) -> list[dict[str, Any]]:
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    watchlists = (
        await session.scalars(select(Watchlist).where(Watchlist.enabled.is_(True)))
    ).all()
    cves = (await session.scalars(select(CveRecord))).all()
    snapshots = (
        await session.scalars(
            select(IntelSnapshot).where(
                IntelSnapshot.observed_at >= since,
                IntelSnapshot.changed.is_(True),
            )
        )
    ).all()
    scans = (await session.scalars(select(DependencyScan))).all()
    alerts: dict[str, dict[str, Any]] = {}

    def add(kind: str, cve_id: str | None, detail: str, data: dict | None = None) -> None:
        event = {"kind": kind, "cve_id": cve_id, "detail": detail, "data": data or {}}
        event["alert_key"] = _event_key(event)
        alerts[event["alert_key"]] = event

    for snapshot in snapshots:
        if snapshot.source == "cisa-kev":
            add("kev-addition", snapshot.cve_id, "Added to CISA Known Exploited Vulnerabilities")
        elif snapshot.source == "nvd-feed":
            record = next((item for item in cves if item.cve_id == snapshot.cve_id), None)
            for item in watchlists:
                matched = (
                    item.item_type == "CVE-ID" and item.item_value == snapshot.cve_id
                ) or (
                    item.item_type in {"vendor", "product"}
                    and record is not None
                    and item.item_value.lower()
                    in " ".join(
                        value or ""
                        for value in (record.summary, record.vendor, record.product)
                    ).lower()
                )
                if matched:
                    add("watchlist-cve", snapshot.cve_id, f"New CVE matched {item.name}")
    for cve_id in {item.cve_id for item in snapshots if item.source == "first-epss"}:
        history = (
            await session.scalars(
                select(IntelSnapshot)
                .where(IntelSnapshot.source == "first-epss", IntelSnapshot.cve_id == cve_id)
                .order_by(desc(IntelSnapshot.observed_at))
                .limit(2)
            )
        ).all()
        if len(history) == 2:
            current = float(history[0].data.get("epss", 0))
            previous = float(history[1].data.get("epss", 0))
            if current >= 0.7 and current - previous >= 0.2:
                add(
                    "epss-spike",
                    cve_id,
                    f"EPSS increased from {previous:.3f} to {current:.3f}",
                    {"previous": previous, "current": current},
                )

    github_evidence = (
        await session.scalars(
            select(SourceEvidence).where(
                SourceEvidence.source == "github-advisory",
                SourceEvidence.fetched_at >= since,
                SourceEvidence.data.is_not(None),
            )
        )
    ).all()
    for item in github_evidence:
        serialized = json.dumps(item.data, sort_keys=True, default=str).lower()
        if "proof of concept" in serialized or "weaponized" in serialized or "public exploit" in serialized:
            add("public-exploit", item.cve_id, "New public exploit evidence was recorded")

    for scan in scans:
        for finding in scan.findings:
            if finding.get("fixed_versions"):
                add(
                    "fixed-version",
                    finding.get("cve_id"),
                    f"A fixed version is available for {finding.get('purl')}",
                    {"fixed_versions": finding["fixed_versions"]},
                )
            for item in watchlists:
                if item.item_type == "package" and finding.get("purl") == item.item_value:
                    add(
                        "watchlist-package",
                        finding.get("cve_id"),
                        f"Vulnerability found for watched package {item.name}",
                        {"purl": item.item_value},
                    )

    for decision in await stale_decisions(session):
        add(
            "stale-decision",
            decision.cve_id,
            f"{decision.status} decision {decision.id} expired on {decision.expires_at.isoformat()}",
            {"decision_id": decision.id, "owner": decision.owner},
        )
    return list(alerts.values())


def _configured_channels(settings: Settings) -> list[str]:
    channels = []
    if settings.smtp_host and settings.smtp_sender and settings.alert_email_recipient:
        channels.append("email")
    if settings.slack_webhook_url:
        channels.append("slack")
    if settings.teams_webhook_url:
        channels.append("teams")
    if settings.mattermost_webhook_url:
        channels.append("mattermost")
    if settings.generic_webhook_url and settings.generic_webhook_secret:
        channels.append("webhook")
    return channels


async def run_watchlist_diff(
    session_factory: async_sessionmaker,
    settings: Settings | None = None,
) -> int:
    config = settings or get_settings()
    sent = 0
    async with session_factory() as session:
        alerts = await collect_alerts(session)
        channels = _configured_channels(config)
        if alerts and not channels:
            logger.warning("Watchlist alerts found, but no notification channels are configured")
        for alert in alerts:
            subject = f"CVE Intel alert: {alert['kind']} {alert['cve_id'] or ''}".strip()
            message = alert["detail"]
            for channel in channels:
                try:
                    await dispatch_notification(
                        session,
                        channel,
                        subject,
                        message,
                        alert,
                        config,
                        alert_key=alert["alert_key"],
                    )
                    sent += 1
                except (httpx.HTTPError, OSError, RuntimeError, ValueError, smtplib.SMTPException):
                    continue
    return sent
