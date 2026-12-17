import json
import smtplib
import tarfile
from datetime import datetime
from pathlib import Path

import httpx
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.schemas import CveIntelResponse
from app.core.database import get_session
from app.models import Asset, CveRecord, DecisionLedger, DependencyScan, InstalledSoftware
from app.services.intel import lookup_cve, normalize_cve_id
from app.services.landscape import epss_movers, landscape_summary, weekly_digest
from app.scanners.dependencies.service import scan_dependency_bytes, to_cyclonedx
from app.scanners.assets import inspect_container_tarball, store_asset_inventory
from app.services.remediation import build_remediation_runbook, render_runbook_markdown
from app.services.investigate import investigate_indicator
from app.models import Watchlist
from app.services.watchlists import create_watchlist, stale_decisions
from app.notifications.dispatch import dispatch_notification
from app.services.scoring import recalculate_risk
from app.services.spreadsheet import build_cve_workbook

router = APIRouter()


class RiskRecalculateRequest(BaseModel):
    cve_ids: list[str] | None = Field(default=None, max_length=1000)


class RemediationRequest(BaseModel):
    product: str = Field(min_length=1, max_length=512)
    current_version: str = Field(min_length=1, max_length=256)
    cve_id: str
    os_distro: str = Field(min_length=1, max_length=128)


class DecisionRequest(BaseModel):
    cve_id: str
    status: str
    rationale: str = Field(min_length=1, max_length=10000)
    owner: str | None = Field(default=None, max_length=256)
    expires_at: datetime | None = None


class SoftwareInventoryItem(BaseModel):
    name: str = Field(min_length=1, max_length=512)
    version: str = Field(min_length=1, max_length=256)
    ecosystem: str | None = Field(default=None, max_length=64)
    purl: str | None = Field(default=None, max_length=1024)
    cpe: str | None = Field(default=None, max_length=1024)
    source: str | None = Field(default=None, max_length=64)
    fetched_at: datetime | None = None


class AssetInventoryRequest(BaseModel):
    name: str = Field(min_length=1, max_length=256)
    platform: str | None = Field(default=None, max_length=128)
    asset_type: str = Field(default="host", max_length=64)
    source: str = Field(default="external-import", max_length=64)
    metadata: dict = Field(default_factory=dict)
    software: list[SoftwareInventoryItem]


class WatchlistRequest(BaseModel):
    name: str = Field(min_length=1, max_length=256)
    item_type: str
    item_value: str = Field(min_length=1, max_length=1024)


class NotificationRequest(BaseModel):
    channel: str
    subject: str = Field(min_length=1, max_length=512)
    message: str = Field(min_length=1, max_length=10000)
    payload: dict = Field(default_factory=dict)


class IndicatorInvestigationRequest(BaseModel):
    indicator: str = Field(min_length=1, max_length=2048)
    indicator_type: str | None = Field(default=None, pattern="^(IP|Domain|FileHash|URL)$")


@router.get("/cve/{cve_id}", response_model=CveIntelResponse)
async def get_cve_intelligence(
    cve_id: str,
    session: AsyncSession = Depends(get_session),
) -> dict:
    try:
        normalized_id = normalize_cve_id(cve_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return await lookup_cve(normalized_id, session)


@router.get("/cves/export.xlsx")
async def export_cves(
    cve_ids: list[str] | None = Query(default=None, max_length=100),
    session: AsyncSession = Depends(get_session),
) -> Response:
    normalized_ids = None
    if cve_ids is not None:
        try:
            normalized_ids = list(dict.fromkeys(normalize_cve_id(cve_id) for cve_id in cve_ids))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if not normalized_ids:
            raise HTTPException(status_code=422, detail="Provide at least one CVE ID to export.")

    statement = select(CveRecord).options(selectinload(CveRecord.evidence))
    if normalized_ids is not None:
        statement = statement.where(CveRecord.cve_id.in_(normalized_ids))
    records = (
        await session.scalars(statement.order_by(CveRecord.cve_id))
    ).all()
    workbook = build_cve_workbook(records)
    return Response(
        content=workbook.getvalue(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="cve-intel.xlsx"'},
    )


@router.post("/risk/recalculate")
async def recalculate_risk_scores(
    payload: RiskRecalculateRequest,
    session: AsyncSession = Depends(get_session),
) -> dict:
    return {"updated": await recalculate_risk(session, payload.cve_ids)}


@router.get("/vulnerabilities/ranked")
async def get_ranked_vulnerabilities(
    limit: int = Query(default=100, ge=1, le=1000),
    session: AsyncSession = Depends(get_session),
) -> list[dict]:
    records = (
        await session.scalars(
            select(CveRecord).order_by(CveRecord.risk_score.desc()).limit(limit)
        )
    ).all()
    return [
        {
            "cve_id": record.cve_id,
            "risk_score": record.risk_score,
            "priority": record.priority,
            "confidence_score": record.confidence_score,
            "patch_now": record.patch_now,
            "summary": record.summary,
        }
        for record in records
    ]


@router.get("/landscape/summary")
async def get_landscape_summary(
    session: AsyncSession = Depends(get_session),
) -> dict:
    return await landscape_summary(session)


@router.get("/landscape/epss-movers")
async def get_epss_movers(
    limit: int = Query(default=25, ge=1, le=100),
    session: AsyncSession = Depends(get_session),
) -> list[dict]:
    return await epss_movers(session, limit)


@router.get("/landscape/weekly-digest")
async def get_weekly_digest(
    session: AsyncSession = Depends(get_session),
) -> dict:
    return await weekly_digest(session)


@router.post("/scan/dependencies")
async def scan_dependencies(
    file: UploadFile = File(...),
    session: AsyncSession = Depends(get_session),
) -> dict:
    filename = Path(file.filename or "uploaded").name
    content = await file.read(10 * 1024 * 1024 + 1)
    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Dependency file exceeds 10 MiB")
    try:
        result = await scan_dependency_bytes(filename, content, session)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=502, detail=f"Provider returned invalid JSON: {exc}") from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Intelligence provider request failed: {exc}") from exc
    return {"scan": result, "cyclonedx": to_cyclonedx(result)}


@router.post("/remediation/runbook")
async def create_remediation_runbook(payload: RemediationRequest) -> dict:
    try:
        cve_id = normalize_cve_id(payload.cve_id)
        runbook = await build_remediation_runbook(
            product=payload.product,
            current_version=payload.current_version,
            cve_id=cve_id,
            os_distro=payload.os_distro,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"runbook": runbook, "markdown": render_runbook_markdown(runbook)}


@router.post("/remediation/decisions")
async def create_remediation_decision(
    payload: DecisionRequest,
    session: AsyncSession = Depends(get_session),
) -> dict:
    statuses = {"Accepted", "Mitigated", "Scheduled", "False Positive"}
    try:
        cve_id = normalize_cve_id(payload.cve_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if payload.status not in statuses:
        raise HTTPException(status_code=422, detail=f"status must be one of {sorted(statuses)}")
    if await session.get(CveRecord, cve_id) is None:
        raise HTTPException(status_code=404, detail=f"CVE record not found: {cve_id}")
    decision = DecisionLedger(
        cve_id=cve_id,
        status=payload.status,
        rationale=payload.rationale,
        owner=payload.owner,
        expires_at=payload.expires_at,
    )
    session.add(decision)
    await session.commit()
    await session.refresh(decision)
    return {
        "id": decision.id,
        "cve_id": decision.cve_id,
        "status": decision.status,
        "rationale": decision.rationale,
        "owner": decision.owner,
        "expires_at": decision.expires_at,
    }


@router.post("/assets/inventory")
async def import_asset_inventory(
    payload: AssetInventoryRequest,
    session: AsyncSession = Depends(get_session),
) -> dict:
    try:
        return await store_asset_inventory(
            session,
            payload.model_dump(mode="python"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/assets/container-image")
async def import_container_image(
    file: UploadFile = File(...),
    session: AsyncSession = Depends(get_session),
) -> dict:
    raw = await file.read(250 * 1024 * 1024 + 1)
    if len(raw) > 250 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Container image tarball exceeds 250 MiB")
    try:
        inventory = inspect_container_tarball(raw)
        return await store_asset_inventory(session, inventory)
    except (ValueError, OSError, tarfile.TarError) as exc:
        raise HTTPException(status_code=422, detail=f"Invalid container image archive: {exc}") from exc


@router.post("/watchlists")
async def add_watchlist(
    payload: WatchlistRequest,
    session: AsyncSession = Depends(get_session),
) -> dict:
    try:
        item = await create_watchlist(
            session,
            payload.name,
            payload.item_type,
            payload.item_value,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {
        "id": item.id,
        "name": item.name,
        "item_type": item.item_type,
        "item_value": item.item_value,
        "enabled": item.enabled,
    }


@router.get("/watchlists")
async def list_watchlists(
    session: AsyncSession = Depends(get_session),
) -> list[dict]:
    records = (await session.scalars(select(Watchlist).order_by(Watchlist.id))).all()
    return [
        {
            "id": item.id,
            "name": item.name,
            "item_type": item.item_type,
            "item_value": item.item_value,
            "enabled": item.enabled,
        }
        for item in records
    ]


@router.get("/decisions/stale")
async def get_stale_decisions(
    session: AsyncSession = Depends(get_session),
) -> list[dict]:
    decisions = await stale_decisions(session)
    return [
        {
            "id": item.id,
            "cve_id": item.cve_id,
            "status": item.status,
            "owner": item.owner,
            "expires_at": item.expires_at,
        }
        for item in decisions
    ]


@router.post("/notifications/send")
async def send_notification(
    payload: NotificationRequest,
    session: AsyncSession = Depends(get_session),
) -> dict:
    try:
        return await dispatch_notification(
            session,
            payload.channel,
            payload.subject,
            payload.message,
            payload.payload,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (httpx.HTTPError, OSError, RuntimeError, smtplib.SMTPException) as exc:
        raise HTTPException(status_code=502, detail=f"Notification delivery failed: {exc}") from exc


@router.get("/assets")
async def list_assets(
    session: AsyncSession = Depends(get_session),
) -> list[dict]:
    assets = (await session.scalars(select(Asset).order_by(Asset.id.desc()))).all()
    return [
        {
            "id": item.id,
            "name": item.name,
            "platform": item.platform,
            "asset_type": item.asset_type,
            "risk_score": item.risk_score,
            "source": item.source,
        }
        for item in assets
    ]


@router.get("/assets/{asset_id}/risk")
async def get_asset_risk(
    asset_id: int,
    session: AsyncSession = Depends(get_session),
) -> dict:
    asset = await session.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail=f"Asset not found: {asset_id}")
    purls = (
        await session.scalars(
            select(InstalledSoftware.purl).where(InstalledSoftware.asset_id == asset_id)
        )
    ).all()
    scans = (await session.scalars(select(DependencyScan))).all()
    cves = {record.cve_id: record for record in (await session.scalars(select(CveRecord))).all()}
    findings = [
        {
            **finding,
            "risk_score": cves[finding["cve_id"]].risk_score,
            "priority": cves[finding["cve_id"]].priority,
        }
        for scan in scans
        for finding in scan.findings
        if finding.get("purl") in purls and finding.get("cve_id") in cves
    ]
    return {
        "asset_id": asset.id,
        "name": asset.name,
        "risk_score": asset.risk_score,
        "findings": findings,
    }


@router.post("/investigate")
async def investigate(
    payload: IndicatorInvestigationRequest,
    session: AsyncSession = Depends(get_session),
) -> dict:
    try:
        return await investigate_indicator(
            payload.indicator,
            session,
            indicator_type=payload.indicator_type,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

