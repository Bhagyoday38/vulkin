from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Any

import yaml
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.models import CveRecord, SourceEvidence
from app.services.intel import _cvss_and_summary, _epss_probability


class RiskPolicy(BaseModel):
    weights: dict[str, float] = Field(
        default_factory=lambda: {
            "cvss": 0.20,
            "epss": 0.35,
            "kev": 0.30,
            "public_exploit": 0.15,
        }
    )
    boosters: dict[str, float] = Field(default_factory=dict)
    kev_criticality_override: bool = True
    patch_now_threshold: float = Field(default=70, ge=0, le=100)

    @model_validator(mode="after")
    def validate_weights(self) -> "RiskPolicy":
        required = {"cvss", "epss", "kev", "public_exploit"}
        if set(self.weights) != required:
            raise ValueError(f"weights must contain exactly: {', '.join(sorted(required))}")
        if any(weight < 0 for weight in self.weights.values()) or sum(self.weights.values()) <= 0:
            raise ValueError("weights must be non-negative with a positive total")
        return self


def load_risk_policy(settings: Settings | None = None) -> RiskPolicy:
    config = settings or get_settings()
    path = Path(config.risk_policy_path)
    if not path.is_file():
        raise FileNotFoundError(f"Risk policy file not found: {path}")
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        import json

        payload = json.loads(raw)
    else:
        payload = yaml.safe_load(raw)
    if not isinstance(payload, dict):
        raise ValueError(f"Risk policy must be a mapping: {path}")
    return RiskPolicy.model_validate(payload)


def _contains_term(value: Any, terms: tuple[str, ...]) -> bool:
    if isinstance(value, dict):
        return any(
            _contains_term(key, terms) or _contains_term(item, terms)
            for key, item in value.items()
        )
    if isinstance(value, list):
        return any(_contains_term(item, terms) for item in value)
    if isinstance(value, str):
        lowered = value.lower()
        return any(re.search(rf"\b{re.escape(term)}\b", lowered) for term in terms)
    return False


def _score_record(
    evidence: list[SourceEvidence],
    policy: RiskPolicy,
) -> dict[str, Any]:
    latest: dict[str, SourceEvidence] = {}
    for item in evidence:
        if item.source not in latest or item.fetched_at > latest[item.source].fetched_at:
            latest[item.source] = item

    nvd = latest.get("nvd")
    epss = latest.get("first-epss")
    kev = latest.get("cisa-kev")
    cvss_score, _ = _cvss_and_summary(nvd.data if nvd else None)
    if cvss_score is None:
        cvefeed = latest.get("cvefeed.io")
        cvss_score, _ = _cvss_and_summary(cvefeed.data if cvefeed else None)
    epss_score = _epss_probability(epss.data if epss else None)
    is_kev = bool(kev and kev.data is not None)
    public_exploit = any(
        _contains_term(
            item.data,
            ("proof of concept", "poc", "exploit", "exploited", "exploitation", "weaponized"),
        )
        for item in latest.values()
        if item.data is not None
    )

    signals: dict[str, float | None] = {
        "cvss": cvss_score,
        "epss": epss_score * 100 if epss_score is not None else None,
        "kev": 100.0 if is_kev else (0.0 if kev and not kev.error else None),
        "public_exploit": 100.0 if public_exploit else 0.0,
    }
    present = {name: score for name, score in signals.items() if score is not None}
    denominator = sum(policy.weights[name] for name in present)
    base_score = (
        sum(policy.weights[name] * score for name, score in present.items()) / denominator
        if denominator
        else 0.0
    )

    detected_boosters: list[str] = []
    combined_data = [item.data for item in latest.values()]
    if any(_contains_term(data, ("ransomware",)) for data in combined_data):
        detected_boosters.append("ransomware")
    if any(
        _contains_term(data, ("weaponized", "in the wild", "active exploitation"))
        for data in combined_data
    ):
        detected_boosters.append("exploit_maturity")
    boost = sum(policy.boosters.get(name, 0.0) for name in detected_boosters)
    score = 100.0 if is_kev and policy.kev_criticality_override else min(100.0, base_score + boost)

    successful = [item for item in latest.values() if item.error is None]
    claims = Counter(item.data is not None for item in successful)
    agreement = max(claims.values(), default=0) / len(successful) if successful else 0
    now = datetime.now(timezone.utc)
    oldest_age_hours = max(
        ((now - item.fetched_at).total_seconds() / 3600 for item in successful),
        default=168.0,
    )
    freshness = max(0.0, 1.0 - oldest_age_hours / 168.0)
    confidence = round(100 * agreement * freshness, 2)

    return {
        "risk_score": round(score, 2),
        "confidence_score": confidence,
        "patch_now": is_kev or score >= policy.patch_now_threshold,
        "priority": (
            "Critical" if score >= 90 else
            "High" if score >= 70 else
            "Medium" if score >= 40 else
            "Low"
        ),
        "is_kev": is_kev,
        "signals": signals,
        "boosters": detected_boosters,
        "source_agreement": round(agreement * 100, 2),
        "freshness": round(freshness * 100, 2),
    }


async def recalculate_risk(
    session: AsyncSession,
    cve_ids: list[str] | None = None,
    settings: Settings | None = None,
) -> list[dict[str, Any]]:
    policy = load_risk_policy(settings)
    statement = select(CveRecord)
    if cve_ids:
        statement = statement.where(CveRecord.cve_id.in_(cve_ids))
    records = (await session.scalars(statement)).all()
    results = []
    for record in records:
        evidence = list(
            (
                await session.scalars(
                    select(SourceEvidence).where(SourceEvidence.cve_id == record.cve_id)
                )
            ).all()
        )
        values = _score_record(evidence, policy)
        record.risk_score = values["risk_score"]
        record.confidence_score = values["confidence_score"]
        record.patch_now = values["patch_now"]
        record.priority = values["priority"]
        record.is_kev = values["is_kev"]
        record.scoring_metadata = {
            "signals": values["signals"],
            "boosters": values["boosters"],
            "source_agreement": values["source_agreement"],
            "freshness": values["freshness"],
        }
        results.append({"cve_id": record.cve_id, **values})
    await session.commit()
    return results

