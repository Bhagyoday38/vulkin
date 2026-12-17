from datetime import datetime
from typing import Any

from pydantic import BaseModel


class SourceEvidenceResponse(BaseModel):
    source: str
    fetched_at: datetime
    data: dict[str, Any] | list[Any] | None
    raw_metadata: dict[str, Any]
    error: str | None


class CveIntelResponse(BaseModel):
    cve_id: str
    summary: str | None
    vendor: str | None = None
    product: str | None = None
    cvss_score: float | None
    epss_score: float | None
    is_kev: bool
    risk_score: float
    priority: str
    confidence_score: float
    patch_now: bool
    scoring_metadata: dict[str, Any]
    fetched_at: datetime
    sources: list[SourceEvidenceResponse]

