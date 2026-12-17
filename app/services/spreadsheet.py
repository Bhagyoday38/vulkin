import json
from io import BytesIO
from typing import Iterable

from openpyxl import Workbook


EVIDENCE_CHUNK_SIZE = 30_000


def build_cve_workbook(records: Iterable[object]) -> BytesIO:
    workbook = Workbook(write_only=True)
    vulnerabilities = workbook.create_sheet("Vulnerabilities")
    vulnerabilities.append(
        [
            "CVE ID",
            "Summary",
            "Vendor",
            "Product",
            "CVSS",
            "EPSS",
            "CISA KEV",
            "Risk score",
            "Priority",
            "Confidence score",
            "Patch now",
            "Last fetched",
        ]
    )
    evidence_sheet = workbook.create_sheet("Source evidence")
    evidence_sheet.append(
        [
            "CVE ID",
            "Source",
            "Fetched at",
            "Error",
            "Evidence JSON part",
            "Part",
            "Parts",
        ]
    )

    for record in records:
        vulnerabilities.append(
            [
                _safe_text(record.cve_id),
                _safe_text(record.summary),
                _safe_text(record.vendor),
                _safe_text(record.product),
                record.cvss_score,
                record.epss_score,
                "Yes" if record.is_kev else "No",
                record.risk_score,
                _safe_text(record.priority),
                record.confidence_score,
                "Yes" if record.patch_now else "No",
                _safe_text(record.last_fetched_at.isoformat()),
            ]
        )
        for evidence in record.evidence:
            serialized = json.dumps(
                {"data": evidence.data, "raw_metadata": evidence.raw_metadata},
                ensure_ascii=False,
                separators=(",", ":"),
                default=str,
            )
            chunks = [
                serialized[offset:offset + EVIDENCE_CHUNK_SIZE]
                for offset in range(0, len(serialized), EVIDENCE_CHUNK_SIZE)
            ] or [""]
            for index, chunk in enumerate(chunks, start=1):
                evidence_sheet.append(
                    [
                        _safe_text(record.cve_id),
                        _safe_text(evidence.source),
                        _safe_text(evidence.fetched_at.isoformat()),
                        _safe_text(evidence.error),
                        _safe_text(chunk),
                        index,
                        len(chunks),
                    ]
                )

    output = BytesIO()
    workbook.save(output)
    output.seek(0)
    return output


def _safe_text(value: str | None) -> str | None:
    if value is None:
        return None
    trimmed = value.lstrip(" \t\r\n")
    if trimmed.startswith(("=", "+", "-", "@")):
        return "'" + value
    return value
