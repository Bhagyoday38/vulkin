import json
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace

from openpyxl import load_workbook

from app.services.spreadsheet import build_cve_workbook


class CveWorkbookTests(unittest.TestCase):
    def test_includes_cve_and_attributed_source_evidence(self) -> None:
        fetched_at = datetime(2026, 12, 10, tzinfo=timezone.utc)
        evidence_data = {"description": "Evidence", "references": ["https://example.test"]}
        record = SimpleNamespace(
            cve_id="CVE-2026-1234",
            summary="Example issue",
            vendor="Example",
            product="Service",
            cvss_score=8.1,
            epss_score=0.25,
            is_kev=True,
            risk_score=91.0,
            priority="Critical",
            confidence_score=90.0,
            patch_now=True,
            last_fetched_at=fetched_at,
            evidence=[
                SimpleNamespace(
                    source="nvd",
                    fetched_at=fetched_at,
                    error=None,
                    data=evidence_data,
                    raw_metadata={"confidence": "high"},
                )
            ],
        )

        workbook = load_workbook(build_cve_workbook([record]), read_only=True, data_only=True)

        self.assertEqual(workbook.sheetnames, ["Vulnerabilities", "Source evidence"])
        self.assertEqual(workbook["Vulnerabilities"]["A2"].value, "CVE-2026-1234")
        self.assertEqual(workbook["Source evidence"]["B2"].value, "nvd")
        exported = json.loads(workbook["Source evidence"]["E2"].value)
        self.assertEqual(exported, {"data": evidence_data, "raw_metadata": {"confidence": "high"}})

    def test_splits_large_evidence_across_excel_cells_without_loss(self) -> None:
        fetched_at = datetime.now(timezone.utc)
        evidence_data = {"payload": "x" * 65_000}
        record = SimpleNamespace(
            cve_id="CVE-2026-1234",
            summary=None,
            vendor=None,
            product=None,
            cvss_score=None,
            epss_score=None,
            is_kev=False,
            risk_score=0.0,
            priority="Low",
            confidence_score=0.0,
            patch_now=False,
            last_fetched_at=fetched_at,
            evidence=[
                SimpleNamespace(
                    source="nvd",
                    fetched_at=fetched_at,
                    error=None,
                    data=evidence_data,
                    raw_metadata={},
                )
            ],
        )

        workbook = load_workbook(build_cve_workbook([record]), read_only=True, data_only=True)
        rows = list(workbook["Source evidence"].iter_rows(min_row=2, values_only=True))
        combined = "".join(row[4] for row in rows)

        self.assertEqual(json.loads(combined)["data"], evidence_data)
        self.assertTrue(all(len(row[4]) <= 30_000 for row in rows))

    def test_escapes_formula_like_text(self) -> None:
        fetched_at = datetime.now(timezone.utc)
        record = SimpleNamespace(
            cve_id="CVE-2026-1234",
            summary="=HYPERLINK(\"https://example.test\")",
            vendor=None,
            product=None,
            cvss_score=None,
            epss_score=None,
            is_kev=False,
            risk_score=0.0,
            priority="Low",
            confidence_score=0.0,
            patch_now=False,
            last_fetched_at=fetched_at,
            evidence=[],
        )

        workbook = load_workbook(build_cve_workbook([record]), read_only=True, data_only=False)

        self.assertEqual(
            workbook["Vulnerabilities"]["B2"].value,
            "'=HYPERLINK(\"https://example.test\")",
        )
