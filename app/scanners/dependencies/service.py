import asyncio
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.base import BaseIntelConnector
from app.core.config import Settings, get_settings
from app.models import Asset, CveRecord, DependencyScan, InstalledSoftware, SourceEvidence
from app.scanners.dependencies.parsers import PackageInfo, parse_manifest

MAX_BATCH_SIZE = 100


class _PackageQueryConnector(BaseIntelConnector):
    @property
    def source(self) -> str:
        return "package-query"

    async def fetch_data(self, cve_id: str) -> dict[str, Any] | None:
        raise NotImplementedError("Use the package query methods")

    async def osv_batch(self, packages: list[PackageInfo]) -> dict[str, Any]:
        queries = [
            {"package": {"name": package.name, "ecosystem": package.ecosystem}, "version": package.version}
            for package in packages
        ]
        return await self.post_json("https://api.osv.dev/v1/querybatch", json_body={"queries": queries})

    async def nvd_package(self, package: PackageInfo) -> dict[str, Any]:
        return await self.get_json(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"keywordSearch": f"{package.name} {package.version}", "resultsPerPage": 100},
            headers={"apiKey": self.settings.nvd_api_key} if self.settings.nvd_api_key else None,
            throttle_seconds=self.settings.nvd_request_interval_seconds,
            throttle_key="nvd",
        )

    async def github_package(self, package: PackageInfo) -> list[Any]:
        ecosystem = {
            "pypi": "pip",
            "crates.io": "rust",
            "rubygems": "rubygems",
            "packagist": "composer",
            "go": "go",
        }.get(package.ecosystem.lower(), package.ecosystem.lower())
        params = {"ecosystem": ecosystem, "package": package.name}
        headers = {"Accept": "application/vnd.github+json"}
        if self.settings.github_token:
            headers["Authorization"] = f"Bearer {self.settings.github_token}"
        return await self.get_json("https://api.github.com/advisories", params=params, headers=headers)


async def scan_dependency_bytes(
    filename: str,
    raw: bytes,
    session: AsyncSession,
    settings: Settings | None = None,
) -> dict[str, Any]:
    packages = parse_manifest(filename, raw)
    if not packages:
        raise ValueError(f"No pinned package versions found in {filename}")
    config = settings or get_settings()
    connector = _PackageQueryConnector(config)
    findings: list[dict[str, Any]] = []
    try:
        provider_semaphore = asyncio.Semaphore(5)
        for offset in range(0, len(packages), MAX_BATCH_SIZE):
            batch = packages[offset:offset + MAX_BATCH_SIZE]
            osv_result = await connector.osv_batch(batch)
            osv_vulns = osv_result.get("results", [])
            package_results = await asyncio.gather(
                *(
                    _query_other_sources(connector, package, provider_semaphore)
                    for package in batch
                )
            )
            for index, package in enumerate(batch):
                providers = package_results[index]
                osv_item = osv_vulns[index] if index < len(osv_vulns) else {}
                vulnerabilities = osv_item.get("vulns", [])
                for vulnerability in vulnerabilities:
                    findings.append(
                        _finding(package, vulnerability.get("id"), "osv.dev", vulnerability)
                    )
                for source, payload, error in providers:
                    if error:
                        findings.append(_finding(package, None, source, None, error))
                        continue
                    if isinstance(payload, dict):
                        records = payload.get("vulnerabilities", [])
                    elif isinstance(payload, list):
                        records = payload
                    else:
                        records = []
                    for record in records:
                        cve = record.get("cve", {})
                        cve_id = (
                            cve.get("id") if isinstance(cve, dict) else cve
                        ) or record.get("cve_id") or record.get("ghsa_id") or record.get("id")
                        if cve_id:
                            findings.append(_finding(package, cve_id, source, record))
    finally:
        await connector.close()

    unique = {}
    for finding in findings:
        key = (finding["purl"], finding["cve_id"], finding["source"], finding["error"])
        unique[key] = finding
    final_findings = list(unique.values())
    scan = DependencyScan(
        source_name=filename,
        findings=final_findings,
        summary={
            "packages": len(packages),
            "vulnerable_packages": len({finding["purl"] for finding in final_findings if finding["cve_id"]}),
            "findings": sum(finding["cve_id"] is not None for finding in final_findings),
        },
    )
    session.add(scan)
    persisted_cves = set()
    from app.services.intel import CVE_ID_PATTERN, _cvss_and_summary

    for finding in final_findings:
        cve_id = finding.get("cve_id")
        if not isinstance(cve_id, str) or not CVE_ID_PATTERN.fullmatch(cve_id.upper()):
            continue
        cve_id = cve_id.upper()
        record = await session.get(CveRecord, cve_id)
        nvd_data = (
            {"vulnerabilities": [finding["evidence"]]}
            if finding["source"] == "nvd"
            else None
        )
        score, summary = _cvss_and_summary(nvd_data)
        if record is None:
            record = CveRecord(
                cve_id=cve_id,
                summary=summary,
                cvss_score=score,
                risk_score=score or 0,
                priority="High" if score and score >= 70 else "Medium" if score and score >= 40 else "Low",
            )
            session.add(record)
        elif summary:
            record.summary = summary
        fetched_at = datetime.fromisoformat(finding["fetched_at"])
        session.add(
            SourceEvidence(
                cve_id=cve_id,
                source=finding["source"],
                fetched_at=fetched_at,
                data=nvd_data or finding["evidence"],
                raw_metadata={
                    "package": finding["package"],
                    "version": finding["version"],
                    "purl": finding["purl"],
                },
            )
        )
        persisted_cves.add(cve_id)
    await session.commit()
    if persisted_cves:
        from app.services.scoring import recalculate_risk

        await recalculate_risk(session, sorted(persisted_cves), config)
    affected_assets = (
        await session.scalars(
            select(Asset)
            .join(Asset.software)
            .where(
                InstalledSoftware.purl.in_(
                    {finding["purl"] for finding in final_findings}
                )
            )
        )
    ).all()
    if affected_assets:
        from app.scanners.assets import correlate_asset_risk

        for asset in affected_assets:
            await correlate_asset_risk(session, asset)
        await session.commit()
    return {
        "scan_id": scan.id,
        "source_name": filename,
        "packages": [package.__dict__ if hasattr(package, "__dict__") else {
            "ecosystem": package.ecosystem,
            "name": package.name,
            "version": package.version,
            "dependency_type": package.dependency_type,
            "purl": package.purl,
            "parent_name": package.parent_name,
        } for package in packages],
        "findings": final_findings,
        "summary": scan.summary,
        "dependency_tree": {
            "direct": [package.purl for package in packages if package.dependency_type == "direct"],
            "transitive": [package.purl for package in packages if package.dependency_type != "direct"],
            "edges": [
                {
                    "parent_name": package.parent_name,
                    "child_purl": package.purl,
                }
                for package in packages
                if package.parent_name
            ],
        },
    }


async def _query_other_sources(connector, package: PackageInfo, semaphore: asyncio.Semaphore):
    async def call(source, awaitable):
        async with semaphore:
            try:
                return source, await awaitable, None
            except httpx.HTTPError as exc:
                return source, None, f"{type(exc).__name__}: {exc}"

    return await asyncio.gather(
        call("nvd", connector.nvd_package(package)),
        call("github-advisory", connector.github_package(package)),
    )


def _finding(
    package: PackageInfo,
    cve_id: str | None,
    source: str,
    evidence: dict | None,
    error: str | None = None,
) -> dict[str, Any]:
    fixed_versions = []
    if evidence:
        for affected in evidence.get("affected", []):
            for item in affected.get("ranges", []):
                for event in item.get("events", []):
                    if event.get("fixed"):
                        fixed_versions.append(event["fixed"])
        for vulnerability in evidence.get("vulnerabilities", []):
            if not isinstance(vulnerability, dict):
                continue
            fixed = vulnerability.get("first_patched_version")
            if isinstance(fixed, dict) and fixed.get("identifier"):
                fixed_versions.append(fixed["identifier"])
            elif isinstance(fixed, str) and fixed:
                fixed_versions.append(fixed)
    return {
        "package": package.name,
        "ecosystem": package.ecosystem,
        "version": package.version,
        "dependency_type": package.dependency_type,
        "purl": package.purl,
        "cve_id": cve_id,
        "source": source,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "evidence": evidence,
        "fixed_versions": sorted(set(fixed_versions)),
        "error": error,
    }


def to_cyclonedx(scan_result: dict[str, Any]) -> dict[str, Any]:
    components = [
        {
            "type": "library",
            "name": package["name"],
            "version": package["version"],
            "purl": package["purl"],
            "scope": "required" if package["dependency_type"] == "direct" else "optional",
        }
        for package in scan_result["packages"]
    ]
    vulnerabilities = [
        {
            "id": finding["cve_id"],
            "source": {"name": finding["source"]},
            "affects": [{"ref": finding["purl"]}],
            "description": "Enriched by cve-intel; see source evidence.",
            "properties": [
                {"name": "cve-intel:fetched_at", "value": finding["fetched_at"]},
                {"name": "cve-intel:evidence", "value": str(finding["evidence"])},
            ],
        }
        for finding in scan_result["findings"]
        if finding["cve_id"]
    ]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": components,
        "vulnerabilities": vulnerabilities,
    }
