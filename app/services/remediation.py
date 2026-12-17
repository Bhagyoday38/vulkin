import shlex
from datetime import datetime, timezone
from typing import Any

from app.connectors.base import BaseIntelConnector, ConnectorResult
from app.connectors.debian_dsa import DebianDsaConnector
from app.connectors.msrc import MsrcConnector
from app.connectors.redhat_rhsa import RedHatRhsaConnector
from app.connectors.ubuntu_usn import UbuntuUsnConnector
from app.core.config import Settings, get_settings


def _walk(value: Any):
    if isinstance(value, dict):
        for key, child in value.items():
            yield key, child
            yield from _walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk(child)


def _fixed_versions(
    results: list[ConnectorResult],
    os_distro: str,
) -> list[str]:
    distro = os_distro.lower()
    preferred = (
        ("ubuntu-usn", "debian-dsa", "redhat-rhsa", "microsoft-msrc")
        if "ubuntu" in distro
        else ("debian-dsa", "ubuntu-usn", "redhat-rhsa", "microsoft-msrc")
        if "debian" in distro
        else ("redhat-rhsa", "microsoft-msrc", "ubuntu-usn", "debian-dsa")
        if any(name in distro for name in ("red hat", "rhel", "centos", "fedora"))
        else ("microsoft-msrc", "ubuntu-usn", "debian-dsa", "redhat-rhsa")
        if "windows" in distro
        else tuple(result.source for result in results)
    )
    by_source = {result.source: result for result in results}
    candidates = []
    keys = {"fixed_version", "fixedversion", "fixed_in", "fixedin", "fixed"}
    for source in preferred:
        result = by_source.get(source)
        if result is None:
            continue
        if result.data is None:
            continue
        for key, value in _walk(result.data):
            if key.lower().replace("-", "_") in keys and isinstance(value, str):
                cleaned = value.strip()
                if cleaned and cleaned.lower() not in {"unknown", "not affected", "unaffected"}:
                    candidates.append(cleaned)
        if result.source == "redhat-rhsa" and isinstance(result.data, dict):
            for release in result.data.get("affected_release") or []:
                package = release.get("package")
                if isinstance(package, str) and package:
                    candidates.append(package)
    return list(dict.fromkeys(candidates))


def _links(results: list[ConnectorResult]) -> list[dict[str, str]]:
    links = []
    for result in results:
        if not isinstance(result.data, dict):
            continue
        for key, value in _walk(result.data):
            if key.lower() in {"url", "link", "advisory_url", "advisoryurl"} and isinstance(value, str) and value.startswith("https://"):
                links.append({"source": result.source, "url": value})
    return list({(item["source"], item["url"]): item for item in links}.values())


def _workarounds(results: list[ConnectorResult]) -> list[str]:
    found = []
    for result in results:
        for key, value in _walk(result.data):
            if key.lower() in {"mitigation", "workaround", "workarounds"}:
                if isinstance(value, str) and value.strip():
                    found.append(value.strip())
                elif isinstance(value, list):
                    found.extend(item for item in value if isinstance(item, str) and item.strip())
    return list(dict.fromkeys(found))


def _verification_commands(product: str, os_distro: str) -> list[str]:
    quoted = shlex.quote(product)
    distro = os_distro.lower()
    if "ubuntu" in distro or "debian" in distro:
        return [f"dpkg-query -W -f='${{Version}}' {quoted}"]
    if any(name in distro for name in ("red hat", "rhel", "centos", "fedora")):
        return [f"rpm -q -- {quoted}"]
    if "windows" in distro:
        windows_quoted = "'" + product.replace("'", "''") + "'"
        return [f"winget list --id {windows_quoted}"]
    return ["Check the installed version using your approved read-only inventory tool."]


async def build_remediation_runbook(
    product: str,
    current_version: str,
    cve_id: str,
    os_distro: str,
    settings: Settings | None = None,
) -> dict[str, Any]:
    config = settings or get_settings()
    connectors: list[BaseIntelConnector] = [
        UbuntuUsnConnector(config),
        DebianDsaConnector(config),
        RedHatRhsaConnector(config),
        MsrcConnector(config),
    ]
    try:
        import asyncio

        results = list(await asyncio.gather(*(connector.collect(cve_id.upper()) for connector in connectors)))
    finally:
        for connector in connectors:
            await connector.close()

    fixed = _fixed_versions(results, os_distro)
    links = _links(results)
    workarounds = _workarounds(results)
    fetched_at = datetime.now(timezone.utc).isoformat()
    runbook = {
        "cve_id": cve_id.upper(),
        "product": product,
        "current_version": current_version,
        "os_distro": os_distro,
        "fixed_version": fixed[0] if fixed else None,
        "fixed_version_candidates": fixed,
        "advisories": links,
        "workarounds": workarounds,
        "temporary_mitigations": workarounds or [
            "Restrict exposure of the affected service using existing change-controlled controls.",
            "Monitor vendor advisories and apply the vendor-supported update when available.",
        ],
        "non_destructive_verification_commands": _verification_commands(product, os_distro),
        "rollback_notes": "Use the vendor-supported rollback procedure for the exact package and release; preserve a tested backup and record the change. This tool does not execute commands.",
        "source_evidence": [
            {
                "source": result.source,
                "fetched_at": result.fetched_at.isoformat(),
                "data": result.data,
                "error": result.error,
            }
            for result in results
        ],
        "fetched_at": fetched_at,
    }
    return runbook


def render_runbook_markdown(runbook: dict[str, Any]) -> str:
    lines = [
        f"# Remediation Runbook: {runbook['cve_id']}",
        "",
        f"- Product: {runbook['product']}",
        f"- Current version: {runbook['current_version']}",
        f"- Platform: {runbook['os_distro']}",
        f"- Fixed version: {runbook['fixed_version'] or 'Not confirmed by the queried sources'}",
        "",
        "## Advisories",
    ]
    lines.extend(f"- [{item['source']}]({item['url']})" for item in runbook["advisories"])
    lines.extend(["", "## Temporary mitigations"])
    lines.extend(f"- {item}" for item in runbook["temporary_mitigations"])
    lines.extend(["", "## Non-destructive verification (not executed)"])
    lines.extend(f"- `{command}`" for command in runbook["non_destructive_verification_commands"])
    lines.extend(["", "## Rollback", runbook["rollback_notes"]])
    return "\n".join(lines)
