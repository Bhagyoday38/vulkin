import asyncio
import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from app.core.database import SessionLocal
from app.services.intel import lookup_cve
from app.scanners.dependencies.service import scan_dependency_bytes, to_cyclonedx
from app.scanners.assets import collect_local_inventory
from app.services.investigate import investigate_indicator

app = typer.Typer(help="Local-first CVE intelligence tools.")
assets_app = typer.Typer(help="Explicit, read-only asset inventory.")
app.add_typer(assets_app, name="assets")
console = Console()


@app.command("lookup")
def lookup(cve_id: str) -> None:
    """Aggregate public intelligence sources for a CVE ID."""
    try:
        asyncio.run(_lookup(cve_id))
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc


@app.command("scan-deps")
def scan_deps(
    path: Path,
    cyclonedx_output: Path | None = typer.Option(default=None, help="Write the enriched CycloneDX SBOM here."),
) -> None:
    """Scan a supported dependency manifest or SBOM."""
    if not path.is_file():
        raise typer.BadParameter(f"File does not exist: {path}")
    if path.stat().st_size > 10 * 1024 * 1024:
        raise typer.BadParameter("Dependency file exceeds 10 MiB")
    try:
        result = asyncio.run(_scan_deps(path))
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print(f"Scanned {result['summary']['packages']} packages; found {result['summary']['findings']} advisory findings.")
    if cyclonedx_output is not None:
        cyclonedx_output.write_text(
            json.dumps(to_cyclonedx(result), indent=2),
            encoding="utf-8",
        )
        console.print(f"CycloneDX SBOM written to {cyclonedx_output}")


async def _lookup(cve_id: str) -> None:
    async with SessionLocal() as session:
        result = await lookup_cve(cve_id, session)

    table = Table(title=f"{result['cve_id']} intelligence")
    table.add_column("Field", style="cyan")
    table.add_column("Value")
    table.add_row("Summary", result["summary"] or "Not reported")
    table.add_row("CVSS", str(result["cvss_score"] if result["cvss_score"] is not None else "N/A"))
    table.add_row("EPSS probability", str(result["epss_score"] if result["epss_score"] is not None else "N/A"))
    table.add_row("CISA KEV", "Yes" if result["is_kev"] else "No")
    table.add_row("Risk score", f"{result['risk_score']:.2f} / 100")
    table.add_row("Priority", result["priority"])
    console.print(table)

    sources = Table(title="Source attribution")
    sources.add_column("Source")
    sources.add_column("Fetched at")
    sources.add_column("Status")
    for source in result["sources"]:
        status = f"Error: {source.error}" if source.error else "OK"
        sources.add_row(source.source, source.fetched_at.isoformat(), status)
    console.print(sources)


async def _scan_deps(path: Path) -> dict:
    async with SessionLocal() as session:
        return await scan_dependency_bytes(path.name, path.read_bytes(), session)


@app.command("investigate")
def investigate(indicator: str) -> None:
    """Investigate an IP, domain, URL, or file hash across enabled sources."""
    try:
        result = asyncio.run(_investigate(indicator))
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    table = Table(title=f"{result['indicator_type']} investigation: {result['indicator']}")
    table.add_column("Source")
    table.add_column("Status")
    table.add_column("Fetched at")
    for source in result["sources"]:
        status = (
            "disabled" if not source["enabled"] else
            "unsupported" if not source["supported"] else
            f"error: {source['error']}" if source["error"] else
            "checked"
        )
        table.add_row(source["source"], status, source["fetched_at"])
    console.print(table)
    console.print("Associated CVEs:", ", ".join(result["associated_cves"]) or "None")


async def _investigate(indicator: str) -> dict:
    async with SessionLocal() as session:
        return await investigate_indicator(indicator, session)


@assets_app.command("collect")
def collect_assets(
    output: Path = typer.Option(default=Path("asset-inventory.json"), help="Write inventory JSON here."),
) -> None:
    """Run explicit, read-only local inventory collectors (no commands are elevated)."""
    try:
        inventory = collect_local_inventory()
    except (OSError, RuntimeError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    output.write_text(json.dumps(inventory, indent=2, default=str), encoding="utf-8")
    console.print(f"Collected {len(inventory['software'])} software entries into {output}")


if __name__ == "__main__":
    app()

