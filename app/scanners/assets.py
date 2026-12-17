import io
import json
import platform
import re
import shutil
import subprocess
import tarfile
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Asset, CveRecord, DependencyScan, InstalledSoftware

MAX_IMAGE_MEMBERS = 10000
MAX_IMAGE_MEMBER_BYTES = 20 * 1024 * 1024
MAX_LAYER_BYTES = 100 * 1024 * 1024


def _software(
    name: str,
    version: str,
    ecosystem: str,
    source: str,
) -> dict[str, Any]:
    package_type = {
        "pypi": "pypi",
        "npm": "npm",
        "go": "golang",
        "maven": "maven",
        "rubygems": "gem",
        "packagist": "composer",
        "cargo": "cargo",
        "deb": "deb",
        "rpm": "rpm",
        "homebrew": "brew",
    }.get(ecosystem.lower(), ecosystem.lower())
    purl = f"pkg:{package_type}/{name}@{version}"
    cpe = f"cpe:2.3:a:*:{name.lower().replace(' ', '_')}:{version}:*:*:*:*:*:*:*"
    return {
        "name": name,
        "version": version,
        "ecosystem": ecosystem,
        "purl": purl,
        "cpe": cpe,
        "source": source,
        "fetched_at": datetime.now(timezone.utc),
    }


def _run_read_only(command: list[str], timeout: int = 45) -> str:
    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        shell=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"Inventory command {command[0]!r} failed ({completed.returncode}): "
            f"{completed.stderr.strip()[:500]}"
        )
    return completed.stdout


def collect_local_inventory() -> dict[str, Any]:
    system = platform.system().lower()
    packages: list[dict[str, Any]] = []
    if system == "windows":
        import winreg

        paths = (
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        )
        for root, path in paths:
            try:
                with winreg.OpenKey(root, path) as key:
                    count = winreg.QueryInfoKey(key)[0]
                    for index in range(count):
                        subkey_name = winreg.EnumKey(key, index)
                        try:
                            with winreg.OpenKey(key, subkey_name) as subkey:
                                name = winreg.QueryValueEx(subkey, "DisplayName")[0]
                                version = winreg.QueryValueEx(subkey, "DisplayVersion")[0]
                        except OSError:
                            continue
                        packages.append(_software(str(name), str(version), "windows", "registry"))
            except FileNotFoundError:
                continue
        powershell = shutil.which("powershell.exe") or shutil.which("pwsh")
        if powershell:
            output = _run_read_only(
                [
                    powershell,
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-CimInstance -ClassName Win32_InstalledWin32Program | "
                    "Select-Object Name,Version | ConvertTo-Json -Compress",
                ]
            )
            if output.strip():
                wmi_data = json.loads(output)
                if isinstance(wmi_data, dict):
                    wmi_data = [wmi_data]
                for item in wmi_data:
                    if item.get("Name") and item.get("Version"):
                        packages.append(
                            _software(str(item["Name"]), str(item["Version"]), "windows", "wmi")
                        )
        try:
            output = _run_read_only(["winget", "list", "--disable-interactivity"])
        except FileNotFoundError:
            output = ""
        for line in output.splitlines():
            match = re.match(r"^(.+?)\s{2,}([^\s]+)\s{2,}([^\s]+)", line.strip())
            if match and match.group(1).lower() not in ("name", "----"):
                name, _, version = match.groups()
                packages.append(_software(name.strip(), version.strip(), "windows", "winget"))
    elif system == "linux":
        if shutil.which("dpkg-query"):
            output = _run_read_only(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"])
            for line in output.splitlines():
                fields = line.split("\t", 1)
                if len(fields) == 2:
                    packages.append(_software(fields[0], fields[1], "deb", "dpkg"))
        elif shutil.which("rpm"):
            output = _run_read_only(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"])
            for line in output.splitlines():
                fields = line.split("\t", 1)
                if len(fields) == 2:
                    packages.append(_software(fields[0], fields[1], "rpm", "rpm"))
        else:
            raise RuntimeError("No supported dpkg or rpm inventory command is available")
    elif system == "darwin":
        output = _run_read_only(["system_profiler", "SPApplicationsDataType", "-json"], timeout=120)
        inventory = json.loads(output)
        for item in inventory.get("SPApplicationsDataType", []):
            name, version = item.get("_name"), item.get("version")
            if name and version:
                packages.append(_software(name, str(version), "macos", "system_profiler"))
    else:
        raise RuntimeError(f"Unsupported operating system: {system}")
    return {
        "name": platform.node() or "local-host",
        "platform": f"{platform.system()} {platform.release()}",
        "source": "local-read-only-collector",
        "software": packages,
    }


def inspect_container_tarball(raw: bytes) -> dict[str, Any]:
    packages: list[dict[str, Any]] = []
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as archive:
        members = archive.getmembers()
        if len(members) > MAX_IMAGE_MEMBERS:
            raise ValueError(f"Container archive contains more than {MAX_IMAGE_MEMBERS} members")
        manifests = [member for member in members if member.name == "manifest.json"]
        if not manifests or manifests[0].size > 1024 * 1024:
            raise ValueError("Container archive is missing a valid manifest.json")
        manifest_stream = archive.extractfile(manifests[0])
        if manifest_stream is None:
            raise ValueError("Unable to read container manifest.json")
        manifest = json.loads(manifest_stream.read())
        if not isinstance(manifest, list):
            raise ValueError("Container manifest must be a JSON array")
        tags = [
            tag
            for item in manifest
            if isinstance(item, dict)
            for tag in item.get("RepoTags", [])
        ]
        for item in manifest:
            if not isinstance(item, dict):
                continue
            for layer in item.get("Layers", []):
                layer_member = next((member for member in members if member.name == layer), None)
                if (
                    layer_member is None
                    or not layer_member.isfile()
                    or layer_member.size > MAX_IMAGE_MEMBER_BYTES
                ):
                    continue
                layer_stream = archive.extractfile(layer_member)
                if layer_stream is None:
                    continue
                layer_bytes = layer_stream.read(MAX_LAYER_BYTES + 1)
                if len(layer_bytes) > MAX_LAYER_BYTES:
                    continue
                with tarfile.open(fileobj=io.BytesIO(layer_bytes), mode="r:*") as layer_archive:
                    for index, member in enumerate(layer_archive):
                        if index >= MAX_IMAGE_MEMBERS:
                            raise ValueError("Container layer contains too many entries")
                        if member.size > MAX_IMAGE_MEMBER_BYTES:
                            continue
                        if member.isfile() and member.name.endswith("var/lib/dpkg/status"):
                            stream = layer_archive.extractfile(member)
                            if stream:
                                packages.extend(
                                    _parse_dpkg_status(
                                        stream.read(MAX_IMAGE_MEMBER_BYTES + 1).decode("utf-8", "replace")
                                    )
                                )
                        elif member.isfile() and member.name.endswith("lib/apk/db/installed"):
                            stream = layer_archive.extractfile(member)
                            if stream:
                                packages.extend(
                                    _parse_apk_installed(
                                        stream.read(MAX_IMAGE_MEMBER_BYTES + 1).decode("utf-8", "replace")
                                    )
                                )
    unique = {(item["name"], item["version"], item["ecosystem"]): item for item in packages}
    return {
        "name": tags[0] if tags else "container-image-tarball",
        "platform": "OCI/Docker image",
        "source": "container-image-tarball",
        "software": list(unique.values()),
    }


def _parse_dpkg_status(text: str) -> list[dict[str, Any]]:
    result = []
    for stanza in text.split("\n\n"):
        fields = {}
        for line in stanza.splitlines():
            if line and not line[0].isspace() and ": " in line:
                key, value = line.split(": ", 1)
                fields[key] = value
        if fields.get("Status", "").endswith(" installed") and fields.get("Package") and fields.get("Version"):
            result.append(_software(fields["Package"], fields["Version"], "deb", "container-dpkg"))
    return result


def _parse_apk_installed(text: str) -> list[dict[str, Any]]:
    result = []
    for stanza in text.split("\n\n"):
        fields = {}
        for line in stanza.splitlines():
            if len(line) > 2 and line[1] == ":":
                fields[line[0]] = line[2:]
        if fields.get("P") and fields.get("V"):
            result.append(_software(fields["P"], fields["V"], "apk", "container-apk"))
    return result


async def store_asset_inventory(session: AsyncSession, data: dict[str, Any]) -> dict[str, Any]:
    software = data.get("software")
    if not isinstance(software, list):
        raise ValueError("Inventory must include a software array")
    normalized_software = []
    seen_purls = set()
    for item in software:
        if not isinstance(item, dict) or not item.get("name") or not item.get("version"):
            raise ValueError("Each software entry requires name and version")
        normalized = _software(
            str(item["name"]),
            str(item["version"]),
            str(item.get("ecosystem") or "generic"),
            str(item.get("source") or data.get("source") or "external-import"),
        )
        normalized["purl"] = item.get("purl") or normalized["purl"]
        normalized["cpe"] = item.get("cpe") or normalized["cpe"]
        if len(normalized["purl"]) > 1024 or len(normalized["cpe"]) > 1024:
            raise ValueError("PURL and CPE values must not exceed 1024 characters")
        if normalized["purl"] in seen_purls:
            continue
        seen_purls.add(normalized["purl"])
        normalized["fetched_at"] = item.get("fetched_at") or normalized["fetched_at"]
        normalized_software.append(normalized)
    if not isinstance(data.get("metadata", {}), dict):
        raise ValueError("Inventory metadata must be an object")
    asset = Asset(
        name=str(data.get("name") or "imported-asset")[:256],
        platform=str(data.get("platform") or "")[:128] or None,
        asset_type=str(data.get("asset_type") or "host")[:64],
        source=str(data.get("source") or "external-import")[:64],
        metadata_json=data.get("metadata", {}),
    )
    session.add(asset)
    await session.flush()
    for normalized in normalized_software:
        session.add(
            InstalledSoftware(
                asset_id=asset.id,
                name=normalized["name"],
                version=normalized["version"],
                ecosystem=normalized["ecosystem"],
                purl=normalized["purl"],
                cpe=normalized["cpe"],
                source=normalized["source"],
                fetched_at=normalized["fetched_at"],
            )
        )
    await session.flush()
    risk = await correlate_asset_risk(session, asset)
    await session.commit()
    return {
        "asset_id": asset.id,
        "name": asset.name,
        "software_count": len(normalized_software),
        "risk_score": risk,
    }


async def correlate_asset_risk(session: AsyncSession, asset: Asset) -> float:
    purls = (
        await session.scalars(
            select(InstalledSoftware.purl).where(InstalledSoftware.asset_id == asset.id)
        )
    ).all()
    if not purls:
        asset.risk_score = 0.0
        return asset.risk_score
    scans = (await session.scalars(select(DependencyScan))).all()
    risk_by_cve = {
        record.cve_id: record.risk_score
        for record in (await session.scalars(select(CveRecord))).all()
    }
    risk = 0.0
    for scan in scans:
        for finding in scan.findings:
            if finding.get("purl") in purls and finding.get("cve_id") in risk_by_cve:
                risk = max(risk, risk_by_cve[finding["cve_id"]])
    asset.risk_score = risk
    return risk
