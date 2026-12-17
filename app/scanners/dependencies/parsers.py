import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from defusedxml import ElementTree as ET


@dataclass(frozen=True, slots=True)
class PackageInfo:
    ecosystem: str
    name: str
    version: str
    dependency_type: str = "direct"
    purl: str | None = None
    parent_name: str | None = None


_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*==\s*([A-Za-z0-9_.+!-]+)")
_GO_MODULE = re.compile(r"^\s*([^\s]+)\s+(v?[0-9][^\s]+)(?:\s+//\s*(indirect))?")
_GRADLE_COORD = re.compile(
    r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*(?:\(|\s)["']([^:"']+):([^:"']+):([^"']+)["']"""
)
_GEM_SPEC = re.compile(r"^\s{4}([A-Za-z0-9_.-]+)\s+\(([^)]+)\)")


def _purl(ecosystem: str, name: str, version: str) -> str:
    ecosystem_map = {
        "pypi": "pypi",
        "npm": "npm",
        "go": "golang",
        "cargo": "cargo",
        "maven": "maven",
        "rubygems": "gem",
        "composer": "composer",
    }
    package_type = ecosystem_map.get(ecosystem.lower(), ecosystem.lower())
    return f"pkg:{package_type}/{name}@{version}"


def _package(
    ecosystem: str,
    name: str,
    version: Any,
    dependency_type: str = "direct",
    parent_name: str | None = None,
) -> PackageInfo | None:
    if not name or version is None:
        return None
    version_text = str(version).strip()
    if not version_text or version_text in ("*", "latest"):
        return None
    return PackageInfo(
        ecosystem=ecosystem,
        name=name.strip(),
        version=version_text,
        dependency_type=dependency_type,
        purl=_purl(ecosystem, name.strip(), version_text),
        parent_name=parent_name,
    )


def _from_purl(purl: str, version_fallback: str | None = None) -> PackageInfo | None:
    match = re.match(r"^pkg:([^/]+)/(.+?)(?:@([^?]+))?(?:\?.*)?$", purl)
    if not match:
        return None
    package_type, name, version = match.groups()
    ecosystem = {
        "pypi": "PyPI",
        "npm": "npm",
        "golang": "Go",
        "cargo": "crates.io",
        "maven": "Maven",
        "gem": "RubyGems",
        "composer": "Packagist",
    }.get(package_type, package_type)
    return _package(ecosystem, name, version or version_fallback)


def parse_manifest(filename: str, raw: bytes) -> list[PackageInfo]:
    name = Path(filename).name.lower()
    text = raw.decode("utf-8-sig")
    if name in ("package-lock.json", "npm-shrinkwrap.json"):
        return _parse_npm_lock(json.loads(text))
    if name == "yarn.lock":
        return _parse_yarn_lock(text)
    if name == "requirements.txt":
        return _parse_requirements(text)
    if name == "poetry.lock":
        return _parse_poetry_lock(tomllib.loads(text))
    if name == "go.mod":
        return _parse_go_mod(text)
    if name == "cargo.lock":
        return _parse_cargo_lock(tomllib.loads(text))
    if name in ("composer.lock", "composer.json"):
        return _parse_composer(json.loads(text))
    if name == "gemfile.lock":
        return _parse_gemfile_lock(text)
    if name.endswith(".xml") and name == "pom.xml":
        return _parse_pom(text)
    if name.endswith(".gradle") or name.endswith(".gradle.kts"):
        return _parse_gradle(text)
    if name.endswith(".json"):
        return _parse_sbom(json.loads(text))
    raise ValueError(f"Unsupported dependency or SBOM file: {filename}")


def _parse_npm_lock(data: dict[str, Any]) -> list[PackageInfo]:
    packages = data.get("packages", {})
    direct = set(data.get("dependencies", {}).keys())
    if isinstance(packages, dict):
        root = packages.get("", {})
        if isinstance(root, dict):
            for field in ("dependencies", "devDependencies", "optionalDependencies"):
                dependencies = root.get(field, {})
                if isinstance(dependencies, dict):
                    direct.update(dependencies)
        found = []
        for path, entry in packages.items():
            if not path or not isinstance(entry, dict):
                continue
            package_name = entry.get("name") or path.removeprefix("node_modules/")
            if "/node_modules/" in path:
                package_name = path.rsplit("/node_modules/", 1)[-1]
            is_top_level = path.startswith("node_modules/") and "/node_modules/" not in path
            dependency_type = (
                "direct"
                if is_top_level and package_name in direct
                else "transitive"
            )
            parent_name = None
            if "/node_modules/" in path:
                parent_path = path.rsplit("/node_modules/", 1)[0]
                parent_path = parent_path.removeprefix("node_modules/")
                parent_name = parent_path.rsplit("/node_modules/", 1)[-1]
            item = _package(
                "npm",
                package_name,
                entry.get("version"),
                dependency_type,
                parent_name,
            )
            if item:
                found.append(item)
        if found:
            return found
    found = []

    def visit(
        dependencies: dict[str, Any],
        dependency_type: str,
        parent_name: str | None = None,
    ) -> None:
        for package_name, entry in dependencies.items():
            if not isinstance(entry, dict):
                continue
            item = _package(
                "npm",
                package_name,
                entry.get("version"),
                dependency_type,
                parent_name,
            )
            if item:
                found.append(item)
            visit(entry.get("dependencies", {}), "transitive", package_name)

    visit(data.get("dependencies", {}), "direct")
    return found


def _parse_yarn_lock(text: str) -> list[PackageInfo]:
    packages = []
    current: list[str] = []
    for line in text.splitlines() + [""]:
        if line and not line[0].isspace() and line.endswith(":"):
            current = [line[:-1]]
            continue
        if line.startswith("  version "):
            version = line.split(None, 1)[1].strip().strip('"')
            for descriptor in current:
                match = re.match(r"""(?:"?)(@?[^@"]+?)@""", descriptor.strip())
                if match:
                    item = _package("npm", match.group(1), version, "transitive")
                    if item:
                        packages.append(item)
    return packages


def _parse_requirements(text: str) -> list[PackageInfo]:
    packages = []
    for line in text.splitlines():
        if line.lstrip().startswith(("#", "-")):
            continue
        match = _REQUIREMENT.match(line)
        if match:
            item = _package("PyPI", match.group(1), match.group(2))
            if item:
                packages.append(item)
    return packages


def _parse_poetry_lock(data: dict[str, Any]) -> list[PackageInfo]:
    return [
        item
        for package in data.get("package", [])
        if (item := _package("PyPI", package.get("name"), package.get("version"), "transitive"))
    ]


def _parse_go_mod(text: str) -> list[PackageInfo]:
    packages = []
    in_block = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("require ("):
            in_block = True
            continue
        if in_block and stripped == ")":
            in_block = False
            continue
        if stripped.startswith("require "):
            stripped = stripped[len("require "):]
        elif not in_block:
            continue
        match = _GO_MODULE.match(stripped)
        if match:
            path, version, indirect = match.groups()
            item = _package("Go", path, version.lstrip("v"), "transitive" if indirect else "direct")
            if item:
                packages.append(item)
    return packages


def _parse_cargo_lock(data: dict[str, Any]) -> list[PackageInfo]:
    return [
        item
        for package in data.get("package", [])
        if (item := _package("crates.io", package.get("name"), package.get("version"), "transitive"))
    ]


def _parse_composer(data: dict[str, Any]) -> list[PackageInfo]:
    if "packages" not in data:
        return [
            item
            for package_name, version in data.get("require", {}).items()
            if not package_name.startswith("php")
            if isinstance(version, str) and re.fullmatch(r"[0-9][A-Za-z0-9.+-]*", version)
            if (item := _package("Packagist", package_name, version))
        ]
    return [
        item
        for package in data.get("packages", []) + data.get("packages-dev", [])
        if (item := _package("Packagist", package.get("name"), package.get("version"), "transitive"))
    ]


def _parse_gemfile_lock(text: str) -> list[PackageInfo]:
    packages = []
    in_specs = False
    for line in text.splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if line and not line.startswith(" "):
            in_specs = False
        if in_specs:
            match = _GEM_SPEC.match(line)
            if match:
                item = _package("RubyGems", match.group(1), match.group(2), "transitive")
                if item:
                    packages.append(item)
    return packages


def _parse_pom(text: str) -> list[PackageInfo]:
    root = ET.fromstring(text)
    namespace = {"m": root.tag.split("}")[0].strip("{")} if "}" in root.tag else {}
    prefix = "m:" if namespace else ""
    packages = []
    for dependency in root.findall(f".//{prefix}dependency", namespace):
        group = dependency.findtext(f"{prefix}groupId", namespaces=namespace)
        artifact = dependency.findtext(f"{prefix}artifactId", namespaces=namespace)
        version = dependency.findtext(f"{prefix}version", namespaces=namespace)
        if group and artifact and version and "${" not in version:
            item = _package("Maven", f"{group}:{artifact}", version)
            if item:
                packages.append(item)
    return packages


def _parse_gradle(text: str) -> list[PackageInfo]:
    return [
        item
        for group, artifact, version in _GRADLE_COORD.findall(text)
        if (item := _package("Maven", f"{group}:{artifact}", version))
    ]


def _parse_sbom(data: dict[str, Any]) -> list[PackageInfo]:
    if isinstance(data.get("components"), list):
        packages = []
        for component in data["components"]:
            item = _from_purl(component.get("purl", ""), component.get("version"))
            if item:
                packages.append(item)
        return packages

    packages = []
    for package in data.get("packages", []):
        version = package.get("versionInfo")
        refs = package.get("externalRefs", [])
        purl = next(
            (
                ref.get("referenceLocator")
                for ref in refs
                if ref.get("referenceType", "").lower() in ("purl", "package-url")
            ),
            None,
        )
        item = _from_purl(purl, version) if purl else None
        if item is None:
            item = _package(package.get("primaryPackagePurpose", "generic"), package.get("name"), version)
        if item:
            packages.append(item)
    return packages

