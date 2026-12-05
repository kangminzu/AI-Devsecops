"""Deterministic vulnerability-intelligence primitives for the v2 workflow.

This module intentionally keeps package matching separate from retrieval.  A
scanner's original record is retained, OSV is queried by exact
ecosystem/name/version, and free-text evidence is stored only after a trusted
public-advisory URL check.
"""

from __future__ import annotations

import copy
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Final


class IntelligenceError(ValueError):
    """Raised when an input cannot be safely normalized or validated."""


_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+@/-]{0,255}$")
_VERSION = re.compile(r"^[^\s/@?#]{1,255}$")
_PURL = re.compile(
    r"^pkg:(?P<type>[a-z0-9.+-]+)/(?P<name>[A-Za-z0-9._+@/-]+)@"
    r"(?P<version>[^\s/?#]+)(?:\?(?P<qualifiers>[^#]+))?$"
)
_OSV_ECOSYSTEM: Final[dict[str, str]] = {
    "pypi": "PyPI",
    "npm": "npm",
    "maven": "Maven",
    "golang": "Go",
    "cargo": "crates.io",
    "nuget": "NuGet",
    "rubygems": "RubyGems",
    "composer": "Packagist",
    "deb": "Debian",
    "apk": "Alpine",
}
_RPM_OSV_ECOSYSTEM: Final[dict[str, str]] = {
    "almalinux": "AlmaLinux",
    "fedora": "Fedora",
    "mageia": "Mageia",
    "redhat": "Red Hat",
    "rocky": "Rocky Linux",
}
_TRUSTED_HOSTS: Final[frozenset[str]] = frozenset(
    {
        "osv.dev",
        "nvd.nist.gov",
        "security-tracker.debian.org",
        "www.debian.org",
        "ubuntu.com",
        "security.ubuntu.com",
        "access.redhat.com",
        "www.cisa.gov",
        "github.com",
    }
)


@dataclass(frozen=True)
class PackageCoordinate:
    name: str
    version: str
    purl: str
    ecosystem: str
    distro: str | None = None


def normalize_purl(
    name: str,
    version: str,
    ecosystem: str,
    *,
    distro: str | None = None,
) -> PackageCoordinate:
    """Create a strict, reproducible PURL without guessing package metadata."""
    package_type = ecosystem.strip().lower()
    npm_name = (
        re.fullmatch(r"(?:@[A-Za-z0-9._~-]+/)?[A-Za-z0-9][A-Za-z0-9._~-]*", name or "")
        if isinstance(name, str) and package_type == "npm"
        else None
    )
    valid_name = (
        bool(npm_name) if package_type == "npm" else bool(_NAME.fullmatch(name or ""))
    )
    if not isinstance(name, str) or not valid_name or ".." in name.split("/"):
        raise IntelligenceError("package name is not a safe PURL name")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise IntelligenceError("package version is not a safe exact version")
    if package_type not in {*_OSV_ECOSYSTEM, "rpm"}:
        raise IntelligenceError(f"unsupported package ecosystem: {ecosystem!r}")
    qualifier = ""
    cleaned_distro = None
    is_os_package = package_type in {"deb", "apk", "rpm"}
    if is_os_package and distro is None:
        raise IntelligenceError("OS packages require an explicit distro release")
    if distro is not None:
        if not isinstance(distro, str) or not re.fullmatch(
            r"[A-Za-z0-9._-]{1,80}", distro
        ):
            raise IntelligenceError("distro qualifier is invalid")
        cleaned_distro = distro.lower()
        if not is_os_package:
            raise IntelligenceError("distro is only valid for OS packages")
        qualifier = "?distro=" + urllib.parse.quote(cleaned_distro, safe="._-")
    if is_os_package and "/" in name:
        raise IntelligenceError("OS package name must not include a namespace")
    encoded_name = urllib.parse.quote(name, safe="._+-@/")
    if is_os_package:
        namespace = cleaned_distro.split("-", 1)[0] if cleaned_distro else ""
        encoded_name = urllib.parse.quote(namespace, safe="._+-@") + "/" + encoded_name
    encoded_version = urllib.parse.quote(version, safe="._+:-~")
    if package_type == "rpm":
        assert cleaned_distro is not None
        osv_ecosystem = _RPM_OSV_ECOSYSTEM.get(cleaned_distro.split("-", 1)[0])
        if osv_ecosystem is None:
            raise IntelligenceError(
                "RPM distro is not supported for an exact OSV query"
            )
    else:
        osv_ecosystem = _OSV_ECOSYSTEM[package_type]
    return PackageCoordinate(
        name=name,
        version=version,
        purl=f"pkg:{package_type}/{encoded_name}@{encoded_version}{qualifier}",
        ecosystem=osv_ecosystem,
        distro=cleaned_distro,
    )


def parse_purl(purl: str) -> PackageCoordinate:
    """Parse only the PURL shape that this module supports for exact OSV calls."""
    if not isinstance(purl, str):
        raise IntelligenceError("purl must be a string")
    match = _PURL.fullmatch(purl)
    if match is None:
        raise IntelligenceError("unsupported or non-versioned PURL")
    package_type = match.group("type")
    if package_type not in {*_OSV_ECOSYSTEM, "rpm"}:
        raise IntelligenceError(f"unsupported PURL type: {package_type}")
    raw_name = urllib.parse.unquote(match.group("name"))
    version = urllib.parse.unquote(match.group("version"))
    qualifiers = urllib.parse.parse_qs(
        match.group("qualifiers") or "", strict_parsing=False
    )
    distro = qualifiers.get("distro", [None])[0]
    if package_type in {"deb", "apk", "rpm"}:
        parts = raw_name.split("/")
        if len(parts) != 2:
            raise IntelligenceError(
                "OS PURL must include a distro namespace and package name"
            )
        namespace, name = parts
        distro = distro or namespace
    else:
        name = raw_name
    return normalize_purl(name, version, package_type, distro=distro)


def trivy_results(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize Trivy's empty groups without accepting malformed scan evidence."""
    if not isinstance(document, dict) or "Results" not in document:
        raise IntelligenceError("expected a Trivy JSON document with Results")
    results = document["Results"]
    if results is None:
        return []
    if not isinstance(results, list) or any(
        not isinstance(row, dict) for row in results
    ):
        raise IntelligenceError("Trivy Results must be an array or null")
    return results


def ingest_trivy(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Keep Trivy findings immutable while adding normalizable package metadata.

    A Trivy result is scanner evidence, not a final applicability verdict.  In
    particular, this function never changes a finding to ``not_affected``.
    """
    if not isinstance(document, dict) or not isinstance(document.get("Results"), list):
        raise IntelligenceError("expected a Trivy JSON document with Results")
    metadata = document.get("Metadata", {})
    os_info = metadata.get("OS", {}) if isinstance(metadata, dict) else {}
    distro = None
    if isinstance(os_info, dict) and isinstance(os_info.get("Family"), str):
        family = os_info["Family"].lower()
        version = os_info.get("Name") or os_info.get("Version")
        distro = (
            f"{family}-{version}" if isinstance(version, str) and version else family
        )
    findings: list[dict[str, Any]] = []
    for result in document["Results"]:
        if not isinstance(result, dict):
            continue
        for vulnerability in result.get("Vulnerabilities") or []:
            if not isinstance(vulnerability, dict):
                continue
            package_name = vulnerability.get("PkgName")
            installed = vulnerability.get("InstalledVersion")
            identifier = vulnerability.get("PkgIdentifier", {})
            source_purl = (
                identifier.get("PURL") if isinstance(identifier, dict) else None
            )
            coordinate = None
            if isinstance(source_purl, str):
                try:
                    coordinate = parse_purl(source_purl)
                except IntelligenceError:
                    coordinate = None
            findings.append(
                {
                    "id": vulnerability.get("VulnerabilityID"),
                    "vulnerability_id": vulnerability.get("VulnerabilityID"),
                    "component_name": package_name,
                    "component_purl": coordinate.purl if coordinate else source_purl,
                    "package_name": package_name,
                    "installed_version": installed,
                    "fixed_version": vulnerability.get("FixedVersion"),
                    "purl": coordinate.purl if coordinate else source_purl,
                    "ecosystem": coordinate.ecosystem if coordinate else None,
                    "distro": coordinate.distro if coordinate else distro,
                    "status": "under_investigation",
                    "severity": vulnerability.get("Severity"),
                    "primary_url": vulnerability.get("PrimaryURL"),
                    "description": vulnerability.get("Description"),
                    "target": result.get("Target"),
                    "class": result.get("Class"),
                    "type": result.get("Type"),
                    "source": copy.deepcopy(vulnerability),
                    "source_result": copy.deepcopy(
                        {key: result.get(key) for key in ("Target", "Class", "Type")}
                    ),
                }
            )
    return findings


def parse_scan(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Public graph-facing alias for Trivy JSON ingestion.

    ``status`` intentionally remains ``under_investigation`` until exact
    package query plus deterministic assessment validates an applicability
    decision.
    """
    return ingest_trivy(document)
