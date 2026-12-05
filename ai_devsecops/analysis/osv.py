"""OSV evidence parsing and conservative ecosystem event matching."""

import re

from packaging.utils import canonicalize_name
from packaging.version import Version

from .common import binding

CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
GHSA = re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}")
PYSEC = re.compile(r"PYSEC-\d{4}-\d+")
_EVENT_KEYS = ("introduced", "fixed", "last_affected", "limit")
_RANGE_TYPES = ("SEMVER", "ECOSYSTEM")


def _package(name, ecosystem):
    if not isinstance(name, str) or not name.strip():
        return ""
    return canonicalize_name(name) if ecosystem == "PyPI" else name


def _ecosystem(value):
    return {"npm": "npm", "PyPI": "PyPI", "pip": "PyPI"}.get(value, "")


def _ranges(entry):
    raw = entry.get("ranges", [])
    if not isinstance(raw, list):
        return []
    result = []
    for interval in raw:
        if not isinstance(interval, dict) or interval.get("type") not in _RANGE_TYPES:
            continue
        events = interval.get("events")
        if not isinstance(events, list):
            continue
        kept, segment = [], []
        for event in events:
            if not isinstance(event, dict) or len(event) != 1:
                return []
            key, value = next(iter(event.items()))
            if key not in _EVENT_KEYS or not isinstance(value, str) or not value:
                return []
            if key == "introduced":
                if segment:
                    return []
                segment = [{key: value}]
            elif segment:
                segment.append({key: value})
                if key in {"fixed", "last_affected", "limit"}:
                    kept.append(segment)
                    segment = []
            else:
                return []
        if segment:
            return []
        result.extend({"type": interval["type"], "events": item} for item in kept)
    return result


def osv_documents(identifier, document, cached, ecosystem, *, cve_id=None):
    """Keep raw OSV interval events; they are not candidate patch versions."""
    if not isinstance(document, dict) or not isinstance(document.get("id"), str):
        raise TypeError("OSV 권고 형식 오류")
    if document.get("withdrawn"):
        return []
    aliases = sorted(
        item
        for item in document.get("aliases", [])
        if isinstance(item, str)
        and (CVE.fullmatch(item) or GHSA.fullmatch(item) or PYSEC.fullmatch(item))
    )
    if identifier != document["id"] and identifier not in aliases:
        raise ValueError("OSV 응답 식별자가 질의와 연결되지 않았습니다")
    if cve_id and cve_id != document["id"] and cve_id not in aliases:
        raise ValueError("OSV 후속 권고가 원 CVE와 연결되지 않았습니다")
    affected = document.get("affected", [])
    if not isinstance(affected, list):
        return []
    result = []
    for entry in affected:
        package = entry.get("package") if isinstance(entry, dict) else None
        if not isinstance(package, dict) or package.get("ecosystem") != _ecosystem(
            ecosystem
        ):
            continue
        name, ranges = package.get("name"), _ranges(entry)
        if not isinstance(name, str) or not name or not ranges:
            continue
        evidence = {
            **cached,
            "source_id": document["id"],
            "query_id": identifier,
            "cve_id": cve_id or (identifier if CVE.fullmatch(identifier) else None),
            "source_kind": "osv",
            "url": "https://osv.dev/vulnerability/" + document["id"],
            "excerpt": document.get("summary", ""),
            "package": name,
            "ecosystem": package["ecosystem"],
            "affected_ranges": ranges,
            "fixed_version": None,
            "aliases": aliases,
            "upstream": "GitHub Reviewed"
            if GHSA.fullmatch(document["id"])
            else "PyPA"
            if PYSEC.fullmatch(document["id"])
            else "OSV",
        }
        result.append({**evidence, "evidence_id": binding(evidence)})
    return result


def _version(value, ecosystem):
    if ecosystem == "npm" and not re.fullmatch(
        r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", value
    ):
        raise ValueError("npm stable version required")
    return Version(value)


def matching_osv_interval(row, target):
    """Return the exact OSV interval that proves the candidate, or ``None``."""
    ecosystem = target.get("ecosystem", "npm")
    package = _package(target.get("package"), ecosystem)
    if (
        row.get("source_kind") != "osv"
        or not package
        or row.get("ecosystem") != _ecosystem(ecosystem)
        or _package(row.get("package"), ecosystem) != package
        or not isinstance(target.get("installed_version"), str)
        or not target["installed_version"].strip()
        or not isinstance(target.get("fixed_version"), str)
        or not target["fixed_version"].strip()
        or not isinstance(target.get("cve_id"), str)
        or target["cve_id"] not in {row.get("cve_id"), *row.get("aliases", [])}
    ):
        return None
    for item in row.get("affected_ranges", []):
        if not isinstance(item, dict) or item.get("type") not in _RANGE_TYPES:
            continue
        events = item.get("events", [])
        if len(events) != 2 or not all(isinstance(event, dict) for event in events):
            continue
        start = events[0].get("introduced")
        end = events[1].get("fixed")
        if not isinstance(start, str) or end != target["fixed_version"]:
            continue
        try:
            installed = _version(target["installed_version"], ecosystem)
            if installed < _version(end, ecosystem) and (
                start == "0" or _version(start, ecosystem) <= installed
            ):
                return item
        except ValueError:
            continue
    return None
