"""CNA context for exact scanner CVEs. Product descriptions do not authorize patches."""

import re

from .advisory_http import get_json
from .common import binding


def collect_cve_record(root, identifier, cancel_event=None):
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,7}", identifier):
        raise ValueError("Invalid CVE identifier")
    record, metadata = get_json(
        root,
        "cve-list-" + identifier,
        "https://cveawg.mitre.org/api/cve/" + identifier,
        cancel_event,
    )
    if not isinstance(record, dict):
        raise TypeError("Invalid CVE record")
    meta = record.get("cveMetadata") or {}
    if (
        record.get("dataType") != "CVE_RECORD"
        or meta.get("cveId") != identifier
        or meta.get("state") != "PUBLISHED"
    ):
        return []
    cna = (record.get("containers") or {}).get("cna") or {}
    provider = (cna.get("providerMetadata") or {}).get("shortName") or meta.get(
        "assignerShortName"
    )
    if not isinstance(provider, str) or not provider:
        return []
    # Keep the publisher's version wording intact; many CNA records describe
    # products or branches without an ecosystem-qualified package coordinate.
    products = []
    for entry in cna.get("affected", [])[:24]:
        if isinstance(entry, dict) and isinstance(entry.get("product"), str):
            versions = [
                {
                    key: item[key]
                    for key in (
                        "version",
                        "status",
                        "lessThan",
                        "lessThanOrEqual",
                        "versionType",
                    )
                    if isinstance(item.get(key), str)
                }
                for item in entry.get("versions", [])[:24]
                if isinstance(item, dict)
            ]
            products.append({"product": entry["product"], "versions": versions})
    title = cna.get("title")
    if not isinstance(title, str) or not title.strip():
        title = next(
            (
                d["value"]
                for d in cna.get("descriptions", [])
                if isinstance(d, dict)
                and d.get("lang") == "en"
                and isinstance(d.get("value"), str)
            ),
            "",
        )
    row = {
        **metadata,
        "source_kind": "cve_list",
        "source_id": identifier,
        "cve_id": identifier,
        "url": "https://www.cve.org/CVERecord?id=" + identifier,
        "upstream": provider,
        "excerpt": title[:400],
        "products": products,
    }
    return [{**row, "evidence_id": binding(row)}]
