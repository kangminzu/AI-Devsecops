"""Exact-CVE, multi-query retrieval with a replayable evidence manifest.

Only structured scanner coordinates become query terms. Retrieved prose is
untrusted reference material, never a source of commands or package matches.
"""

from __future__ import annotations

import re

from .advisories import AdvisoryIndex, affected, normalized_package
from .common import binding as digest
from .osv import matching_osv_interval

RETRIEVER_VERSION = "exact-cve-multi-query-4"
_COORDINATE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,79}\Z")


def retrieve_for_finding(
    knowledge: AdvisoryIndex, cve_id: str, findings: list[dict], profile: dict
) -> tuple[list[dict], dict]:
    """Fuse three bounded rankings while preserving an exact CVE boundary."""
    matching = [row for row in findings if row.get("id") == cve_id]
    if not matching:
        raise ValueError("retrieval requires an exact scanner finding")
    coordinates = []
    for row in matching[:8]:
        for key in ("component_name", "installed_version", "fixed_version"):
            value = row.get(key)
            if isinstance(value, str) and _COORDINATE.fullmatch(value):
                coordinates.append(value)
    distribution = profile.get("distribution") or {}
    for key in ("Family", "Name"):
        value = distribution.get(key)
        if isinstance(value, str) and _COORDINATE.fullmatch(value):
            coordinates.append(value)
    scope = " ".join(dict.fromkeys(coordinates))[:100]
    queries = [
        "fixed patch update solution workaround",
        f"{scope} affected versions compatibility",
        f"{scope} mitigation workaround configuration",
    ]
    trace, candidates, scores = [], {}, {}
    for query in queries:
        rows = knowledge.retrieve_ranked([cve_id], query=query, limit=20)
        accepted = []
        for rank, row in enumerate(rows, 1):
            if row.get("cve_id") != cve_id or row.get("source_kind") not in {
                "cve_list",
                "debian_tracker",
                "nvd",
                "osv",
                "reviewed_summary",
                "github_advisory",
            }:
                continue
            identifier = row["evidence_id"]
            accepted.append(identifier)
            candidates[identifier] = row
            scores[identifier] = scores.get(identifier, 0.0) + 1 / (60 + rank)
        trace.append({"query": query, "evidence_ids": accepted})
    if not candidates:
        rows = knowledge.retrieve_ranked([cve_id], limit=20)
        accepted = []
        for rank, row in enumerate(rows, 1):
            if row.get("cve_id") == cve_id and row.get("source_kind") in {
                "cve_list",
                "debian_tracker",
                "nvd",
                "osv",
                "reviewed_summary",
                "github_advisory",
            }:
                identifier = row["evidence_id"]
                accepted.append(identifier)
                candidates[identifier] = row
                scores[identifier] = 1 / (60 + rank)
        trace.append({"query": "", "fallback": True, "evidence_ids": accepted})
    ordered = sorted(candidates, key=lambda key: (-scores[key], key))
    # Use each source once before filling the remaining display slots. The
    # source label describes the feed; a mirrored GHSA retains its publisher.
    selected = []
    source_kinds = set()
    for key in ordered:
        kind = candidates[key]["source_kind"]
        if kind not in source_kinds:
            selected.append(key)
            source_kinds.add(kind)
    selected.extend(key for key in ordered if key not in selected)
    documents = [
        {
            **candidates[key],
            "rank": rank,
            "retrieval_method": RETRIEVER_VERSION,
            "fusion_score": round(scores[key], 8),
        }
        for rank, key in enumerate(selected[:3], 1)
    ]
    # The UI is intentionally small, but suitability is evaluated from every
    # collected Reviewed advisory for this exact CVE. Keeping that structured
    # set in the manifest prevents a display rank from becoming a policy gate.
    records = [
        row for row in knowledge.rows.get(cve_id, []) if row.get("cve_id") == cve_id
    ]
    reviewed = [row for row in records if row.get("source_kind") == "github_advisory"]
    manifest = {
        "version": RETRIEVER_VERSION,
        "cve_id": cve_id,
        "queries": trace,
        "selected": [
            {
                key: row.get(key)
                for key in ("evidence_id", "sha256", "source_id", "rank")
            }
            for row in documents
        ],
        "reviewed": reviewed,
        "osv": [row for row in records if row.get("source_kind") == "osv"],
        "cve_records": [row for row in records if row.get("source_kind") == "cve_list"],
        "reviewed_count": len(reviewed),
        "status": "retrieved" if documents else "no_evidence",
        "reviewed_summaries": sum(
            d["source_kind"] == "reviewed_summary" for d in documents
        ),
        "scope": "exact scanner CVE context; dated reviews are not raw documents or patch proof",
    }
    return documents, {**manifest, "sha256": digest(manifest)}


def reviewed_for_target(retrieval, target):
    """Use only explicit, exact coordinates from the preserved advisory set."""
    # npm candidates created before the ecosystem target coordinate was added
    # remain valid only under the legacy npm schema.
    ecosystem = target.get("ecosystem", "npm")
    package = normalized_package(target.get("package"), ecosystem)
    cve_id = target.get("cve_id")
    installed = target.get("installed_version")
    fixed = target.get("fixed_version")
    if not all(
        isinstance(value, str) and value.strip()
        for value in (ecosystem, package, cve_id, installed, fixed)
    ):
        return []
    reviewed = [
        row
        for row in retrieval.get("reviewed", [])
        if row.get("cve_id") == cve_id
        and row.get("source_kind") == "github_advisory"
        and normalized_package(row.get("package"), ecosystem) == package
        and isinstance(row.get("fixed_version"), str)
        and bool(row["fixed_version"].strip())
        and row["fixed_version"] == fixed
        and isinstance(row.get("affected_range"), str)
        and bool(row["affected_range"].strip())
        and affected(installed, row["affected_range"])
    ]
    if not reviewed:
        return []
    for row in retrieval.get("osv", []):
        interval = matching_osv_interval(row, target)
        if interval is None:
            continue
        start = interval["events"][0]["introduced"]
        end = interval["events"][1]["fixed"]
        affected_range = f"< {end}" if start == "0" else f">= {start}, < {end}"
        reviewed.append(
            {
                **row,
                "matched_interval": interval,
                "affected_range": affected_range,
                "fixed_version": end,
            }
        )
    return reviewed
