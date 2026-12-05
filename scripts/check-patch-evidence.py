"""Run the two public fixtures through registration, scan, and evidence matching.

Run this on Linux Python 3.13 after placing Trivy 0.76.2 and its DB in DATA_DIR.
It does not save a contract, run a baseline, or apply a patch.
"""

import argparse
import io
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from fastapi.testclient import TestClient

from ai_devsecops.analysis.storage import load
from ai_devsecops.web import create_app

ROOT = Path(__file__).resolve().parents[1]
CASES = (
    (
        "npm",
        ROOT / "examples/npm-demo.zip",
        "CVE-2021-23337",
        "lodash",
        "4.17.20",
        "4.17.21",
    ),
    (
        "python",
        ROOT / "examples/python-demo",
        "CVE-2023-30861",
        "flask",
        "2.2.2",
        "2.2.5",
    ),
)


def python_zip(directory):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(directory.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                entry = zipfile.ZipInfo(path.relative_to(directory).as_posix())
                archive.writestr(
                    entry, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED
                )
    return stream.getvalue()


def verified_object(data_dir, row):
    # load() recomputes SHA-256 from the preserved HTTP response body.
    load(data_dir, row["sha256"])
    datetime.fromisoformat(row["captured_at"])
    keys = (
        "source_id",
        "source_kind",
        "url",
        "api_url",
        "sha256",
        "captured_at",
        "upstream",
    )
    return {key: row[key] for key in keys if key in row}


def public_case(api, data_dir, label, fixture, cve, package, installed, fixed):
    content = fixture.read_bytes() if fixture.is_file() else python_zip(fixture)
    response = api.post(
        "/api/runs/zip",
        params={"filename": fixture.name + (".zip" if fixture.is_dir() else "")},
        content=content,
        headers={"content-type": "application/zip"},
    )
    response.raise_for_status()
    run = response.json()
    response = api.post(f"/api/runs/{run['run_id']}/actions", json={"action": "scan"})
    response.raise_for_status()
    run = response.json()
    analysis = run["analysis"]
    finding = next(
        (
            row
            for row in analysis["findings"]
            if row["id"] == cve and row["component_name"].lower() == package
        ),
        None,
    )
    if finding is None:
        raise RuntimeError(f"{label}: the scanner did not report {cve} for {package}")
    candidate = next(
        (
            row
            for row in analysis["candidates"]
            if row["target"]["cve_id"] == cve
            and row["target"]["package"].lower() == package
        ),
        None,
    )
    if candidate is None:
        detail = analysis["advisory_errors"].get(
            cve, "package/version criteria did not match"
        )
        raise RuntimeError(
            f"{label}: no eligible patch for {package} ({cve}): {detail}"
        )
    if (
        finding["installed_version"] != installed
        or candidate["target"].get("installed_version") != installed
    ):
        raise RuntimeError(
            f"{label}: installed version does not match fixture expectation"
        )
    if candidate["target"].get("fixed_version") != fixed or fixed not in finding[
        "fixed_version"
    ].replace(" ", "").split(","):
        raise RuntimeError(
            f"{label}: candidate fixed version does not match fixture expectation"
        )
    if (
        candidate["target"].get("cve_id") != finding["id"]
        or candidate["target"].get("ecosystem") != finding["ecosystem"]
    ):
        raise RuntimeError(f"{label}: candidate and scanner coordinate differ")
    retrieval = analysis["advisories"][cve]["retrieval"]
    exact = candidate["evidence"]["documents"]
    github = [row for row in exact if row.get("source_kind") == "github_advisory"]
    osv = [row for row in exact if row.get("source_kind") == "osv"]
    if not github or not osv:
        raise RuntimeError(f"{label}: OSV structured candidate evidence is required")
    if not any(row.get("matched_interval") and row.get("upstream") for row in osv):
        raise RuntimeError(f"{label}: OSV interval and upstream are required")
    cve_records = retrieval.get("cve_records", [])
    if not any(
        row.get("source_id") == cve and row.get("products") and row.get("upstream")
        for row in cve_records
    ):
        raise RuntimeError(f"{label}: hashed CVE context evidence is required")
    page = api.get(f"/runs/{run['run_id']}")
    page.raise_for_status()
    for row in (*exact, *cve_records):
        if row["url"] not in page.text:
            raise RuntimeError(f"{label}: missing citation in the run detail page")
    contextual = [row for row in retrieval["reviewed"] if row not in exact]
    return {
        "fixture": label,
        "source_sha256": run["source"]["sha256"],
        "fixture_source": str(fixture.relative_to(ROOT)),
        "scanner": {
            key: analysis[key]
            for key in ("tool", "version", "db_sha256", "scan_sha256")
        },
        "coordinate": {
            key: finding[key]
            for key in (
                "id",
                "ecosystem",
                "component_name",
                "installed_version",
                "fixed_version",
                "severity",
            )
        },
        "candidate": candidate["target"],
        "matched_evidence": [
            {
                **verified_object(data_dir, row),
                **{
                    key: row.get(key)
                    for key in (
                        "package",
                        "affected_range",
                        "affected_ranges",
                        "matched_interval",
                        "fixed_version",
                        "aliases",
                    )
                    if key in row
                },
            }
            for row in exact
        ],
        "contextual_reviewed": [
            {
                key: row.get(key)
                for key in ("source_id", "package", "affected_range", "fixed_version")
            }
            for row in contextual
        ],
        "retrieval_manifest_sha256": retrieval["sha256"],
        "cve_context": [
            {**verified_object(data_dir, row), "products": row.get("products")}
            for row in cve_records
        ],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("data_dir", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with TestClient(create_app(args.data_dir, local_operator=True)) as api:
        cases = [public_case(api, args.data_dir, *case) for case in CASES]
    if len({case["scanner"]["db_sha256"] for case in cases}) != 1:
        raise RuntimeError("The scanner database changed between fixtures")
    report = {
        "schema": "patch-evidence-v1",
        "measured_at": datetime.now(UTC).isoformat(),
        "scope": "Source registration, Trivy scan and patch evidence retrieval on the two public fixtures.",
        "cases": cases,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")


if __name__ == "__main__":
    main()
