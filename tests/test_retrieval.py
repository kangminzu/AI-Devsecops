import json
import zipfile
from pathlib import Path

from ai_devsecops.analysis import python
from ai_devsecops.analysis.osv import (
    matching_osv_interval,
    osv_documents,
)
from ai_devsecops.analysis.rag import retrieve_for_finding, reviewed_for_target
from ai_devsecops.analysis.storage import put
from ai_devsecops.analysis.workflow import scan_project


def advisory(
    package,
    fixed,
    *,
    evidence_id,
    cve="CVE-2024-1234",
    affected_range=">= 1.0.0, < 2.0.0",
):
    return {
        "evidence_id": evidence_id,
        "sha256": evidence_id * 64,
        "source_id": "GHSA-" + evidence_id,
        "cve_id": cve,
        "source_kind": "github_advisory",
        "url": "https://github.com/advisories/GHSA-" + evidence_id,
        "captured_at": "2026-12-03T00:00:00+00:00",
        "package": package,
        "affected_range": affected_range,
        "fixed_version": fixed,
        "excerpt": package,
    }


class Index:
    def __init__(self, rows, cve="CVE-2024-1234"):
        self.rows = {cve: rows}

    def retrieve_ranked(self, ids, query="", limit=6):
        return self.rows[ids[0]][:limit]


def test_ranked_display_does_not_limit_exact_reviewed_candidate_evidence():
    rows = [
        advisory("first", "1.0.1", evidence_id="a"),
        advisory("second", "1.0.1", evidence_id="b"),
        advisory("third", "1.0.1", evidence_id="c"),
        advisory("target", "1.0.1", evidence_id="d"),
    ]
    docs, manifest = retrieve_for_finding(
        Index(rows),
        "CVE-2024-1234",
        [
            {
                "id": "CVE-2024-1234",
                "component_name": "target",
                "installed_version": "1.0.0",
            }
        ],
        {},
    )
    assert [row["package"] for row in docs] == ["first", "second", "third"]
    assert manifest["reviewed_count"] == 4
    target = {
        "ecosystem": "npm",
        "package": "target",
        "cve_id": "CVE-2024-1234",
        "installed_version": "1.0.0",
        "fixed_version": "1.0.1",
    }
    assert [row["evidence_id"] for row in reviewed_for_target(manifest, target)] == [
        "d"
    ]
    assert not reviewed_for_target(
        manifest, {**target, "package": "other", "fixed_version": "1.0.2"}
    )
    assert not reviewed_for_target(manifest, {**target, "package": " target"})
    assert not reviewed_for_target(
        {**manifest, "reviewed": [{**rows[-1], "affected_range": ""}]}, target
    )
    assert not reviewed_for_target(
        {**manifest, "reviewed": [{**rows[-1], "package": ""}]}, target
    )
    assert reviewed_for_target(
        manifest, {k: v for k, v in target.items() if k != "ecosystem"}
    )


def test_osv_event_evidence_preserves_reintroduction_boundaries():
    record = {
        "id": "PYSEC-2026-1",
        "summary": "independent PyPA record",
        "aliases": ["CVE-2024-1234", "GHSA-ab12-cd34-ef56"],
        "references": [{"url": "https://example.invalid/origin"}],
        "affected": [
            {
                "package": {"name": "Flask", "ecosystem": "PyPI"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1.1.0"},
                            {"introduced": "1.2.0"},
                            {"last_affected": "1.2.5"},
                        ],
                    }
                ],
            }
        ],
    }
    row = osv_documents(
        "PYSEC-2026-1",
        record,
        {"sha256": "o" * 64, "captured_at": "2026-12-03T00:00:00+00:00"},
        "pip",
        cve_id="CVE-2024-1234",
    )[0]
    target = {
        "ecosystem": "PyPI",
        "package": "flask",
        "cve_id": "CVE-2024-1234",
        "fixed_version": "1.1.0",
        "installed_version": "1.0.9",
    }
    interval = matching_osv_interval(row, target)
    assert interval == {
        "type": "ECOSYSTEM",
        "events": [{"introduced": "0"}, {"fixed": "1.1.0"}],
    }
    assert not matching_osv_interval(row, {**target, "installed_version": "1.1.0"})
    assert not matching_osv_interval(row, {**target, "installed_version": "1.2.5"})
    assert not matching_osv_interval(row, {**target, "installed_version": "1.2.6"})
    assert row["upstream"] == "PyPA"
    assert not matching_osv_interval(row, {**target, "ecosystem": "npm"})
    assert not reviewed_for_target({"osv": [row], "reviewed": []}, target)
    assert not reviewed_for_target({"reviewed": [row]}, target)


def test_osv_semver_interval_requires_its_own_matching_fixed_version():
    record = {
        "id": "GHSA-35jh-r3h4-6jhm",
        "aliases": ["CVE-2021-23337"],
        "affected": [
            {
                "package": {"name": "lodash", "ecosystem": "npm"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "0"}, {"fixed": "4.17.21"}],
                    }
                ],
            }
        ],
    }
    row = osv_documents(
        "CVE-2021-23337",
        record,
        {"sha256": "s" * 64, "captured_at": "2026-12-03T00:00:00+00:00"},
        "npm",
    )[0]
    target = {
        "ecosystem": "npm",
        "package": "lodash",
        "cve_id": "CVE-2021-23337",
        "installed_version": "4.17.20",
        "fixed_version": "4.17.21",
    }
    assert matching_osv_interval(row, target)
    assert not matching_osv_interval(row, {**target, "fixed_version": "4.17.22"})
    assert not matching_osv_interval(row, {**target, "installed_version": "4.17.21"})


def test_python_scan_preserves_retrieval_manifest_for_normal_finding(
    monkeypatch, tmp_path
):
    lock = json.dumps(
        {
            "format": "ai-devsecops-python-v1",
            "packages": [
                {
                    "name": "flask",
                    "version": "1.0.0",
                    "url": "https://files.pythonhosted.org/packages/flask-1.0.0-py3-none-any.whl",
                    "sha256": "a" * 64,
                }
            ],
        }
    ).encode()
    finding = {
        "id": "CVE-2024-1234",
        "component_name": "Flask",
        "installed_version": "1.0.0",
        "fixed_version": "1.0.1",
        "ecosystem": "PyPI",
        "severity": "HIGH",
    }

    class PythonIndex(Index):
        def __init__(self, root, ids, ecosystem):
            super().__init__([advisory("Flask", "1.0.1", evidence_id="p")])
            self.errors = {}

    monkeypatch.setattr(
        python,
        "original",
        lambda *args, **kwargs: {"requirements.txt": b"Flask==1.0.0\n"},
    )
    monkeypatch.setattr(python, "resolve", lambda *args, **kwargs: lock)
    monkeypatch.setattr(
        python,
        "run_scan",
        lambda *args, **kwargs: {
            "findings": [finding],
            "scan_sha256": "s" * 64,
            "db_sha256": "d" * 64,
            "tool": "Trivy",
            "version": "test",
            "components": [],
        },
    )
    monkeypatch.setattr(python, "AdvisoryIndex", PythonIndex)

    result = python.scan(tmp_path, {"source": {"sha256": "x" * 64}})
    retrieval = result["advisories"]["CVE-2024-1234"]["retrieval"]
    assert len(retrieval["queries"]) == 3
    assert retrieval["reviewed"][0]["sha256"] == "p" * 64
    assert result["candidates"][0]["evidence"]["documents"][0]["package"] == "Flask"


def test_npm_example_scan_entry_keeps_lodash_candidate(monkeypatch, tmp_path):
    archive = Path("examples/npm-demo.zip")
    with zipfile.ZipFile(archive) as fixture:
        lock = fixture.read("package-lock.json")
    raw = archive.read_bytes()
    snapshots = tmp_path / "snapshots"
    snapshots.mkdir()
    (tmp_path / "incoming").mkdir()
    source_sha = put(tmp_path, raw)
    (snapshots / (source_sha + ".zip")).write_bytes(raw)
    finding = {
        "id": "CVE-2021-23337",
        "component_name": "lodash",
        "installed_version": "4.17.20",
        "fixed_version": "4.17.21",
        "ecosystem": "npm",
        "severity": "HIGH",
        "target": "package-lock.json",
    }

    class NpmIndex(Index):
        def __init__(self, root, ids):
            super().__init__(
                [
                    advisory(
                        "lodash",
                        "4.17.21",
                        evidence_id="n",
                        cve=finding["id"],
                        affected_range="< 4.17.21",
                    )
                ],
                finding["id"],
            )
            self.errors = {}

    monkeypatch.setattr(
        "ai_devsecops.analysis.workflow.resolve", lambda *args, **kwargs: lock
    )
    monkeypatch.setattr(
        "ai_devsecops.analysis.workflow.run_scan",
        lambda *args, **kwargs: {
            "findings": [finding],
            "scan_sha256": "s" * 64,
            "db_sha256": "d" * 64,
            "tool": "Trivy fs",
            "version": "test",
            "components": [],
        },
    )
    monkeypatch.setattr("ai_devsecops.analysis.workflow.AdvisoryIndex", NpmIndex)

    result = scan_project(tmp_path, {"source": {"sha256": source_sha}})
    assert any(
        candidate["target"]["package"] == "lodash" for candidate in result["candidates"]
    )
