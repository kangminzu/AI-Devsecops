import io
import json
import zipfile

import httpx
import pytest
from fastapi.testclient import TestClient

from ai_devsecops.analysis.common import binding, sha
from ai_devsecops.analysis.planner import choose
from ai_devsecops.analysis.remediation import compare_security
from ai_devsecops.analysis.resolver import validate_npm_overrides
from ai_devsecops.analysis.storage import put
from ai_devsecops.service import Runs
from ai_devsecops.web import create_app
from ai_devsecops.worker.api import create_worker
from ai_devsecops.worker.verify import effective_files


def test_bounded_agent_cannot_invent_a_patch(monkeypatch):
    offer = {
        "id": "a" * 64,
        "target": {"package": "sample"},
        "recommendation": {"severity": "HIGH", "compatibility_review": False},
        "evidence": {"documents": [{"evidence_id": "1"}]},
    }
    monkeypatch.setenv("AI_DEVSECOPS_PLANNER_ENDPOINT", "http://localhost/model")

    def reply(req):
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {"selected_id": "unknown", "reason": "arbitrary"}
                            )
                        }
                    }
                ]
            },
        )

    with httpx.Client(transport=httpx.MockTransport(reply)) as client:
        assert choose([offer], client)["selected_id"] is None


def test_bound_approval_and_source_preimage(tmp_path, monkeypatch):
    api = TestClient(create_app(tmp_path))
    zip_bytes = io.BytesIO()
    with zipfile.ZipFile(zip_bytes, "w") as z:
        z.writestr("package.json", b"{}")
    rid = api.post(
        "/api/runs/zip",
        content=zip_bytes.getvalue(),
        headers={"content-type": "application/zip"},
    ).json()["run_id"]
    route = "/api/runs/" + rid + "/actions"

    def act(action, **extra):
        return api.post(route, json={"action": action, **extra})

    assert act("approve", approval_hash="a" * 64).status_code == 409
    runs = Runs(tmp_path)
    run = runs.get(rid)
    baseline = b"{}"
    patched = b'{"version":"1.0.1"}'
    lock = b"{}"
    plan = {
        "candidate_id": "a" * 64,
        "source_sha256": run["source"]["sha256"],
        "scan_sha256": "1" * 64,
        "db_sha256": "2" * 64,
        "locks": {"package-lock.json": put(tmp_path, lock)},
        "changes": {
            "package.json": {
                "before": put(tmp_path, baseline),
                "after": put(tmp_path, patched),
            }
        },
        "target": {
            "cve_id": "CVE-2000-1000",
            "package": "sample",
            "fixed_version": "1.0.1",
        },
        "diff_sha256": put(tmp_path, b"example"),
        "recommendation": {},
    }
    run.update(
        analysis={"scan_sha256": plan["scan_sha256"]},
        plan={**plan, "sha256": binding(plan)},
    )
    with runs.connect() as c:
        c.execute("UPDATE runs SET document=? WHERE id=?", (json.dumps(run), rid))
    contract = {
        "image": "node@sha256:" + "a" * 64,
        "tests": [{"argv": ["node", "--test"]}],
    }
    assert act("contract", contract=contract).json()["status"] == "contract_ready"
    monkeypatch.delenv("AI_DEVSECOPS_WORKER_URL", raising=False)
    assert act("baseline").json()["status"] == "setup_required"
    assert act("verify").status_code == 409
    monkeypatch.setattr(
        "ai_devsecops.operations.request_worker",
        lambda root, run, stage: {"passed": True, "stage": stage},
    )
    approved = act("baseline").json()
    assert approved["status"] == "awaiting_approval"
    assert act("approve", approval_hash="b" * 64).status_code == 409
    assert act("reject").json()["status"] == "rejected"
    assert act("approve", approval_hash=approved["approval_hash"]).status_code == 409
    approved = act("baseline").json()
    accepted = act("approve", approval_hash=approved["approval_hash"]).json()
    assert effective_files(tmp_path, accepted, "candidate")["package.json"] == patched
    assert effective_files(tmp_path, accepted, "baseline")["package.json"] == baseline
    assert sha(zip_bytes.getvalue()) == accepted["source"]["sha256"]
    act("contract", contract={**contract, "memory_mb": 512})
    assert act("verify").status_code == 409


def test_worker_rejects_unknown_identity_before_lookup(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_DEVSECOPS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AI_DEVSECOPS_WORKER_TOKEN", "t" * 40)
    worker = TestClient(create_worker())
    job = {"run_id": "f" * 32, "stage": "baseline", "binding": "1" * 64}
    assert worker.post("/jobs", json=job).status_code == 401
    assert (
        worker.post(
            "/jobs", json=job, headers={"authorization": "Bearer " + "t" * 40}
        ).status_code
        == 404
    )


def test_security_comparison_requires_rescan_and_observed_fix():
    finding = {
        "id": "CVE-2000-1000",
        "component_name": "sample",
        "installed_version": "1.0.0",
        "ecosystem": "npm",
        "target": "npm",
        "severity": "HIGH",
    }
    before = {"complete": True, "db_sha256": "x", "findings": [finding]}
    after = {
        **before,
        "findings": [],
        "components": [{"name": "sample", "version": "1.0.1", "ecosystem": "npm"}],
    }
    plan = {
        "target": {
            "package": "sample",
            "cve_id": finding["id"],
            "fixed_version": "1.0.1",
        }
    }
    assert compare_security(before, after, plan)["passed"]
    for bad in (
        {"db_sha256": "y"},
        {"complete": False},
        {"components": []},
        {"findings": [finding]},
    ):
        assert not compare_security(before, {**after, **bad}, plan)["passed"]


def test_scoped_override_must_reference_a_declared_dependency():
    validate_npm_overrides({"widget": {"@scope/core": "$@scope/core"}}, {"@scope/core"})
    with pytest.raises(ValueError):
        validate_npm_overrides(
            {"widget": {"@scope/core": "$@evil/core"}}, {"@scope/core"}
        )


def test_binary_bad_header_is_recorded_and_not_scannable(tmp_path):
    api = TestClient(create_app(tmp_path))
    result = api.post(
        "/api/runs/binary?filename=sample",
        content=b"not native",
        headers={"content-type": "application/octet-stream"},
    )
    assert result.status_code == 422 and result.json()["stage"] == "binary_metadata"
    assert (
        api.post(
            "/api/runs/" + result.json()["run_id"] + "/actions", json={"action": "scan"}
        ).status_code
        == 409
    )
