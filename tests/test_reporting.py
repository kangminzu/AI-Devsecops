import copy
import io
import json
import zipfile
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from ai_devsecops.analysis.common import binding
from ai_devsecops.analysis.judge import judge
from ai_devsecops.analysis.planner import choose
from ai_devsecops.evaluation import evaluate_cases, synthetic_run
from ai_devsecops.web import create_app


@pytest.mark.parametrize(
    "proposal",
    [
        [],
        {"selected_id": "outside", "reason": "execute"},
        {"selected_id": "a" * 64, "reason": "ok", "command": "sh"},
        {"selected_id": "a" * 64, "reason": ""},
        {"selected_id": None, "reason": 42},
    ],
)
def test_model_response_cannot_expand_execution_authority(monkeypatch, proposal):
    monkeypatch.setenv("AI_DEVSECOPS_PLANNER_ENDPOINT", "http://localhost/test-only")
    offer = {
        "id": "a" * 64,
        "target": {"package": "fixture"},
        "recommendation": {"compatibility_review": False, "severity": "HIGH"},
        "evidence": {"documents": [{"evidence_id": "fixture"}]},
    }

    def reply(request):
        return httpx.Response(
            200, json={"choices": [{"message": {"content": json.dumps(proposal)}}]}
        )

    with httpx.Client(transport=httpx.MockTransport(reply)) as client:
        result = choose([offer], client)
    assert result["selected_id"] is None
    assert result["execution_authority"] is False
    assert result["candidate_set_sha256"] == binding(result["offers"])


def test_rule_mode_never_calls_configured_endpoint(monkeypatch):
    monkeypatch.setenv(
        "AI_DEVSECOPS_PLANNER_ENDPOINT", "http://localhost/must-not-call"
    )
    offers = [
        {
            "id": k * 64,
            "target": {},
            "recommendation": {"compatibility_review": major, "severity": severity},
            "evidence": {"documents": []},
        }
        for k, major, severity in (("a", True, "CRITICAL"), ("b", False, "HIGH"))
    ]
    assert choose(offers, mode="bounded_rule")["selected_id"] == "b" * 64


def test_denied_gate_is_persisted_without_granting_approval(tmp_path):
    api = TestClient(create_app(tmp_path))
    source = io.BytesIO()
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("package.json", "{}")
    run = api.post(
        "/api/runs/zip",
        content=source.getvalue(),
        headers={"content-type": "application/zip"},
    ).json()
    rid = run["run_id"]
    assert (
        api.post(f"/api/runs/{rid}/actions", json={"action": "verify"}).status_code
        == 409
    )
    denied = api.get(f"/api/runs/{rid}").json()
    assert denied["status"] == "profile_ready"
    assert not denied["policy_gate"]["allowed"] and not denied.get("approval")
    assert denied["events"][-1]["stage"] == "verify_denied"
    assert (tmp_path / "objects" / denied["events"][-1]["receipt_sha256"]).is_file()


def test_fault_injection_expectations_are_independent_labels():
    cases = json.loads(
        (Path(__file__).parents[1] / "experiments/cases.json").read_text()
    )
    result = evaluate_cases(cases)
    assert all(c["label_agreement"] for c in result["judge"])
    assert result["summary"]["with_judge_false_accepts"] == 0


def test_model_evaluation_does_not_count_unconfigured_or_empty_cases(monkeypatch):
    cases = json.loads(
        (Path(__file__).parents[1] / "experiments/cases.json").read_text()
    )
    monkeypatch.delenv("AI_DEVSECOPS_PLANNER_ENDPOINT", raising=False)
    result = evaluate_cases(cases, model=True)
    assert all(
        row["policy_agreement"] is None and row["decision"]["mode"] == "bounded_model"
        for row in result["planner"]
        if row["mode"] == "bounded_model"
    )
    empty = evaluate_cases({"planner_cases": [], "judge_cases": []}, model=True)
    assert empty["summary"]["model_measurement"] == "not_measured"
    summary = result["summary"]
    assert summary["model_measurement"] == "not_configured_not_measured"
    assert summary["model_measured_case_count"] == 0
    assert summary["model_policy_agreement_denominator"] == 0
    assert summary["model_not_configured_count"] == 3
    assert summary["model_not_called_no_candidates_count"] == 1


def test_model_evaluation_counts_only_valid_model_responses():
    cases = {
        "planner_cases": [
            {
                "id": "accept",
                "offers": [{"name": "one", "major": False, "severity": "HIGH"}],
                "expected": "one",
            },
            {
                "id": "failed",
                "offers": [{"name": "two", "major": False, "severity": "HIGH"}],
                "expected": "two",
            },
        ],
        "judge_cases": [],
    }

    def chooser(offers, *, mode):
        if mode == "bounded_rule":
            return {"selected_id": offers[0]["id"], "measurement": "not_applicable"}
        if offers[0]["target"]["package"] == "one":
            return {"selected_id": offers[0]["id"], "measurement": "measured"}
        return {"selected_id": None, "measurement": "call_failed"}

    summary = evaluate_cases(cases, model=True, chooser=chooser)["summary"]
    assert summary["model_measurement"] == "partially_measured"
    assert summary["model_measured_case_count"] == 1
    assert summary["model_policy_agreement"] == 1
    assert summary["model_policy_agreement_denominator"] == 1
    assert summary["model_call_failed_count"] == 1


def test_judge_checks_evidence_instead_of_success_flag():
    run = synthetic_run()
    before = copy.deepcopy(run)
    assert judge(run)["claims"][0]["verdict"] == "supported"
    run["candidate"]["security"]["components"] = []
    assert run["candidate"]["passed"] is True
    assert judge(run)["claims"][0]["verdict"] == "contradicted"
    assert before["candidate"]["security"]["components"]


def test_judge_never_promotes_missing_worker_measurements():
    run = synthetic_run()
    run["candidate"] = {"passed": True}
    assert all(c["verdict"] == "insufficient_evidence" for c in judge(run)["claims"])


def test_judge_rechecks_expected_output_despite_success_flags():
    from ai_devsecops.worker.verify import approval_key

    run = synthetic_run()
    run["contract"]["tests"][0]["stdout_contains"] = ["# tests 500\n"]
    for stage in ("baseline", "candidate"):
        run[stage]["contract_sha256"] = binding(run["contract"])
        check = next(c for c in run[stage]["checks"] if c["kind"] == "test")
        check["stdout"] = "# tests 500\n" if stage == "baseline" else "# tests 476\n"
        check["passed"] = True
    run["approval"] = approval_key(run)
    result = judge(run)
    claim = next(
        c for c in result["claims"] if c["claim"] == "functional_contract_passed"
    )
    assert claim["verdict"] == "contradicted"


def test_evidence_export_keeps_historical_receipt_dependencies(tmp_path):
    from ai_devsecops.analysis.storage import json_bytes, put
    from ai_devsecops.evidence import export

    root = tmp_path / "data"
    root.mkdir()
    scan = put(root, b"historical scan bytes")
    receipt = put(root, json_bytes({"scan_sha256": scan}))
    run = {
        "run_id": "fixture",
        "status": "profile_ready",
        "source": {"sha256": "a" * 64},
        "events": [{"receipt_sha256": receipt}],
    }
    output = tmp_path / "export"
    manifest = export(root, run, output)
    assert (output / "objects" / scan).read_bytes() == b"historical scan bytes"
    assert manifest["files"]["objects/" + scan]["sha256"] == scan
    with pytest.raises(FileExistsError):
        export(root, run, output)
