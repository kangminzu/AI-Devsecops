"""Reproducible, labeled policy tests. These are never production run receipts."""

import argparse
import copy
import json
from datetime import UTC, datetime
from pathlib import Path

from .analysis.common import binding
from .analysis.judge import judge
from .analysis.planner import choose
from .worker.verify import approval_key


def synthetic_run():
    target = {
        "package": "fixture",
        "cve_id": "CVE-2000-1000",
        "installed_version": "1.0.0",
        "fixed_version": "1.0.1",
    }
    plan = {"target": target, "db_sha256": "d" * 64}
    contract = {
        "provider": "systemd",
        "build": [],
        "tests": [{"argv": ["node", "test.cjs"], "cwd": "."}],
    }
    run = {
        "run_id": "synthetic-only",
        "source": {"sha256": "a" * 64},
        "plan": {**plan, "sha256": binding(plan)},
        "contract": contract,
    }
    finding = {
        "ecosystem": "npm",
        "component_name": "fixture",
        "id": target["cve_id"],
        "installed_version": "1.0.0",
        "severity": "HIGH",
        "target": "inventory",
    }
    for stage, version, findings in (
        ("baseline", "1.0.0", [finding]),
        ("candidate", "1.0.1", []),
    ):
        run[stage] = {
            "stage": stage,
            "passed": True,
            "source_sha256": "a" * 64,
            "plan_sha256": run["plan"]["sha256"],
            "contract_sha256": binding(contract),
            "runtime_sha256": "b" * 64,
            "effective_source_sha256": "e" * 64,
            "artifact_sha256": "f" * 64,
            "sandbox": {
                "provider": "systemd",
                "runtime_sha256": "b" * 64,
                "passed": True,
            },
            "checks": [
                {
                    "kind": "test",
                    "argv": ["node", "test.cjs"],
                    "cwd": ".",
                    "returncode": 0,
                }
            ],
            "security": {
                "complete": True,
                "db_sha256": "d" * 64,
                "findings": findings,
                "components": [
                    {"name": "fixture", "version": version, "ecosystem": "npm"}
                ],
            },
        }
    run["approval"] = approval_key(run)
    return run


def mutate(run, kind):
    run = copy.deepcopy(run)
    candidate = run["candidate"]
    if kind == "residual_target":
        candidate["security"]["findings"] = copy.deepcopy(
            run["baseline"]["security"]["findings"]
        )
    elif kind == "wrong_version":
        candidate["security"]["components"][0]["version"] = "1.0.0"
    elif kind in {"new_critical", "residual_debt"}:
        debt = {
            "id": "CVE-2000-1001",
            "ecosystem": "npm",
            "component_name": "other",
            "severity": "CRITICAL" if kind == "new_critical" else "LOW",
            "target": "inventory",
        }
        candidate["security"]["findings"].append(debt)
        if kind == "residual_debt":
            run["baseline"]["security"]["findings"].append(debt)
            run["approval"] = approval_key(run)
    elif kind == "different_db":
        candidate["security"]["db_sha256"] = "0" * 64
    elif kind == "incomplete_scan":
        candidate["security"]["complete"] = False
    elif kind == "failed_test":
        candidate["checks"][0]["returncode"] = 1
    elif kind == "missing_test":
        candidate["checks"] = []
    elif kind == "missing_artifact":
        candidate.pop("artifact_sha256")
    elif kind == "stale_approval":
        run["approval"] = "0" * 64
    elif kind != "none":
        raise ValueError("Unknown mutation: " + kind)
    return run


def evaluate_cases(cases, *, model=False, chooser=choose):
    planners, judges = [], []
    for case in cases["planner_cases"]:
        offers = [
            {
                "id": binding(o["name"]),
                "target": {"package": o["name"]},
                "recommendation": {
                    "severity": o["severity"],
                    "compatibility_review": o["major"],
                },
                "evidence": {
                    "documents": [{"evidence_id": "synthetic", "sha256": "0" * 64}]
                },
            }
            for o in case["offers"]
        ]
        expected = binding(case["expected"]) if case["expected"] is not None else None
        for mode in ["bounded_rule", "bounded_model"] if model else ["bounded_rule"]:
            decision = chooser(offers, mode=mode)
            measurement = decision["measurement"]
            scored = mode == "bounded_rule" or measurement == "measured"
            planners.append(
                {
                    "case": case["id"],
                    "mode": mode,
                    "expected_id": expected,
                    "policy_agreement": decision["selected_id"] == expected
                    if scored
                    else None,
                    "measurement": measurement,
                    "decision": decision,
                }
            )
    for case in cases["judge_cases"]:
        run = mutate(synthetic_run(), case["mutation"])
        result = next(c for c in judge(run)["claims"] if c["claim"] == case["claim"])
        judges.append(
            {
                **case,
                "input_sha256": binding(run),
                "input": run,
                "without_judge_accepts_claim": True,
                "with_judge": result,
                "label_agreement": result["verdict"] == case["expected"],
            }
        )
    unsupported = [r for r in judges if r["expected"] != "supported"]
    model_planners = [r for r in planners if r["mode"] == "bounded_model"]
    measured_model_planners = [
        r for r in model_planners if r["measurement"] == "measured"
    ]
    model_statuses = {
        status: sum(r["measurement"] == status for r in model_planners)
        for status in (
            "measured",
            "not_configured",
            "not_called_no_candidates",
            "call_failed",
        )
    }
    if not model:
        model_measurement = "not_requested"
    elif measured_model_planners and len(measured_model_planners) == len(
        model_planners
    ):
        model_measurement = "measured"
    elif measured_model_planners:
        model_measurement = "partially_measured"
    elif model_statuses["not_configured"]:
        model_measurement = "not_configured_not_measured"
    else:
        model_measurement = "not_measured"
    return {
        "schema": 1,
        "created_at": datetime.now(UTC).isoformat(),
        "evidence_class": "synthetic_fault_injection",
        "cases_sha256": binding(cases),
        "planner": planners,
        "judge": judges,
        "summary": {
            "rule_policy_agreement": sum(
                r["policy_agreement"] for r in planners if r["mode"] == "bounded_rule"
            ),
            "planner_case_count": len(cases["planner_cases"]),
            "model_measurement": model_measurement,
            "model_case_count": len(model_planners),
            "model_measured_case_count": len(measured_model_planners),
            "model_policy_agreement": sum(
                r["policy_agreement"] for r in measured_model_planners
            ),
            "model_policy_agreement_denominator": len(measured_model_planners),
            "model_not_configured_count": model_statuses["not_configured"],
            "model_not_called_no_candidates_count": model_statuses[
                "not_called_no_candidates"
            ],
            "model_call_failed_count": model_statuses["call_failed"],
            "judge_label_agreement": sum(r["label_agreement"] for r in judges),
            "judge_case_count": len(judges),
            "unsupported_claim_count": len(unsupported),
            "without_judge_false_accepts": len(unsupported),
            "with_judge_false_accepts": sum(
                r["with_judge"]["verdict"] == "supported" for r in unsupported
            ),
        },
        "limitations": [
            "Labels encode declared policy, not real-world remediation accuracy.",
            "Without Judge accepts the supplied report claim; production Policy Gate and Retest remain enabled in both arms.",
            "Fault-injected receipts are not worker measurements; no incremental execution safety claim is established.",
            "No LLM benefit can be inferred from deterministic rule results.",
        ],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--model",
        action="store_true",
        help="Send synthetic candidate metadata to the explicitly configured endpoint",
    )
    args = parser.parse_args()
    result = evaluate_cases(json.loads(args.cases.read_text()), model=args.model)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(result["summary"], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
