"""Deterministic claim/evidence checking, not an LLM or exploitability oracle."""

import re

from .common import binding
from .remediation import compare_security

CLAIMS = {
    "target_cve_remediated": "선택한 패키지 CVE가 제거되고 보안 비교 정책을 통과했다",
    "functional_contract_passed": "저장된 기능·빌드·기동 검사 계약을 통과했다",
    "all_cves_removed": "후보의 검사 범위에 남은 CVE가 없다",
    "application_exploit_prevented": "애플리케이션의 실제 공격 경로가 차단됐다",
}


def judge(run):
    from ..operations import runtime_matches
    from ..worker.contracts import output_matches
    from ..worker.verify import approval_key

    baseline, candidate = run.get("baseline") or {}, run.get("candidate") or {}
    plan, contract = run.get("plan") or {}, run.get("contract") or {}
    evidence = {
        "source": run.get("source"),
        "plan": plan,
        "contract": contract,
        "baseline": baseline,
        "candidate": candidate,
        "approval": run.get("approval"),
    }
    references = {key: binding(value) for key, value in evidence.items()}
    missing = []
    if not plan or not contract or not baseline or not candidate:
        missing.append("원본·후보 실행 결과와 계획·계약이 모두 필요합니다")
    else:
        if plan.get("sha256") != binding(
            {k: v for k, v in plan.items() if k != "sha256"}
        ):
            missing.append("계획 해시 불일치")
        if not baseline.get("passed") or run.get("approval") != approval_key(run):
            missing.append("현재 Baseline에 결합된 승인 없음")
        for stage, report in (("baseline", baseline), ("candidate", candidate)):
            expected = {
                "source_sha256": run["source"]["sha256"],
                "plan_sha256": plan.get("sha256"),
                "contract_sha256": binding(contract),
                "stage": stage,
            }
            if any(report.get(k) != v for k, v in expected.items()):
                missing.append(stage + " 입력 결합 불일치")
            if not report.get("sandbox", {}).get("passed") or not runtime_matches(
                run, report, stage
            ):
                missing.append(stage + " 격리·런타임 증거 없음")
            if not all(
                re.fullmatch(r"[a-f0-9]{64}", report.get(k) or "")
                for k in ("artifact_sha256", "effective_source_sha256")
            ):
                missing.append(stage + " 산출물·입력 해시 없음")
            security = report.get("security", {})
            if security.get("complete") is not True or security.get(
                "db_sha256"
            ) != plan.get("db_sha256"):
                missing.append(stage + " 동일 DB의 완전한 스캔 없음")
    results = []
    for claim, description in CLAIMS.items():
        verdict, reasons = "insufficient_evidence", list(missing)
        if claim == "application_exploit_prevented":
            reasons = ["패키지 CVE 검사와 기능 계약은 공격 경로 차단의 증거가 아닙니다"]
        elif not missing:
            if claim == "target_cve_remediated":
                comparison = compare_security(
                    baseline["security"], candidate["security"], plan
                )
                passed = comparison["passed"]
                reasons = [k for k, v in comparison["checks"].items() if not v]
            elif claim == "all_cves_removed":
                passed = not candidate["security"].get("findings")
                reasons = (
                    []
                    if passed
                    else [f"잔존 발견 사항 {len(candidate['security']['findings'])}건"]
                )
            else:
                passed = bool(contract.get("tests"))
                for stage, report in (("baseline", baseline), ("candidate", candidate)):
                    for kind, key in (("build", "build"), ("test", "tests")):
                        expected = [
                            (c["argv"], c.get("cwd", "."), 0)
                            for c in contract.get(key, [])
                        ]
                        observed = [
                            (c.get("argv"), c.get("cwd"), c.get("returncode"))
                            for c in report.get("checks", [])
                            if c.get("kind") == kind
                        ]
                        checks = [
                            c for c in report.get("checks", []) if c.get("kind") == kind
                        ]
                        if observed != expected or not all(
                            output_matches(cmd, check)
                            for cmd, check in zip(contract.get(key, []), checks)
                        ):
                            passed = False
                            reasons.append(stage + " " + kind + " 실행 결과 불일치")
                    if contract.get("start"):
                        health = [
                            c
                            for c in report.get("checks", [])
                            if c.get("kind") == "health"
                        ]
                        expected = [
                            (p["path"], p["status"], True) for p in contract["probes"]
                        ]
                        visits = [
                            (p.get("path"), p.get("status"), p.get("passed"))
                            for p in (
                                health[0].get("visits", []) if len(health) == 1 else []
                            )
                        ]
                        if (
                            len(health) != 1
                            or not health[0].get("passed")
                            or visits != expected
                        ):
                            passed = False
                            reasons.append(stage + " 기동 검사 불일치")
            verdict = "supported" if passed else "contradicted"
        results.append(
            {
                "claim": claim,
                "description": description,
                "verdict": verdict,
                "reasons": reasons,
                "evidence_sha256": references,
            }
        )
    return {
        "version": "structured-claim-judge-v1",
        "kind": "deterministic",
        "input_sha256": binding(evidence),
        "claims": results,
        "scope": "검증 결과의 주장 범위 검사; 실행 권한을 부여하지 않음",
    }
