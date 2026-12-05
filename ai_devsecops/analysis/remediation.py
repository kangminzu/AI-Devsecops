"""Scanner-bound npm remediation candidates and package-level verification policy.

Advisory prose provides context only. Exact versions come from scanner metadata;
no retrieved document or model response becomes an executable command.
"""

import json
import re

from .common import binding

POLICY = "target-cve-no-new-high-critical-v1"
SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


def finding_key(row):
    return (
        row.get("ecosystem"),
        row.get("component_name"),
        row.get("id"),
        row.get("target"),
    )


def compare_security(original, candidate, remediation):
    """Keep baseline debt visible while requiring the selected CVE to disappear."""
    before, after = original.get("findings", []), candidate.get("findings", [])
    target = remediation["target"]

    def matches(row):
        return (
            row.get("component_name") == target["package"]
            and row.get("id") == target["cve_id"]
            and row.get("ecosystem") == target.get("ecosystem", "npm")
        )

    severity = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    prior = {}
    for row in before:
        key = finding_key(row)
        prior[key] = max(prior.get(key, 0), severity.get(row.get("severity"), 0))
    introduced = [
        row
        for row in after
        if row.get("severity") in {"HIGH", "CRITICAL"}
        and severity[row["severity"]] > prior.get(finding_key(row), 0)
    ]
    observed = [row for row in before if matches(row)]
    residual = [row for row in after if matches(row)]
    installed = any(
        row.get("name") == target["package"]
        and row.get("version") == target["fixed_version"]
        and row.get("ecosystem") == target.get("ecosystem", "npm")
        for row in candidate.get("components", [])
    )
    checks = {
        "complete_scans": original.get("complete") is True
        and candidate.get("complete") is True,
        "same_scanner_db": bool(original.get("db_sha256"))
        and original.get("db_sha256") == candidate.get("db_sha256"),
        "target_observed_before": bool(observed),
        "target_absent_after": not residual,
        "fixed_package_observed": installed,
        "no_new_high_critical": not introduced,
    }
    return {
        "policy": POLICY,
        "passed": all(checks.values()),
        "checks": checks,
        "target": target,
        "introduced_high_critical": introduced,
        "residual_target": residual,
        "remaining_findings": len(after),
        "scope": "package CVE remediation; application exploitability not established",
    }


def candidates(
    files, findings, source_sha256, scan_sha256, contract, knowledge_evidence=()
):
    """Only direct dependencies in the saved execution root can be changed."""
    root = (contract or {}).get("source_root", ".")
    prefix = "" if root == "." else root + "/"
    if prefix + "package.json" not in files:
        return []
    package = json.loads(files[prefix + "package.json"])
    lock_bytes = files.get(prefix + "package-lock.json") or files.get(
        prefix + "npm-shrinkwrap.json"
    )
    if not lock_bytes:
        return []
    locked = json.loads(lock_bytes).get("packages", {})
    result, seen = [], set()
    for row in findings:
        name, identifier = row.get("component_name"), row.get("id", "")
        if row.get("ecosystem") != "npm" or not re.fullmatch(
            r"CVE-\d{4}-\d{4,7}", identifier
        ):
            continue
        groups = [
            g
            for g in ("dependencies", "devDependencies", "optionalDependencies")
            if name in package.get(g, {})
        ]
        versions = [v.strip() for v in (row.get("fixed_version") or "").split(",")]
        versions = [v for v in versions if SEMVER.fullmatch(v)]
        current = row.get("installed_version", "")
        if locked.get("node_modules/" + str(name), {}).get("version") != current:
            continue
        if len(groups) != 1 or not versions or not SEMVER.fullmatch(current):
            continue
        ordered = sorted(versions, key=lambda v: tuple(map(int, v.split("."))))
        fixed = next(
            (
                v
                for v in ordered
                if tuple(map(int, v.split("."))) > tuple(map(int, current.split(".")))
            ),
            None,
        )
        if not fixed or (name, identifier, current, fixed) in seen:
            continue

        # Only findings from this manifest's lock can authorize this root's edit.
        scan_target = row.get("target", "").replace("\\", "/")
        if scan_target not in {
            prefix + "package-lock.json",
            prefix + "npm-shrinkwrap.json",
        }:
            continue
        seen.add((name, identifier, current, fixed))
        candidate = {
            "operation": "npm_direct_dependency_update",
            "source_sha256": source_sha256,
            "scan_sha256": scan_sha256,
            "contract_sha256": binding(contract),
            "source_root": root,
            "manifest": prefix + "package.json",
            "target": {
                "ecosystem": "npm",
                "cve_id": identifier,
                "package": name,
                "installed_version": current,
                "fixed_version": fixed,
            },
            "evidence": {
                "scanner_finding_sha256": binding(row),
                "finding": {
                    key: row.get(key)
                    for key in ("id", "ecosystem", "component_name", "installed_version")
                },
                "primary_url": row.get("primary_url"),
                "documents": [
                    {
                        key: doc.get(key)
                        for key in (
                            "evidence_id",
                            "cve_id",
                            "url",
                            "excerpt",
                            "source_kind",
                            "sha256",
                            "captured_at",
                        )
                    }
                    for doc in knowledge_evidence
                    if doc.get("cve_id") == identifier
                ][:3],
            },
            "recommendation": {
                "severity": row.get("severity"),
                "description": (row.get("description") or "")[:2000],
                "reason": f"{name} {current}가 {identifier}의 영향 버전으로 탐지되었습니다.",
                "change": (
                    f"{prefix}package.json의 {name}을 {fixed}로 고정하고 "
                    "잠금 파일을 다시 생성합니다."
                ),
                "validation": [
                    "기준 버전과 후보의 동일 테스트",
                    "동일 CVE DB 재스캔",
                    "대상 CVE 제거 및 수정 버전 확인",
                    "새 HIGH/CRITICAL 발견과 심각도 증가 차단",
                ],
                "compatibility_review": current.split(".")[0] != fixed.split(".")[0],
                "applicability": "패키지 버전 일치 · 애플리케이션 실행 경로는 미확인",
            },
            "policy": POLICY,
            "applicability": "package_version_match_runtime_unverified",
        }
        result.append({**candidate, "id": binding(candidate)})
    return result
