"""An observable Policy Gate. A planner selection is never execution permission."""

from .analysis.common import binding
from .worker.verify import approval_key


def gate(run, request):
    action = request.action
    checks = {
        "source_profile": bool(run.get("profile")) and run["source"]["kind"] != "binary"
    }
    plan = run.get("plan")
    if action == "plan":
        analysis = run.get("analysis") or {}
        selected = request.candidate_id or analysis.get("planner", {}).get(
            "selected_id"
        )
        checks.update(
            analysis_available=bool(analysis),
            candidate_allowed=selected is None
            or selected in {c["id"] for c in analysis.get("candidates", [])},
        )
    if action in {"repair", "contract", "baseline", "approve", "verify"}:
        checks["plan_available"] = bool(plan)
        if plan:
            checks["plan_hash_intact"] = (
                binding({k: v for k, v in plan.items() if k != "sha256"})
                == plan["sha256"]
            )
    if action in {"baseline", "approve", "verify"}:
        checks["contract_saved"] = bool(run.get("contract"))
    if action in {"approve", "verify"}:
        checks["baseline_passed"] = (run.get("baseline") or {}).get("passed") is True
        expected = approval_key(run) if all(checks.values()) else None
        if action == "approve":
            checks["awaiting_approval"] = run["status"] == "awaiting_approval"
            checks["approval_binding"] = (
                bool(expected) and request.approval_hash == expected
            )
        else:
            checks["approval_binding"] = (
                bool(expected) and run.get("approval") == expected
            )
    if action == "reject":
        checks["reviewable_state"] = run["status"] in {"awaiting_approval", "approved"}
    return {
        "policy": "bound-workflow-v1",
        "action": action,
        "allowed": all(checks.values()),
        "checks": checks,
        "failed_checks": [k for k, v in checks.items() if not v],
        "source_sha256": run["source"]["sha256"],
        "plan_sha256": plan.get("sha256") if plan else None,
        "contract_sha256": binding(run.get("contract")),
    }
