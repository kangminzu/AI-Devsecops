import fcntl
import json
import os
import re
import threading
import time
from contextlib import nullcontext
from datetime import UTC, datetime
from typing import Literal, TypedDict
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context
from pydantic import Field

from . import dispatch
from .admission import slot
from .analysis.common import Strict, binding, sha
from .analysis.source_patch import SourceRequest
from .analysis.source_patch import propose as propose_source
from .analysis.storage import json_bytes, put
from .analysis.workflow import materialize_plan, scan_project
from .execution import checkpoint, current_event, current_id
from .sources import SourceError
from .worker.api import job_binding
from .worker.contracts import Contract, output_matches, propose_for_run
from .worker.verify import approval_key, effective_files


class Decision(Strict):
    action: Literal[
        "scan", "plan", "repair", "contract", "baseline", "approve", "reject", "verify"
    ]
    candidate_id: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    contract: Contract | None = None
    approval_hash: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    source_patch: SourceRequest | None = None


class Transition(TypedDict):
    run: dict
    request: Decision


def runtime_matches(run, result, stage):
    contract = run["contract"]
    if contract.get("provider", "docker") == "docker":
        return (
            result.get("sandbox", {}).get("provider") == "container_workspace"
            and result.get("image") == contract.get("image")
            and bool(result.get("image"))
        )
    digest = result.get("runtime_sha256") or ""
    sandbox = result.get("sandbox", {})
    return bool(
        re.fullmatch(r"[a-f0-9]{64}", digest)
        and sandbox.get("provider") == "systemd"
        and sandbox.get("runtime_sha256") == digest
        and contract.get("runtime_sha256") in (None, digest)
        and (stage == "baseline" or run["baseline"].get("runtime_sha256") == digest)
    )


def cancel_worker(run, stage, execution_id, *, wait=False):
    token = os.getenv("AI_DEVSECOPS_WORKER_TOKEN", "")
    url = os.getenv("AI_DEVSECOPS_WORKER_URL", "")
    if not url or len(token) < 32:
        raise RuntimeError("중단된 Worker 작업의 정리를 확인할 연결 설정이 없습니다.")
    # Uses the same validated private endpoint as job submission.
    worker_endpoint(url)
    deadline = time.monotonic() + (90 if wait else 0)
    with httpx.Client(timeout=10, trust_env=False, follow_redirects=False) as client:
        while True:
            response = client.post(
                url.rstrip("/") + "/executions/" + execution_id + "/cancel",
                headers={"Authorization": "Bearer " + token},
            )
            response.raise_for_status()
            result = response.json()
            if result.get("execution_id") != execution_id or result.get(
                "state"
            ) not in {"cancelling", "cancelled"}:
                raise RuntimeError("Worker 정리 완료를 확인할 수 없습니다.")
            if result["state"] == "cancelled" or not wait:
                return result
            if time.monotonic() >= deadline:
                raise RuntimeError("Worker 작업 정리가 아직 확인되지 않았습니다.")
            time.sleep(0.5)


def worker_endpoint(url):
    endpoint = urlsplit(url)
    if (
        endpoint.username
        or endpoint.password
        or not endpoint.hostname
        or not (
            endpoint.scheme == "https"
            or endpoint.scheme == "http"
            and endpoint.hostname in {"localhost", "127.0.0.1", "::1"}
        )
    ):
        raise ValueError("Worker 연결에는 HTTPS 또는 루프백 HTTP가 필요합니다.")


def worker_ready():
    token, url = (
        os.getenv("AI_DEVSECOPS_WORKER_TOKEN", ""),
        os.getenv("AI_DEVSECOPS_WORKER_URL", ""),
    )
    if not url or len(token) < 32:
        return False
    try:
        worker_endpoint(url)
        with httpx.Client(timeout=3, trust_env=False) as client:
            response = client.get(
                url.rstrip("/") + "/readyz",
                headers={"Authorization": "Bearer " + token},
            )
            return response.status_code == 200 and response.json().get("ready") is True
    except (httpx.HTTPError, ValueError):
        return False


def request_worker(root, run, stage):
    token = os.environ.get("AI_DEVSECOPS_WORKER_TOKEN", "")
    url = os.environ.get("AI_DEVSECOPS_WORKER_URL", "")
    if not url or len(token) < 32:
        return {
            "stage": stage,
            "passed": False,
            "setup_required": True,
            "error": "검증 Worker가 연결되면 이 작업에서 원본과 후보 검사를 진행할 수 있습니다.",
        }
    key = job_binding(run, stage)
    identity = current_id.get() or uuid4().hex
    submitted = False
    try:
        worker_endpoint(url)
        checkpoint()
        cancel = current_event.get()
        dispatch.start(root, run, stage, identity)
        submitted = True
        done = threading.Event()

        def watch():
            while not done.wait(0.25):
                if cancel.is_set():
                    try:
                        cancel_worker(run, stage, identity)
                    except (httpx.HTTPError, ValueError, RuntimeError):
                        continue  # Retry; submission still waits for the final receipt.

        watcher = (
            threading.Thread(target=watch, daemon=True) if identity and cancel else None
        )
        if watcher:
            watcher.start()
        try:
            with httpx.Client(
                timeout=7200, trust_env=False, follow_redirects=False
            ) as client:
                response = client.post(
                    url.rstrip("/") + "/jobs",
                    headers={"Authorization": "Bearer " + token},
                    json={
                        "run_id": run["run_id"],
                        "stage": stage,
                        "binding": key,
                        "execution_id": identity,
                    },
                )
                response.raise_for_status()
                result = response.json()
        finally:
            done.set()
            if watcher:
                watcher.join(timeout=12)
        if (
            result.get("job") != key
            or result.get("stage") != stage
            or result.get("execution_id") != identity
        ):
            raise ValueError("Worker receipt와 요청이 일치하지 않습니다.")
        if any(
            result.get(k, {}).get("passed") is False
            for k in ("cleanup", "sandbox_cleanup")
        ):
            raise ValueError("Worker 격리 환경 정리에 실패했습니다.")
        if result.get("passed"):
            if not (
                result.get("sandbox", {}).get("passed")
                and result.get("contract_sha256") == binding(run["contract"])
                and result.get("plan_sha256") == run["plan"]["sha256"]
                and runtime_matches(run, result, stage)
                and result.get("source_sha256") == run["source"]["sha256"]
                and re.fullmatch("[0-9a-f]{64}", result.get("artifact_sha256", ""))
                and result.get("security", {}).get("db_sha256")
                == run["plan"]["db_sha256"]
                and result["security"].get("complete")
                and [
                    (c.get("argv"), c.get("cwd"), c.get("returncode"))
                    for c in result["checks"]
                    if c["kind"] == "test"
                ]
                == [(c["argv"], c["cwd"], 0) for c in run["contract"]["tests"]]
            ):
                raise ValueError("Worker 성공 결과에 필수 실행 증거가 없습니다.")
            expected_files = effective_files(root, run, stage)
            if result.get("effective_source_sha256") != binding(
                {name: sha(data) for name, data in expected_files.items()}
            ):
                raise ValueError("Worker 입력과 승인된 파일 목록의 해시가 다릅니다.")
            builds = [
                (c["argv"], c["cwd"], c["returncode"])
                for c in result["checks"]
                if c["kind"] == "build"
            ]
            if builds != [(c["argv"], c["cwd"], 0) for c in run["contract"]["build"]]:
                raise ValueError("빌드 실행 증거가 일치하지 않습니다.")
            for kind, key in (("build", "build"), ("test", "tests")):
                checks = [c for c in result["checks"] if c["kind"] == kind]
                if not all(
                    output_matches(cmd, check)
                    for cmd, check in zip(run["contract"][key], checks)
                ):
                    raise ValueError("계약의 실행 출력 조건을 충족하지 않습니다.")
            health = [c for c in result["checks"] if c["kind"] == "health"]
            if run["contract"].get("start") and (
                len(health) != 1
                or not health[0].get("passed")
                or [
                    (v.get("path"), v.get("status"), v.get("passed"))
                    for v in health[0].get("visits", [])
                ]
                != [(p["path"], p["status"], True) for p in run["contract"]["probes"]]
            ):
                raise ValueError("Health Check 증거가 다릅니다.")
            if stage == "baseline":
                target = run["plan"]["target"]
                if not any(
                    f.get("id") == target["cve_id"]
                    and f.get("component_name") == target["package"]
                    and f.get("installed_version") == target["installed_version"]
                    for f in result["security"]["findings"]
                ):
                    raise ValueError(
                        "원본 산출물에서 대상 패키지·버전·CVE를 확인할 수 없습니다."
                    )
            if stage == "candidate":
                from .analysis.remediation import compare_security

                result["comparison"] = compare_security(
                    run["baseline"]["security"], result["security"], run["plan"]
                )
                result["passed"] = result["comparison"]["passed"]
        dispatch.finish(root, identity)
        return result
    except (
        httpx.HTTPError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        IndexError,
    ) as exc:
        cleanup = None
        if submitted:
            try:
                cleanup = cancel_worker(run, stage, identity, wait=True)
            except (
                httpx.HTTPError,
                ValueError,
                RuntimeError,
                KeyError,
                TypeError,
            ) as cleanup_error:
                raise dispatch.RecoveryRequired() from cleanup_error
            dispatch.finish(root, identity)
        return {
            "stage": stage,
            "passed": False,
            "setup_required": True,
            "interrupted": submitted,
            "execution_id": identity,
            "worker_cancellation": cleanup,
            "error": "Worker 결과를 확인할 수 없습니다: " + str(exc)[:500],
        }


class Workflow:
    def __init__(self, runs):
        self.runs = runs
        graph = StateGraph(Transition)
        for action in Decision.model_fields["action"].annotation.__args__:
            graph.add_node(action, getattr(self, action))
            graph.add_edge(action, END)
        graph.add_conditional_edges(START, lambda state: state["request"].action)
        self.graph = graph.compile()

    def apply(
        self, rid, request, *, actor="local_operator", job_id=None, input_hash=None
    ):
        run = self.runs.get(rid)
        if not run.get("profile") or run["source"]["kind"] == "binary":
            raise SourceError("소스 프로필이 있는 작업이 필요합니다.", 409)
        locks = self.runs.root / "run-locks"
        locks.mkdir(exist_ok=True)
        with (locks / (run["run_id"] + ".lock")).open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise SourceError("이 작업의 다른 단계가 실행 중입니다.", 409) from exc
            run = self.runs.get(rid)
            dispatch.require_settled(self.runs.root, rid)
            from .jobs import Jobs

            active = Jobs(self.runs).latest(rid, active=True)
            if active and active["id"] != job_id:
                raise SourceError("대기하거나 실행 중인 요청을 먼저 취소하세요.", 409)
            if input_hash is not None and binding(run) != input_hash:
                raise SourceError("대기 중 입력이 변경됐습니다. 다시 요청하세요.", 409)
            from .policy import gate

            decision = {**gate(run, request), "actor": actor}
            if not decision["allowed"]:
                self.record(run, {"policy_gate": decision}, request.action + "_denied")
                raise SourceError(
                    "Policy Gate 차단: " + ", ".join(decision["failed_checks"]), 409
                )
            admission = (
                slot(self.runs.root, "analysis")
                if request.action in {"scan", "plan", "repair"}
                else nullcontext()
            )
            with admission, tracing_context(enabled=False):
                try:
                    checkpoint()
                    changes = self.graph.invoke({"run": run, "request": request})["run"]
                except dispatch.RecoveryRequired:
                    self.record(
                        run,
                        {
                            "status": "cleanup_pending",
                            "approval": None,
                            "approval_hash": None,
                            "error": "Worker 실행 정리가 확인되지 않았습니다.",
                        },
                        request.action,
                    )
                    raise
                except SourceError:
                    raise
                except (
                    ValueError,
                    OSError,
                    RuntimeError,
                    TypeError,
                    KeyError,
                    SyntaxError,
                    httpx.HTTPError,
                ) as exc:
                    # A failed replacement never grants access to a prior approval.
                    changes = {
                        "status": request.action + "_failed",
                        "error": str(exc)[:2000],
                        "approval": None,
                        "approval_hash": None,
                        "candidate": None,
                    }
                    if request.action == "scan":
                        changes.update(analysis=None, plan=None, baseline=None)
                    if request.action == "plan":
                        changes.update(plan=None, baseline=None)
            cancel = current_event.get()
            if cancel is not None and cancel.is_set():
                changes.update(
                    status="cancelled",
                    approval=None,
                    approval_hash=None,
                    error="작업이 취소됐습니다. 다시 실행하려면 입력을 검토하세요.",
                )
                for field in ("baseline", "candidate"):
                    if changes.get(field):
                        changes[field] = {
                            **changes[field],
                            "passed": False,
                            "cancelled": True,
                        }
            return self.record(
                run, {**changes, "policy_gate": decision}, request.action
            )

    def record(self, run, changes, action):
        updated = {
            **run,
            "error": None,
            **changes,
            "stage": action,
            "finished_at": datetime.now(UTC).isoformat(),
        }
        from .analysis.judge import judge

        updated["claim_judge"] = judge(updated)
        receipt = put(
            self.runs.root,
            json_bytes({k: v for k, v in updated.items() if k != "events"}),
        )
        updated["events"] = [
            *run.get("events", []),
            {
                "stage": action,
                "status": updated["status"],
                "at": updated["finished_at"],
                "receipt_sha256": receipt,
            },
        ]
        with self.runs.connect() as conn:
            conn.execute(
                "UPDATE runs SET status=?,document=? WHERE id=?",
                (
                    updated["status"],
                    json.dumps(updated, ensure_ascii=False),
                    run["run_id"],
                ),
            )
        return updated

    def scan(self, state):
        run = state["run"]
        a = scan_project(self.runs.root, run)
        return {
            "run": {
                "analysis": a,
                "contract_proposal": propose_for_run(self.runs.root, run),
                "status": "scan_complete",
                "plan": None,
                "baseline": None,
                "candidate": None,
                "approval": None,
                "approval_hash": None,
            }
        }

    def plan(self, state):
        run = state["run"]
        if not run.get("analysis"):
            raise SourceError("먼저 의존성을 스캔하세요.", 409)
        chosen = (
            state["request"].candidate_id or run["analysis"]["planner"]["selected_id"]
        )
        if not chosen:
            return {
                "run": {
                    "status": "report_only",
                    "plan": None,
                    "approval": None,
                    "approval_hash": None,
                    "baseline": None,
                    "candidate": None,
                }
            }
        plan = materialize_plan(self.runs.root, run, chosen)
        return {
            "run": {
                "plan": plan,
                "status": "plan_ready",
                "baseline": None,
                "candidate": None,
                "approval": None,
                "approval_hash": None,
            }
        }

    def repair(self, state):
        plan = propose_source(
            self.runs.root,
            state["run"],
            state["request"].source_patch or SourceRequest(),
        )
        return {
            "run": {
                "plan": plan,
                "status": "plan_ready",
                "baseline": None,
                "candidate": None,
                "approval": None,
                "approval_hash": None,
            }
        }

    def contract(self, state):
        contract = state["request"].contract
        if not contract or not state["run"].get("plan"):
            raise SourceError("패치 계획과 검토된 계약이 필요합니다.", 409)
        return {
            "run": {
                "contract": contract.model_dump(exclude_none=True),
                "status": "contract_ready",
                "baseline": None,
                "candidate": None,
                "approval": None,
                "approval_hash": None,
            }
        }

    def baseline(self, state):
        run = state["run"]
        if not run.get("contract") or not run.get("plan"):
            raise SourceError("원본 Baseline 전에 계획과 실행 계약을 저장하세요.", 409)
        report = request_worker(self.runs.root, run, "baseline")
        if report.get("interrupted"):
            return {
                "run": {
                    "baseline": report,
                    "status": "interrupted",
                    "approval": None,
                    "approval_hash": None,
                    "error": report["error"],
                }
            }
        status = (
            "awaiting_approval"
            if report["passed"]
            else (
                "setup_required" if report.get("setup_required") else "baseline_failed"
            )
        )
        return {
            "run": {
                "baseline": report,
                "status": status,
                "approval": None,
                "candidate": None,
                "approval_hash": approval_key({**run, "baseline": report})
                if report["passed"]
                else None,
            }
        }

    def approve(self, state):
        run = state["run"]
        if (
            run["status"] != "awaiting_approval"
            or not run.get("baseline", {}).get("passed")
            or state["request"].approval_hash != approval_key(run)
        ):
            raise SourceError(
                "현재 원본·계획·계약·Baseline에 대한 승인이 필요합니다.", 409
            )
        return {"run": {"approval": approval_key(run), "status": "approved"}}

    def reject(self, state):
        if state["run"]["status"] not in {"awaiting_approval", "approved"}:
            raise SourceError("검토할 승인 요청이 없습니다.", 409)
        return {"run": {"approval": None, "approval_hash": None, "status": "rejected"}}

    def verify(self, state):
        run = state["run"]
        if not run.get("approval") or run["approval"] != approval_key(run):
            raise SourceError("후보 적용·재검증 전에 현재 계획을 승인하세요.", 409)
        if run["status"] == "verified":
            return {"run": run}
        report = request_worker(self.runs.root, run, "candidate")
        if report.get("interrupted"):
            return {
                "run": {
                    "candidate": report,
                    "status": "interrupted",
                    "approval": None,
                    "approval_hash": None,
                    "error": report["error"],
                }
            }
        status = (
            "verified"
            if report["passed"]
            else (
                "setup_required" if report.get("setup_required") else "candidate_failed"
            )
        )
        return {"run": {"candidate": report, "status": status}}
