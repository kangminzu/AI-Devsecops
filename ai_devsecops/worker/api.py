import fcntl
import hmac
import json
import os
import re
import threading
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Literal
from uuid import uuid4

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import Field

from ..admission import store_access
from ..analysis.common import Strict, binding
from ..analysis.storage import json_bytes, load, put
from ..execution import execution
from ..service import Runs
from .verify import evaluate


class Job(Strict):
    run_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    stage: Literal["baseline", "candidate"]
    binding: str = Field(pattern=r"^[a-f0-9]{64}$")
    execution_id: str = Field(
        default_factory=lambda: uuid4().hex, pattern=r"^[a-f0-9]{32}$"
    )


def job_binding(run, stage):
    return binding(
        [
            run["run_id"],
            stage,
            run["plan"]["sha256"],
            run["contract"],
            run.get("approval") if stage == "candidate" else None,
        ]
    )


@contextmanager
def worker_slot(root):
    """One native job per node, shared by every Worker process and restart."""
    with (root / "worker.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise HTTPException(
                429, "Worker가 다른 작업을 실행 중입니다. 다시 시도하세요."
            ) from exc
        yield


def save_job(root, key, document):
    directory = root / "worker-jobs"
    directory.mkdir(exist_ok=True)
    with NamedTemporaryFile(dir=directory, mode="wb", delete=False) as stream:
        os.fchmod(stream.fileno(), 0o640)
        stream.write(json_bytes(document))
        stream.flush()
        os.fsync(stream.fileno())
    Path(stream.name).replace(directory / key)


def create_worker():
    app = FastAPI(title="AI-DevSecOps Linux Worker", docs_url=None, redoc_url=None)
    secret = os.environ.get("AI_DEVSECOPS_WORKER_TOKEN", "")
    if len(secret) < 32:
        raise RuntimeError(
            "AI_DEVSECOPS_WORKER_TOKEN에 32자 이상의 공유 토큰이 필요합니다."
        )
    runs = Runs(Path(os.getenv("AI_DEVSECOPS_DATA_DIR", "data")))
    cancellations = runs.root / "worker-cancellations"
    cancellations.mkdir(exist_ok=True)
    active = {}
    active_lock = threading.Lock()
    if os.getenv("AI_DEVSECOPS_WORKER_UNIT"):
        from .recovery import interrupted_jobs, recover_native

        with store_access(runs.root), worker_slot(runs.root):
            recovery = recover_native(runs.root)
            recovery["interrupted_jobs"] = interrupted_jobs(runs.root, save_job)
            put(runs.root, json_bytes({"worker_recovery": recovery}))
            (runs.root / "worker-unhealthy").unlink(missing_ok=True)
    if os.getenv("AI_DEVSECOPS_PUBLIC") == "1":
        from ..analysis.scanner import database_hash
        from .systemd import registered_runtime

        registered_runtime(os.getenv("AI_DEVSECOPS_RUNTIME_SHA256"))
        database_hash(runs.root)

    def authenticate(authorization):
        if not hmac.compare_digest(authorization, "Bearer " + secret):
            raise HTTPException(401, "Worker 인증 실패")

    @app.get("/readyz")
    def ready(authorization: str = Header(default="")):
        authenticate(authorization)
        okay = not (runs.root / "worker-unhealthy").exists()
        return JSONResponse({"ready": okay}, status_code=200 if okay else 503)

    @app.post("/executions/{identity}/cancel")
    def cancel(identity: str, authorization: str = Header(default="")):
        authenticate(authorization)
        if not re.fullmatch(r"[a-f0-9]{32}", identity):
            raise HTTPException(404, "실행 요청을 찾을 수 없습니다.")
        with active_lock:
            # A pre-start cancellation remains effective even if submission is in flight.
            (cancellations / identity).touch(mode=0o640, exist_ok=True)
            event = active.get(identity)
            if event:
                event.set()
            return {
                "execution_id": identity,
                "state": "cancelling"
                if event
                else "cleanup_failed"
                if (runs.root / "worker-unhealthy").exists()
                else "cancelled",
            }

    @app.get("/jobs/{key}")
    def receipt(key: str, authorization: str = Header(default="")):
        authenticate(authorization)
        if not re.fullmatch(r"[a-f0-9]{64}", key):
            raise HTTPException(404, "작업 기록이 없습니다.")
        path = runs.root / "worker-jobs" / key
        if not path.is_file():
            raise HTTPException(404, "작업 기록이 없습니다.")
        record = json.loads(path.read_text())
        if record.get("receipt_sha256"):
            return json.loads(load(runs.root, record["receipt_sha256"]))
        return JSONResponse(record, status_code=202)

    @app.post("/jobs")
    def execute(body: Job, authorization: str = Header(default="")):
        authenticate(authorization)
        with store_access(runs.root), worker_slot(runs.root):
            if (runs.root / "worker-unhealthy").exists():
                raise HTTPException(
                    503,
                    "이전 격리 환경 정리를 확인할 수 없습니다. Worker 복구가 필요합니다.",
                )
            event = threading.Event()
            with active_lock:
                if (cancellations / body.execution_id).exists():
                    event.set()
                active[body.execution_id] = event
            try:
                with execution(event, body.execution_id):
                    return execute_locked(body, event)
            finally:
                with active_lock:
                    active.pop(body.execution_id, None)

    def execute_locked(body, event):
        try:
            run = runs.get(body.run_id)
        except KeyError:
            raise HTTPException(404, "작업을 찾을 수 없습니다.") from None
        if not run.get("contract") or not run.get("plan"):
            raise HTTPException(409, "저장된 계획과 계약이 필요합니다.")
        if body.binding != job_binding(run, body.stage):
            raise HTTPException(409, "작업 계획이 변경됐습니다.")
        record = {
            "job": body.binding,
            "run_id": body.run_id,
            "stage": body.stage,
            "execution_id": body.execution_id,
            "state": "running",
            "started_at": datetime.now(UTC).isoformat(),
        }
        save_job(runs.root, body.binding, record)
        try:
            result = (
                {
                    "stage": body.stage,
                    "passed": False,
                    "cancelled": True,
                    "error": "실행 전에 취소됐습니다.",
                }
                if event.is_set()
                else evaluate(runs.root, run, body.stage)
            )
        except (ValueError, OSError, RuntimeError) as exc:
            result = {
                "job": body.binding,
                "passed": False,
                "stage": body.stage,
                "error": str(exc)[:2000],
                "setup_required": True,
            }
        result = {"job": body.binding, "execution_id": body.execution_id, **result}
        if event.is_set():
            result.update(passed=False, cancelled=True)
        digest = put(runs.root, json_bytes(result))
        if any(
            result.get(k, {}).get("passed") is False
            for k in ("cleanup", "sandbox_cleanup")
        ):
            (runs.root / "worker-unhealthy").write_text(digest)
        save_job(
            runs.root,
            body.binding,
            {
                **record,
                "state": "finished",
                "finished_at": datetime.now(UTC).isoformat(),
                "receipt_sha256": digest,
            },
        )
        return result

    return app
