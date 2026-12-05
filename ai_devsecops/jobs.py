"""Single-node durable queue. Every attempt is explicit and bound to its input.

The consumer is a separate systemd service, never a FastAPI background task.
The daemon lock and partial unique index work across processes. Interrupted
attempts are recorded, not silently replayed (in particular after approval).
"""

import fcntl
import json
import os
import signal
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from uuid import uuid4

from . import dispatch
from .admission import store_access
from .analysis.common import binding
from .analysis.storage import json_bytes, put
from .execution import execution
from .sources import SourceError

LONG_ACTIONS = {"scan", "plan", "repair", "baseline", "verify"}
ACTIVE = {"queued", "running", "cancelling"}


def now():
    return datetime.now(UTC).isoformat()


@contextmanager
def run_lock(runs, rid):
    directory = runs.root / "run-locks"
    directory.mkdir(exist_ok=True)
    with (directory / (rid + ".lock")).open("a") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise SourceError("이 작업의 다른 단계가 실행 중입니다.", 409) from exc
        yield


class Jobs:
    def __init__(self, runs):
        self.runs = runs

    def get(self, identity):
        with self.runs.connect() as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM jobs WHERE id=?", (identity,)).fetchone()
        if row is None:
            raise SourceError("실행 요청을 찾을 수 없습니다.", 404)
        return dict(row)

    def latest(self, rid, *, active=False):
        with self.runs.connect() as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM jobs WHERE run_id=?"
                + (" AND state IN ('queued','running','cancelling')" if active else "")
                + " ORDER BY created DESC, rowid DESC LIMIT 1",
                (rid,),
            ).fetchone()
        return dict(row) if row else None

    @staticmethod
    def public(row):
        if not row:
            return None
        return {
            k: row[k]
            for k in (
                "id",
                "run_id",
                "action",
                "state",
                "created",
                "started",
                "finished",
                "cancel_requested",
                "error",
                "receipt_sha256",
            )
        }

    def enqueue(self, rid, request, actor):
        from .policy import gate

        if request.action not in LONG_ACTIONS:
            raise SourceError("큐에 등록할 수 없는 작업입니다.", 422)
        with run_lock(self.runs, rid):
            run = self.runs.get(rid)
            dispatch.require_settled(self.runs.root, rid)
            if self.latest(rid, active=True):
                raise SourceError("이미 대기하거나 실행 중인 요청이 있습니다.", 409)
            decision = gate(run, request)
            if not decision["allowed"]:
                from .operations import Workflow

                Workflow(self.runs).record(
                    run,
                    {"policy_gate": {**decision, "actor": actor}},
                    request.action + "_denied",
                )
                raise SourceError(
                    "Policy Gate 차단: " + ", ".join(decision["failed_checks"]), 409
                )
            identity = uuid4().hex
            try:
                with self.runs.connect() as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    count = conn.execute(
                        "SELECT count(*) FROM jobs WHERE state IN ('queued','running','cancelling')"
                    ).fetchone()[0]
                    if count >= int(os.getenv("AI_DEVSECOPS_MAX_QUEUED", "32")):
                        raise SourceError("실행 대기열이 가득 찼습니다.", 429)
                    conn.execute(
                        "INSERT INTO jobs(id,run_id,action,request,actor,input_hash,state,created) VALUES(?,?,?,?,?,?,'queued',?)",
                        (
                            identity,
                            rid,
                            request.action,
                            request.model_dump_json(),
                            actor,
                            binding(run),
                            now(),
                        ),
                    )
            except sqlite3.IntegrityError as exc:
                raise SourceError(
                    "이미 대기하거나 실행 중인 요청이 있습니다.", 409
                ) from exc
        return self.public(self.get(identity))

    def cancel(self, identity):
        with self.runs.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT state FROM jobs WHERE id=?", (identity,)
            ).fetchone()
            if not row:
                raise SourceError("실행 요청을 찾을 수 없습니다.", 404)
            if row[0] == "queued":
                conn.execute(
                    "UPDATE jobs SET state='cancelled',cancel_requested=1,finished=? WHERE id=?",
                    (now(), identity),
                )
            elif row[0] in {"running", "cancelling"}:
                conn.execute(
                    "UPDATE jobs SET state='cancelling',cancel_requested=1 WHERE id=?",
                    (identity,),
                )
        return self.public(self.get(identity))

    def retry(self, identity, actor):
        from .operations import Decision

        job = self.get(identity)
        if job["state"] not in {"failed", "cancelled", "interrupted"}:
            raise SourceError("실패·취소·중단된 요청만 재시도할 수 있습니다.", 409)
        if job["action"] == "intake":
            with run_lock(self.runs, job["run_id"]):
                run = self.runs.get(job["run_id"])
                if (
                    run.get("profile")
                    or not (self.runs.root / "intake" / job["run_id"]).is_file()
                ):
                    raise SourceError("이 등록 요청은 다시 실행할 수 없습니다.", 409)
                identity = uuid4().hex
                with self.runs.connect() as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    if conn.execute(
                        "SELECT count(*) FROM jobs WHERE state IN ('queued','running','cancelling')"
                    ).fetchone()[0] >= int(os.getenv("AI_DEVSECOPS_MAX_QUEUED", "32")):
                        raise SourceError("실행 대기열이 가득 찼습니다.", 429)
                    if self.latest(job["run_id"], active=True):
                        raise SourceError("이미 실행 대기 중입니다.", 409)
                    conn.execute(
                        "INSERT INTO jobs(id,run_id,action,request,actor,input_hash,state,created) VALUES(?,?,'intake','{}',?,?,'queued',?)",
                        (identity, job["run_id"], actor, binding(run), now()),
                    )
            return self.public(self.get(identity))
        # Enqueue rechecks the CURRENT policy and input. Never restore an old approval.
        return self.enqueue(
            job["run_id"], Decision.model_validate_json(job["request"]), actor
        )

    def heartbeat(self):
        with self.runs.connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO service_health VALUES('queue',?)",
                (time.time(),),
            )

    def clear_heartbeat(self):
        with self.runs.connect() as conn:
            conn.execute("DELETE FROM service_health WHERE name='queue'")

    def claim(self):
        with self.runs.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT id FROM jobs WHERE state='queued' ORDER BY created,rowid LIMIT 1"
            ).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE jobs SET state='running',started=? WHERE id=?", (now(), row[0])
            )
        return self.get(row[0])

    def finish(self, identity, state, error=None):
        job = self.get(identity)
        receipt = {
            **self.public(job),
            "state": state,
            "finished": now(),
            "error": error,
            "input_hash": job["input_hash"],
        }
        with store_access(self.runs.root), self.runs.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            receipt = put(self.runs.root, json_bytes(receipt))
            cancelled = conn.execute(
                "SELECT cancel_requested FROM jobs WHERE id=?", (identity,)
            ).fetchone()[0]
            if (cancelled or state == "cancelled") and state != "interrupted":
                state = "cancelled"
                error = error or "실행이 취소되거나 중단됐습니다."
                row = conn.execute(
                    "SELECT document FROM runs WHERE id=?", (job["run_id"],)
                ).fetchone()
                run = json.loads(row[0])
                run.update(
                    status="cancelled",
                    approval=None,
                    approval_hash=None,
                    error=error,
                    stage="cancel",
                    finished_at=now(),
                )
                from .analysis.judge import judge

                run["claim_judge"] = judge(run)
                digest = put(
                    self.runs.root,
                    json_bytes({k: v for k, v in run.items() if k != "events"}),
                )
                run["events"] = [
                    *run.get("events", []),
                    {
                        "stage": "cancel",
                        "status": "cancelled",
                        "at": run["finished_at"],
                        "receipt_sha256": digest,
                    },
                ]
                conn.execute(
                    "UPDATE runs SET status='cancelled',document=? WHERE id=?",
                    (json.dumps(run), job["run_id"]),
                )
                receipt = put(
                    self.runs.root,
                    json_bytes(
                        {
                            **self.public(job),
                            "state": state,
                            "finished": now(),
                            "input_hash": job["input_hash"],
                            "error": error,
                            "run_receipt_sha256": digest,
                        }
                    ),
                )
            conn.execute(
                "UPDATE jobs SET state=?,finished=?,error=?,receipt_sha256=? WHERE id=?",
                (state, now(), error, receipt, identity),
            )

    def recover(self):
        with store_access(self.runs.root):
            self._recover()

    def _recover(self):
        from .operations import Workflow, cancel_worker

        for record in dispatch.pending(self.runs.root):
            with run_lock(self.runs, record["run_id"]):
                run = self.runs.get(record["run_id"])
                cancel_worker(run, record["stage"], record["execution_id"], wait=True)
                if not self.latest(record["run_id"], active=True):
                    Workflow(self.runs).record(
                        run,
                        {
                            "status": "interrupted",
                            "approval": None,
                            "approval_hash": None,
                            "error": "응답이 유실된 Worker 실행을 취소·정리했습니다.",
                        },
                        "interrupted",
                    )
                dispatch.finish(self.runs.root, record["execution_id"])
        with self.runs.connect() as conn:
            identities = [
                r[0]
                for r in conn.execute(
                    "SELECT id FROM jobs WHERE state IN ('running','cancelling')"
                )
            ]
        for identity in identities:
            job = self.get(identity)
            with run_lock(self.runs, job["run_id"]):
                run = self.runs.get(job["run_id"])
                if job["action"] in {"baseline", "verify"}:
                    # Fail startup closed until the remote attempt has stopped.
                    cancel_worker(
                        run,
                        "baseline" if job["action"] == "baseline" else "candidate",
                        identity,
                        wait=True,
                    )
                Workflow(self.runs).record(
                    run,
                    {
                        "status": "interrupted",
                        "approval": None,
                        "approval_hash": None,
                        "error": "실행 서비스가 중단됐습니다. 입력을 검토하고 다시 요청하세요.",
                    },
                    "interrupted",
                )
                self.finish(identity, "interrupted", "실행 서비스 재시작")

    def execute(self, job, stop=None):
        from .operations import Decision, Workflow

        cancel = threading.Event()
        done = threading.Event()
        deadline = time.monotonic() + int(os.getenv("AI_DEVSECOPS_JOB_TIMEOUT", "7200"))

        def watch():
            while not done.wait(0.25):
                self.heartbeat()
                if (
                    self.get(job["id"])["cancel_requested"]
                    or (stop and stop.is_set())
                    or time.monotonic() >= deadline
                ):
                    cancel.set()

        watcher = threading.Thread(target=watch, daemon=True)
        watcher.start()
        try:
            if self.get(job["id"])["cancel_requested"]:
                cancel.set()
            with store_access(self.runs.root), execution(cancel, job["id"]):
                if job["action"] == "intake":
                    with run_lock(self.runs, job["run_id"]):
                        try:
                            result = self.runs.complete_intake(job["run_id"])
                        except (ValueError, OSError, RuntimeError, SourceError) as exc:
                            result = Workflow(self.runs).record(
                                self.runs.get(job["run_id"]),
                                {
                                    "status": "cancelled"
                                    if cancel.is_set()
                                    else "intake_failed",
                                    "error": str(exc)[:2000],
                                },
                                "intake",
                            )
                else:
                    result = Workflow(self.runs).apply(
                        job["run_id"],
                        Decision.model_validate_json(job["request"]),
                        actor=job["actor"],
                        job_id=job["id"],
                        input_hash=job["input_hash"],
                    )
            state = (
                "cancelled"
                if cancel.is_set()
                else (
                    "failed"
                    if result.get("error")
                    or result["status"].endswith("_failed")
                    or result["status"] == "setup_required"
                    else "completed"
                )
            )
            self.finish(job["id"], state, result.get("error"))
        except dispatch.RecoveryRequired as exc:
            # Keep the attempt active, so no mutation, retry or deletion can
            # race an unconfirmed remote execution. systemd restarts the
            # consumer; startup recovery must settle it before new work.
            with self.runs.connect() as conn:
                conn.execute(
                    "UPDATE jobs SET state='cancelling',cancel_requested=1,error=? WHERE id=?",
                    (str(exc), job["id"]),
                )
            raise
        except Exception as exc:  # noqa: BLE001 - persist unexpected adapter failures; never replay them
            self.finish(
                job["id"], "cancelled" if cancel.is_set() else "failed", str(exc)[:2000]
            )
        finally:
            done.set()
            watcher.join(timeout=2)

    def serve(self):
        stop = threading.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: stop.set())
        with (self.runs.root / "queue.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.clear_heartbeat()
            try:
                self.recover()
                next_collection = 0
                while not stop.is_set():
                    self.heartbeat()
                    if time.monotonic() >= next_collection:
                        from .retention import collect

                        try:
                            raw_days = os.getenv("AI_DEVSECOPS_RETENTION_DAYS")
                            collect(self.runs, int(raw_days) if raw_days else None)
                        except SourceError:
                            pass  # API/Worker is active; retry on the next idle turn.
                        else:
                            next_collection = time.monotonic() + 3600
                    job = self.claim()
                    if job:
                        self.execute(job, stop)
                    else:
                        stop.wait(0.5)
            finally:
                self.clear_heartbeat()
