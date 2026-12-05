import io
import json
import sys
import threading
import zipfile

import pytest
from fastapi.testclient import TestClient

from ai_devsecops.analysis.process import ExecutionCancelled, run_process
from ai_devsecops.execution import cleanup, execution
from ai_devsecops.jobs import Jobs
from ai_devsecops.operations import Decision, Workflow
from ai_devsecops.service import Runs
from ai_devsecops.sources import SourceError
from ai_devsecops.web import create_app
from ai_devsecops.worker.api import create_worker, job_binding


def registered(tmp_path):
    api = TestClient(create_app(tmp_path))
    source = io.BytesIO()
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("package.json", "{}")
    run = api.post(
        "/api/runs/zip",
        content=source.getvalue(),
        headers={"content-type": "application/zip"},
    ).json()
    if run["status"] == "intake_pending":
        queue = Jobs(Runs(tmp_path))
        queue.execute(queue.claim())
        completed = queue.runs.get(run["run_id"])
        assert completed["status"] == "profile_ready"
        assert completed["contract_proposal"]["contract"]["tests"] == []
    return api, run["run_id"], Runs(tmp_path)


def test_durable_queue_authorization_and_explicit_retry(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_DEVSECOPS_QUEUE", "1")
    api, rid, runs = registered(tmp_path)
    route = f"/api/runs/{rid}"
    response = api.post(route + "/actions", json={"action": "scan"})
    assert response.status_code == 202
    job = response.json()["job"]
    assert "actor" not in job and "request" not in job
    assert api.post(route + "/actions", json={"action": "scan"}).status_code == 409
    stranger = TestClient(create_app(tmp_path))
    cancel = route + "/jobs/" + job["id"] + "/cancel"
    assert stranger.post(cancel).status_code == 403
    assert api.post(cancel).json()["state"] == "cancelled"
    assert Jobs(Runs(tmp_path)).claim() is None
    retried = api.post(route + "/jobs/" + job["id"] + "/retry")
    assert retried.status_code == 202 and retried.json()["id"] != job["id"]
    queue = Jobs(runs)
    claimed = queue.claim()
    assert claimed["state"] == "running" and queue.claim() is None
    # Restart records interruption and never restores approval or replays the job.
    queue.recover()
    assert queue.get(claimed["id"])["state"] == "interrupted"
    assert runs.get(rid)["status"] == "interrupted"
    assert runs.get(rid)["approval"] is None
    assert queue.claim() is None


def test_queue_cancellation_reaches_process_and_preserves_receipt(
    tmp_path, monkeypatch
):
    _, rid, runs = registered(tmp_path)
    started = threading.Event()

    def scan(self, state):
        started.set()
        run_process(
            [sys.executable, "-c", "import time; time.sleep(30)"], timeout_seconds=40
        )
        raise AssertionError("A cancelled scan must not complete")

    monkeypatch.setattr(Workflow, "scan", scan)
    queue = Jobs(runs)
    job = queue.enqueue(rid, Decision(action="scan"), "test")
    thread = threading.Thread(target=queue.execute, args=(queue.claim(),))
    thread.start()
    assert started.wait(3)
    queue.cancel(job["id"])
    thread.join(6)
    assert not thread.is_alive()
    assert queue.get(job["id"])["state"] == "cancelled"
    assert queue.get(job["id"])["receipt_sha256"]
    assert runs.get(rid)["status"] == "cancelled"
    assert runs.get(rid)["approval"] is None


def test_queue_rejects_stale_input_and_sync_mutations(tmp_path):
    _, rid, runs = registered(tmp_path)
    queue = Jobs(runs)
    queue.enqueue(rid, Decision(action="scan"), "test")
    with pytest.raises(SourceError, match="먼저 취소"):
        Workflow(runs).apply(rid, Decision(action="scan"))
    job = queue.claim()
    with runs.connect() as conn:
        run = runs.get(rid)
        run["title"] = "changed outside API"
        conn.execute("UPDATE runs SET document=? WHERE id=?", (json.dumps(run), rid))
    queue.execute(job)
    assert queue.get(job["id"])["state"] == "failed"
    assert "입력이 변경" in queue.get(job["id"])["error"]


def test_cleanup_runs_after_cancel():
    event = threading.Event()
    event.set()
    with execution(event):
        with pytest.raises(ExecutionCancelled):
            run_process([sys.executable, "-c", "pass"])
        with cleanup():
            assert run_process([sys.executable, "-c", "pass"]).returncode == 0


def test_cancel_racing_with_completion_revokes_current_approval(tmp_path):
    _, rid, runs = registered(tmp_path)
    queue = Jobs(runs)
    job = queue.enqueue(rid, Decision(action="scan"), "test")
    queue.claim()
    # Cancellation arrives after the adapter has returned but before job commit.
    run = runs.get(rid)
    run.update(status="verified", approval="old", approval_hash="old")
    with runs.connect() as conn:
        conn.execute("UPDATE runs SET document=? WHERE id=?", (json.dumps(run), rid))
    queue.cancel(job["id"])
    queue.finish(job["id"], "completed")
    assert queue.get(job["id"])["state"] == "cancelled"
    assert runs.get(rid)["status"] == "cancelled"
    assert runs.get(rid)["approval"] is None


def test_worker_precancel_and_running_cancel(tmp_path, monkeypatch):
    from ai_devsecops.worker import api as worker_api

    _, rid, runs = registered(tmp_path)
    run = runs.get(rid)
    run.update(plan={"sha256": "a" * 64}, contract={"tests": []})
    with runs.connect() as conn:
        conn.execute("UPDATE runs SET document=? WHERE id=?", (json.dumps(run), rid))
    monkeypatch.setenv("AI_DEVSECOPS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AI_DEVSECOPS_WORKER_TOKEN", "secret" * 8)
    monkeypatch.delenv("AI_DEVSECOPS_WORKER_UNIT", raising=False)
    started = threading.Event()

    def evaluate(*args):
        started.set()
        run_process(
            [sys.executable, "-c", "import time; time.sleep(30)"], timeout_seconds=40
        )
        return {"passed": True, "stage": "baseline"}

    monkeypatch.setattr(worker_api, "evaluate", evaluate)
    worker = TestClient(create_worker())
    auth = {"Authorization": "Bearer " + "secret" * 8}
    identity = "b" * 32
    path = f"/executions/{identity}/cancel"
    assert worker.post(path).status_code == 401
    assert worker.post(path, headers=auth).json()["state"] == "cancelled"
    body = {
        "run_id": rid,
        "stage": "baseline",
        "binding": job_binding(run, "baseline"),
        "execution_id": identity,
    }
    response = worker.post("/jobs", headers=auth, json=body)
    assert response.json()["cancelled"] and not response.json()["passed"]
    started.clear()
    body["execution_id"] = "c" * 32
    responses = []
    thread = threading.Thread(
        target=lambda: responses.append(worker.post("/jobs", headers=auth, json=body))
    )
    thread.start()
    assert started.wait(3)
    worker.post("/executions/" + "c" * 32 + "/cancel", headers=auth)
    thread.join(6)
    assert not thread.is_alive()
    assert responses[0].json()["cancelled"]
    assert (
        worker.post("/executions/" + "c" * 32 + "/cancel", headers=auth).json()["state"]
        == "cancelled"
    )
