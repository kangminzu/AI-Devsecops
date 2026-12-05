import json

import httpx
import pytest

from ai_devsecops import dispatch
from ai_devsecops.jobs import Jobs
from ai_devsecops.operations import Decision, Workflow, request_worker
from ai_devsecops.retention import collect, delete_run
from tests.test_jobs import registered


def prepared(tmp_path):
    _, rid, runs = registered(tmp_path)
    from ai_devsecops.analysis.common import binding

    plan = {"target": {"package": "example"}, "changes": {}}
    run = runs.get(rid)
    run.update(plan={**plan, "sha256": binding(plan)}, contract={"tests": []})
    with runs.connect() as conn:
        conn.execute("UPDATE runs SET document=? WHERE id=?", (json.dumps(run), rid))
    return runs, run


def connection(
    monkeypatch, *, cleanup_available=True, wrong_identity=False, cleanup_failed=False
):
    monkeypatch.setenv("AI_DEVSECOPS_WORKER_URL", "http://127.0.0.1:8767")
    monkeypatch.setenv("AI_DEVSECOPS_WORKER_TOKEN", "test-token" * 4)
    requests = []

    def respond(request):
        requests.append(request)
        if request.url.path == "/jobs":
            raise httpx.ReadError("Worker accepted the request; response was lost")
        if not cleanup_available:
            raise httpx.ConnectError("Worker temporarily unavailable")
        identity = request.url.path.split("/")[-2]
        return httpx.Response(
            200,
            json={
                "execution_id": "0" * 32 if wrong_identity else identity,
                "state": "cleanup_failed" if cleanup_failed else "cancelled",
            },
        )

    client = httpx.Client
    monkeypatch.setattr(
        "ai_devsecops.operations.httpx.Client",
        lambda **kwargs: client(transport=httpx.MockTransport(respond)),
    )
    return requests


def test_lost_worker_response_requires_confirmed_cancellation(tmp_path, monkeypatch):
    runs, run = prepared(tmp_path)
    requests = connection(monkeypatch)
    result = request_worker(runs.root, run, "baseline")
    assert result["interrupted"] and not result["passed"]
    assert result["worker_cancellation"]["state"] == "cancelled"
    sent = json.loads(requests[0].content)["execution_id"]
    assert result["execution_id"] == sent
    assert requests[1].url.path == f"/executions/{sent}/cancel"
    assert not dispatch.pending(runs.root)


@pytest.mark.parametrize("failure", ["unavailable", "wrong_identity", "cleanup_failed"])
def test_unconfirmed_worker_stays_active_until_recovery(tmp_path, monkeypatch, failure):
    runs, run = prepared(tmp_path)
    connection(
        monkeypatch,
        cleanup_available=failure != "unavailable",
        wrong_identity=failure == "wrong_identity",
        cleanup_failed=failure == "cleanup_failed",
    )
    queue = Jobs(runs)
    job = queue.enqueue(run["run_id"], Decision(action="baseline"), "owner")
    with pytest.raises(dispatch.RecoveryRequired):
        queue.execute(queue.claim())
    assert queue.get(job["id"])["state"] == "cancelling"
    assert dispatch.pending(runs.root)[0]["execution_id"] == job["id"]
    current = runs.get(run["run_id"])
    assert current["status"] == "cleanup_pending" and current["approval"] is None
    for operation in (
        lambda: delete_run(runs, run["run_id"]),
        lambda: collect(runs),
        lambda: Workflow(runs).apply(run["run_id"], Decision(action="scan")),
    ):
        with pytest.raises(dispatch.RecoveryRequired):
            operation()
    observed = []
    monkeypatch.setattr(
        "ai_devsecops.operations.cancel_worker",
        lambda run, stage, identity, **kwargs: observed.append(identity),
    )
    queue.recover()
    assert job["id"] in observed and not dispatch.pending(runs.root)
    assert queue.get(job["id"])["state"] == "interrupted"
    assert runs.get(run["run_id"])["status"] == "interrupted"
    assert queue.claim() is None


def test_timeout_completion_race_revokes_approval_and_has_complete_receipt(tmp_path):
    from ai_devsecops.analysis.storage import load

    runs, run = prepared(tmp_path)
    queue = Jobs(runs)
    job = queue.enqueue(run["run_id"], Decision(action="baseline"), "owner")
    queue.claim()
    run.update(status="approved", approval="old", approval_hash="old")
    with runs.connect() as conn:
        conn.execute(
            "UPDATE runs SET document=? WHERE id=?", (json.dumps(run), run["run_id"])
        )
    # The consumer's deadline/SIGTERM uses an event, not the API cancel flag.
    queue.finish(job["id"], "cancelled")
    assert runs.get(run["run_id"])["approval"] is None
    assert runs.get(run["run_id"])["status"] == "cancelled"
    receipt = json.loads(load(runs.root, queue.get(job["id"])["receipt_sha256"]))
    assert receipt["finished"] and receipt["input_hash"]


def test_source_model_connection_failure_revokes_prior_approval(tmp_path, monkeypatch):
    runs, run = prepared(tmp_path)
    run.update(approval="old", approval_hash="old", status="approved")
    with runs.connect() as conn:
        conn.execute(
            "UPDATE runs SET document=? WHERE id=?", (json.dumps(run), run["run_id"])
        )

    def unavailable(*args):
        raise httpx.ConnectError("Model connection unavailable")

    monkeypatch.setattr("ai_devsecops.operations.propose_source", unavailable)
    result = Workflow(runs).apply(run["run_id"], Decision(action="repair"))
    assert result["status"] == "repair_failed"
    assert result["approval"] is None and result["approval_hash"] is None


def test_queue_failure_clears_readiness_even_during_restart_loop(tmp_path, monkeypatch):
    import time
    from types import SimpleNamespace

    from fastapi.testclient import TestClient

    from ai_devsecops.web import create_app

    runs, _ = prepared(tmp_path)
    queue = Jobs(runs)
    queue.heartbeat()
    monkeypatch.setenv("AI_DEVSECOPS_QUEUE", "1")
    api = TestClient(create_app(tmp_path))
    assert api.get("/readyz").status_code == 200
    monkeypatch.setattr("ai_devsecops.jobs.signal.signal", lambda *args: None)
    monkeypatch.setattr(
        "ai_devsecops.jobs.time", SimpleNamespace(monotonic=lambda: 5, time=time.time)
    )
    monkeypatch.setattr(
        queue, "claim", lambda: pytest.fail("Expected startup collection")
    )

    def failed_collection(*args):
        raise OSError("Injected unreadable evidence store")

    monkeypatch.setattr("ai_devsecops.retention.collect", failed_collection)
    with pytest.raises(OSError):
        queue.serve()
    assert api.get("/readyz").status_code == 503
