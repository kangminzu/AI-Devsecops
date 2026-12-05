import json

from fastapi.testclient import TestClient

from ai_devsecops.service import Runs
from ai_devsecops.worker.api import create_worker, job_binding, worker_slot


def test_worker_serializes_jobs_and_keeps_authenticated_receipt(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_DEVSECOPS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AI_DEVSECOPS_WORKER_TOKEN", "t" * 40)
    run = {
        "run_id": "f" * 32,
        "contract": {"provider": "systemd"},
        "plan": {"sha256": "b" * 64},
    }
    runs = Runs(tmp_path)
    with runs.connect() as conn:
        conn.execute(
            "INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?)",
            (run["run_id"], "now", "test", "zip", "plan_ready", json.dumps(run)),
        )
    headers = {"Authorization": "Bearer " + "t" * 40}
    job = {
        "run_id": run["run_id"],
        "stage": "baseline",
        "binding": job_binding(run, "baseline"),
    }
    calls = []

    def evaluate(*args):
        calls.append(args)
        return {"stage": "baseline", "passed": False, "error": "observed failure"}

    monkeypatch.setattr("ai_devsecops.worker.api.evaluate", evaluate)
    api = TestClient(create_worker())
    with worker_slot(tmp_path):
        assert api.post("/jobs", json=job, headers=headers).status_code == 429
    assert not calls
    result = api.post("/jobs", json=job, headers=headers)
    assert result.status_code == 200 and len(calls) == 1
    # A new API process can recover the exact content-addressed receipt.
    reopened = TestClient(create_worker())
    route = "/jobs/" + job["binding"]
    assert reopened.get(route).status_code == 401
    assert reopened.get(route, headers=headers).json() == result.json()
    assert (
        api.post(
            "/jobs", json={**job, "binding": "0" * 64}, headers=headers
        ).status_code
        == 409
    )
    assert len(calls) == 1
