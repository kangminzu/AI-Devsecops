import io
import zipfile

from fastapi.testclient import TestClient

from ai_devsecops.admission import slot
from ai_devsecops.web import create_app


def test_intake_limits_are_cross_process_and_preserve_reads(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_DEVSECOPS_MAX_WORKSPACE_RUNS", "1")
    api = TestClient(create_app(tmp_path))
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("package.json", "{}")

    def submit():
        return api.post(
            "/api/runs/zip",
            content=data.getvalue(),
            headers={"content-type": "application/zip"},
        )

    with slot(tmp_path, "intake"):
        assert submit().status_code == 429
    run = submit()
    assert run.status_code == 201
    assert submit().status_code == 429
    assert api.get("/api/runs/" + run.json()["run_id"]).status_code == 200
    assert not list((tmp_path / "incoming").iterdir())
