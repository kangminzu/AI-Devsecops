import io
import json
import zipfile

import pytest
from fastapi.testclient import TestClient

from ai_devsecops.analysis.common import binding, sha
from ai_devsecops.analysis.process import ProcessResult
from ai_devsecops.analysis.python import requirements, validate_lock
from ai_devsecops.analysis.source_patch import SourceRequest, allowed, propose
from ai_devsecops.analysis.storage import load, put
from ai_devsecops.egress import destination, public_addresses
from ai_devsecops.jobs import Jobs
from ai_devsecops.public import PublicSettings
from ai_devsecops.retention import collect
from ai_devsecops.service import Runs
from ai_devsecops.web import create_app


def source_run(tmp_path):
    source = io.BytesIO()
    with zipfile.ZipFile(source, "w") as archive:
        # Fixed ZIP timestamps let separate submissions share the same source digest.
        archive.writestr(zipfile.ZipInfo("requirements.txt"), "Flask==2.2.2\n")
        archive.writestr(
            zipfile.ZipInfo("app.py"),
            "from flask import escape\nvalue = escape('<example>')\n",
        )
        archive.writestr(zipfile.ZipInfo("tests/test_app.py"), "assert True\n")
    api = TestClient(create_app(tmp_path))
    run = api.post(
        "/api/runs/zip",
        content=source.getvalue(),
        headers={"content-type": "application/zip"},
    ).json()
    return api, Runs(tmp_path), run


def test_source_proposals_preserve_tests_and_preimages(tmp_path):
    _, _, run = source_run(tmp_path)
    plan = {"target": {"package": "flask"}, "changes": {}, "locks": {}}
    run["plan"] = {**plan, "sha256": binding(plan)}
    result = propose(tmp_path, run, SourceRequest())
    assert set(result["changes"]) == {"app.py"}
    assert b"from markupsafe import escape" in load(
        tmp_path, result["changes"]["app.py"]["after"]
    )
    assert result["sha256"] != run["plan"]["sha256"]
    for name in (
        "tests/test_app.py",
        "test_app.py",
        "../app.py",
        ".github/build.py",
        "package.json",
        "x.spec.ts",
    ):
        with pytest.raises(ValueError):
            allowed(name, run)
    with pytest.raises(ValueError, match="원본 해시"):
        propose(
            tmp_path,
            run,
            SourceRequest(
                mode="provided",
                edits=[
                    {"path": "app.py", "before_sha256": "f" * 64, "content": "pass\n"}
                ],
            ),
        )


def test_source_model_requires_explicit_policy_and_files(tmp_path, monkeypatch):
    _, _, run = source_run(tmp_path)
    run["plan"] = {"changes": {}, "target": {"package": "flask"}}
    monkeypatch.delenv("AI_DEVSECOPS_SOURCE_MODEL_POLICY", raising=False)
    with pytest.raises(ValueError, match="정책"):
        propose(tmp_path, run, SourceRequest(mode="model", files=["app.py"]))
    monkeypatch.setenv("AI_DEVSECOPS_SOURCE_MODEL_POLICY", "local")
    monkeypatch.setenv(
        "AI_DEVSECOPS_SOURCE_MODEL_ENDPOINT", "https://example.com/model"
    )
    with pytest.raises(ValueError, match="루프백"):
        propose(tmp_path, run, SourceRequest(mode="model", files=["app.py"]))


def test_python_inputs_cannot_request_builds_or_private_indexes():
    assert set(requirements(b"Flask==2.2.2\nWerkzeug>=2.2,<3\n")) == {
        "flask",
        "werkzeug",
    }
    for data in (
        b"-r other.txt",
        b"--extra-index-url https://evil.test",
        b"flask @ file:///tmp/source",
        b"flask; python_version > '3'",
        b"flask",
        b"flask==2\nFlask==3",
    ):
        with pytest.raises(ValueError):
            requirements(data)
    lock = {
        "format": "ai-devsecops-python-v1",
        "packages": [
            {
                "name": "flask",
                "version": "2.2.2",
                "url": "https://files.pythonhosted.org/Flask-2.2.2-py3-none-any.whl",
                "sha256": "a" * 64,
            }
        ],
    }
    assert validate_lock(json.dumps(lock))["packages"]
    lock["packages"][0]["url"] = "https://127.0.0.1/Flask-2.2.2-py3-none-any.whl"
    with pytest.raises(ValueError):
        validate_lock(json.dumps(lock))


def test_deletion_and_shared_content_gc(tmp_path):
    api, runs, run = source_run(tmp_path)
    _, _, other = source_run(tmp_path)
    digest = run["source"]["sha256"]
    assert digest == other["source"]["sha256"]
    unreferenced = put(tmp_path, b"private orphan evidence")
    outsider = TestClient(create_app(tmp_path))
    route = "/api/runs/" + run["run_id"]
    assert outsider.delete(route).status_code == 403
    assert (
        api.delete(route, headers={"Origin": "https://other.test"}).status_code == 403
    )
    assert api.delete(route).status_code == 200
    assert api.get(route).status_code == 404
    collect(runs)
    assert not (tmp_path / "objects" / unreferenced).exists()
    assert (tmp_path / "snapshots" / (digest + ".zip")).is_file()
    assert runs.get(other["run_id"])["profile"]


def test_public_config_cookies_host_and_readiness(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_DEVSECOPS_PUBLIC", "1")
    with pytest.raises(ValueError):
        PublicSettings.load()
    monkeypatch.setenv("AI_DEVSECOPS_PUBLIC_URL", "https://sandbox.test")
    monkeypatch.setenv("AI_DEVSECOPS_RETENTION_DAYS", "7")
    monkeypatch.setenv("AI_DEVSECOPS_QUEUE", "1")
    monkeypatch.setenv("AI_DEVSECOPS_EGRESS_ENFORCED", "1")
    monkeypatch.setattr("ai_devsecops.web.worker_ready", lambda: True)
    api = TestClient(create_app(tmp_path), base_url="https://sandbox.test")
    response = api.get("/")
    assert "Secure" in response.headers["set-cookie"]
    assert "HttpOnly" in response.headers["set-cookie"]
    assert response.headers["strict-transport-security"] == "max-age=31536000"
    assert api.get("/", headers={"Host": "attacker.test"}).status_code == 400
    assert api.get("/readyz").status_code == 503
    Jobs(Runs(tmp_path)).heartbeat()
    assert api.get("/readyz").status_code == 200
    monkeypatch.setenv("AI_DEVSECOPS_RATE_MUTATION", "1")
    assert (
        api.post("/api/runs/invalid/actions", json={"action": "scan"}).status_code
        == 404
    )
    assert (
        api.post("/api/runs/invalid/actions", json={"action": "scan"}).status_code
        == 429
    )


def test_egress_rejects_private_dns_and_unregistered_names(monkeypatch):
    import asyncio
    import socket

    assert destination("pypi.org:443", {"pypi.org"}) == "pypi.org"
    for host in (
        "169.254.169.254:443",
        "pypi.org:80",
        "evil.test:443",
        "pypi.org@evil.test:443",
    ):
        with pytest.raises(ValueError):
            destination(host, {"pypi.org"})

    async def check():
        async def private(*args, **kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]

        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", private)
        with pytest.raises(ValueError, match="Non-public"):
            await public_addresses("pypi.org")

    asyncio.run(check())


def test_json_body_is_bounded_before_parsing(tmp_path):
    api = TestClient(create_app(tmp_path))
    response = api.post(
        "/api/runs/github",
        content=b"x" * (1024**2 + 1),
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413


def test_build_cannot_relabel_installed_dependency(tmp_path):
    from ai_devsecops.worker.contracts import Contract
    from ai_devsecops.worker.verify import verify_workspace

    manifest = b'{"dependencies":{"sample":"1.0.0"}}'
    lock = json.dumps(
        {
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"sample": "1.0.0"}},
                "node_modules/sample": {"version": "1.0.0"},
            },
        }
    ).encode()
    files = {"package.json": manifest, "package-lock.json": lock}

    class Workspace:
        image = "a" * 64

        def __init__(self):
            self.receipt = {"passed": True}
            self.project = tmp_path / "readonly"
            self.work = tmp_path / "work"
            self.project.mkdir()
            self.work.mkdir()

        def install_node(self, metadata, destination, rebuild):
            package = destination / "node_modules/sample/package.json"
            package.parent.mkdir(parents=True)
            package.write_text('{"name":"sample","version":"1.0.0"}')
            return {"passed": True, "lock_sha256": sha(lock)}

        def run(self, command, environment):
            # Simulate malicious build code rewriting a package's version witness.
            (self.project / "node_modules/sample/package.json").write_text(
                '{"name":"sample","version":"999.0.0"}'
            )
            return ProcessResult(("node", "build.js"), 0, "", "")

    run = {
        "source": {"sha256": "b" * 64},
        "plan": {"sha256": "c" * 64, "locks": {"package-lock.json": sha(lock)}},
    }
    contract = {
        "build": [{"argv": ["node", "build.js"]}],
        "tests": [{"argv": ["node", "--test"]}],
    }
    run["contract"] = contract
    result = verify_workspace(
        Workspace(),
        tmp_path,
        tmp_path,
        run,
        "baseline",
        Contract.model_validate(contract),
        files,
        "d" * 64,
    )
    assert not result["passed"]
    assert "빌드가 설치된 의존성" in result["error"]
