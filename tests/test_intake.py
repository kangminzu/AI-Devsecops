import hashlib
import io
import json
import os
import stat
import struct
import subprocess
import sys
import zipfile

import httpx
import pytest
from fastapi.testclient import TestClient

from ai_devsecops.web import create_app

COMMIT = "a" * 40
REPO = "https://github.com/example/project"
MANIFEST = b'{"scripts":{"build":"node build.js","test":"node test.js"},"engines":{"node":">=20"}}'


def archive(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as stream:
        for name, data in entries:
            stream.writestr(name, data)
    return buffer.getvalue()


def sample(prefix=""):
    return archive(
        [(prefix + "package.json", MANIFEST), (prefix + "package-lock.json", b"{}")]
    )


def submit_zip(api, data):
    return api.post(
        "/api/runs/zip",
        params={"filename": "project.zip"},
        content=data,
        headers={"Content-Type": "application/zip"},
    )


def test_binary_report_in_web_and_cli(tmp_path):
    # A sectionless ELF64 header is enough to identify the format and architecture.
    ident = b"\x7fELF" + bytes([2, 1, 1]) + bytes(9)
    binary = ident + struct.pack(
        "<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0
    )
    owner = TestClient(create_app(tmp_path))
    response = owner.post(
        "/api/runs/binary?filename=empty.o",
        content=binary,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert response.status_code == 201
    run = response.json()
    reader = TestClient(create_app(tmp_path))
    url = f"/api/runs/{run['run_id']}/binary-report"
    assert url in reader.get("/runs/" + run["run_id"]).text
    download = reader.get(url)
    assert (
        download.headers["content-disposition"]
        == f'attachment; filename="binary-profile-{run["run_id"]}.json"'
    )
    report = download.json()
    assert report["evidence_class"] == "static_binary_profile"
    assert report["source"]["sha256"] == hashlib.sha256(binary).hexdigest()
    assert report["profile"]["format"] == "ELF"
    assert report["profile"]["tool_version"]
    assert report["profile"] == run["profile"]
    result = subprocess.check_output(
        [sys.executable, "-m", "ai_devsecops.cli", "binary-report", run["run_id"]],
        env={**os.environ, "AI_DEVSECOPS_DATA_DIR": str(tmp_path)},
    )
    assert json.loads(result) == report
    source = submit_zip(owner, sample()).json()
    assert reader.get(f"/api/runs/{source['run_id']}/binary-report").status_code == 404
    assert reader.get("/api/runs/missing/binary-report").status_code == 404


def test_public_api_ui_cli_and_reopen(tmp_path):
    data = sample()
    api = TestClient(create_app(tmp_path))
    response = submit_zip(api, data)
    assert response.status_code == 201
    run = response.json()
    sha = hashlib.sha256(data).hexdigest()
    assert run["source"]["sha256"] == sha
    assert (tmp_path / "snapshots" / f"{sha}.zip").read_bytes() == data
    assert len(list((tmp_path / "snapshots").iterdir())) == 1
    assert run["profile"]["runtimes"] == ["Node.js"]
    assert run["profile"]["file_count"] == 2
    assert {item["kind"] for item in run["profile"]["observations"]} >= {
        "Manifest",
        "Lockfile",
        "빌드",
        "테스트",
    }
    build = next(
        item for item in run["profile"]["observations"] if item["kind"] == "빌드"
    )
    assert (
        build["path"] == "package.json"
        and build["file_sha256"] == hashlib.sha256(MANIFEST).hexdigest()
    )
    assert run["run_id"] in api.get("/").text
    restarted = TestClient(create_app(tmp_path))
    assert restarted.get("/api/runs").json() == []
    assert run["run_id"] not in restarted.get("/").text
    assert run["run_id"] in {row["run_id"] for row in api.get("/api/runs").json()}
    action_url = "/api/runs/" + run["run_id"] + "/actions"
    assert restarted.post(action_url, json={"action": "scan"}).status_code == 403
    assert (
        api.post(
            action_url,
            headers={"Origin": "https://other.example"},
            json={"action": "scan"},
        ).status_code
        == 403
    )
    assert 'data-action="scan"' not in restarted.get("/runs/" + run["run_id"]).text
    assert 'data-action="scan"' in api.get("/runs/" + run["run_id"]).text
    assert restarted.get("/api/runs/" + run["run_id"]).json() == run
    assert "node build.js" in restarted.get("/runs/" + run["run_id"]).text
    assert restarted.get("/static/intake.js").is_success
    output = subprocess.check_output(
        [sys.executable, "-m", "ai_devsecops.cli", "show", run["run_id"]],
        env={**os.environ, "AI_DEVSECOPS_DATA_DIR": str(tmp_path)},
    )
    assert json.loads(output) == run
    assert submit_zip(restarted, data).json()["run_id"] != run["run_id"]
    assert len(list((tmp_path / "snapshots").iterdir())) == 1


def test_registration_immediately_exposes_observed_contract_draft(tmp_path):
    api = TestClient(create_app(tmp_path))
    run = submit_zip(api, sample()).json()

    proposal = run["contract_proposal"]
    assert proposal["basis"]["observed_files"] == ["package.json"]
    assert proposal["basis"]["suggested_from"] == [
        "package.json scripts.build",
        "package.json scripts.test",
    ]
    assert proposal["contract"]["tests"] == [
        {"argv": ["node", "test.js"], "cwd": ".", "timeout_seconds": 300}
    ]
    page = api.get("/runs/" + run["run_id"]).text
    assert "관찰한 파일에서 만든 초안" in page
    assert "package.json scripts.test" in page


def test_registration_holds_mixed_and_zero_test_python_drafts(tmp_path):
    python_only = archive(
        [
            ("requirements.txt", b"Flask==2.2.2\n"),
            ("tests/test_pytest_style.py", b"def test_ok():\n    assert True\n"),
        ]
    )
    api = TestClient(create_app(tmp_path))
    python_run = submit_zip(api, python_only).json()
    assert python_run["contract_proposal"]["contract"]["tests"] == []
    assert any(
        "0개 테스트" in reason for reason in python_run["contract_proposal"]["review"]
    )

    mixed = archive(
        [
            ("package.json", b'{"scripts":{"test":"node test.js"}}'),
            ("requirements.txt", b"Flask==2.2.2\n"),
        ]
    )
    mixed_run = submit_zip(api, mixed).json()
    assert mixed_run["status"] == "profile_ready"
    assert mixed_run["contract_proposal"]["contract"]["tests"] == []
    assert any(
        "혼합 입력" in reason for reason in mixed_run["contract_proposal"]["review"]
    )


def test_registration_proposes_explicit_unittest_method(tmp_path):
    data = archive(
        [
            ("requirements.txt", b"Flask==2.2.2\n"),
            (
                "tests/test_app.py",
                b"import unittest\nclass T(unittest.TestCase):\n def test_ok(self): pass\nif __name__ == '__main__':\n result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(T))\n if result.testsRun != 1 or not result.wasSuccessful():\n  raise SystemExit(1)\n",
            ),
        ]
    )
    run = submit_zip(TestClient(create_app(tmp_path)), data).json()
    test = run["contract_proposal"]["contract"]["tests"]
    assert test[0]["argv"] == ["python", "-m", "unittest", "test_app.T.test_ok"]
    assert test[0]["cwd"] == "tests"


@pytest.mark.parametrize("ref", ["", "release/v1", COMMIT])
def test_github_resolves_requested_ref_then_downloads_only_commit(tmp_path, ref):
    data = sample(f"project-{COMMIT}/")
    requests = []

    def handle(request):
        requests.append(request)
        if request.url.host == "api.github.com":
            assert request.url.path == "/repos/example/project/commits"
            assert request.url.params.get("sha") == (ref or None)
            return httpx.Response(200, json=[{"sha": COMMIT}])
        assert request.url.host == "codeload.github.com"
        assert request.url.path == f"/example/project/zip/{COMMIT}"
        return httpx.Response(200, content=data)

    api = TestClient(create_app(tmp_path, httpx.MockTransport(handle)))
    response = api.post(
        "/api/runs/github", json={"repository": REPO + ".git", "ref": ref}
    )
    assert response.status_code == 201 and len(requests) == 2
    run = response.json()
    assert run["source"]["commit"] == COMMIT and run["source"]["repository"] == REPO
    assert run["source"]["sha256"] == hashlib.sha256(data).hexdigest()
    assert run["profile"]["roots"] == ["."]
    assert run["contract_proposal"]["basis"]["observed_files"] == ["package.json"]
    assert (
        run["profile"]["tree_sha256"]
        == submit_zip(api, sample()).json()["profile"]["tree_sha256"]
    )


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/example/project",
        REPO + "/tree/main",
        "https://github.com@localhost/x/y",
        "https://github.com/example/..",
    ],
)
def test_invalid_repo_url_is_rejected_before_network(tmp_path, url):
    api = TestClient(
        create_app(
            tmp_path, httpx.MockTransport(lambda req: pytest.fail("unexpected network"))
        )
    )
    assert api.post("/api/runs/github", json={"repository": url}).status_code == 422


@pytest.mark.parametrize(("response", "expected"), [(302, 502), (403, 503), (404, 404)])
def test_blocked_download_records_commit_and_stage(tmp_path, response, expected):
    def handle(request):
        if request.url.host == "api.github.com":
            return httpx.Response(200, json=[{"sha": COMMIT}])
        return httpx.Response(response, headers={"Location": "https://example.org/"})

    api = TestClient(create_app(tmp_path, httpx.MockTransport(handle)))
    result = api.post("/api/runs/github", json={"repository": REPO})
    assert result.status_code == expected
    run = result.json()
    assert (
        run["source"]["commit"] == COMMIT
        and run["stage"] == "download"
        and run["profile"] is None
    )
    assert run["status"] == "intake_failed" and not list(
        (tmp_path / "snapshots").iterdir()
    )
    assert run["error"] in api.get("/runs/" + run["run_id"]).text


def test_archive_wrapper_fails_closed(tmp_path):
    def handle(request):
        if request.url.host == "api.github.com":
            return httpx.Response(200, json=[{"sha": COMMIT}])
        return httpx.Response(200, content=sample("different/"))

    api = TestClient(create_app(tmp_path, httpx.MockTransport(handle)))
    result = api.post("/api/runs/github", json={"repository": REPO})
    assert result.status_code == 502 and result.json()["stage"] == "inspect_archive"
    assert not list((tmp_path / "snapshots").iterdir())


@pytest.mark.parametrize("data", [b"broken", archive([("../bad", b"unsafe")])])
def test_invalid_zip_does_not_publish_snapshot(tmp_path, data):
    api = TestClient(create_app(tmp_path))
    result = submit_zip(api, data)
    assert result.status_code == 422 and result.json()["status"] == "intake_failed"
    assert not list((tmp_path / "snapshots").iterdir()) and not list(
        (tmp_path / "incoming").iterdir()
    )


def test_symlink_and_malformed_manifest_do_not_become_observations(tmp_path):
    link = zipfile.ZipInfo("nested/package.json")
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    data = archive([(link, b"../../outside"), ("package.json", b"bad json")])
    run = submit_zip(TestClient(create_app(tmp_path)), data).json()
    assert run["profile"]["file_count"] == 1 and len(run["profile"]["warnings"]) == 2
    assert all(row["path"] == "package.json" for row in run["profile"]["observations"])
