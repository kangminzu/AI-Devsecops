import hashlib
import json
import os
import platform
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from ai_devsecops.analysis.recipes import package_contract_input
from ai_devsecops.operations import runtime_matches
from ai_devsecops.worker.contracts import Contract, propose
from ai_devsecops.worker.systemd import CHECKS, SystemdWorkspace, property_path
from ai_devsecops.worker.verify import evaluate


def contract(**kwargs):
    return Contract(tests=[{"argv": ["node", "--test"]}], **kwargs)


def test_default_proposal_and_legacy_contracts(tmp_path):
    proposal = propose(tmp_path, {})["contract"]
    assert proposal["provider"] == "systemd" and "image" not in proposal
    assert contract().provider == "systemd"
    assert contract(image="node@sha256:" + "a" * 64).provider == "docker"
    with pytest.raises(ValueError):
        contract(provider="systemd", image="node@sha256:" + "a" * 64)


def test_contract_proposal_uses_observed_scripts_but_holds_python_tests(tmp_path):
    npm = propose(
        tmp_path,
        {
            "package.json": b'{"scripts":{"test":"node --test test.cjs"}}',
            "package-lock.json": b"{}",
        },
    )
    assert npm["contract"]["tests"] == [
        {
            "argv": ["node", "--test", "test.cjs"],
            "cwd": ".",
            "timeout_seconds": 300,
        }
    ]
    assert npm["basis"]["suggested_from"] == ["package.json scripts.test"]

    python = propose(
        tmp_path,
        {"requirements.txt": b"Flask==2.2.2\n", "tests/test_app.py": b"pass\n"},
    )
    assert python["contract"]["tests"] == []
    assert any("0개 테스트" in reason for reason in python["review"])

    missing = propose(tmp_path, {"requirements.txt": b"Flask==2.2.2\n"})
    assert missing["contract"]["tests"] == []
    assert any("0개 테스트" in reason for reason in missing["review"])


def test_contract_proposal_uses_profile_and_holds_mixed_or_bad_schema(tmp_path):
    profile = {
        "contract_inputs": {
            "version": 1,
            "packages": [
                package_contract_input(
                    "package.json",
                    b'{"scripts":{"test":"npm run verify","verify":"node test.js"}}',
                )
            ],
            "python_tests": [],
        }
    }
    proposal = propose(tmp_path, profile=profile)
    assert proposal["contract"]["tests"][0]["argv"] == ["node", "test.js"]

    bad = propose(
        tmp_path,
        {
            "package.json": b'{"scripts":{"test":"node test.js"},"dependencies":null,"devDependencies":"bad"}'
        },
    )
    assert bad["contract"]["tests"][0]["argv"] == ["node", "test.js"]
    assert any("devDependencies 필드" in reason for reason in bad["review"])

    mixed = propose(
        tmp_path,
        {
            "package.json": b'{"scripts":{"test":"node test.js"}}',
            "requirements.txt": b"Flask==2.2.2\n",
        },
    )
    assert mixed["contract"]["tests"] == []
    assert any("혼합 입력" in reason for reason in mixed["review"])


def test_contract_proposal_keeps_invalid_manifest_as_review_only(tmp_path):
    proposal = propose(tmp_path, {"package.json": b"{not-json"})
    assert proposal["contract"]["tests"] == []
    assert proposal["basis"]["observed_files"] == ["package.json"]
    assert any("JSON을 읽지 못" in reason for reason in proposal["review"])


def test_candidate_requires_same_native_runtime_as_baseline():
    digest = "1" * 64
    run = {"contract": contract().model_dump(), "baseline": {"runtime_sha256": digest}}
    receipt = {
        "runtime_sha256": digest,
        "sandbox": {"provider": "systemd", "runtime_sha256": digest},
    }
    assert runtime_matches(run, receipt, "candidate")
    other = "2" * 64
    assert not runtime_matches(
        run,
        {
            "runtime_sha256": other,
            "sandbox": {"provider": "systemd", "runtime_sha256": other},
        },
        "candidate",
    )
    assert not runtime_matches(
        run,
        {
            "image": "node@sha256:" + digest,
            "sandbox": {"provider": "container_workspace"},
        },
        "baseline",
    )


def test_systemd_command_uses_private_units_and_separate_probe(tmp_path):
    sb = object.__new__(SystemdWorkspace)
    sb.rootfs = Path("/opt/ai-devsecops/node.squashfs")
    sb.project = Path("/var/lib/service/project")
    sb.work = Path("/var/lib/service/work")
    sb.manager = "/usr/bin/systemd-run"
    sb.port = 8080
    sb.memory_mb, sb.cpus, sb.registry_phase, sb.overlays = 512, 2, False, {}
    cmd = sb.command("test.service", ["node", "--test"], ".", 30, {})
    assert (
        "--property=PrivateNetwork=yes" in cmd and "--property=PrivatePIDs=yes" in cmd
    )
    assert "--property=MemoryMax=512M" in cmd and "--property=CPUQuota=200%" in cmd
    assert (
        "--property=BindReadOnlyPaths=/var/lib/service/project:/source/project" in cmd
    )
    assert cmd[-3:] == ["--", "/usr/local/bin/node", "--test"]
    peer = sb.command(
        "peer.service", ["node", "-e", "0"], ".", 15, {}, join="test.service"
    )
    assert "--property=JoinsNamespaceOf=test.service" in peer
    assert all("BindPaths=" not in v and "BindReadOnlyPaths=" not in v for v in peer)
    for bad in ["/tmp/foo:/var", "/tmp/foo /etc", "/var/%h", "/a/../b"]:
        with pytest.raises(ValueError):
            property_path(bad)


def test_native_provider_does_not_fallback(tmp_path, monkeypatch):
    (tmp_path / "incoming").mkdir()
    monkeypatch.setattr(
        "ai_devsecops.worker.verify.effective_files",
        lambda *args: {"package.json": b"{}"},
    )
    monkeypatch.setattr("ai_devsecops.worker.verify.platform.system", lambda: "Linux")
    monkeypatch.delenv("AI_DEVSECOPS_RUNTIME_IMAGE", raising=False)
    monkeypatch.setattr("ai_devsecops.worker.verify.database_hash", lambda _: "0" * 64)
    monkeypatch.setattr(
        "ai_devsecops.worker.verify.checked_executable",
        lambda *_: "/usr/local/bin/trivy",
    )
    monkeypatch.setattr(
        "ai_devsecops.worker.verify.ContainerWorkspace",
        lambda *a, **kw: pytest.fail("unexpected fallback"),
    )
    run = {
        "plan": {"sha256": "1" * 64, "db_sha256": "0" * 64},
        "source": {"sha256": "2" * 64},
        "contract": contract().model_dump(),
    }
    result = evaluate(tmp_path, run, "baseline")
    assert (
        result["setup_required"]
        and result["provider"] == "systemd"
        and not result["passed"]
    )
    assert "SquashFS" in result["error"]


@pytest.mark.skipif(
    platform.system() != "Linux" or not os.getenv("AI_DEVSECOPS_RUNTIME_IMAGE"),
    reason="등록한 Linux systemd Worker 런타임이 필요합니다",
)
def test_real_native_worker_canary_and_private_http(tmp_path):
    sb = SystemdWorkspace(
        tmp_path / "job", contract(), os.environ["AI_DEVSECOPS_RUNTIME_SHA256"]
    )
    try:
        assert sb.receipt["checks"]["no_new_privs"]
        assert sb.receipt["checks"]["writable_tmp"]
        app = "require('http').createServer((q,r)=>r.end('ready')).listen(Number(process.env.PORT),'127.0.0.1')"
        report = sb.serve(
            {"argv": ["node", "-e", app], "cwd": ".", "timeout_seconds": 12},
            [{"path": "/", "status": 200, "body_contains": "ready"}],
            {},
        )
        assert (
            report["passed"]
            and report["visits"][0]["body_sha256"]
            == hashlib.sha256(b"ready").hexdigest()
        )
    finally:
        sb.close()


@pytest.mark.skipif(shutil.which("node") is None, reason="Node가 필요합니다")
def test_health_probe_checks_body_and_status_on_contract_port():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"service-ready")

        def log_message(self, *_):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        probes = [
            {"path": "/", "status": 200, "body_contains": "ready"},
            {"path": "/mismatch", "status": 200, "body_contains": "absent"},
        ]
        try:
            result = subprocess.run(
                [
                    shutil.which("node"),
                    "-e",
                    (CHECKS / "health.cjs").read_text(),
                    json.dumps([probes, 1, server.server_port]),
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=6,
            )
            good, bad = json.loads(result.stdout)
            assert good["passed"] and not bad["passed"]
            assert good["body_sha256"] == hashlib.sha256(b"service-ready").hexdigest()
        finally:
            server.shutdown()
            thread.join(timeout=3)
