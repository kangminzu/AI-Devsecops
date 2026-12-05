from types import SimpleNamespace

from ai_devsecops.worker.container import ContainerWorkspace
from ai_devsecops.worker.contracts import Contract
from ai_devsecops.worker.npm import NpmWorkspace
from ai_devsecops.worker.verify import evaluate


def test_docker_contract_fixed_guest_port_keeps_host_loopback(tmp_path):
    contract = Contract(
        provider="docker",
        image="node@sha256:" + "a" * 64,
        port=3000,
        tests=[{"argv": ["node", "--test"]}],
    )
    sandbox = object.__new__(ContainerWorkspace)
    sandbox.port, sandbox.container_port = 45123, contract.port
    sandbox.project, sandbox.work = tmp_path / "source", tmp_path / "work"
    sandbox.network = "test-private-network"
    args = sandbox.base_arguments("test")
    assert "127.0.0.1:45123:3000" in args
    assert "--read-only" in args and "--cap-drop=ALL" in args
    assert args[args.index("--network") + 1] == "test-private-network"


def test_mac_controller_does_not_enable_docker_implicitly(tmp_path, monkeypatch):
    (tmp_path / "incoming").mkdir()
    monkeypatch.setattr("ai_devsecops.worker.verify.effective_files", lambda *a: {})
    monkeypatch.setattr("ai_devsecops.worker.verify.platform.system", lambda: "Darwin")
    monkeypatch.setattr(
        "ai_devsecops.worker.verify.checked_executable", lambda *a: "trivy"
    )
    monkeypatch.setattr("ai_devsecops.worker.verify.database_hash", lambda *a: "b" * 64)
    monkeypatch.delenv("AI_DEVSECOPS_ENABLE_DOCKER", raising=False)
    contract = Contract(
        provider="docker",
        image="node@sha256:" + "a" * 64,
        tests=[{"argv": ["node", "--test"]}],
    )
    result = evaluate(
        tmp_path,
        {
            "source": {"sha256": "c" * 64},
            "plan": {"sha256": "d" * 64, "db_sha256": "b" * 64},
            "contract": contract.model_dump(),
        },
        "baseline",
    )
    assert result["setup_required"] and not result["passed"]
    assert "비활성" in result["error"]


def test_npm_failure_keeps_root_cause_and_uses_distinct_empty_configs(tmp_path):
    sandbox = NpmWorkspace()
    sandbox.root, sandbox.project, sandbox.work = (
        tmp_path,
        tmp_path / "source",
        tmp_path / "work",
    )
    sandbox.image = "node@sha256:" + "a" * 64
    metadata = tmp_path / "metadata"
    metadata.mkdir()
    for name in ("package.json", "package-lock.json"):
        (metadata / name).write_text("{}")

    def fail(command):
        for name in ("user.npmrc", "global.npmrc"):
            assert (sandbox.project / name).read_text() == ""
        assert "--ignore-scripts" in command["argv"]
        return SimpleNamespace(
            args=command["argv"],
            returncode=1,
            stdout="",
            stderr="Missing dependency from lock\n" + "usage\n" * 1000,
        )

    sandbox.run = fail
    result = sandbox.install_node(metadata, tmp_path / "output")
    assert not result["passed"] and "Missing dependency" in result["error"]
    assert result["fetch"]["returncode"] == 1
    assert not (tmp_path / "output").exists()
    assert not sandbox.registry_phase and not sandbox.installing
    assert sandbox.project == tmp_path / "source"
