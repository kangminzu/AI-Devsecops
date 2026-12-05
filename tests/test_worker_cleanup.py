from ai_devsecops.worker.verify import evaluate


def test_execution_receipt_retains_failure_before_long_runner_summary():
    from ai_devsecops.analysis.process import ProcessResult
    from ai_devsecops.worker.contracts import Command
    from ai_devsecops.worker.verify import execute_check

    diagnostic = "Error: module startup failed\n" + "test failed\n" * 500

    class Sandbox:
        def run(self, command, environment):
            return ProcessResult(("node", "--test"), 1, diagnostic, "")

    report = {"checks": []}
    assert not execute_check(
        Sandbox(), Command(argv=["node", "--test"]), report, "test", {}
    )
    assert report["checks"][0]["stdout"] == diagnostic


def test_zero_exit_with_incomplete_test_summary_fails_contract():
    from ai_devsecops.analysis.process import ProcessResult
    from ai_devsecops.worker.contracts import Command
    from ai_devsecops.worker.verify import execute_check

    class Sandbox:
        def run(self, command, environment):
            return ProcessResult(("node", "--test"), 0, "# tests 476\n", "")

    report = {"checks": []}
    assert not execute_check(
        Sandbox(),
        Command(argv=["node", "--test"], stdout_contains=["# tests 500\n"]),
        report,
        "test",
        {},
    )
    check = report["checks"][0]
    assert check["returncode"] == 0 and not check["passed"]
    assert check["output_assertions"] == [
        {"contains": "# tests 500\n", "passed": False}
    ]


def test_cleanup_retries_without_losing_execution_receipt(tmp_path, monkeypatch):
    class Staging:
        name = str(tmp_path)
        attempts = 0

        def __init__(self, **kwargs):
            pass

        def cleanup(self):
            self.attempts += 1
            if self.attempts == 1:
                raise PermissionError("delayed bind mount release")

    monkeypatch.setattr("ai_devsecops.worker.verify.TemporaryDirectory", Staging)
    monkeypatch.setattr("ai_devsecops.worker.verify.time.sleep", lambda _: None)
    monkeypatch.setattr(
        "ai_devsecops.worker.verify._evaluate",
        lambda *a, **k: {"passed": True, "checks": [{"kind": "test", "returncode": 0}]},
    )
    report = evaluate(tmp_path, {}, "baseline")
    assert report["passed"] and report["cleanup"] == {"passed": True, "attempts": 2}
    assert report["checks"][0]["returncode"] == 0


def test_cleanup_failure_preserves_checks_and_blocks_success(tmp_path, monkeypatch):
    class Staging:
        name = str(tmp_path)

        def __init__(self, **kwargs):
            pass

        def cleanup(self):
            raise PermissionError("cleanup denied")

    monkeypatch.setattr("ai_devsecops.worker.verify.TemporaryDirectory", Staging)
    monkeypatch.setattr("ai_devsecops.worker.verify.time.sleep", lambda _: None)
    monkeypatch.setattr(
        "ai_devsecops.worker.verify._evaluate",
        lambda *a, **k: {
            "passed": True,
            "checks": [{"kind": "health", "passed": True}],
        },
    )
    report = evaluate(tmp_path, {}, "baseline")
    assert not report["passed"] and not report.get("setup_required")
    assert report["checks"][0]["passed"]
    assert len(report["cleanup"]["errors"]) == 5
