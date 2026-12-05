"""Read-only presentation of curated npm and Python Worker measurements."""

import json
from importlib.resources import files


def _read(name):
    return json.loads(
        files("ai_devsecops").joinpath("demo_data", name).read_text(encoding="utf-8")
    )


def _http_result(report):
    checks = report.get("checks", [])
    visits = [
        visit
        for check in checks
        if check.get("kind") == "health"
        for visit in check.get("http", [])
    ]
    if not visits:
        return "미실행"
    passed = sum(visit.get("passed") is True for visit in visits)
    return f"{passed}/{len(visits)} 통과"


def _checks(report):
    test = next(
        (check for check in report.get("checks", []) if check.get("kind") == "test"), {}
    )
    return {
        "passed": report.get("passed") is True,
        "test": "통과" if test.get("passed") is True else "실패 또는 미실행",
        "http": _http_result(report),
        "findings": report.get("findings", "미측정"),
    }


def load_demo():
    """Return display-only cards without opening the workspace database."""
    package_runs = _read("package-runs.json")["runs"]
    verified = []
    for run in package_runs:
        target = run["target"]
        verified.append(
            {
                "title": f"{target['package']} 의존성 수정",
                "run_id": run["run_id"],
                "measured_at": run["created_at"][:10],
                "target": target,
                "baseline": _checks(run["baseline"]),
                "candidate": _checks(run["candidate"]),
                "changed_files": run["changed_files"],
            }
        )
    return {"verified": verified}
