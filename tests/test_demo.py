from importlib.resources import files

from fastapi.testclient import TestClient

from ai_devsecops.demo import load_demo
from ai_devsecops.web import create_app


def test_demo_is_anonymous_and_does_not_create_a_run(tmp_path):
    api = TestClient(create_app(tmp_path))

    assert api.get("/api/runs").json() == []
    home = api.get("/")
    demo = api.get("/demo")

    assert home.status_code == 200
    assert 'href="/demo"' in home.text
    assert demo.status_code == 200
    assert "패치 검증 결과" in demo.text
    assert "CVE-2021-23337" in demo.text
    assert "CVE-2023-30861" in demo.text
    assert demo.text.count('class="demo-card"') == 2
    assert api.get("/api/runs").json() == []


def test_demo_uses_only_curated_package_measurements():
    demo = load_demo()

    assert set(demo) == {"verified"}
    assert {
        (run["target"]["package"], run["target"]["cve_id"])
        for run in demo["verified"]
    } == {("lodash", "CVE-2021-23337"), ("flask", "CVE-2023-30861")}
    assert all(
        run["baseline"]["passed"] and run["candidate"]["passed"]
        for run in demo["verified"]
    )


def test_packaged_demo_files():
    data = files("ai_devsecops").joinpath("demo_data")
    assert {p.name for p in data.iterdir() if p.is_file()} == {"package-runs.json"}
