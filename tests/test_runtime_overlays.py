import pytest

from ai_devsecops.worker.contracts import Contract
from ai_devsecops.worker.overlays import prepare_overlays


def test_data_overlay_protects_existing_code_and_static_entries(tmp_path):
    root, control = tmp_path / "project", tmp_path / "control"
    (root / "data/static").mkdir(parents=True)
    control.mkdir()
    (root / "data/creator.ts").write_text("export {}")
    (root / "data/static/seed.json").write_text("{}")
    contract = Contract(
        tests=[{"argv": ["node", "--test"]}], runtime_data_paths=["data"]
    )
    overlays, protected = prepare_overlays(root, control, contract)
    assert set(protected) == {"data/creator.ts", "data/static"}
    assert (overlays["data"] / "creator.ts").read_text() == "export {}"
    assert protected["data/static"] == root / "data/static"
    assert not (root / "data/database.sqlite").exists()
    (overlays["data"] / "database.sqlite").write_bytes(b"test")
    assert not (root / "data/database.sqlite").exists()


def test_overlapping_write_mount_cannot_override_readonly_protection():
    with pytest.raises(ValueError, match="중복되거나"):
        Contract(
            tests=[{"argv": ["node", "--test"]}],
            runtime_data_paths=["data"],
            runtime_write_paths=["data/static"],
        )


def test_data_overlay_rejects_symlink(tmp_path):
    root, control = tmp_path / "project", tmp_path / "control"
    (root / "data").mkdir(parents=True)
    control.mkdir()
    (root / "data/link").symlink_to(tmp_path)
    contract = Contract(
        tests=[{"argv": ["node", "--test"]}], runtime_data_paths=["data"]
    )
    with pytest.raises(ValueError, match="링크"):
        prepare_overlays(root, control, contract)
