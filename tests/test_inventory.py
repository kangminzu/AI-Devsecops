import os

import pytest

from ai_devsecops.worker.inventory import artifact_identity, regular_bytes


def test_internal_native_build_hardlinks_are_bound_to_bytes(tmp_path):
    root = tmp_path / "artifact"
    root.mkdir()
    (root / "native.node").write_bytes(b"built bytes")
    os.link(root / "native.node", root / "native-copy.node")
    before = artifact_identity(root)
    (root / "native-copy.node").write_bytes(b"changed bytes")
    assert artifact_identity(root) != before
    with pytest.raises(ValueError, match="links=2"):
        regular_bytes(root / "native.node")


def test_external_hardlink_is_rejected(tmp_path):
    root = tmp_path / "artifact"
    root.mkdir()
    (tmp_path / "outside").write_bytes(b"not part of the artifact")
    os.link(tmp_path / "outside", root / "inside")
    with pytest.raises(ValueError, match="escapes"):
        artifact_identity(root)


def test_external_symlink_stays_rejected(tmp_path):
    root = tmp_path / "artifact"
    root.mkdir()
    (tmp_path / "outside").write_bytes(b"outside")
    (root / "inside").symlink_to(tmp_path / "outside")
    with pytest.raises(ValueError, match="escaped"):
        artifact_identity(root)


def test_witness_reports_size_limit_and_path(tmp_path):
    path = tmp_path / "oversized"
    path.write_bytes(b"12345")
    with pytest.raises(ValueError, match="oversized.*size=5"):
        regular_bytes(path, limit=4)
