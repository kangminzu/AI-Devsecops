import io
import json
import sqlite3
import tarfile

import pytest

from ai_devsecops.maintenance import backup, restore
from ai_devsecops.service import Runs
from ai_devsecops.sources import sha256_file


def test_offline_backup_restores_runs_and_checks_hashes(tmp_path):
    root = tmp_path / "data"
    Runs(root)
    (root / "objects").mkdir()
    (root / "objects" / "example").write_bytes(b"evidence")
    destination = tmp_path / "backup.tar.gz"
    receipt = backup(root, destination)
    output = tmp_path / "restored"
    assert restore(destination, receipt["sha256"], output)["database_integrity"] == "ok"
    assert (output / "objects" / "example").read_bytes() == b"evidence"
    with sqlite3.connect(output / "runs.sqlite") as conn:
        assert conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 0
    with pytest.raises(ValueError, match="must not exist"):
        restore(destination, receipt["sha256"], output)
    with pytest.raises(ValueError, match="SHA-256"):
        restore(destination, "0" * 64, tmp_path / "corrupt")


def test_restore_refuses_paths_outside_destination(tmp_path):
    archive_path = tmp_path / "escape.tar.gz"
    manifest = json.dumps(
        {"../outside": {"size": 1}, "runs.sqlite": {"size": 0}}
    ).encode()
    with tarfile.open(archive_path, "w:gz") as archive:
        for name, data in [("manifest.json", manifest), ("../outside", b"x")]:
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    with pytest.raises(ValueError, match="Invalid backup entry"):
        restore(archive_path, sha256_file(archive_path), tmp_path / "restore")
    assert not (tmp_path / "outside").exists()
