"""Offline, manifest-checked backup/restore of the single-node evidence store."""

import argparse
import io
import json
import shutil
import sqlite3
import tarfile
from pathlib import Path, PurePosixPath
from tempfile import NamedTemporaryFile

from .sources import sha256_file

MEMBERS = (
    "runs.sqlite",
    "snapshots",
    "objects",
    "resolved",
    "advisories",
    "trivy/db",
    "worker-jobs",
    "worker-cancellations",
    "worker-dispatches",
    "intake",
)


def backup(root, destination):
    root, destination = Path(root).resolve(), Path(destination).resolve()
    if destination.exists() or destination.is_relative_to(root):
        raise ValueError("Backup must be a new path outside the data directory")
    files = []
    for member in MEMBERS:
        path = root / member
        files.extend(
            sorted(path.rglob("*"))
            if path.is_dir()
            else [path]
            if path.exists()
            else []
        )
    manifest = {}
    for path in files:
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError("Backup refuses links and special files")
        if path.is_file():
            manifest[path.relative_to(root).as_posix()] = {
                "sha256": sha256_file(path),
                "size": path.stat().st_size,
            }
    if "runs.sqlite" not in manifest:
        raise ValueError("Run database is missing")
    with NamedTemporaryFile(dir=destination.parent) as temporary:
        with tarfile.open(fileobj=temporary, mode="w:gz") as archive:
            payload = (json.dumps(manifest, sort_keys=True) + "\n").encode()
            info = tarfile.TarInfo("manifest.json")
            info.size, info.mode = len(payload), 0o600
            archive.addfile(info, io.BytesIO(payload))
            for name in sorted(manifest):
                archive.add(root / name, arcname=name, recursive=False)
        temporary.flush()
        # Atomic no-clobber publication of a complete archive.
        import os

        os.link(temporary.name, destination)
    return {
        "file": str(destination),
        "sha256": sha256_file(destination),
        "files": len(manifest),
    }


def restore(archive_path, expected, destination):
    archive_path, destination = Path(archive_path), Path(destination).absolute()
    if destination.exists() or destination.is_symlink():
        raise ValueError("Restore destination must not exist")
    if sha256_file(archive_path) != expected:
        raise ValueError("Backup SHA-256 mismatch")
    destination.mkdir(mode=0o700)
    try:
        with tarfile.open(archive_path, "r:gz") as archive:
            first = archive.next()
            if (
                first is None
                or first.name != "manifest.json"
                or not first.isfile()
                or first.size > 16 * 1024**2
            ):
                raise ValueError("Backup manifest is missing or too large")
            manifest = json.load(archive.extractfile(first))
            if len(manifest) > 200000 or "runs.sqlite" not in manifest:
                raise ValueError("Invalid backup manifest")
            expected_size = sum(row["size"] for row in manifest.values())
            if expected_size > shutil.disk_usage(destination).free - 512 * 1024**2:
                raise ValueError("Insufficient restore space")
            seen = set()
            for member in archive:
                if member.offset == first.offset:
                    continue  # TarFile's iterator includes the already-read first member.
                name = PurePosixPath(member.name)
                if (
                    not member.isfile()
                    or name.is_absolute()
                    or ".." in name.parts
                    or member.name in seen
                    or member.name not in manifest
                    or not any(
                        member.name == prefix or member.name.startswith(prefix + "/")
                        for prefix in MEMBERS
                    )
                    or member.size != manifest[member.name]["size"]
                ):
                    raise ValueError("Invalid backup entry: " + member.name)
                target = destination / name
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as output:
                    shutil.copyfileobj(archive.extractfile(member), output)
                if sha256_file(target) != manifest[member.name]["sha256"]:
                    raise ValueError("Restored file hash mismatch: " + member.name)
                seen.add(member.name)
            if seen != set(manifest):
                raise ValueError("Backup file set is incomplete")
        with sqlite3.connect(destination / "runs.sqlite") as conn:
            if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("Restored database is corrupt")
            runs = conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
        return {
            "sha256": expected,
            "files": len(seen),
            "runs": runs,
            "database_integrity": "ok",
        }
    except BaseException:
        shutil.rmtree(destination)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    command = commands.add_parser("backup")
    command.add_argument("root", type=Path)
    command.add_argument("destination", type=Path)
    command = commands.add_parser("restore")
    command.add_argument("archive", type=Path)
    command.add_argument("sha256")
    command.add_argument("destination", type=Path)
    args = parser.parse_args()
    result = (
        backup(args.root, args.destination)
        if args.action == "backup"
        else restore(args.archive, args.sha256, args.destination)
    )
    print(json.dumps(result))


if __name__ == "__main__":
    main()
