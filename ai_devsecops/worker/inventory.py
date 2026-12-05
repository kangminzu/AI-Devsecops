import json
import os
import stat
from collections import Counter
from pathlib import Path

from ..analysis.common import binding, sha


def regular_bytes(path, limit=128 * 1024**2, *, expected_links=1, expected_inode=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != expected_links
            or info.st_size > limit
            or expected_inode is not None
            and (info.st_dev, info.st_ino) != expected_inode
        ):
            raise ValueError(
                f"Invalid data witness: {path}; size={info.st_size}, links={info.st_nlink}, "
                f"expected_links={expected_links}, limit={limit}"
            )
        return stream.read(limit + 1)


def artifact_identity(root):
    """Bound every installed byte and reject links outside the dependency tree."""
    root = Path(root).resolve()
    rows, total = {}, 0
    entries = [(path, path.lstat()) for path in sorted(root.rglob("*"))]
    counts = Counter(
        (info.st_dev, info.st_ino) for _, info in entries if stat.S_ISREG(info.st_mode)
    )
    for path, info in entries:
        relative = path.relative_to(root).as_posix()
        mode = info.st_mode
        if stat.S_ISLNK(mode):
            if not path.resolve().is_relative_to(root) or not path.resolve().exists():
                raise ValueError("Container dependency symlink escaped its root")
            rows[relative] = {"link": str(path.readlink())}
        elif stat.S_ISREG(mode):
            inode = (info.st_dev, info.st_ino)
            # node-gyp produces internal hardlinks for native build outputs.
            # Accept only when every link to the inode is inside this artifact.
            if counts[inode] != info.st_nlink:
                raise ValueError("Artifact hardlink escapes its root: " + relative)
            content = regular_bytes(
                path, expected_links=counts[inode], expected_inode=inode
            )
            total += len(content)
            rows[relative] = sha(content)
        elif not stat.S_ISDIR(mode):
            raise ValueError("Container dependency special file refused")
        if len(rows) > 200000 or total > 2 * 1024**3:
            raise ValueError("Container dependency artifact budget exceeded")
    return binding(rows)


def installed_inventory(root):
    packages = []
    for path in sorted(Path(root).rglob("package.json")):
        parts = path.relative_to(root).parts
        # Only package roots, not package fixtures or arbitrary nested manifests.
        if len(parts) < 2 or not (
            len(parts) == 2
            or parts[-3] == "node_modules"
            or (
                len(parts) >= 3
                and parts[-3].startswith("@")
                and (len(parts) == 3 or parts[-4] == "node_modules")
            )
        ):
            continue
        document = json.loads(regular_bytes(path))
        if document.get("name") and document.get("version"):
            packages.append(
                {
                    "name": document["name"],
                    "version": document["version"],
                    "ecosystem": "npm",
                    "path": path.parent.relative_to(root).as_posix(),
                }
            )
    return packages
