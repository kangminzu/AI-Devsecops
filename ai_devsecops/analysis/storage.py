import json
import os
import re
import stat
import zipfile
from pathlib import Path
from tempfile import NamedTemporaryFile

from ..recovery import check_name
from ..sources import sha256_file
from .common import sha


def put(root, content):
    directory = root / "objects"
    directory.mkdir(exist_ok=True)
    key = sha(content)
    dest = directory / key
    if not dest.exists():
        with NamedTemporaryFile(dir=directory) as tmp:
            os.fchmod(tmp.fileno(), 0o640)
            tmp.write(content)
            tmp.flush()
            try:
                os.link(tmp.name, dest)
            except FileExistsError:
                pass
    return key


def load(root, key):
    if not re.fullmatch(r"[0-9a-f]{64}", key):
        raise ValueError("잘못된 증거 해시")
    data = (root / "objects" / key).read_bytes()
    if sha(data) != key:
        raise ValueError("저장된 증거의 SHA-256이 변경됐습니다.")
    return data


def original(root, run, *, metadata_only=False):
    key = run["source"]["sha256"]
    path = root / "snapshots" / (key + ".zip")
    if sha256_file(path) != key:
        raise ValueError("원본 스냅샷의 SHA-256이 변경됐습니다.")
    files = {}
    with zipfile.ZipFile(path) as archive:
        for item in archive.infolist():
            name = check_name(item)
            if item.is_dir():
                continue
            if run["source"].get("commit"):
                name = name.split("/", 1)[1]
            if stat.S_IFMT(item.external_attr >> 16) == stat.S_IFLNK:
                if not metadata_only:
                    raise ValueError(
                        "실행 소스에 심볼릭 링크가 있습니다. 계약 검토가 필요합니다."
                    )
                continue
            if metadata_only and (
                Path(name).name
                not in {
                    "package.json",
                    "package-lock.json",
                    "npm-shrinkwrap.json",
                    "requirements.txt",
                    "ai-devsecops-python.lock",
                }
                or set(Path(name).parts) & {"vendor", "node_modules", ".git"}
            ):
                continue
            files[name] = archive.read(item)
    return files


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
