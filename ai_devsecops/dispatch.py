"""Durable intent for Worker requests whose HTTP response can be lost."""

import json
import os
import re
from pathlib import Path
from tempfile import NamedTemporaryFile

from .sources import SourceError


class RecoveryRequired(SourceError):
    def __init__(self):
        super().__init__(
            "Worker 실행 정리가 확인되지 않았습니다. 복구 전까지 변경·삭제를 차단합니다.",
            503,
        )


def pending(root, rid=None):
    records = []
    for path in sorted((root / "worker-dispatches").glob("*.json")):
        record = json.loads(path.read_text())
        if (
            not re.fullmatch(r"[a-f0-9]{32}", record.get("execution_id", ""))
            or not re.fullmatch(r"[a-f0-9]{32}", record.get("run_id", ""))
            or path.stem != record["execution_id"]
            or record.get("stage") not in {"baseline", "candidate"}
        ):
            raise RecoveryRequired()
        if rid is None or record["run_id"] == rid:
            records.append(record)
    return records


def start(root, run, stage, identity):
    directory = root / "worker-dispatches"
    directory.mkdir(exist_ok=True)
    record = {"run_id": run["run_id"], "stage": stage, "execution_id": identity}
    with NamedTemporaryFile(dir=directory, mode="w", delete=False) as stream:
        os.fchmod(stream.fileno(), 0o640)
        json.dump(record, stream)
        stream.flush()
        os.fsync(stream.fileno())
    Path(stream.name).replace(directory / (identity + ".json"))


def finish(root, identity):
    (root / "worker-dispatches" / (identity + ".json")).unlink(missing_ok=True)


def require_settled(root, rid=None):
    if pending(root, rid):
        raise RecoveryRequired()
