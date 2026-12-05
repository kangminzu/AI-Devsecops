"""Recover only this Worker's recorded native resources after a service restart."""

import json
import os
import re
import shutil
import stat
from datetime import UTC, datetime

from ..analysis.process import run_process
from ..analysis.storage import json_bytes, put


def recover_native(root):
    if os.geteuid() != 0:
        raise ValueError("Native Worker recovery requires root")
    result = run_process(
        ["systemctl", "list-units", "--all", "--output=json", "--no-pager"],
        timeout_seconds=15,
        stdout_limit=2 * 1024**2,
        env={"PATH": os.defpath, "LC_ALL": "C"},
    )
    if result.returncode:
        raise ValueError("이전 Worker unit 상태를 확인하지 못했습니다.")
    candidates = [
        r["unit"]
        for r in json.loads(result.stdout)
        if re.fullmatch(r"ai-devsecops-[a-f0-9]{24}\.service", r["unit"])
    ]
    units = []
    for name in candidates:
        ownership = run_process(
            ["systemctl", "show", name, "--property=BindsTo", "--value"],
            timeout_seconds=5,
        )
        if os.environ["AI_DEVSECOPS_WORKER_UNIT"] in ownership.stdout.split():
            units.append(name)
    if units:
        stopped = run_process(["systemctl", "stop", *units], timeout_seconds=30)
        if stopped.returncode:
            raise ValueError("이전 Worker unit 종료 실패: " + stopped.stderr[-1000:])
    cleaned = []
    for image in sorted((root / "incoming").glob("worker-*.ext4")):
        if not re.fullmatch(r"worker-[a-z0-9_]{8}\.ext4", image.name):
            raise ValueError("알 수 없는 Worker 볼륨 이름")
        info = image.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
            raise ValueError("복구 볼륨의 소유권/파일 형식이 다릅니다.")
        mountpoint = image.with_suffix("")
        if mountpoint.is_symlink():
            raise ValueError("복구 mount 경로에 링크가 있습니다.")
        if os.path.ismount(mountpoint):
            unmounted = run_process(["umount", str(mountpoint)], timeout_seconds=15)
            if unmounted.returncode:
                raise ValueError("이전 Worker 볼륨 해제 실패")
        image.unlink()
        if mountpoint.exists():
            shutil.rmtree(mountpoint)
        cleaned.append(image.name)
    return {
        "at": datetime.now(UTC).isoformat(),
        "stopped_units": units,
        "removed_volumes": cleaned,
    }


def interrupted_jobs(root, save):
    directory = root / "worker-jobs"
    interrupted = []
    for path in directory.glob("*") if directory.exists() else []:
        if not re.fullmatch(r"[a-f0-9]{64}", path.name):
            continue
        record = json.loads(path.read_text())
        if record.get("state") != "running":
            continue
        result = {
            "job": path.name,
            "execution_id": record.get("execution_id"),
            "stage": record["stage"],
            "passed": False,
            "setup_required": True,
            "error": "Worker 재시작으로 실행이 중단됐습니다. 같은 단계에서 다시 실행하세요.",
        }
        save(
            root,
            path.name,
            {
                **record,
                "state": "interrupted",
                "receipt_sha256": put(root, json_bytes(result)),
            },
        )
        interrupted.append(path.name)
    return interrupted
