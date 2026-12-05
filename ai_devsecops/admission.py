"""Cross-process admission for the single-node deployment."""

import fcntl
import os
import shutil
from contextlib import contextmanager

from .sources import SourceError


def configured_limit(name, default):
    value = int(os.getenv("AI_DEVSECOPS_" + name, str(default)))
    if value < 1:
        raise ValueError(name + " must be positive")
    return value


@contextmanager
def slot(root, name, capacity=1):
    directory = root / "admission"
    directory.mkdir(exist_ok=True)
    held = None
    for number in range(capacity):
        lock = (directory / f"{name}-{number}.lock").open("a")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            lock.close()
        else:
            held = lock
            break
    if held is None:
        raise SourceError(
            "동시 작업 한도에 도달했습니다. 잠시 후 다시 시도하세요.", 429
        )
    try:
        yield
    finally:
        held.close()


def storage_available(root):
    if shutil.disk_usage(root).free < configured_limit("MIN_FREE_MB", 512) * 1024**2:
        raise SourceError("작업 저장소의 여유 공간이 부족합니다.", 507)


@contextmanager
def store_access(root, *, exclusive=False):
    with (root / "maintenance.lock").open("a") as lock:
        try:
            fcntl.flock(
                lock, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB
            )
        except BlockingIOError as exc:
            raise SourceError(
                "저장소 유지보수 또는 실행이 진행 중입니다.", 503
            ) from exc
        yield
