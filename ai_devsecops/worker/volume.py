"""A finite ext4 filesystem for every native job, including dependency extraction.

The controller owns the backing file outside all guest mounts. A failed unmount
must retain both paths for recovery; never recursively remove a live mount.
"""

import os
import shutil
from pathlib import Path

from ..analysis.process import run_process
from ..execution import cleanup


class JobVolume:
    def __init__(self, mountpoint, size_mb):
        self.mountpoint = Path(mountpoint).resolve()
        self.image = self.mountpoint.with_suffix(".ext4")
        self.mounted = False
        self.created = False
        self.size_mb = size_mb
        if os.geteuid() != 0:
            raise ValueError(
                "systemd Worker의 작업 볼륨 준비에는 관리자 권한이 필요합니다."
            )
        self.mkfs, self.mount, self.umount = (
            shutil.which(name) for name in ("mkfs.ext4", "mount", "umount")
        )
        if not all((self.mkfs, self.mount, self.umount)):
            raise ValueError(
                "작업 디스크 제한에 e2fsprogs와 mount/umount가 필요합니다."
            )
        if shutil.disk_usage(self.mountpoint).free < (size_mb + 512) * 1024**2:
            raise ValueError("작업 디스크 한도와 512 MiB 여유 공간을 확보하세요.")
        try:
            with self.image.open("xb") as stream:
                self.created = True
                os.fchmod(stream.fileno(), 0o600)
                # Reserve blocks: a second process cannot consume this job's space.
                os.posix_fallocate(stream.fileno(), 0, size_mb * 1024**2)
            self.command([self.mkfs, "-q", "-F", "-m", "0", str(self.image)])
            self.command(
                [
                    self.mount,
                    "-t",
                    "ext4",
                    "-o",
                    "loop,nodev,nosuid",
                    str(self.image),
                    str(self.mountpoint),
                ]
            )
            self.mounted = True
            if not os.path.ismount(self.mountpoint):
                raise ValueError("작업 볼륨 mount를 확인하지 못했습니다.")
            self.receipt = {
                "provider": "ext4_loop",
                "limit_mb": size_mb,
                "capacity_bytes": os.statvfs(self.mountpoint).f_blocks
                * os.statvfs(self.mountpoint).f_frsize,
                "host_blocks_reserved": True,
            }
        except BaseException:
            self.mounted = os.path.ismount(self.mountpoint)
            self.close()
            raise

    @staticmethod
    def command(argv):
        result = run_process(
            argv, timeout_seconds=60, env={"PATH": os.defpath, "LC_ALL": "C"}
        )
        if result.returncode:
            raise ValueError("작업 볼륨 오류: " + result.stderr[-1000:])

    @cleanup()
    def close(self):
        if self.mounted:
            self.command([self.umount, str(self.mountpoint)])
            self.mounted = False
        if self.created:
            self.image.unlink(missing_ok=True)
