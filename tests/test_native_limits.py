import errno
import os
import platform

import pytest

from ai_devsecops.worker.contracts import Contract
from ai_devsecops.worker.systemd import SystemdWorkspace
from ai_devsecops.worker.volume import JobVolume

native = pytest.mark.skipif(
    platform.system() != "Linux" or not os.getenv("AI_DEVSECOPS_RUNTIME_IMAGE"),
    reason="등록한 Linux systemd Worker 런타임이 필요합니다",
)


@native
def test_native_disk_exhaustion_is_confined(tmp_path):
    path = tmp_path / "bounded"
    path.mkdir()
    volume = JobVolume(path, 256)
    try:
        with pytest.raises(OSError) as failure, (path / "fill").open("wb") as stream:
            for _ in range(300):
                stream.write(b"x" * 1024**2)
        assert failure.value.errno == errno.ENOSPC
        assert volume.receipt["capacity_bytes"] <= 256 * 1024**2
        assert os.statvfs(tmp_path).f_bavail > 0
    finally:
        volume.close()
    assert not os.path.ismount(path) and not volume.image.exists()


@native
def test_native_timeout_reaps_children_and_hides_host(tmp_path):
    contract = Contract(tests=[{"argv": ["node", "--test"]}], memory_mb=256)
    sb = SystemdWorkspace(tmp_path / "sandbox", contract, contract.runtime_sha256)
    try:
        checks = sb.receipt["checks"]
        assert checks["readonly_root"] and checks["no_control_socket"]
        assert checks["ipc_namespace"] != os.readlink("/proc/self/ns/ipc")
        check = sb.run(
            {
                "argv": [
                    "node",
                    "-e",
                    "const fs=require('fs'); if(fs.existsSync('/etc/ai-devsecops/worker.env'))process.exit(1); const net=require('net'); const c=net.connect(443,'1.1.1.1');c.on('connect',()=>process.exit(1));c.on('error',()=>process.exit(0));setTimeout(()=>process.exit(0),500);",
                ],
                "timeout_seconds": 3,
            }
        )
        assert check.returncode == 0
        timeout = sb.run(
            {
                "argv": [
                    "node",
                    "-e",
                    "require('child_process').spawn(process.execPath,['-e','setInterval(()=>{},1000)']);setInterval(()=>{},1000)",
                ],
                "timeout_seconds": 1,
            }
        )
        assert timeout.returncode != 0
    finally:
        sb.close()
    assert not sb.units
