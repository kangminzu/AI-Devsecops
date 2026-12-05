"""Run a reviewed Node toolchain in per-command Linux namespaces and cgroups."""

import json
import os
import re
import secrets
import shutil
import stat
from pathlib import Path

from ..analysis.process import ProcessResult, run_process
from ..execution import cleanup
from ..sources import sha256_file
from .npm import NpmWorkspace
from .python import PythonWorkspace

CHECKS = Path(__file__).with_name("checks")


def property_path(path):
    # A transient-unit property has its own parser (including ':' and '%' specifiers).
    value = str(path)
    if not re.fullmatch(r"/[a-zA-Z0-9_./@+,-]*", value) or ".." in Path(value).parts:
        raise ValueError(
            "Worker 마운트 경로는 절대경로와 지원되는 문자로 구성해야 합니다."
        )
    return value


def registered_runtime(expected=None):
    location = os.getenv("AI_DEVSECOPS_RUNTIME_IMAGE", "")
    pinned = os.getenv("AI_DEVSECOPS_RUNTIME_SHA256", "")
    if not location or not re.fullmatch("[a-f0-9]{64}", pinned):
        raise ValueError("Worker에 SquashFS 런타임 경로와 SHA-256을 등록하세요.")
    image = Path(property_path(location))
    # A web submission cannot select a host path. Only an administrator may
    # replace the registered filesystem image or one of its parent directories.
    for p in (image, *image.parents):
        meta = p.lstat()
        if meta.st_uid != 0 or meta.st_mode & 0o022 or p.is_symlink():
            raise ValueError(
                "런타임 파일과 상위 경로는 관리자만 수정할 수 있어야 합니다."
            )
    if not stat.S_ISREG(image.stat().st_mode):
        raise ValueError("일반 SquashFS 파일이 필요합니다.")
    with image.open("rb") as stream:
        if stream.read(4) != b"hsqs":
            raise ValueError("등록한 런타임이 SquashFS 형식이 아닙니다.")
    if (expected and expected != pinned) or sha256_file(image) != pinned:
        raise ValueError("계약 또는 등록값과 실제 런타임의 SHA-256이 다릅니다.")
    return image, pinned


class SystemdWorkspace(NpmWorkspace, PythonWorkspace):
    def __init__(self, root, contract, expected):
        self.root = Path(root).resolve()
        self.rootfs, self.image = registered_runtime(expected)
        self.manager = shutil.which("systemd-run")
        self.ctl = shutil.which("systemctl")
        if (
            not self.manager
            or not self.ctl
            or not Path("/sys/fs/cgroup/cgroup.controllers").is_file()
        ):
            raise ValueError("systemd 시스템 매니저와 cgroup v2가 필요합니다.")
        self.memory_mb, self.cpus = contract.memory_mb, contract.cpus
        total_kib = int(
            next(
                line.split()[1]
                for line in Path("/proc/meminfo").read_text().splitlines()
                if line.startswith("MemTotal:")
            )
        )
        maximum = int(
            os.getenv(
                "AI_DEVSECOPS_MAX_JOB_MEMORY_MB",
                str(max(256, total_kib // 1024 - 1024)),
            )
        )
        if self.memory_mb > maximum:
            raise ValueError(
                f"Worker의 작업 메모리 한도는 {maximum} MiB입니다. 계약 또는 노드 크기를 검토하세요."
            )
        self.port = contract.port or 8080
        self.project, self.work, self.control = (
            self.root / k for k in ("project", "work", "control")
        )
        for path in (self.project, self.work, self.control):
            path.mkdir(parents=True)
        self.project.chmod(0o777)
        self.work.chmod(0o777)
        self.registry_phase = False
        self.overlays = {}
        self.units = set()
        try:
            probe = self.run(
                {
                    "argv": ["node", "-e", (CHECKS / "isolation.cjs").read_text()],
                    "timeout_seconds": 20,
                }
            )
            if probe.returncode:
                raise ValueError(
                    f"systemd 격리 선행검사 실패 (exit {probe.returncode}): "
                    + probe.stderr[-1500:]
                )
            observed = json.loads(probe.stdout)
            quota, period = map(int, observed["cpu"].split())
            if not (
                observed["uid"] == 65532
                and observed["no_new_privs"]
                and observed["no_caps"]
                and observed["readonly_source"]
                and observed["readonly_root"]
                and observed["writable_tmp"]
                and observed["no_control_socket"]
                and observed["network"] != os.readlink("/proc/self/ns/net")
                and observed["pid_namespace"] != os.readlink("/proc/self/ns/pid")
                and observed["ipc_namespace"] != os.readlink("/proc/self/ns/ipc")
                and set(observed["interfaces"]) <= {"lo"}
                and int(observed["memory"]) == self.memory_mb * 1024**2
                and int(observed["swap"]) == 0
                and 0 < quota <= self.cpus * period
                and int(observed["tasks"]) == 128
                and (self.work / "witness").read_bytes() == b"ok"
            ):
                raise ValueError(
                    "Worker에서 계약에 맞는 격리·자원 한도를 확인하지 못했습니다."
                )
            self.receipt = {
                "provider": "systemd",
                "passed": True,
                "runtime_sha256": self.image,
                "checks": observed,
            }
            (self.work / "witness").unlink()
        except BaseException:
            self.close()
            raise

    def command(
        self, name, argv, cwd, timeout, environment, *, daemon=False, join=None
    ):
        # Only fixed controller roles can request registry access or namespace joining.
        check = join is not None
        properties = [
            "Type=exec",
            "RootImage=" + property_path(self.rootfs),
            "MountAPIVFS=yes",
            "User=" + ("65531" if check else "65532"),
            "Group=" + ("65531" if check else "65532"),
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=",
            "PrivateDevices=yes",
            "PrivatePIDs=yes",
            "PrivateIPC=yes",
            "ProtectHostname=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "ProtectControlGroups=yes",
            "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes",
            "ProtectKernelLogs=yes",
            "RestrictNamespaces=yes",
            "RestrictSUIDSGID=yes",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
            "SystemCallFilter=~@mount @reboot @raw-io @swap @keyring",
            "PrivateNetwork=" + ("no" if self.registry_phase else "yes"),
            "TemporaryFileSystem=/tmp:rw,nosuid,nodev,size=64M,mode=1777",
            f"MemoryMax={self.memory_mb}M",
            "MemorySwapMax=0",
            f"CPUQuota={self.cpus * 100}%",
            "TasksMax=128",
            f"RuntimeMaxSec={timeout}",
            "TimeoutStopSec=3s",
            "KillMode=control-group",
            "LimitCORE=0",
        ]
        if os.getenv("AI_DEVSECOPS_WORKER_UNIT"):
            unit = os.environ["AI_DEVSECOPS_WORKER_UNIT"]
            if not re.fullmatch(r"[a-zA-Z0-9_-]+\.service", unit):
                raise ValueError("잘못된 Worker 서비스 이름")
            properties.extend(["BindsTo=" + unit, "After=" + unit])
        if check:
            properties.extend(
                ["JoinsNamespaceOf=" + join, "After=" + join, "BindsTo=" + join]
            )
        else:
            mount = "BindPaths=" if self.project_writable() else "BindReadOnlyPaths="
            properties += [
                mount + property_path(self.project) + ":/source/project",
                "BindPaths=" + property_path(self.work) + ":/work",
            ]
            properties.append("ReadWritePaths=+/work")
            if self.project_writable():
                properties.append("ReadWritePaths=+/source/project")
            for dest, src in self.overlays.items():
                properties.append(
                    "BindPaths="
                    + property_path(src)
                    + ":"
                    + property_path("/source/project/" + dest)
                )
                properties.append(
                    "ReadWritePaths=+" + property_path("/source/project/" + dest)
                )
            if self.registry_phase:
                properties.append("BindReadOnlyPaths=/etc/resolv.conf:/etc/resolv.conf")
            for dest, src in getattr(self, "readonly_overlays", {}).items():
                properties.append(
                    "BindReadOnlyPaths="
                    + property_path(src)
                    + ":"
                    + property_path("/source/project/" + dest)
                )
        if daemon:
            properties += ["StandardOutput=null", "StandardError=null"]
        wd = "/" if check else "/source/project" + ("" if cwd == "." else "/" + cwd)
        args = [
            self.manager,
            "--system",
            "--quiet",
            "--collect",
            "--expand-environment=no",
            "--unit=" + name,
            "--working-directory=" + property_path(wd),
        ]
        if not daemon:
            args += ["--wait", "--pipe"]
        args.extend("--property=" + p for p in properties)
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": "/work",
            "PORT": str(self.port),
            "DATA_DIR": "/source/project/data",
            "npm_config_cache": "/work/npm-cache",
            "npm_config_update_notifier": "false",
            "PYTHONPATH": "/source/project/.python:/source/project",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
            **environment,
        }
        if self.registry_phase and os.getenv("AI_DEVSECOPS_EGRESS_PROXY"):
            proxy = os.environ["AI_DEVSECOPS_EGRESS_PROXY"]
            env.update(
                HTTPS_PROXY=proxy,
                HTTP_PROXY=proxy,
                npm_config_proxy=proxy,
                npm_config_https_proxy=proxy,
            )
            if argv[:4] == ["python", "-I", "-m", "pip"]:
                argv = [*argv[:4], "--proxy", proxy, *argv[4:]]
        args.extend("--setenv=" + k + "=" + v for k, v in env.items())
        executable = {
            "node": "/usr/local/bin/node",
            "npm": "/usr/local/bin/npm",
            "python": "/usr/bin/python3",
        }[argv[0]]
        return [*args, "--", executable, *argv[1:]]

    def launch(self, argv, cwd, timeout, environment, *, daemon=False, join=None):
        name = "ai-devsecops-" + secrets.token_hex(12) + ".service"
        command = self.command(
            name, argv, cwd, timeout, environment, daemon=daemon, join=join
        )
        self.units.add(name)
        result = run_process(
            command,
            timeout_seconds=timeout + 12,
            env={"PATH": os.defpath, "LC_ALL": "C"},
        )
        if result.returncode and (journal := shutil.which("journalctl")):
            diagnostic = run_process(
                [journal, "--unit=" + name, "--no-pager", "--output=cat", "-n", "8"],
                timeout_seconds=5,
                stdout_limit=4000,
                env={"PATH": os.defpath, "LC_ALL": "C"},
            )
            result = ProcessResult(
                result.args,
                result.returncode,
                result.stdout,
                result.stderr + "\n" + diagnostic.stdout,
            )
        # A normally completed --wait unit has already exited; --collect reaps it.
        if not daemon and result.returncode == 0:
            self.units.discard(name)
        return name, result

    def run(self, command, environment=None):
        return self.launch(
            command["argv"],
            command.get("cwd", "."),
            command.get("timeout_seconds", 60),
            environment or {},
        )[1]

    def serve(self, command, probes, environment):
        timeout = command["timeout_seconds"]
        unit, started = self.launch(
            command["argv"], command["cwd"], timeout + 15, environment, daemon=True
        )
        if started.returncode:
            return {"passed": False, "visits": [], "error": started.stderr[-1000:]}
        _, peer = self.launch(
            [
                "node",
                "-e",
                (CHECKS / "health.cjs").read_text(),
                json.dumps([probes, timeout, self.port]),
            ],
            ".",
            timeout + 5,
            {},
            join=unit,
        )
        visits = json.loads(peer.stdout) if not peer.returncode else []
        return {
            "passed": len(visits) == len(probes) and all(v["passed"] for v in visits),
            "visits": visits,
            "transport": "private_loopback",
            "stderr": peer.stderr[-800:],
        }

    @cleanup()
    def close(self):
        for name in tuple(self.units):
            stopped = run_process(
                [self.ctl, "--system", "stop", name],
                timeout_seconds=12,
                env={"PATH": os.defpath, "LC_ALL": "C"},
            )
            if (
                stopped.returncode
                and "not loaded" not in stopped.stderr
                and "not found" not in stopped.stderr
            ):
                raise ValueError("Worker의 격리 작업 종료를 확인하지 못했습니다.")
            self.units.discard(name)
