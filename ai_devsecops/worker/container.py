"""Optional framework-neutral container provider. Docker is never a project tool.

Reviewed immutable images supply their own toolchain/dependencies. Each command
runs without host credentials/socket, on an internal network, under uid 65532.
This provider requires Docker readiness; it never falls back to host execution.
"""

import json
import os
import secrets
import shutil
from pathlib import Path
from types import SimpleNamespace

from ..analysis.common import binding
from ..analysis.process import run_process
from ..execution import cleanup
from .npm import NpmWorkspace
from .probes import ContainerProbes


class ContainerWorkspace(NpmWorkspace, ContainerProbes):
    def __init__(
        self,
        root,
        runtime,
        data_paths=(),
        cancel_event=None,
        *,
        image,
        memory_mb=512,
        cpus=1,
        port=None,
    ):
        self.root = Path(root).resolve()
        if self.root.exists() and any(self.root.iterdir()):
            raise ValueError("Container workspace must be new")
        self.cancel_event = cancel_event
        self.runtime = SimpleNamespace(name=runtime)
        self.memory_mb, self.cpus = memory_mb, cpus
        self.runtime_write_paths, self.runtime_write_files = [], []
        self.registry_phase = False
        self.docker = shutil.which("docker")
        if not self.docker:
            raise ValueError("SETUP_REQUIRED: Docker CLI is unavailable")
        try:
            ready = self.control_run(
                ["info", "--format", "{{.ServerVersion}}"], timeout=5
            )
        except Exception as exc:
            raise ValueError(
                "SETUP_REQUIRED: container engine readiness not verified"
            ) from exc
        if ready.returncode:
            raise ValueError(
                "SETUP_REQUIRED: container engine unavailable: " + ready.stderr[-800:]
            )
        if not image or "@sha256:" not in image:
            raise ValueError(
                "SETUP_REQUIRED: supply a reviewed immutable runtime image"
            )
        if not self.control_run(["image", "inspect", image]).returncode == 0:
            raise ValueError(
                "SETUP_REQUIRED: pinned runtime image must be provisioned first"
            )
        info = self.control_run(["image", "inspect", image])
        details = json.loads(info.stdout)[0]
        if details.get("Os") != "linux" or image not in (
            details.get("RepoDigests") or []
        ):
            raise ValueError("도구 이미지의 Linux 플랫폼 또는 digest가 다릅니다.")
        self.image = image
        self.source, self.work, self.control = (
            self.root / p for p in ("source", "work", "control")
        )
        for directory in (self.source, self.work, self.control):
            directory.mkdir(parents=True, mode=0o755)
        self.project = self.source / "project"
        self.project.mkdir(mode=0o755)
        self.packages = self.source / "site-packages"
        self.packages.mkdir()
        self.data_paths = list(data_paths)
        self.work.chmod(0o777)
        self.port = self._port()
        self.container_port = port or self.port
        self.network = "workspace-" + secrets.token_hex(12)
        self.names = []
        result = self.control_run(["network", "create", "--internal", self.network])
        if result.returncode:
            raise ValueError(
                "SETUP_REQUIRED: could not create isolated container network"
            )
        inspected = self.control_run(["network", "inspect", self.network])
        try:
            network = json.loads(inspected.stdout)[0]
            if not network.get("Internal"):
                raise ValueError("Container network is not internal")
            # This fixed operator canary is independent of submitted project source.
            probe = self.run(
                {
                    "argv": [
                        "/bin/sh",
                        "-c",
                        (
                            'test "$(id -u)" = 65532 && test ! -e /var/run/docker.sock && '
                            "test ! -e /host && ! touch /source/project/unapproved "
                            "&& touch /work/probe"
                        ),
                    ],
                    "timeout_seconds": 10,
                }
            )
            if probe.returncode:
                raise ValueError("Container restriction canary failed")
            self.receipt = {
                "passed": True,
                "provider": "container_workspace",
                "runtime": runtime,
                "image": image,
                "engine_version": ready.stdout.strip(),
                "execution_os": "linux",
                "network_scope": "per-run internal Docker network; published loopback port only",
                "checks": {
                    "engine_ready": True,
                    "internal_network": True,
                    "non_root": True,
                    "readonly_source": True,
                    "work_write": True,
                    "no_host_socket": True,
                },
                "configuration_sha256": binding(self.base_arguments("canary")),
                "limitations": [
                    "image must supply shell canary and declared tools",
                    "OS packages in the toolchain image are outside application dependency checks",
                ],
            }
        except Exception:
            self.close()
            raise

    def control_run(self, arguments, timeout=15):
        # Never inherit DOCKER_HOST from a repository or execution contract.
        env = {
            key: os.environ[key]
            for key in ("PATH", "HOME", "DOCKER_HOST", "DOCKER_CONTEXT")
            if key in os.environ
        }
        return run_process(
            [self.docker, *arguments],
            timeout_seconds=timeout,
            env=env,
        )

    def base_arguments(self, name):
        args = [
            "run",
            "--rm",
            "--name",
            name,
            "--user",
            "65532:65532",
            "--read-only",
            "--log-driver=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=128",
            f"--memory={getattr(self, 'memory_mb', 512)}m",
            f"--cpus={getattr(self, 'cpus', 1)}",
            "--network",
            "bridge" if getattr(self, "registry_phase", False) else self.network,
            "--publish",
            f"127.0.0.1:{self.port}:{self.container_port}",
            "--mount",
            f"type=bind,src={self.project},dst=/source/project"
            + ("" if self.project_writable() else ",readonly"),
            "--mount",
            f"type=bind,src={self.work},dst=/work",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
        ]
        for relative, overlay in getattr(self, "overlays", {}).items():
            args += [
                "--mount",
                f"type=bind,src={overlay},dst=/source/project/{relative}",
            ]
        for relative, source in getattr(self, "readonly_overlays", {}).items():
            args += [
                "--mount",
                f"type=bind,src={source},dst=/source/project/{relative},readonly",
            ]
        return args

    def environment(self, extra=None):
        # docker CLI receives its host env; target env is passed via --env only.
        return {
            key: os.environ[key]
            for key in ("PATH", "HOME", "DOCKER_HOST", "DOCKER_CONTEXT")
            if key in os.environ
        }

    def command(self, argv):
        name = self.network + "-" + secrets.token_hex(4)
        self.names.append(name)
        expanded = [
            v.replace("{port}", str(self.container_port))
            .replace("{data}", "/source/project/data")
            .replace("{work}", "/work")
            for v in argv
        ]
        # Fixed controller programs (e.g. manifest patch) use host Path objects.
        # Translate only this provider's own mounts, never arbitrary host paths.
        for i, value in enumerate(expanded):
            for host, guest in [
                (self.project, "/source/project"),
                (self.work, "/work"),
            ]:
                if value == str(host) or value.startswith(str(host) + "/"):
                    expanded[i] = guest + value[len(str(host)) :]
                    break
        args = self.base_arguments(name)
        for key, value in {
            "PORT": str(self.container_port),
            "DATA_DIR": "/source/project/data",
            "HOME": "/work",
            "npm_config_cache": "/work/npm-cache",
            "npm_config_update_notifier": "false",
            **getattr(self, "target_environment", {}),
        }.items():
            args += ["--env", key + "=" + value]
        cwd = getattr(self, "target_cwd", ".")
        args += [
            "--workdir",
            "/source/project" + ("" if cwd == "." else "/" + cwd),
            "--entrypoint",
            expanded[0],
            self.image,
            *expanded[1:],
        ]
        return [self.docker, *args]

    def run(self, command, environment=None):
        self.target_environment = environment or {}
        self.target_cwd = command.get("cwd", ".")
        try:
            return run_process(
                self.command(command["argv"]),
                env=self.environment(),
                timeout_seconds=command.get("timeout_seconds", 60),
                cancel_event=self.cancel_event,
            )
        finally:
            self.reap()

    def serve(self, command, probes, environment=None):
        self.target_environment = environment or {}
        self.target_cwd = command.get("cwd", ".")
        try:
            return super().serve(command, probes, None)
        finally:
            self.reap()

    def visit(self, probe):
        # The internal network stays isolated. Docker Desktop does not reliably
        # route published internal-network ports back to the macOS controller.
        # Execute this fixed observer with the immutable image's Node binary.
        observer = """
const http = require('node:http'), crypto = require('node:crypto');
const probe = JSON.parse(process.argv[2]);
const request = http.get({hostname:'127.0.0.1', port:Number(process.argv[1]), path:probe.path}, response => {
  const parts = []; let size = 0;
  response.on('data', chunk => {size += chunk.length; if(size > 1048576){request.destroy();process.exit(2)} parts.push(chunk)});
  response.on('end', () => {
    const body = Buffer.concat(parts);
    console.log(JSON.stringify({path:probe.path,status:response.statusCode,
      passed:response.statusCode===probe.status && (probe.body_contains==null || body.toString('utf8').includes(probe.body_contains)),
      body_sha256:crypto.createHash('sha256').update(body).digest('hex'),transport:'scoped_container_loopback_tcp'}));
  });
});
request.setTimeout(1500,()=>{request.destroy();process.exit(2)});
request.on('error',()=>process.exit(2));
"""
        result = self.control_run(
            [
                "exec",
                "--user",
                "65532:65532",
                self.names[-1],
                "/usr/local/bin/node",
                "-e",
                observer,
                str(self.container_port),
                json.dumps(probe),
            ],
            timeout=5,
        )
        if result.returncode:
            raise OSError("Container loopback service not ready")
        try:
            observation = json.loads(result.stdout)
        except ValueError as exc:
            raise OSError("Invalid container HTTP observation") from exc
        return observation

    def reap(self):
        names, self.names = self.names, []
        for name in names:
            try:
                result = self.control_run(["rm", "--force", name], timeout=5)
                if result.returncode and "No such container" not in result.stderr:
                    self.names.append(name)
            except (OSError, RuntimeError, ValueError):
                self.names.append(name)
        if self.names:
            raise ValueError("Container cleanup uncertain; run-owned names retained")

    @cleanup()
    def close(self):
        self.reap()
        if getattr(self, "network", None):
            cleanup = self.control_run(["network", "rm", self.network], timeout=5)
            if cleanup.returncode:
                raise ValueError("Container network cleanup failed")
