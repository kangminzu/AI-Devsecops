import secrets
import shutil
from pathlib import Path

from ..analysis.common import sha
from .inventory import regular_bytes


class NpmWorkspace:
    installing = False

    def project_writable(self):
        return self.installing or self.project.is_relative_to(self.work)

    def install_node(self, metadata, destination, rebuild=()):
        """Trusted npm fetch only sees sanitized metadata; hooks run offline later."""
        original_project, original_work = self.project, self.work
        self.work = self.root / ("install-" + secrets.token_hex(8))
        self.work.mkdir()
        self.work.chmod(0o777)
        staging = self.root / ("npm-" + secrets.token_hex(8))
        staging.mkdir(mode=0o777)
        staging.chmod(
            0o777
        )  # mkdir's requested mode is otherwise reduced by host umask.
        for name in ("package.json", "package-lock.json"):
            target = staging / name
            target.write_bytes((Path(metadata) / name).read_bytes())
            target.chmod(0o444)
        # npm rejects loading the same file as both user and global config.
        # Distinct empty files also prevent inheriting operator credentials.
        for name in ("user.npmrc", "global.npmrc"):
            (staging / name).write_text("")
            (staging / name).chmod(0o444)
        self.project = staging
        try:
            self.installing = True
            self.registry_phase = True
            fetched = self.run(
                {
                    "argv": [
                        "npm",
                        "ci",
                        "--ignore-scripts",
                        "--legacy-peer-deps",
                        "--include=dev",
                        "--no-audit",
                        "--no-fund",
                        "--registry=https://registry.npmjs.org",
                        "--userconfig=/source/project/user.npmrc",
                        "--globalconfig=/source/project/global.npmrc",
                        "--fetch-retries=2",
                        "--fetch-timeout=120000",
                    ],
                    "timeout_seconds": 1200,
                }
            )
            if fetched.returncode:
                return {
                    "passed": False,
                    "stage": "dependency_fetch",
                    "runtime": self.image,
                    "lock_sha256": sha(regular_bytes(staging / "package-lock.json")),
                    "error": "Sandbox npm installation failed: "
                    + fetched.stderr[:8000],
                    "fetch": {
                        "argv": list(fetched.args),
                        "returncode": fetched.returncode,
                        "stdout": fetched.stdout[-4000:],
                        "stderr": fetched.stderr[:16000],
                    },
                }
            self.registry_phase = False
            rebuilt = None
            if rebuild:
                rebuilt = self.run(
                    {
                        "argv": [
                            "npm",
                            "rebuild",
                            *rebuild,
                            "--offline",
                            "--no-audit",
                            "--no-fund",
                            "--userconfig=/source/project/user.npmrc",
                            "--globalconfig=/source/project/global.npmrc",
                        ],
                        "timeout_seconds": 1200,
                    },
                    {
                        "npm_config_build_from_source": "true",
                        "npm_config_nodedir": "/usr/local",
                        "CYPRESS_INSTALL_BINARY": "0",
                    },
                )
                if rebuilt.returncode:
                    return {
                        "passed": False,
                        "stage": "dependency_rebuild",
                        "runtime": self.image,
                        "lock_sha256": sha(
                            regular_bytes(staging / "package-lock.json")
                        ),
                        "error": "Offline native dependency build failed: "
                        + rebuilt.stderr[:8000],
                        "rebuild": {
                            "argv": list(rebuilt.args),
                            "returncode": rebuilt.returncode,
                            "stdout": rebuilt.stdout[-4000:],
                            "stderr": rebuilt.stderr[:16000],
                        },
                    }
            destination = Path(destination)
            destination.mkdir(parents=True)
            if (staging / "node_modules").is_symlink():
                raise ValueError("설치된 의존성 루트는 디렉터리여야 합니다.")
            (staging / "node_modules").mkdir(exist_ok=True)
            shutil.move(
                str(staging / "node_modules"), str(destination / "node_modules")
            )
            return {
                "passed": True,
                "runtime": self.image,
                "lock_sha256": sha(regular_bytes(staging / "package-lock.json")),
                "fetch": {
                    "argv": list(fetched.args),
                    "returncode": fetched.returncode,
                    "stdout": fetched.stdout[-4000:],
                    "stderr": fetched.stderr[-4000:],
                },
                "rebuild": {
                    "packages": list(rebuild),
                    "argv": list(rebuilt.args),
                    "returncode": rebuilt.returncode,
                    "stdout": rebuilt.stdout[-4000:],
                }
                if rebuilt
                else None,
                "fetch_scope": "sanitized manifests only; lifecycle scripts disabled",
                "execution_network": "private",
            }
        finally:
            self.registry_phase = False
            self.installing = False
            self.project, self.work = original_project, original_work
