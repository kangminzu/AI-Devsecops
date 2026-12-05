import json
import os
import re
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator

from ..analysis.common import Probe, Strict, safe_path
from ..analysis.recipes import package_contract_input


def output_matches(command, receipt):
    output = receipt.get("stdout", "")
    return isinstance(output, str) and all(
        value in output for value in command.get("stdout_contains", [])
    )


class Command(Strict):
    argv: list[str] = Field(min_length=1, max_length=64)
    cwd: str = "."
    timeout_seconds: int = Field(default=120, ge=1, le=1800)
    stdout_contains: list[str] = Field(default_factory=list, max_length=16)

    @model_validator(mode="after")
    def validate_argv(self):
        if self.cwd != ".":
            safe_path(self.cwd)
        if self.argv[0] not in {"node", "python"} or any(
            not a or "\0" in a or len(a) > 4096 for a in self.argv
        ):
            raise ValueError("등록된 node·python argv만 사용할 수 있습니다.")
        if any(
            not value or "\0" in value or len(value) > 512
            for value in self.stdout_contains
        ):
            raise ValueError(
                "출력 조건은 1~512자의 비어 있지 않은 문자열이어야 합니다."
            )
        return self


class Contract(Strict):
    provider: Literal["systemd", "docker"] = "systemd"
    runtime_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    image: str | None = Field(default=None, pattern=r"^[\w./:-]+@sha256:[a-f0-9]{64}$")
    build: list[Command] = Field(default_factory=list, max_length=8)
    tests: list[Command] = Field(min_length=1, max_length=16)
    start: Command | None = None
    port: int | None = Field(default=None, ge=1024, le=65535)
    probes: list[Probe] = Field(default_factory=list, max_length=8)
    memory_mb: int = Field(default=1024, ge=256, le=8192)
    cpus: int = Field(default=1, ge=1, le=4)
    disk_mb: int = Field(default=4096, ge=256, le=16384)
    rebuild: list[str] = Field(default_factory=list, max_length=12)

    runtime_write_paths: list[str] = Field(default_factory=list, max_length=20)
    runtime_write_files: list[str] = Field(default_factory=list, max_length=20)
    runtime_data_paths: list[str] = Field(default_factory=list, max_length=8)
    environment: dict[Literal["NODE_ENV", "NG_CLI_ANALYTICS", "CI"], str] = Field(
        default_factory=dict
    )

    @model_validator(mode="before")
    @classmethod
    def legacy_image_contract(cls, value):
        if isinstance(value, dict) and value.get("image") and "provider" not in value:
            return {**value, "provider": "docker"}
        return value

    @model_validator(mode="after")
    def validate_steps(self):
        import re

        if (self.provider == "docker") != bool(self.image):
            raise ValueError("Docker 계약에만 OCI 이미지 digest를 지정하세요.")
        if self.provider == "docker" and self.runtime_sha256:
            raise ValueError("Linux 런타임 SHA-256은 systemd 계약에서 사용합니다.")
        all_paths = [
            *self.runtime_write_paths,
            *self.runtime_write_files,
            *self.runtime_data_paths,
        ]
        for path in all_paths:
            safe_path(path)
            if (
                set(Path(path).parts) & {"node_modules", ".git", ".python", ".venv"}
                or Path(path).suffix
                in {".js", ".ts", ".node", ".so", ".mjs", ".cjs", ".py", ".pyc", ".pth"}
                or Path(path).name
                in {
                    "package.json",
                    "package-lock.json",
                    "npm-shrinkwrap.json",
                    "requirements.txt",
                    "ai-devsecops-python.lock",
                }
            ):
                raise ValueError(
                    "실행 파일과 패키지 메타데이터는 쓰기 경로로 지정할 수 없습니다."
                )
        for i, path in enumerate(all_paths):
            if any(
                Path(path).is_relative_to(other) or Path(other).is_relative_to(path)
                for other in all_paths[i + 1 :]
            ):
                raise ValueError(
                    "실행 데이터 경로는 중복되거나 서로 포함할 수 없습니다."
                )
        if any(len(v) > 100 or "\0" in v for v in self.environment.values()):
            raise ValueError("환경 변수 값이 올바르지 않습니다.")
        if bool(self.start) != bool(self.probes):
            raise ValueError("기동 명령과 HTTP 검사 조건을 함께 지정하세요.")
        if self.start and self.start.stdout_contains:
            raise ValueError("기동 확인은 stdout 조건 대신 HTTP probes를 사용하세요.")
        if any(
            not re.fullmatch(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*", name)
            for name in self.rebuild
        ):
            raise ValueError("rebuild에는 설치 패키지 이름만 지정할 수 있습니다.")
        return self


def configured_image(root):
    if image := os.getenv("AI_DEVSECOPS_NODE_IMAGE"):
        return image
    path = root / "toolchain.json"
    return json.loads(path.read_text()).get("image", "") if path.exists() else ""


def propose(root, files=None, profile=None):
    inputs = (profile or {}).get("contract_inputs")
    if inputs is None:
        files = files or {}
        inputs = {
            "requirements": "requirements.txt" in files,
            "packages": [
                package_contract_input(path, files[path])
                for path in sorted(files)
                if Path(path).name == "package.json"
            ],
            "python_tests": [],
        }
    packages = inputs.get("packages", [])
    has_python = inputs.get("requirements", False)
    runtime_sha256 = os.getenv("AI_DEVSECOPS_RUNTIME_SHA256") or None
    if runtime_sha256 and not re.fullmatch(r"[a-f0-9]{64}", runtime_sha256):
        runtime_sha256 = None
    contract = {
        "provider": "systemd",
        "runtime_sha256": runtime_sha256,
        "build": [],
        "tests": [],
        "memory_mb": 1024,
        "cpus": 1,
    }
    reasons = [
        "이 초안은 관찰한 manifest와 선언만 사용합니다. 저장 전까지 설치·실행·승인을 하지 않습니다."
    ]
    basis = {
        "provider": "systemd",
        "registered_runtime_sha256": runtime_sha256,
        "observed_files": [],
        "suggested_from": [],
        "runtime_requirement": "미확정",
        "install_method": "계약 저장 후 Worker 정책으로 확인",
        "http_condition": "미확정: 사람이 계약에 추가",
    }
    if runtime_sha256:
        reasons.append("등록된 Linux 런타임 SHA-256을 초안에 고정했습니다.")
    else:
        reasons.append(
            "웹 서비스의 등록 런타임 SHA-256이 없습니다. 등록 단계에서는 Worker 연결 여부를 확인하지 않으며, Baseline 요청에서 별도로 setup_required 또는 Worker 오류를 기록합니다."
        )
    if has_python:
        basis["observed_files"].append("requirements.txt")
    basis["observed_files"].extend(pkg["path"] for pkg in packages)
    if has_python and packages:
        reasons.append("npm·Python 혼합 입력은 실행 루트를 나누어 등록하세요.")
        return {"contract": contract, "review": reasons, "basis": basis}
    if has_python:
        basis["runtime_requirement"] = "Linux Python 3.13"
        basis["install_method"] = "해시 고정 PyPI wheel 설치"
        for suite in inputs.get("python_tests", []):
            contract["tests"].append(
                {
                    "argv": ["python", "-m", "unittest", *suite["methods"]],
                    "cwd": str(Path(suite["path"]).parent),
                    "timeout_seconds": 120,
                }
            )
            basis["observed_files"].append(suite["path"])
            basis["suggested_from"].append(suite["path"] + " · unittest.TestCase")
        if not contract["tests"]:
            reasons.append(
                "0개 테스트가 성공으로 기록되는 것을 피하도록, 확인된 unittest 메서드가 없는 입력은 검사 조건을 직접 지정합니다."
            )
    if packages:
        requirements = list(
            dict.fromkeys(
                pkg["node_requirement"]
                for pkg in packages
                if pkg.get("node_requirement")
            )
        )
        basis["runtime_requirement"] = "Node.js" + (
            " · " + ", ".join(requirements) if requirements else ""
        )
        basis["install_method"] = "npm ci --ignore-scripts"
    for package in packages:
        reasons.extend(package["review"])
        for key, field in (("build", "scripts.build"), ("tests", "scripts.test")):
            if package[key]:
                contract[key].extend(package[key])
                basis["suggested_from"].append(f"{package['path']} {field}")
    for key, limit in (("build", 8), ("tests", 16)):
        if len(contract[key]) > limit:
            contract[key] = []
            reasons.append(
                f"{key} 단계가 계약 한도 {limit}개를 초과합니다. 검증 범위를 직접 지정하세요."
            )
    if not basis["observed_files"]:
        reasons.append(
            "지원되는 package.json 또는 루트 requirements.txt를 찾지 못했습니다. 현재 입력 형식에는 실행 계약 초안을 제공하지 않습니다."
        )
    elif not contract["tests"]:
        reasons.append(
            "자동 실행할 테스트 argv가 없습니다. 계약에 허용된 node 또는 python 테스트 명령을 추가한 뒤 저장하세요."
        )
    return {"contract": contract, "review": reasons, "basis": basis}


def propose_for_run(root, run):
    profile = run.get("profile") if isinstance(run, dict) else None
    if isinstance(profile, dict) and isinstance(profile.get("contract_inputs"), dict):
        return propose(root, profile=profile)
    from ..analysis.storage import original

    return propose(root, original(root, run, metadata_only=True))
