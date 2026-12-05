import json
import os
import platform
import shutil
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from ..analysis.common import binding, sha
from ..analysis.coordinates import normalize_purl
from ..analysis.process import ProcessExecutionError
from ..analysis.python import LOCK as PYTHON_LOCK
from ..analysis.python import validate_lock
from ..analysis.remediation import compare_security
from ..analysis.scanner import VERSION, checked_executable, database_hash, run_scan
from ..analysis.storage import load, original
from ..analysis.workflow import resolve
from .container import ContainerWorkspace
from .contracts import Contract, configured_image
from .inventory import artifact_identity, installed_inventory, regular_bytes
from .overlays import prepare_overlays
from .python import installed_python
from .systemd import SystemdWorkspace, registered_runtime
from .volume import JobVolume


def approval_key(run):
    return binding(
        {
            "run_id": run["run_id"],
            "source": run["source"]["sha256"],
            "plan": run["plan"]["sha256"],
            "contract": run["contract"],
            "baseline": run["baseline"],
        }
    )


def effective_files(root, run, stage):
    plan = run["plan"]
    if binding({k: v for k, v in plan.items() if k != "sha256"}) != plan["sha256"]:
        raise ValueError("패치 계획 해시가 변경됐습니다.")
    if (
        plan["source_sha256"] != run["source"]["sha256"]
        or plan["scan_sha256"] != run["analysis"]["scan_sha256"]
    ):
        raise ValueError("계획과 원본 스캔이 다릅니다.")
    files = original(root, run)
    for name, key in plan["locks"].items():
        files[name] = load(root, key)
    if stage == "candidate":
        if not run.get("baseline", {}).get("passed") or run.get(
            "approval"
        ) != approval_key(run):
            raise ValueError("현재 계획과 Baseline에 대한 승인이 필요합니다.")
        for name, change in plan["changes"].items():
            if sha(files[name]) != change["before"]:
                raise ValueError("승인한 diff의 원본 파일 해시가 다릅니다.")
            files[name] = load(root, change["after"])
    return files


def evaluate(root, run, stage, *, check_only=False):
    temporary = TemporaryDirectory(prefix="worker-", dir=root / "incoming")
    volume = None
    try:
        if (
            run.get("contract", {}).get("provider") == "systemd"
            and platform.system() == "Linux"
        ):
            try:
                contract = Contract.model_validate(run["contract"])
                registered_runtime(contract.runtime_sha256)
                volume = JobVolume(temporary.name, contract.disk_mb)
            except (ValueError, OSError, RuntimeError) as exc:
                if os.path.ismount(temporary.name):
                    temporary._finalizer.detach()
                    return {
                        "stage": stage,
                        "provider": "systemd",
                        "passed": False,
                        "error": str(exc),
                        "cleanup": {
                            "passed": False,
                            "retained_workspace": temporary.name,
                        },
                    }
                temporary.cleanup()
                return {
                    "stage": "preflight" if check_only else stage,
                    "provider": "systemd",
                    "passed": False,
                    "setup_required": True,
                    "error": str(exc)[:1500],
                }
        result = _evaluate(root, run, stage, temporary.name, check_only=check_only)
    except (ValueError, OSError, RuntimeError, KeyError, TypeError) as exc:
        result = {"stage": stage, "passed": False, "error": str(exc)[:3000]}
    except BaseException:
        # Programming errors and interrupts still must not leave a live mount
        # for TemporaryDirectory's recursive finalizer to walk.
        if volume is not None:
            try:
                volume.close()
            except BaseException:
                temporary._finalizer.detach()
                raise
        temporary.cleanup()
        raise
    if volume is not None:
        result["disk"] = volume.receipt
        try:
            volume.close()
        except (ValueError, OSError, RuntimeError) as exc:
            # Disable TemporaryDirectory's finalizer: it must never traverse a
            # still-mounted filesystem, even when returning a failure receipt.
            temporary._finalizer.detach()
            result.update(passed=False, error="작업 볼륨 정리 실패: " + str(exc))
            result["cleanup"] = {
                "passed": False,
                "retained_workspace": temporary.name,
                "retained_volume": str(volume.image),
            }
            return result
    # Docker Desktop may briefly retain a nested bind mount after container removal.
    # Keep the execution receipt even if staging cleanup cannot finish.
    errors = []
    for attempt in range(5):
        try:
            temporary.cleanup()
            result["cleanup"] = {"passed": True, "attempts": attempt + 1}
            return result
        except OSError as exc:
            errors.append(str(exc)[:500])
            time.sleep(0.2)
    result["cleanup"] = {
        "passed": False,
        "errors": errors,
        "retained_workspace": temporary.name,
    }
    result["passed"] = False
    result["error"] = "실행 작업 디렉터리 정리를 확인하지 못했습니다."
    return result


def _evaluate(root, run, stage, tmp, *, check_only=False):
    if not run.get("contract") or not run.get("plan"):
        raise ValueError("검토된 실행 계약과 패치 계획이 필요합니다.")
    contract = Contract.model_validate(run["contract"])
    files = effective_files(root, run, stage)
    identity = binding({n: sha(b) for n, b in files.items()})
    context = {
        "stage": "preflight" if check_only else stage,
        "provider": contract.provider,
        "source_sha256": run["source"]["sha256"],
        "effective_source_sha256": identity,
        "file_count": len(files),
        "plan_sha256": run["plan"]["sha256"],
        "contract_sha256": binding(run["contract"]),
        "worker_os": platform.system(),
    }
    directory = Path(tmp) / "sandbox"
    try:
        if contract.provider == "systemd" and platform.system() != "Linux":
            raise ValueError(
                "Linux에서 Worker를 실행하세요. 현재 Worker OS는 "
                + platform.system()
                + "입니다."
            )
        checked_executable(
            root, {"PATH": os.environ.get("PATH", os.defpath), "HOME": tmp}
        )
        db = database_hash(root)
        if db != run["plan"]["db_sha256"]:
            raise ValueError("Worker의 Trivy DB와 원본 스캔의 DB 해시가 다릅니다.")
        context.update(scanner_version=VERSION, db_sha256=db)
        if contract.provider == "systemd":
            expected = contract.runtime_sha256
            if stage == "candidate":
                expected = run["baseline"].get("runtime_sha256")
                if not expected or (
                    contract.runtime_sha256 and expected != contract.runtime_sha256
                ):
                    raise ValueError("승인된 Baseline의 런타임 SHA-256이 필요합니다.")
            sb = SystemdWorkspace(directory, contract, expected)
        else:
            if os.getenv("AI_DEVSECOPS_ENABLE_DOCKER") != "1":
                raise ValueError(
                    "이 Worker의 Docker provider는 비활성 상태입니다. systemd 계약을 저장하세요."
                )
            if contract.image != configured_image(root):
                raise ValueError("등록한 Docker 이미지와 계약이 다릅니다.")
            sb = ContainerWorkspace(
                directory,
                "node",
                image=contract.image,
                memory_mb=contract.memory_mb,
                cpus=contract.cpus,
                port=contract.port,
            )
    except (ValueError, OSError, RuntimeError) as exc:
        return {
            **context,
            "passed": False,
            "setup_required": True,
            "error": str(exc)[:1500],
        }
    result = dict(context)
    try:
        if check_only:
            result.update(sandbox=sb.receipt, passed=True)
        else:
            result.update(
                verify_workspace(
                    sb, Path(tmp), root, run, stage, contract, files, identity
                )
            )
    except (ValueError, OSError, RuntimeError) as exc:
        result.update(passed=False, error=str(exc)[:3000])
    finally:
        try:
            sb.close()
        except (OSError, RuntimeError, ValueError) as exc:
            result.update(passed=False, error="격리 환경 정리 실패: " + str(exc)[:1000])
            result["sandbox_cleanup"] = {"passed": False, "error": str(exc)[:1000]}
        else:
            result["sandbox_cleanup"] = {"passed": True}
    return result


def verify_workspace(sb, tmp, root, run, stage, contract, files, identity):
    report = {
        "stage": stage,
        "source_sha256": run["source"]["sha256"],
        "effective_source_sha256": identity,
        "plan_sha256": run["plan"]["sha256"],
        "contract_sha256": binding(run["contract"]),
        "sandbox": sb.receipt,
        **(
            {"runtime_sha256": sb.image}
            if contract.provider == "systemd"
            else {"image": contract.image}
        ),
        "checks": [],
        "passed": False,
    }
    # Build in a private writable copy. The assembled artifact is mounted read-only for tests.
    readonly = sb.project
    project = sb.work / "build"
    project.mkdir()
    for name, data in files.items():
        if set(Path(name).parts) & {"node_modules", ".git", ".python", ".venv"}:
            raise ValueError(
                "실행 입력은 설치 디렉터리와 Git 메타데이터를 포함할 수 없습니다."
            )
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    try:
        for i, (name, _) in enumerate(run["plan"]["locks"].items()):
            prefix = Path(name).parent
            if name == PYTHON_LOCK:
                if contract.provider != "systemd":
                    raise ValueError(
                        "Python 검증은 등록된 Linux systemd 런타임에서 지원합니다."
                    )
                receipt = sb.install_python(files[name], tmp / f"install-{i}")
                report["checks"].append({"kind": "install", "root": ".", **receipt})
                if not receipt["passed"]:
                    report["error"] = receipt["error"]
                    return report
                shutil.move(tmp / f"install-{i}" / ".python", project / ".python")
                continue
            meta = tmp / f"metadata-{i}"
            resolve(root, files[str(prefix / "package.json")], meta, files[name])
            rebuild = contract.rebuild if prefix == Path(".") else []
            receipt = sb.install_node(meta, tmp / f"install-{i}", rebuild)
            report["checks"].append({"kind": "install", "root": str(prefix), **receipt})
            if not receipt["passed"]:
                report["error"] = receipt["error"]
                return report
            if receipt["lock_sha256"] != sha(files[name]):
                raise ValueError("설치에 사용한 잠금 파일이 다릅니다.")
            shutil.move(
                tmp / f"install-{i}" / "node_modules", project / prefix / "node_modules"
            )
        dependency_roots = [
            project
            / (
                ".python"
                if name == PYTHON_LOCK
                else str(Path(name).parent / "node_modules")
            )
            for name in run["plan"]["locks"]
        ]
        installed_hashes = {
            p.relative_to(project).as_posix(): artifact_identity(p)
            for p in dependency_roots
        }
        report["installed_dependency_sha256"] = installed_hashes
        for name in files:
            if regular_bytes(project / name) != files[name]:
                raise ValueError("빌드 전 소스와 승인된 입력이 다릅니다.")
        for path in [project, *project.rglob("*")]:
            if not path.is_symlink():
                path.chmod(0o777 if path.is_dir() else path.stat().st_mode | 0o666)
        sb.project = project
        for cmd in contract.build:
            if not execute_check(sb, cmd, report, "build", contract.environment):
                return report
        if any(
            artifact_identity(project / path) != digest
            for path, digest in installed_hashes.items()
        ):
            raise ValueError(
                "빌드가 설치된 의존성 바이트를 변경했습니다. 설치 증거와 산출물이 일치하지 않습니다."
            )
        # Rename over the empty read-only mount, away from the writable /work alias.
        sb.project = readonly
        if project.is_symlink() or not project.is_dir():
            raise ValueError("빌드가 프로젝트 디렉터리를 교체했습니다.")
        readonly.rmdir()
        project.rename(readonly)
        # Bind targets under a read-only project must exist before the artifact is hashed.
        for name in [
            *contract.runtime_write_paths,
            *contract.runtime_write_files,
            *contract.runtime_data_paths,
        ]:
            target = readonly / name
            if target.resolve() != target or not target.resolve().is_relative_to(
                readonly
            ):
                raise ValueError("쓰기 경로에 링크가 있습니다: " + name)
            if name in [*contract.runtime_write_paths, *contract.runtime_data_paths]:
                target.mkdir(parents=True, exist_ok=True)
            elif not target.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                target.touch()
        artifact = artifact_identity(readonly)
        report["artifact_sha256"] = artifact
        for name, content in files.items():
            file = readonly / name
            if (
                not file.resolve().is_relative_to(readonly)
                or regular_bytes(file) != content
            ):
                raise ValueError(
                    "빌드 과정에서 원본 소스·테스트 파일이 변경됐습니다: " + name
                )
        sb.overlays, sb.readonly_overlays = prepare_overlays(
            readonly, sb.control, contract
        )
        report["runtime_data"] = {
            "writable": list(sb.overlays),
            "protected_entries": list(sb.readonly_overlays),
        }
        packages = {}
        for name in run["plan"]["locks"]:
            if name == PYTHON_LOCK:
                expected = {
                    (r["name"], r["version"])
                    for r in validate_lock(files[name])["packages"]
                }
                observed = set()
                for item in installed_python(readonly / ".python"):
                    n, v = item["name"], item["version"]
                    observed.add((n, v))
                    packages["pypi", n, v] = {
                        "name": n,
                        "version": v,
                        "purl": normalize_purl(n, v, "pypi").purl,
                    }
                if observed != expected:
                    raise ValueError(
                        "실제 Python 설치 목록과 승인된 잠금 파일이 다릅니다."
                    )
                continue
            modules = readonly / Path(name).parent / "node_modules"
            expected = {
                (v.get("name") or p.split("node_modules/")[-1], v["version"])
                for p, v in json.loads(files[name])["packages"].items()
                if p and v.get("version") and not v.get("optional")
            }
            observed = set()
            for item in installed_inventory(modules):
                n, v = item["name"], item["version"]
                observed.add((n, v))
                packages[n, v] = {
                    "name": n,
                    "version": v,
                    "purl": normalize_purl(n, v, "npm").purl,
                }
            if not expected.issubset(observed):
                raise ValueError(
                    "실제 설치 목록과 원본 잠금 파일의 필수 패키지가 다릅니다."
                )
        report["security"] = run_scan(root, {}, components=list(packages.values()))
        if report["security"]["db_sha256"] != run["plan"]["db_sha256"]:
            raise ValueError("초기 스캔과 Worker의 DB가 다릅니다.")
        if stage == "candidate":
            report["comparison"] = compare_security(
                run["baseline"]["security"], report["security"], run["plan"]
            )
        for cmd in contract.tests:
            if not execute_check(sb, cmd, report, "test", contract.environment):
                return report
        if contract.start:
            health = sb.serve(
                contract.start.model_dump(),
                [p.model_dump() for p in contract.probes],
                contract.environment,
            )
            report["checks"].append(
                {
                    "kind": "health",
                    "argv": contract.start.argv,
                    "cwd": contract.start.cwd,
                    **health,
                }
            )
            if not health["passed"]:
                return report
        if artifact_identity(readonly) != artifact:
            raise ValueError("검사 도중 빌드 산출물이 변경됐습니다.")
        if stage == "candidate":
            report["passed"] = report["comparison"]["passed"]
        else:
            t = run["plan"]["target"]
            report["passed"] = any(
                f["id"] == t["cve_id"]
                and f["component_name"] == t["package"]
                and f["installed_version"] == t["installed_version"]
                for f in report["security"]["findings"]
            )
            if not report["passed"]:
                report["error"] = (
                    "원본 실행 산출물에서 대상 패키지/CVE를 확인하지 못했습니다."
                )
        return report
    except (ValueError, OSError, RuntimeError) as exc:
        report["error"] = str(exc)[:3000]
        return report


def execute_check(sb, cmd, report, kind, environment):
    failure = None
    try:
        output = sb.run(cmd.model_dump(), environment)
    except ProcessExecutionError as exc:
        output, failure = exc.result, str(exc)
    assertions = [
        {"contains": value, "passed": value in output.stdout}
        for value in cmd.stdout_contains
    ]
    passed = (
        output.returncode == 0
        and failure is None
        and all(item["passed"] for item in assertions)
    )
    report["checks"].append(
        {
            "kind": kind,
            "argv": cmd.argv,
            "cwd": cmd.cwd,
            "returncode": output.returncode,
            "passed": passed,
            # run_process already bounds captured output. A second 3 KiB tail
            # discarded startup errors when a test runner appended its summary.
            "stdout": output.stdout[-200_000:],
            "stderr": output.stderr[-24_000:],
            **({"output_assertions": assertions} if assertions else {}),
            **({"error": failure} if failure else {}),
        }
    )
    return passed
