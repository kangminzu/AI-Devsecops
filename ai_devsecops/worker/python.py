"""Install only locked PyPI wheels in the metadata-only registry sandbox."""

import sysconfig
from pathlib import Path

from ..analysis.common import sha
from ..analysis.python import validate_lock
from .inventory import regular_bytes


class PythonWorkspace:
    def install_python(self, lock_data, destination):
        lock = validate_lock(lock_data)
        if lock["python"] != "3.13" or lock["platform"] != sysconfig.get_platform():
            raise ValueError("Python 잠금 파일과 Worker 플랫폼이 다릅니다.")
        original_project, original_work = self.project, self.work
        staging = Path(destination)
        staging.mkdir()
        staging.chmod(0o777)
        requirements = (
            "\n".join(
                f"{r['name']}=={r['version']} --hash=sha256:{r['sha256']}"
                for r in lock["packages"]
            )
            + "\n"
        )
        (staging / "requirements.lock").write_text(requirements)
        (staging / "requirements.lock").chmod(0o444)
        self.project = staging
        try:
            self.installing = True
            self.registry_phase = True
            result = self.run(
                {
                    "argv": [
                        "python",
                        "-I",
                        "-m",
                        "pip",
                        "--isolated",
                        "--disable-pip-version-check",
                        "install",
                        "--no-deps",
                        "--require-hashes",
                        "--only-binary=:all:",
                        "--no-cache-dir",
                        "--no-compile",
                        "--index-url=https://pypi.org/simple",
                        "--target=/source/project/.python",
                        "-r",
                        "/source/project/requirements.lock",
                    ],
                    "timeout_seconds": 600,
                }
            )
            receipt = {
                "passed": result.returncode == 0,
                "lock_sha256": sha(lock_data),
                "runtime": self.image,
                "fetch": {
                    "argv": list(result.args),
                    "returncode": result.returncode,
                    "stdout": result.stdout[-8000:],
                    "stderr": result.stderr[-8000:],
                },
                "fetch_scope": "hashed wheels only; sanitized requirements; no project source or build backends",
            }
            if result.returncode:
                receipt["error"] = "Python wheel 설치 실패: " + result.stderr[-2000:]
            if regular_bytes(staging / "requirements.lock") != requirements.encode():
                raise ValueError("Python 설치가 잠금 입력을 변경했습니다.")
            if receipt["passed"] and (
                (staging / ".python").is_symlink() or not (staging / ".python").is_dir()
            ):
                raise ValueError("Python 설치 경로가 올바르지 않습니다.")
            return receipt
        finally:
            self.registry_phase = self.installing = False
            self.project, self.work = original_project, original_work


def installed_python(directory):
    from email.parser import BytesParser

    from packaging.utils import canonicalize_name

    result = []
    for path in sorted(Path(directory).glob("*.dist-info/METADATA")):
        doc = BytesParser().parsebytes(regular_bytes(path, limit=2 * 1024**2))
        if not doc.get("Name") or not doc.get("Version"):
            raise ValueError("설치된 Python 패키지 메타데이터가 없습니다.")
        result.append(
            {
                "name": canonicalize_name(doc["Name"]),
                "version": doc["Version"],
                "ecosystem": "PyPI",
            }
        )
    return result
