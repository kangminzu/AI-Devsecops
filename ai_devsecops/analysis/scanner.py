import json
import os
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

from ..sources import sha256_file
from .common import binding
from .coordinates import parse_scan, trivy_results
from .process import run_process
from .storage import put

VERSION = "0.76.2"


def database_hash(root):
    db = root / "trivy" / "db"
    if not all((db / f).is_file() for f in ("metadata.json", "trivy.db")):
        raise ValueError("Trivy DB가 필요합니다. ai-devsecops prepare-db를 실행하세요.")
    return binding(
        {name: sha256_file(db / name) for name in ("metadata.json", "trivy.db")}
    )


def executable(root):
    if configured := os.getenv("AI_DEVSECOPS_TRIVY_BIN"):
        if not Path(configured).is_absolute() or not os.access(configured, os.X_OK):
            raise ValueError("운영자가 등록한 Trivy 실행 파일을 확인하세요.")
        return configured
    path = root / "tools" / "trivy"
    found = str(path) if path.is_file() else shutil.which("trivy")
    if not found:
        raise ValueError(f"Trivy {VERSION} 실행 파일이 필요합니다.")
    return found


def checked_executable(root, env):
    tool = executable(root)
    result = run_process([tool, "--version"], env=env, timeout_seconds=10)
    if result.returncode or f"Version: {VERSION}" not in result.stdout.splitlines():
        raise ValueError(f"Trivy {VERSION}이 필요합니다.")
    return tool


def run_scan(root, files, *, components=None):
    before = database_hash(root)
    with TemporaryDirectory(dir=root / "incoming") as tmp:
        work = Path(tmp)
        inp = work / "input"
        inp.mkdir()
        env = {
            k: v
            for k, v in os.environ.items()
            if k in ("PATH", "LANG", "TMPDIR", "SYSTEMROOT")
        }
        env["HOME"] = str(work)
        tool = checked_executable(root, env)
        if components is None:
            expected = {}
            for name, data in files.items():
                if not name.endswith(("package-lock.json", "npm-shrinkwrap.json")):
                    continue
                dest = inp / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
                expected[name] = {
                    (v.get("name") or k.split("node_modules/")[-1], v["version"])
                    for k, v in json.loads(data)["packages"].items()
                    if k and v.get("version")
                }
            mode, target = "fs", inp
        else:
            mode, target = "sbom", work / "inventory.cdx.json"
            target.write_text(
                json.dumps(
                    {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.5",
                        "version": 1,
                        "metadata": {
                            "component": {
                                "type": "application",
                                "name": "candidate",
                                "version": "0",
                            }
                        },
                        "components": [
                            {
                                "type": "library",
                                "name": v["name"],
                                "version": v["version"],
                                "purl": v["purl"],
                                "bom-ref": v["purl"],
                            }
                            for v in components
                        ],
                    }
                )
            )
            expected = {}
        result = work / "scan.json"
        args = [
            tool,
            mode,
            "--config=/dev/null",
            "--ignorefile=/dev/null",
            "--disable-telemetry",
            "--skip-version-check",
            "--scanners",
            "vuln",
            "--offline-scan",
            "--skip-db-update",
            "--skip-java-db-update",
            "--list-all-pkgs",
            "--cache-dir",
            str(root / "trivy"),
            "--format",
            "json",
            "--output",
            str(result),
        ]
        if mode == "fs":
            args.extend(["--include-dev-deps", "--pkg-types", "library"])
        run = run_process([*args, str(target)], cwd=work, env=env, timeout_seconds=240)
        if run.returncode or not result.is_file():
            raise ValueError("Trivy 검사 실패: " + run.stderr[-800:])
        if result.stat().st_size > 48 * 1024**2:
            raise ValueError("스캐너 출력 크기 초과")
        raw = result.read_bytes()
        doc = json.loads(raw)
        rows = trivy_results(doc)
        inventory = set()
        coverage = {}
        for row in rows:
            label = row.get("Target", "")
            if Path(label).is_absolute() and Path(label).is_relative_to(inp):
                label = Path(label).relative_to(inp).as_posix()
                row["Target"] = label
            found = {
                (p["Name"], p["Version"])
                for p in row.get("Packages") or []
                if p.get("Name") and p.get("Version")
            }
            inventory.update(found)
            coverage.setdefault(label, set()).update(found)
        if any(
            not names.issubset(coverage.get(k, set())) for k, names in expected.items()
        ):
            raise ValueError(
                "Trivy 결과가 잠금 파일의 패키지 목록을 모두 포함하지 않습니다."
            )
        if components is not None and not {
            (p["name"], p["version"]) for p in components
        }.issubset(inventory):
            raise ValueError("Trivy SBOM 결과의 설치 패키지 목록이 불완전합니다.")
        if not inventory or database_hash(root) != before:
            raise ValueError("스캐너 DB 또는 패키지 범위를 확인할 수 없습니다.")
        findings = [
            {
                k: f.get(k)
                for k in (
                    "id",
                    "ecosystem",
                    "component_name",
                    "installed_version",
                    "fixed_version",
                    "severity",
                    "primary_url",
                    "target",
                    "description",
                )
            }
            for f in (parse_scan(doc) if rows else [])
        ]
        from .coordinates import parse_purl

        ecosystems = {
            (c["name"], c["version"]): parse_purl(c["purl"]).ecosystem
            for c in components or []
        }
        return {
            "tool": "Trivy " + mode,
            "version": VERSION,
            "complete": True,
            "db_sha256": before,
            "scan_sha256": put(root, raw),
            "findings": findings,
            "components": [
                {"name": n, "version": v, "ecosystem": ecosystems.get((n, v), "npm")}
                for n, v in sorted(inventory)
            ],
        }


def prepare_db():
    """Populate the same local cache used by the scanner, using Trivy's DB installer."""
    root = Path(os.getenv("AI_DEVSECOPS_DATA_DIR", "data")).resolve()
    (root / "trivy").mkdir(parents=True, exist_ok=True)
    tool = executable(root)
    result = run_process(
        [tool, "image", "--download-db-only", "--cache-dir", str(root / "trivy")],
        timeout_seconds=600,
    )
    if result.returncode:
        raise ValueError("DB 준비 실패: " + result.stderr[-800:])
    return database_hash(root)
