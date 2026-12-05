"""Wheel-only Python resolution. Project build backends never run on the host."""

import difflib
import json
import os
import platform
import re
import sys
import sysconfig
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

from .advisories import CVE, AdvisoryIndex
from .common import binding
from .coordinates import normalize_purl
from .planner import choose, rank_candidates
from .process import run_process
from .rag import retrieve_for_finding, reviewed_for_target
from .scanner import run_scan
from .storage import json_bytes, load, original, put

LOCK = "ai-devsecops-python.lock"


def requirements(data):
    if len(data) > 256 * 1024:
        raise ValueError("Python requirements 크기 초과")
    rows = {}
    for line in data.decode().splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        req = Requirement(line)
        if req.url or req.marker or not req.specifier or "\\" in line:
            raise ValueError(
                "Python 입력은 버전 조건이 있는 PyPI requirements만 지원합니다. URL·환경 marker·로컬 설치는 지원 범위 밖입니다."
            )
        name = canonicalize_name(req.name)
        if name in rows or len(rows) >= 128:
            raise ValueError("중복되거나 너무 많은 Python 의존성")
        rows[name] = req
    if not rows:
        raise ValueError("비어 있지 않은 requirements.txt가 필요합니다.")
    return rows


def validate_lock(data):
    doc = json.loads(data)
    if (
        doc.get("format") != "ai-devsecops-python-v1"
        or not 1 <= len(doc.get("packages", [])) <= 512
    ):
        raise ValueError("Python 잠금 파일 형식 오류")
    names = set()
    for row in doc["packages"]:
        url = urlsplit(row["url"])
        name, version, _, _ = parse_wheel_filename(Path(url.path).name)
        if (
            url.scheme != "https"
            or url.hostname != "files.pythonhosted.org"
            or url.username
            or url.password
            or url.port not in {None, 443}
            or url.query
            or url.fragment
        ):
            raise ValueError("PyPI wheel 출처가 아닙니다.")
        if (
            canonicalize_name(row["name"]) != name
            or Version(row["version"]) != version
            or not re.fullmatch("[a-f0-9]{64}", row["sha256"])
            or name in names
        ):
            raise ValueError("Python wheel 좌표·해시 오류")
        names.add(name)
    return doc


def resolve(root, data, constraints=None):
    rows = requirements(data)
    if platform.system() != "Linux" or sys.version_info[:2] != (3, 13):
        raise ValueError(
            "Python 의존성 해석에는 배포 런타임과 같은 Linux Python 3.13 큐 서비스가 필요합니다."
        )
    with TemporaryDirectory(dir=root / "incoming") as temp:
        work = Path(temp)
        (work / "requirements.txt").write_text(
            "\n".join(str(r) for r in rows.values()) + "\n"
        )
        argv = [
            sys.executable,
            "-I",
            "-m",
            "pip",
            "--isolated",
            "--disable-pip-version-check",
        ]
        if proxy := os.getenv("HTTPS_PROXY"):
            argv += ["--proxy", proxy]
        argv += [
            "install",
            "--dry-run",
            "--ignore-installed",
            "--only-binary=:all:",
            "--no-cache-dir",
            "--index-url=https://pypi.org/simple",
            "--report",
            str(work / "report.json"),
            "-r",
            str(work / "requirements.txt"),
        ]
        if constraints:
            (work / "constraints.txt").write_text(
                "\n".join(f"{r['name']}=={r['version']}" for r in constraints) + "\n"
            )
            argv += ["-c", str(work / "constraints.txt")]
        result = run_process(
            argv,
            cwd=work,
            timeout_seconds=300,
            env={"PATH": os.defpath, "HOME": temp, "PIP_CONFIG_FILE": "/dev/null"},
        )
        if result.returncode:
            raise ValueError("Python wheel 의존성 해석 실패: " + result.stderr[-2000:])
        report = work / "report.json"
        if not report.is_file() or report.stat().st_size > 8 * 1024**2:
            raise ValueError("Python resolver 보고서 크기 초과")
        raw = report.read_bytes()
        document = json.loads(raw)
        if document.get("version") != "1":
            raise ValueError("지원하지 않는 pip 보고서 버전")
        packages = [
            {
                "name": canonicalize_name(r["metadata"]["name"]),
                "version": r["metadata"]["version"],
                "url": r["download_info"]["url"],
                "sha256": r["download_info"]["archive_info"]["hashes"]["sha256"],
            }
            for r in document["install"]
        ]
        lock = json_bytes(
            {
                "format": "ai-devsecops-python-v1",
                "python": "3.13",
                "platform": sysconfig.get_platform(),
                "resolver_receipt_sha256": put(root, raw),
                "packages": sorted(packages, key=lambda r: r["name"]),
            }
        )
        validate_lock(lock)
        return lock


def components(lock):
    return [
        {
            "name": r["name"],
            "version": r["version"],
            "purl": normalize_purl(r["name"], r["version"], "pypi").purl,
        }
        for r in validate_lock(lock)["packages"]
    ]


def scan(root, run):
    files = original(root, run, metadata_only=True)
    if "requirements.txt" not in files:
        raise ValueError("Python 첫 지원 범위는 루트 requirements.txt 프로젝트입니다.")
    declared = requirements(files["requirements.txt"])
    lock = resolve(root, files["requirements.txt"])
    scan = run_scan(root, {}, components=components(lock))
    scan.update(
        locks={LOCK: put(root, lock)},
        lock_origins={LOCK: "wheel_resolution"},
        ecosystem="PyPI",
    )
    ids = list(
        dict.fromkeys(f["id"] for f in scan["findings"] if CVE.fullmatch(f["id"] or ""))
    )[:64]
    index = AdvisoryIndex(root, ids, ecosystem="pip")
    documents = {}
    for key in ids:
        docs, manifest = retrieve_for_finding(index, key, scan["findings"], {})
        documents[key] = {"documents": docs, "retrieval": manifest}
    eligible = []
    for finding in scan["findings"]:
        name = canonicalize_name(finding["component_name"])
        if name not in declared or finding["ecosystem"] != "PyPI":
            continue
        try:
            versions = sorted(
                Version(v.strip()) for v in (finding["fixed_version"] or "").split(",")
            )
            fixed = next(
                str(v) for v in versions if v > Version(finding["installed_version"])
            )
        except (ValueError, StopIteration):
            continue
        target = {
            "ecosystem": "PyPI",
            "package": name,
            "cve_id": finding["id"],
            "installed_version": finding["installed_version"],
            "fixed_version": fixed,
        }
        evidence = reviewed_for_target(
            documents.get(finding["id"], {}).get("retrieval", {}), target
        )
        if not evidence:
            continue
        candidate = {
            "operation": "python_dependency_update",
            "manifest": "requirements.txt",
            "source_root": ".",
            "target": target,
            "source_sha256": run["source"]["sha256"],
            "scan_sha256": scan["scan_sha256"],
            "evidence": {
                "documents": evidence,
                "scanner_finding_sha256": binding(finding),
                "finding": {
                    key: finding.get(key)
                    for key in ("id", "ecosystem", "component_name", "installed_version")
                },
            },
            "recommendation": {
                "severity": finding["severity"],
                "compatibility_review": Version(fixed).major
                != Version(finding["installed_version"]).major,
                "change": f"{name} {finding['installed_version']} → {fixed}",
            },
        }
        eligible.append({**candidate, "id": binding(candidate)})
    eligible = rank_candidates(eligible)
    return {
        **scan,
        "advisories": documents,
        "advisory_errors": index.errors,
        "candidates": eligible,
        "scanner_candidates": len(eligible),
        "planner": choose(eligible),
    }


def plan(root, run, candidate):
    scan, target = run["analysis"], candidate["target"]
    before = original(root, run, metadata_only=True)["requirements.txt"]
    rows = requirements(before)
    extras = rows[target["package"]].extras
    rows[target["package"]] = Requirement(
        target["package"]
        + ("[" + ",".join(sorted(extras)) + "]" if extras else "")
        + "=="
        + target["fixed_version"]
    )
    after = ("\n".join(str(r) for r in rows.values()) + "\n").encode()
    old_lock = load(root, scan["locks"][LOCK])
    constraints = [
        r for r in validate_lock(old_lock)["packages"] if r["name"] != target["package"]
    ]
    new_lock = resolve(root, after, constraints)
    changes, lines = {}, []
    for name, old, new in (
        ("requirements.txt", before, after),
        (LOCK, old_lock, new_lock),
    ):
        changes[name] = {"before": put(root, old), "after": put(root, new)}
        lines.extend(
            difflib.unified_diff(
                old.decode().splitlines(True),
                new.decode().splitlines(True),
                fromfile="a/" + name,
                tofile="b/" + name,
            )
        )
    result = {
        "candidate_id": candidate["id"],
        "target": target,
        "source_sha256": run["source"]["sha256"],
        "db_sha256": scan["db_sha256"],
        "scan_sha256": scan["scan_sha256"],
        "locks": scan["locks"],
        "evidence": candidate["evidence"],
        "changes": changes,
        "diff_sha256": put(root, "".join(lines).encode()),
        "recommendation": candidate["recommendation"],
        "rollback": "후보를 폐기하고 원본과 Baseline 잠금 파일을 유지합니다.",
    }
    return {**result, "sha256": binding(result)}
