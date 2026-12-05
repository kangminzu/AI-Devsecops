import difflib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from .advisories import CVE, AdvisoryIndex
from .common import binding, sha
from .planner import choose, rank_candidates
from .rag import retrieve_for_finding, reviewed_for_target
from .remediation import candidates
from .resolver import resolve_node
from .scanner import run_scan
from .storage import json_bytes, load, original, put


def resolve(root, manifest, directory, lock=None):
    inputs = {"package.json": manifest}
    if lock is not None:
        inputs["package-lock.json"] = lock
    resolve_node(inputs, {}, directory, lock_only=True, cache=root / "npm-cache")
    return (directory / "package-lock.json").read_bytes()


def scan_project(root, run):
    files = original(root, run, metadata_only=True)
    if "requirements.txt" in files and any(
        Path(path).name == "package.json" for path in files
    ):
        raise ValueError(
            "npm·Python 혼합 프로젝트는 실행 루트를 나누어 등록하세요. 현재 검증은 한 생태계의 잠금 그래프를 대상으로 합니다."
        )
    if "requirements.txt" in files and "package.json" not in files:
        from .python import scan

        return scan(root, run)
    paths = sorted(p for p in files if Path(p).name == "package.json")
    if not paths or len(paths) > 8:
        raise ValueError("npm manifest가 있는 프로젝트 루트 1~8개가 필요합니다.")
    locks, origins = {}, {}
    with TemporaryDirectory(dir=root / "incoming") as tmp:
        for i, path in enumerate(paths):
            prefix = path.removesuffix("package.json")
            key = prefix + (
                "npm-shrinkwrap.json"
                if prefix + "npm-shrinkwrap.json" in files
                else "package-lock.json"
            )
            existing = files.get(key)
            # Earlier caches did not preserve validated override semantics.
            # Version the resolver policy as well as the submitted manifest.
            cache = (
                root
                / "resolved"
                / binding(
                    {
                        "manifest_sha256": sha(files[path]),
                        "resolver_policy": "npm-overrides-v2",
                    }
                )
            )
            origin = "source"
            if existing is None:
                if cache.is_file():
                    existing = load(root, cache.read_text().strip())
                    origin = "cached_resolution"
                else:
                    origin = "registry_resolution"
            lock = resolve(root, files[path], Path(tmp) / str(i), existing)
            files[key] = lock
            locks[key] = put(root, lock)
            origins[key] = origin
            if origin == "registry_resolution":
                cache.parent.mkdir(exist_ok=True)
                from tempfile import NamedTemporaryFile

                with NamedTemporaryFile(
                    dir=cache.parent, mode="w", delete=False
                ) as stage:
                    stage.write(locks[key])
                Path(stage.name).replace(cache)
    scan = run_scan(root, {p: files[p] for p in locks})
    scan.update(locks=locks, lock_origins=origins)
    proposed = []
    for path in paths:
        proposed.extend(
            candidates(
                files,
                scan["findings"],
                run["source"]["sha256"],
                scan["scan_sha256"],
                {"source_root": str(Path(path).parent)},
            )
        )
    target_ids = [p["target"]["cve_id"] for p in proposed]
    ids = list(
        dict.fromkeys(
            [
                *target_ids,
                *(f["id"] for f in scan["findings"] if CVE.fullmatch(f["id"] or "")),
            ]
        )
    )[:64]
    index = AdvisoryIndex(root, ids)
    documents = {}
    for key in ids:
        docs, manifest = retrieve_for_finding(index, key, scan["findings"], {})
        documents[key] = {"documents": docs, "retrieval": manifest}
    eligible = []
    for c in proposed:
        t = c["target"]
        c["evidence"]["documents"] = reviewed_for_target(
            documents.get(t["cve_id"], {}).get("retrieval", {}), t
        )
        if c["evidence"]["documents"]:
            c["id"] = binding({k: v for k, v in c.items() if k != "id"})
            eligible.append(c)
    eligible = rank_candidates(eligible)
    return {
        **scan,
        "advisories": documents,
        "advisory_errors": index.errors,
        "candidates": eligible,
        "scanner_candidates": len(proposed),
        "planner": choose(eligible),
    }


def materialize_plan(root, run, candidate_id):
    scan = run["analysis"]
    c = next((x for x in scan["candidates"] if x["id"] == candidate_id), None)
    if c is None:
        raise ValueError("현재 스캔과 공식 권고가 허용한 후보가 필요합니다.")
    if c.get("operation") == "python_dependency_update":
        from .python import plan

        return plan(root, run, c)
    files = original(root, run, metadata_only=True)
    name = c["manifest"]
    lock_path = next(
        p for p in scan["locks"] if str(Path(p).parent) == c["source_root"]
    )
    old_manifest = files[name]
    old_lock = load(root, scan["locks"][lock_path])
    document = json.loads(old_manifest)
    t = c["target"]
    for group in ("dependencies", "optionalDependencies", "devDependencies"):
        if t["package"] in document.get(group, {}):
            document[group][t["package"]] = t["fixed_version"]
    new_manifest = json_bytes(document)
    # Seed the resolver with the approved baseline graph to avoid upgrading unrelated
    # dependencies. npm reconciles the edited direct spec in a metadata-only workspace.
    baseline = json.loads(old_lock)
    for group in ("dependencies", "optionalDependencies", "devDependencies"):
        if group in document:
            baseline["packages"][""][group] = document[group]
    with TemporaryDirectory(dir=root / "incoming") as temp:
        work = Path(temp) / "resolve"
        resolve(root, new_manifest, work, json_bytes(baseline))
        import shutil

        from .resolver import npm_step, resolver_environment

        npm_step(
            [
                shutil.which("npm"),
                "install",
                "--package-lock-only",
                "--ignore-scripts",
                "--legacy-peer-deps",
                "--no-audit",
                "--no-fund",
                "--prefer-offline",
                "--git=/usr/bin/false",
                "--fetch-retries=1",
                "--fetch-timeout=15000",
                "--registry=https://registry.npmjs.org",
                f"--cache={root / 'npm-cache'}",
                f"--userconfig={work / 'user.npmrc'}",
                f"--globalconfig={work / 'global.npmrc'}",
            ],
            work,
            resolver_environment(work),
            "patch-lock",
            None,
        )
        new_lock = (work / "package-lock.json").read_bytes()
        resolve(root, new_manifest, Path(temp) / "check", new_lock)
    if (
        json.loads(new_lock)["packages"]
        .get("node_modules/" + t["package"], {})
        .get("version")
        != t["fixed_version"]
    ):
        raise ValueError("해석된 잠금 파일이 제안한 수정 버전과 다릅니다.")
    changes = {}
    lines = []
    for path, before, after in [
        (name, old_manifest, new_manifest),
        (lock_path, old_lock, new_lock),
    ]:
        changes[path] = {"before": put(root, before), "after": put(root, after)}
        lines.extend(
            difflib.unified_diff(
                before.decode().splitlines(keepends=True),
                after.decode().splitlines(keepends=True),
                fromfile="a/" + path,
                tofile="b/" + path,
            )
        )
    diff = "".join(lines)
    result = {
        "candidate_id": candidate_id,
        "target": t,
        "source_sha256": run["source"]["sha256"],
        "db_sha256": scan["db_sha256"],
        "scan_sha256": scan["scan_sha256"],
        "locks": scan["locks"],
        "evidence": c["evidence"],
        "changes": changes,
        "diff_sha256": put(root, diff.encode()),
        "recommendation": c["recommendation"],
        "rollback": "격리 후보를 폐기하고 원본 스냅샷과 Baseline 잠금 파일을 유지합니다.",
    }
    return {**result, "sha256": binding(result)}
