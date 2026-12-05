"""Inspect archive members as data. Evidence paths always refer to the submitted ZIP."""

import ast
import hashlib
import json
import stat
import tomllib
import zipfile
import zlib
from pathlib import PurePosixPath

from .analysis.recipes import package_contract_input
from .sources import MAX_ARCHIVE, SourceError

MANIFESTS = {
    "package.json": "Node.js",
    "pyproject.toml": "Python",
    "requirements.txt": "Python",
    "go.mod": "Go",
    "Cargo.toml": "Rust",
    "pom.xml": "Java",
    "build.gradle": "JVM",
    "build.gradle.kts": "JVM",
    "composer.json": "PHP",
    "Gemfile": "Ruby",
}
LOCKS = {
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "uv.lock",
    "poetry.lock",
    "requirements.lock",
    "go.sum",
    "Cargo.lock",
    "composer.lock",
    "Gemfile.lock",
}
BUILD_FILES = {"Dockerfile", "Containerfile", "Makefile", "CMakeLists.txt"}
TEST_FILES = {
    "pytest.ini",
    "tox.ini",
    "jest.config.js",
    "jest.config.ts",
    "vitest.config.ts",
}
MAX_EXPANDED = 384 * 1024**2
MAX_ENTRIES = 20_000
MAX_FACTS = 2000
MAX_MANIFEST = 2 * 1024**2
MAX_TEST_PROOF = 64 * 1024


def check_name(member):
    raw = member.orig_filename
    path = raw.removesuffix("/")
    if (
        len(path) > 1024
        or any(part in {"", ".", ".."} for part in path.split("/"))
        or "\\" in path
        or ":" in path
        or any(ord(c) < 32 for c in path)
    ):
        raise SourceError("ZIP에 안전하게 식별할 수 없는 파일 경로가 있습니다.")
    if member.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
        raise SourceError("ZIP은 Store 또는 Deflate 압축 형식이어야 합니다.")
    if member.flag_bits & 1:
        raise SourceError("암호화된 ZIP은 읽을 수 없습니다.")
    return path


def inspect_archive(path, commit=None):
    if path.stat().st_size > MAX_ARCHIVE:
        raise SourceError("ZIP 파일은 최대 96 MiB까지 등록할 수 있습니다.", 413)
    try:
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
            if (
                len(members) > MAX_ENTRIES
                or sum(m.file_size for m in members) > MAX_EXPANDED
            ):
                raise SourceError(
                    "ZIP의 파일 수 또는 압축 해제 크기가 제한을 초과합니다.", 413
                )
            return profile_members(archive, members, commit)
    except (
        zipfile.BadZipFile,
        EOFError,
        zlib.error,
        UnicodeDecodeError,
        NotImplementedError,
    ) as exc:
        raise SourceError(
            "ZIP 파일이 손상되었거나 지원하지 않는 압축 방식입니다."
        ) from exc


def manifest_details(name, content):
    if name == "package.json":
        data = json.loads(content)
        if not isinstance(data, dict):
            raise ValueError("package.json")
        engines, scripts = data.get("engines"), data.get("scripts")
        if isinstance(engines, dict) and isinstance(engines.get("node"), str):
            yield "런타임 버전 조건", engines["node"], "engines.node"
        if isinstance(scripts, dict):
            for key in ("build", "test", "start"):
                if isinstance(scripts.get(key), str) and scripts[key]:
                    yield (
                        {"build": "빌드", "test": "테스트", "start": "기동"}[key],
                        scripts[key],
                        f"scripts.{key}",
                    )
    elif name == "pyproject.toml":
        data = tomllib.loads(content.decode())
        project, build, tool = (
            data.get(key, {}) for key in ("project", "build-system", "tool")
        )
        if isinstance(project, dict) and isinstance(
            project.get("requires-python"), str
        ):
            yield (
                "런타임 버전 조건",
                project["requires-python"],
                "project.requires-python",
            )
        if isinstance(build, dict) and isinstance(build.get("build-backend"), str):
            yield "빌드", build["build-backend"], "build-system.build-backend"
        if isinstance(tool, dict) and "pytest" in tool:
            yield "테스트", "pytest", "tool.pytest"


def unittest_methods(path, content):
    if len(content) > MAX_TEST_PROOF:
        return None
    try:
        tree = ast.parse(content.decode("utf-8"), filename=path)
    except (SyntaxError, UnicodeDecodeError, ValueError, RecursionError):
        return None
    methods = []
    module = PurePosixPath(path).stem
    if not module.isidentifier():
        return None
    modules = {
        alias.asname or "unittest"
        for stmt in tree.body
        if isinstance(stmt, ast.Import)
        for alias in stmt.names
        if alias.name == "unittest"
    }
    bases = {
        alias.asname or alias.name
        for stmt in tree.body
        if isinstance(stmt, ast.ImportFrom) and stmt.module == "unittest"
        for alias in stmt.names
        if alias.name == "TestCase"
    }
    for node in tree.body:
        if not isinstance(node, ast.ClassDef) or not any(
            (
                isinstance(base, ast.Attribute)
                and base.attr == "TestCase"
                and isinstance(base.value, ast.Name)
                and base.value.id in modules
            )
            or (isinstance(base, ast.Name) and base.id in bases)
            for base in node.bases
        ):
            continue
        methods.extend(
            f"{module}.{node.name}.{method.name}"
            for method in node.body
            if isinstance(method, ast.FunctionDef) and method.name.startswith("test_")
        )
    return {"path": path, "methods": methods} if 0 < len(methods) <= 48 else None


def profile_members(archive, members, commit):
    seen, files, roots, runtimes = set(), {}, set(), set()
    facts, warnings = [], []
    contract_inputs = {"version": 1, "packages": [], "python_tests": []}
    links = 0
    wrapper = None

    def record(kind, value, origin, digest, field=None, inferred=False):
        if len(facts) >= MAX_FACTS:
            raise SourceError("프로필 근거 항목 수가 제한을 초과합니다.", 413)
        facts.append(
            {
                "kind": kind,
                "value": value[:4096].encode("utf-8", "replace").decode(),
                "truncated": len(value) > 4096,
                "path": origin,
                "file_sha256": digest,
                "field": field,
                "confidence": "inferred" if inferred else "observed",
            }
        )

    for member in sorted(members, key=lambda m: m.filename):
        origin = check_name(member)
        if origin in seen:
            raise SourceError("ZIP 안에 중복 경로가 있습니다.")
        seen.add(origin)
        relative = origin
        if commit:
            root, _, relative = origin.partition("/")
            if wrapper is None:
                wrapper = root
            if root != wrapper or not root.endswith("-" + commit):
                raise SourceError(
                    "GitHub ZIP의 루트와 요청한 commit이 일치하지 않습니다.", 502
                )
        if member.is_dir():
            continue
        mode = stat.S_IFMT(member.external_attr >> 16)
        if mode == stat.S_IFLNK:
            links += 1
            continue
        if mode not in (0, stat.S_IFREG) or not relative:
            raise SourceError("ZIP에 지원하지 않는 파일 형식이 있습니다.")
        filename = PurePosixPath(relative)
        name = filename.name
        inspect = not set(filename.parts) & {"node_modules", "vendor", ".git"}
        parse = (
            inspect
            and name in {"pyproject.toml", "package.json"}
            and member.file_size <= MAX_MANIFEST
        )
        with archive.open(member) as stream:
            if parse:
                content = stream.read(MAX_MANIFEST + 1)
                digest = hashlib.sha256(content).hexdigest()
            else:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
        files[relative] = digest
        if not inspect:
            continue
        if name in MANIFESTS:
            runtime = MANIFESTS[name]
            runtimes.add(runtime)
            roots.add(str(filename.parent))
            record("Manifest", name, origin, digest)
            record("런타임", runtime, origin, digest, inferred=True)
            if relative == "requirements.txt":
                contract_inputs["requirements"] = True
        if name in LOCKS:
            record("Lockfile", name, origin, digest)
        if name in BUILD_FILES | TEST_FILES:
            record("빌드" if name in BUILD_FILES else "테스트", name, origin, digest)
        if parse:
            try:
                details = list(manifest_details(name, content))
            except (ValueError, RecursionError):
                warnings.append(f"{origin} 내용을 해석할 수 없어 경로만 기록했습니다.")
            else:
                for kind, value, field in details:
                    record(kind, value, origin, digest, field)
            if name == "package.json":
                contract_inputs["packages"].append(
                    package_contract_input(relative, content)
                )
        elif (
            relative.startswith("tests/test_")
            and relative.endswith(".py")
            and member.file_size <= MAX_TEST_PROOF
        ):
            proof = unittest_methods(relative, archive.read(member))
            if proof:
                contract_inputs["python_tests"].append(proof)
        elif inspect and name in {"pyproject.toml", "package.json"}:
            warnings.append(
                f"{origin} 크기가 2 MiB를 넘어 선언 필드를 읽지 않았습니다."
            )
    if not files:
        raise SourceError("ZIP에서 일반 파일을 찾지 못했습니다.")
    if links:
        warnings.append(f"심볼릭 링크 {links}개는 따라가지 않았습니다.")
    tree = hashlib.sha256(
        json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return {
        "file_count": len(files),
        "runtimes": sorted(runtimes),
        "roots": sorted(roots),
        "tree_sha256": tree,
        "observations": facts,
        "warnings": warnings,
        "method": "static_source_metadata",
        "tool": "ai-devsecops-recovery",
        "tool_version": "0.1.0",
        "contract_inputs": contract_inputs,
    }


def isolated_profile(path, commit=None):
    import os
    import sys

    from .analysis.process import ProcessExecutionError, run_process

    try:
        result = run_process(
            [
                sys.executable,
                "-I",
                "-m",
                "ai_devsecops.recovery",
                str(path),
                *([commit] if commit else []),
            ],
            timeout_seconds=30,
            stdout_limit=16 * 1024**2,
            env={"PATH": os.defpath},
        )
    except ProcessExecutionError as exc:
        raise SourceError("ZIP 프로필 프로세스 실행 한도 초과", 422) from exc
    if result.returncode:
        raise SourceError("ZIP 프로필 프로세스 실패: " + result.stderr[-800:], 422)
    try:
        document = json.loads(result.stdout)
    except ValueError as exc:
        raise SourceError(
            "ZIP 프로필 프로세스의 결과를 확인할 수 없습니다.", 422
        ) from exc
    if "error" in document:
        raise SourceError(document["error"], document["status"])
    return document


if __name__ == "__main__":
    import resource
    import sys
    from pathlib import Path

    resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
    if sys.platform.startswith("linux"):
        resource.setrlimit(resource.RLIMIT_AS, (768 * 1024**2, 768 * 1024**2))
    try:
        print(
            json.dumps(
                inspect_archive(
                    Path(sys.argv[1]), sys.argv[2] if len(sys.argv) > 2 else None
                )
            )
        )
    except SourceError as exc:
        print(json.dumps({"error": str(exc), "status": exc.status}))
