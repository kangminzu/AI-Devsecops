"""Evidence-bound environment proposals. Source text is data, never authority.

The first automatic execution adapter supports npm projects. Other runtimes
remain discoverable without pretending that an execution adapter exists.
"""

import json
import re
import shlex
from pathlib import PurePosixPath

from .common import safe_path

BINARIES = {
    "tsc": ("typescript", "bin/tsc"),
    "vite": ("vite", "bin/vite.js"),
    "next": ("next", "dist/bin/next"),
    "ng": ("@angular/cli", "bin/ng.js"),
    "tsx": ("tsx", "dist/cli.mjs"),
    "jest": ("jest", "bin/jest.js"),
    "mocha": ("mocha", "bin/mocha.js"),
}


def commands(script, scripts, dependencies, cwd=".", seen=()):
    """Expand only sequential scripts and registered binaries, without a shell."""
    if not isinstance(script, str) or len(script) > 8000:
        raise ValueError("missing_script")
    result = []
    for part in script.split("&&"):
        if re.search(r"[;&|<>`\n$]", part):
            raise ValueError("unsupported_shell_syntax")
        argv = shlex.split(part)
        if not argv:
            raise ValueError("empty_command")
        if argv[0] == "cd" and len(argv) == 2:
            cwd = argv[1] if cwd == "." else cwd + "/" + argv[1]
            safe_path(cwd)
            continue
        if argv[0] == "npm":
            name = argv[2] if len(argv) == 3 and argv[1] == "run" else None
            if not name or name in seen or len(seen) >= 4 or cwd != ".":
                raise ValueError("unsupported_npm_script")
            result.extend(
                commands(scripts.get(name), scripts, dependencies, cwd, (*seen, name))
            )
            continue
        if argv[0] in BINARIES:
            package, entry = BINARIES[argv[0]]
            if package not in dependencies:
                raise ValueError("undeclared_script_tool:" + package)
            argv = ["node", "node_modules/" + package + "/" + entry, *argv[1:]]
        if argv[0] != "node":
            raise ValueError("unsupported_executable:" + argv[0])
        if any(a in {"-e", "--eval", "-p", "--print"} for a in argv):
            raise ValueError("inline_code_not_an_execution_recipe")
        result.append({"argv": argv, "cwd": cwd, "timeout_seconds": 300})
        if len(result) > 8:
            raise ValueError("script_budget_exceeded")
    return result


def package_contract_input(path, content):
    """Derive reviewable argv from the same manifest that supplied the profile."""
    draft = {
        "path": path,
        "build": [],
        "tests": [],
        "review": [],
        "node_requirement": None,
    }
    try:
        manifest = json.loads(content)
    except (ValueError, RecursionError):
        draft["review"].append(f"{path} JSON을 읽지 못했습니다. 실행 조건을 직접 확인하세요.")
        return draft
    if not isinstance(manifest, dict) or not isinstance(
        manifest.get("scripts", {}), dict
    ):
        draft["review"].append(
            f"{path}의 선언을 해석할 수 없습니다. 실행 조건을 직접 확인하세요."
        )
        return draft
    engines = manifest.get("engines")
    if isinstance(engines, dict) and isinstance(engines.get("node"), str):
        draft["node_requirement"] = engines["node"][:128]
    dependencies = set()
    for group in ("dependencies", "devDependencies"):
        entries = manifest.get(group, {})
        if isinstance(entries, dict):
            dependencies.update(entries)
        else:
            draft["review"].append(
                f"{path} {group} 필드가 객체가 아니므로 도구 선언에서 제외했습니다."
            )
    scripts = manifest.get("scripts", {})
    for name, target in (("build", "build"), ("test", "tests")):
        if name not in scripts:
            continue
        try:
            entries = commands(scripts[name], scripts, dependencies)
        except ValueError as exc:
            draft["review"].append(f"{path} scripts.{name} 자동 구성 보류 · {exc}")
            continue
        for command in entries:
            command["cwd"] = str(PurePosixPath(path).parent / command["cwd"])
        draft[target] = entries
    return draft
