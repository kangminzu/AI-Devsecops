"""Resolve dependency artifacts with trusted tools, never repository install hooks.

Only sanitized dependency metadata goes to pip/npm. Submitted source, package
scripts, config files and credentials are not present in the resolver directory.
Build/test/start subsequently execute in an isolated provider.
"""

import json
import os
import re
import shutil

from .common import sha
from .coordinates import normalize_purl
from .process import ExecutionTimedOut, run_process


def npm_step(argv, destination, environment, stage, cancel_event):
    """Preserve a bounded diagnostic instead of losing npm's error on timeout."""
    try:
        result = run_process(
            argv,
            cwd=destination,
            env=environment,
            timeout_seconds=600,
            cancel_event=cancel_event,
        )
    except ExecutionTimedOut as exc:
        (destination / (stage + ".log")).write_text(
            exc.result.stdout + exc.result.stderr
        )
        raise ValueError(
            f"SETUP_REQUIRED: npm {stage} exceeded 600 seconds; "
            "check registry/proxy connectivity. " + exc.result.stderr[-800:]
        ) from exc
    (destination / (stage + ".log")).write_text(result.stdout + result.stderr)
    if result.returncode:
        raise ValueError(
            f"SETUP_REQUIRED: npm {stage} failed: " + result.stderr[-1600:]
        )
    return result


def resolver_environment(work):
    environment = {
        "PATH": os.environ.get("PATH", os.defpath),
        "LANG": "en_US.UTF-8",
        "HOME": str(work),
        "TMPDIR": str(work),
        "CI": "true",
        "PIP_CONFIG_FILE": os.devnull,
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
    }
    # The app may run behind a managed local network proxy. Keep that
    # operator-provided transport configuration while still replacing npm/pip
    # config files and excluding repository-controlled environment variables.
    proxy_names = (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "NPM_CONFIG_PROXY",
        "NPM_CONFIG_HTTP_PROXY",
        "NPM_CONFIG_HTTPS_PROXY",
        "NPM_CONFIG_NOPROXY",
        "npm_config_proxy",
        "npm_config_http_proxy",
        "npm_config_https_proxy",
        "npm_config_noproxy",
    )
    environment.update(
        {name: os.environ[name] for name in proxy_names if name in os.environ}
    )
    return environment


def validate_npm_lock(value):
    if isinstance(value, dict):
        if value.get("link") is True:
            raise ValueError("Linked npm artifacts need a reviewed workspace adapter")
        url = value.get("resolved")
        if url and (
            not isinstance(url, str)
            or not url.startswith("https://registry.npmjs.org/")
        ):
            raise ValueError(
                "SETUP_REQUIRED: npm lock contains a non-registry artifact"
            )
        for child in value.values():
            validate_npm_lock(child)
    elif isinstance(value, list):
        for child in value:
            validate_npm_lock(child)


def validate_npm_overrides(value, declared):
    if isinstance(value, dict):
        for name, child in value.items():
            if not isinstance(name, str) or re.search(
                r"(?:file:|git|https?:|workspace:|[\\\\])", name
            ):
                raise ValueError("Invalid npm override name")
            validate_npm_overrides(child, declared)
    elif isinstance(value, str) and value.startswith("$") and value[1:] in declared:
        return
    elif not isinstance(value, str) or re.search(
        r"(?:file:|git|https?:|workspace:|[\\\\/])", value
    ):
        raise ValueError("Non-registry npm override refused")


def resolve_node(
    files, contract, destination, cancel_event=None, *, lock_only=True, cache=None
):
    destination = destination.resolve()
    destination.mkdir(parents=True)
    package = json.loads(files["package.json"])
    sanitized = {
        key: package[key]
        for key in (
            "name",
            "version",
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "overrides",
        )
        if key in package
    }
    declared = {
        name
        for group in ("dependencies", "devDependencies", "optionalDependencies")
        for name in sanitized.get(group, {})
    }
    validate_npm_overrides(sanitized.get("overrides", {}), declared)
    for group in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in sanitized.get(group, {}).items():
            if not re.fullmatch(
                r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+", name, re.IGNORECASE
            ):
                raise ValueError("Invalid npm dependency name")
            if not isinstance(spec, str) or re.search(
                r"(?:file:|git|https?:|workspace:|[\\/])", spec
            ):
                raise ValueError(
                    "SETUP_REQUIRED: non-registry npm dependency needs reviewed packaging"
                )
    (destination / "package.json").write_text(json.dumps(sanitized))
    # Existing npm locks are preserved only when all artifact origins are the registry.
    lock = files.get("package-lock.json") or files.get("npm-shrinkwrap.json")
    if lock:
        document = json.loads(lock)
        validate_npm_lock(document)
        root_package = document.get("packages", {}).get("")
        if not isinstance(root_package, dict) or any(
            root_package.get(group, {}) != sanitized.get(group, {})
            for group in ("dependencies", "devDependencies", "optionalDependencies")
        ):
            raise ValueError(
                "SETUP_REQUIRED: npm manifest and lockfile dependency declarations differ"
            )
        (destination / "package-lock.json").write_bytes(lock)
    npm = shutil.which("npm")
    if (not lock or not lock_only) and not npm:
        raise ValueError("SETUP_REQUIRED: npm is not installed")
    for name in ("user.npmrc", "global.npmrc"):
        (destination / name).write_text("")
    common = [
        "--ignore-scripts",
        # Some supported upstream applications intentionally pin packages from
        # adjacent framework generations.  We still resolve only from the
        # public registry and never run lifecycle scripts; legacy peer
        # resolution prevents npm's solver from rejecting an otherwise
        # inspectable lockfile.
        "--legacy-peer-deps",
        "--no-audit",
        "--no-fund",
        "--registry=https://registry.npmjs.org",
        f"--userconfig={destination / 'user.npmrc'}",
        f"--globalconfig={destination / 'global.npmrc'}",
        f"--cache={cache or destination / 'cache'}",
        "--prefer-offline",
        "--git=/usr/bin/false",
        "--fetch-retries=1",
        "--fetch-timeout=30000",
    ]
    environment = resolver_environment(destination)
    if not lock:
        npm_step(
            [npm, "install", "--package-lock-only", *common],
            destination,
            environment,
            "lock-resolution",
            cancel_event,
        )
    if not lock_only:
        npm_step(
            [npm, "ci", *common],
            destination,
            environment,
            "artifact-extraction",
            cancel_event,
        )
    total, count = 0, 0
    module_root = destination / "node_modules"
    for count, entry in enumerate(module_root.rglob("*"), 1):
        if entry.is_symlink():
            if not entry.resolve().is_relative_to(module_root):
                raise ValueError("npm artifact symlink escaped dependency root")
        elif entry.is_file():
            total += entry.stat().st_size
        elif not entry.is_dir():
            raise ValueError("npm artifact contains a special file")
        if count > 100000 or total > 1024**3:
            raise ValueError("npm artifact budget exceeded")
    document = json.loads((destination / "package-lock.json").read_text())
    validate_npm_lock(document)
    if document.get("lockfileVersion") not in {2, 3} or not isinstance(
        document.get("packages"), dict
    ):
        raise ValueError(
            "SETUP_REQUIRED: npm lockfile v2/v3 with package inventory is required"
        )
    packages = []
    for path, data in document.get("packages", {}).items():
        if path and data.get("version"):
            package_name = data.get("name") or path.split("node_modules/")[-1]
            packages.append(
                {
                    "path": path,
                    "name": package_name,
                    "version": data["version"],
                    "optional": bool(data.get("optional")),
                    "integrity": data.get("integrity"),
                    "ecosystem": "npm",
                    "purl": normalize_purl(package_name, data["version"], "npm").purl,
                    "source_url": data.get("resolved"),
                }
            )
    return {
        "manager": "npm",
        "packages": packages,
        "registry": "https://registry.npmjs.org",
        "install_hooks_executed": False,
        "artifacts_installed": not lock_only,
        "lock_sha256": sha((destination / "package-lock.json").read_bytes()),
    }
