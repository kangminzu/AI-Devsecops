#!/usr/bin/env python3
"""Test the installed wheel with repository fixtures, without importing the checkout.

Invoke with the installed environment's Python using -I. Only the declared
runtime and scanner paths survive from AI_DEVSECOPS_* service settings.
"""

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import ai_devsecops


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--junitxml", type=Path, required=True)
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[1]
    installed = Path(ai_devsecops.__file__).resolve()
    if installed.is_relative_to(source):
        raise RuntimeError(
            "Use a separate wheel installation, not an editable checkout"
        )
    report = args.junitxml.resolve()
    report.parent.mkdir(parents=True, exist_ok=True)
    allowed = {
        "AI_DEVSECOPS_RUNTIME_IMAGE",
        "AI_DEVSECOPS_RUNTIME_SHA256",
        "AI_DEVSECOPS_TRIVY_BIN",
    }
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("AI_DEVSECOPS_") or k in allowed
    }
    with TemporaryDirectory(prefix="ai-devsecops-tests-") as temporary:
        root = Path(temporary)
        shutil.copytree(
            source / "tests",
            root / "tests",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        (root / "experiments").mkdir()
        shutil.copyfile(
            source / "experiments/cases.json", root / "experiments/cases.json"
        )
        (root / "examples").mkdir()
        shutil.copyfile(source / "examples/npm-demo.zip", root / "examples/npm-demo.zip")
        (root / "pytest.ini").write_text(
            "[pytest]\npythonpath = .\ntestpaths = tests\n"
        )
        return subprocess.run(
            [sys.executable, "-I", "-m", "pytest", "-q", "--junitxml=" + str(report)],
            cwd=root,
            env=env,
            check=False,
        ).returncode


if __name__ == "__main__":
    sys.exit(main())
