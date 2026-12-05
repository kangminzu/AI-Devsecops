"""Verify only the two locally built reference binaries against the contract."""

import argparse
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BINARIES = (
    ROOT / "build" / "binary-demo",
    ROOT / "build" / "binary-demo-stripped",
)


def verify_binary(contract, binary):
    results = []
    for case in contract["cases"]:
        completed = subprocess.run(
            [str(binary), *case["argv"]],
            capture_output=True,
            text=True,
            check=False,
        )
        observed = {
            "exit_code": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }
        expected = {key: case[key] for key in ("exit_code", "stdout", "stderr")}
        results.append(
            {"id": case["id"], "passed": observed == expected, "observed": observed}
        )
    return {
        "binary": binary.name,
        "passed": all(r["passed"] for r in results),
        "cases": results,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--contract", type=Path, required=True)
    parser.add_argument(
        "--output-dir",
        type=Path,
        help="Write one receipt per fixed local reference binary",
    )
    args = parser.parse_args()

    contract = json.loads(args.contract.read_text())
    if not contract["cases"]:
        parser.error("The reference contract must contain at least one case.")
    results = [verify_binary(contract, binary) for binary in BINARIES]
    if args.output_dir:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        for result in results:
            name = Path(result["binary"]).name + ".json"
            (args.output_dir / name).write_text(json.dumps(result, indent=2) + "\n")
    print(
        json.dumps(
            {"passed": all(r["passed"] for r in results), "binaries": results}, indent=2
        )
    )
    raise SystemExit(0 if all(r["passed"] for r in results) else 1)


if __name__ == "__main__":
    main()
