#!/usr/bin/env python3
"""Exercise the public API against an installed deployment, preserving evidence.

The only approval performed is for a run created by this harness from the
specified fixture or GitHub commit. Its cookie checkpoint is private and
excluded from evidence. A candidate failure remains a failure in the run.
"""

import argparse
import hashlib
import io
import json
import os
import ssl
import time
import zipfile
from pathlib import Path

import httpx


def matches_input(saved, requested):
    """Compare supplied fields while allowing server-populated defaults."""
    if isinstance(requested, dict):
        return isinstance(saved, dict) and all(
            key in saved and matches_input(saved[key], value)
            for key, value in requested.items()
        )
    if isinstance(requested, list):
        return (
            isinstance(saved, list)
            and len(saved) == len(requested)
            and all(matches_input(a, b) for a, b in zip(saved, requested))
        )
    return saved == requested


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:18766")
    parser.add_argument("--fixture", type=Path, default=Path("examples/npm-demo"))
    parser.add_argument("--github", help="Public GitHub repository URL")
    parser.add_argument("--ref", default="")
    parser.add_argument(
        "--package", default="lodash", help="Reviewed direct dependency"
    )
    parser.add_argument("--cve", help="Select an eligible candidate for this CVE")
    parser.add_argument(
        "--expected-status",
        choices=["verified", "candidate_failed"],
        default="verified",
    )
    parser.add_argument(
        "--contract", type=Path, default=Path("examples/demo-contract.json")
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source-repair", action="store_true")
    parser.add_argument("--source-file", action="append", default=[])
    parser.add_argument(
        "--ca", type=Path, help="Explicit CA for internal VM HTTPS acceptance"
    )
    parser.add_argument(
        "--stop-after", choices=["plan", "baseline", "verify"], default="verify"
    )
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    checkpoint = args.output / ".client.json"

    def save(name, value):
        (args.output / (name + ".json")).write_text(
            json.dumps(value, ensure_ascii=False, indent=2) + "\n"
        )

    verify = ssl.create_default_context(cafile=str(args.ca)) if args.ca else True
    with httpx.Client(
        base_url=args.url, trust_env=False, timeout=7200, verify=verify
    ) as api:

        def wait_job(run):
            deadline = time.monotonic() + 7500
            while (run.get("job") or {}).get("state") in {
                "queued",
                "running",
                "cancelling",
            }:
                if time.monotonic() > deadline:
                    raise TimeoutError("Durable job did not finish")
                time.sleep(1)
                response = api.get("/api/runs/" + run["run_id"])
                if response.status_code == 503:
                    continue
                response.raise_for_status()
                run = response.json()
            return run

        if checkpoint.exists():
            state = json.loads(checkpoint.read_text())
            if state["url"] != args.url:
                raise ValueError("Checkpoint belongs to a different server")
            api.cookies.update(state["cookies"])
            rid = state["run_id"]
        else:
            if args.github:
                response = api.post(
                    "/api/runs/github",
                    json={"repository": args.github, "ref": args.ref},
                )
            else:
                data = io.BytesIO()
                with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
                    for path in sorted(args.fixture.rglob("*")):
                        if path.is_file() and "node_modules" not in path.parts:
                            archive.write(
                                path, path.relative_to(args.fixture).as_posix()
                            )
                response = api.post(
                    "/api/runs/zip",
                    params={"filename": "native-acceptance.zip"},
                    headers={"content-type": "application/zip"},
                    content=data.getvalue(),
                )
            response.raise_for_status()
            run = response.json()
            rid = run["run_id"]
            with checkpoint.open("x") as stream:
                os.fchmod(stream.fileno(), 0o600)
                json.dump(
                    {"url": args.url, "run_id": rid, "cookies": dict(api.cookies)},
                    stream,
                )
            run = wait_job(run)
            if not args.github:
                assert (
                    run["source"]["sha256"]
                    == hashlib.sha256(data.getvalue()).hexdigest()
                )
            elif len(args.ref) == 40:
                assert run["source"]["commit"] == args.ref
            rid = run["run_id"]
            save("intake", run)

        def action(name, **extra):
            response = api.post(
                f"/api/runs/{rid}/actions", json={"action": name, **extra}
            )
            response.raise_for_status()
            run = wait_job(response.json())
            attempt = len(list(args.output.glob(name + "-attempt-*.json"))) + 1
            save(f"{name}-attempt-{attempt}", run)
            save(name, run)
            print(
                json.dumps(
                    {
                        "action": name,
                        "run_id": rid,
                        "status": run["status"],
                        "error": run.get("error"),
                    },
                    ensure_ascii=False,
                ),
                flush=True,
            )
            return run

        run = wait_job(api.get("/api/runs/" + rid).json())
        if args.github:
            assert run["source"]["repository"] == args.github
            assert run["source"]["ref"] == args.ref
        if not run.get("analysis"):
            run = action("scan")
            assert run["analysis"]["complete"] and run["analysis"]["candidates"], run
        if not run.get("plan"):
            choice = {}
            if args.cve:
                candidate = next(
                    c
                    for c in run["analysis"]["candidates"]
                    if c["target"]["package"] == args.package
                    and c["target"]["cve_id"] == args.cve
                )
                choice = {"candidate_id": candidate["id"]}
            run = action("plan", **choice)
            assert run["status"] == "plan_ready", run
        if args.source_repair and not run["plan"].get("source_proposal"):
            run = action("repair", source_patch={"mode": "rules"})
            assert run["plan"].get("source_proposal"), run.get("error")
        diff = api.get(f"/api/runs/{rid}/diff")
        diff.raise_for_status()
        (args.output / "approved.diff").write_text(diff.text)
        if args.stop_after == "plan":
            return
        contract = json.loads(args.contract.read_text())
        if not matches_input(run.get("contract"), contract):
            run = action("contract", contract=contract)
        if not (run.get("baseline") or {}).get("passed"):
            run = action("baseline")
        assert run["baseline"]["passed"], run.get("baseline")
        assert run["baseline"]["sandbox"]["provider"] == "systemd"
        if args.stop_after == "baseline":
            return
        if not run.get("approval"):
            # Check the complete declared patch scope before approving this fixture.
            expected = (
                {"requirements.txt", "ai-devsecops-python.lock"}
                if run["plan"]["target"].get("ecosystem") == "PyPI"
                else {"package.json", "package-lock.json"}
            )
            assert set(run["plan"]["changes"]) == expected | set(args.source_file)
            assert run["plan"]["target"]["package"] == args.package
            if args.cve:
                assert run["plan"]["target"]["cve_id"] == args.cve
            run = action("approve", approval_hash=run["approval_hash"])
        if run["status"] not in {"verified", "candidate_failed"}:
            run = action("verify")
        save("final", run)
        assert run["status"] == args.expected_status, run.get("candidate")
        assert run["candidate"]["comparison"]["passed"], run.get("candidate")
        assert run["candidate"]["runtime_sha256"] == run["baseline"]["runtime_sha256"]
        assert (
            run["candidate"]["security"]["db_sha256"]
            == run["baseline"]["security"]["db_sha256"]
        )
        with httpx.Client(
            base_url=args.url, trust_env=False, verify=verify
        ) as outsider:
            checks = {
                "outsider_list_empty": outsider.get("/api/runs").json() == [],
                "shared_read": outsider.get("/api/runs/" + rid).status_code == 200,
                "outsider_write_blocked": outsider.post(
                    f"/api/runs/{rid}/actions", json={"action": "scan"}
                ).status_code
                == 403,
                "owner_visible": rid
                in {r["run_id"] for r in api.get("/api/runs").json()},
                "csrf_blocked": api.post(
                    f"/api/runs/{rid}/actions",
                    json={"action": "scan"},
                    headers={"Origin": "https://unrelated.invalid"},
                ).status_code
                == 403,
            }
        save("access", checks)
        assert all(checks.values()), checks
        save("final", run)
        save(
            "manifest",
            {
                path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                for path in sorted(args.output.iterdir())
                if path.is_file()
                and not path.name.startswith(".")
                and path.name != "manifest.json"
            },
        )


if __name__ == "__main__":
    main()
