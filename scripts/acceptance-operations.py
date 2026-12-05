#!/usr/bin/env python3
"""Exercise actual Worker cancellation and queue crash recovery on the dedicated Lima VM.

Input must be the private checkpoint of this repository's test-owned npm run,
stopped after plan. Never use this on a shared production node.
"""

import argparse
import json
import os
import re
import ssl
import subprocess
import time
from pathlib import Path

import httpx


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--lima-home", type=Path, required=True)
    parser.add_argument("--vm", default="ai-devsecops")
    args = parser.parse_args()
    saved = json.loads((args.directory / ".client.json").read_text())
    rid = saved["run_id"]
    route = "/api/runs/" + rid

    def save(name, value):
        (args.directory / (name + ".json")).write_text(
            json.dumps(value, indent=2) + "\n"
        )

    def node(argv):
        return subprocess.run(
            ["limactl", "shell", "--workdir=/tmp", args.vm, *argv],
            env={**os.environ, "LIMA_HOME": str(args.lima_home.resolve())},
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def wait_for_process():
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            result = node(
                ["pgrep", "-a", "-u", "65532", "-f", "CANCELLATION_CANARY_STARTED"]
            )
            if result.returncode == 0:
                return result.stdout.strip()
            time.sleep(0.5)
        raise TimeoutError("Native cancellation canary did not start")

    def no_resources():
        result = node(
            ["systemctl", "list-units", "--all", "--output=json", "--no-pager"]
        )
        result.check_returncode()
        units = [
            r["unit"]
            for r in json.loads(result.stdout)
            if re.fullmatch(r"ai-devsecops-[a-f0-9]{24}\.service", r["unit"])
        ]
        mounts = node(["findmnt", "-rn", "-o", "TARGET"])
        mounts.check_returncode()
        active = [v for v in mounts.stdout.splitlines() if "/incoming/worker-" in v]
        assert not units and not active, (units, active)
        return {"remaining_transient_units": units, "remaining_job_mounts": active}

    context = ssl.create_default_context(cafile=str(args.ca))
    with httpx.Client(
        base_url=saved["url"],
        cookies=saved["cookies"],
        verify=context,
        trust_env=False,
        timeout=15,
    ) as api:
        run = api.get(route).json()
        assert run["plan"]["target"]["package"] == "lodash" and not run.get("approval")
        contract = {
            "provider": "systemd",
            "build": [],
            "tests": [
                {
                    "argv": [
                        "node",
                        "-e",
                        "console.log('CANCELLATION_CANARY_STARTED');require('child_process').spawn(process.execPath,['-e','setInterval(()=>{},1000)']);setInterval(()=>{},1000)",
                    ],
                    "timeout_seconds": 180,
                }
            ],
            "memory_mb": 256,
            "disk_mb": 512,
        }
        response = api.post(
            route + "/actions", json={"action": "contract", "contract": contract}
        )
        response.raise_for_status()
        response = api.post(route + "/actions", json={"action": "baseline"})
        assert response.status_code == 202
        identity = response.json()["job"]["id"]
        process = wait_for_process()
        with httpx.Client(
            base_url=saved["url"], verify=context, trust_env=False
        ) as outsider:
            assert outsider.post(route + f"/jobs/{identity}/cancel").status_code == 403
        response = api.post(route + f"/jobs/{identity}/cancel")
        response.raise_for_status()
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            response = api.get(route)
            if response.status_code == 503:
                time.sleep(0.5)
                continue
            response.raise_for_status()
            run = response.json()
            if run["job"]["state"] == "cancelled":
                break
            time.sleep(0.5)
        assert run["status"] == "cancelled" and run["job"]["state"] == "cancelled"
        assert (
            run["baseline"]["cancelled"]
            and run["baseline"]["cleanup"]["passed"]
            and run["baseline"]["sandbox_cleanup"]["passed"]
        )
        assert run.get("approval") is None
        save("cancelled", run)
        save("cancel-cleanup", {"observed_native_process": process, **no_resources()})
        response = api.post(route + f"/jobs/{identity}/retry")
        assert response.status_code == 202
        new_id = response.json()["id"]
        assert new_id != identity
        process = wait_for_process()
        killed = node(
            [
                "sudo",
                "systemctl",
                "kill",
                "--signal=SIGKILL",
                "--kill-whom=all",
                "ai-devsecops-queue.service",
            ]
        )
        killed.check_returncode()
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            response = api.get(route)
            if response.status_code == 503:
                time.sleep(0.5)
                continue
            response.raise_for_status()
            run = response.json()
            if run["job"]["state"] == "interrupted":
                break
            time.sleep(0.5)
        assert run["job"]["id"] == new_id and run["job"]["state"] == "interrupted"
        assert run["status"] == "interrupted" and run.get("approval") is None
        save("interrupted", run)
        save("restart-cleanup", {"observed_native_process": process, **no_resources()})
        assert api.get("/readyz").status_code == 200
        print(
            json.dumps(
                {
                    "run_id": rid,
                    "native_cancellation": "passed",
                    "queue_crash_recovery": "passed",
                    "status": run["status"],
                }
            )
        )


if __name__ == "__main__":
    main()
