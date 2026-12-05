#!/usr/bin/env python3
"""Dedicated Linux VM only: lose a live Worker's response and cancel connection.

Uses an existing test-owned lodash run without approval. The Worker and its
sandbox are real; only the caller's HTTP responses are fault-injected. Queue
startup must recover the persisted attempt before accepting more work.
"""

import argparse
import json
import os
import re
import subprocess
import threading
import time
from pathlib import Path
from unittest.mock import patch

import httpx

from ai_devsecops import dispatch
from ai_devsecops.jobs import Jobs
from ai_devsecops.operations import Decision, Workflow, cancel_worker
from ai_devsecops.retention import delete_run
from ai_devsecops.service import Runs
from ai_devsecops.worker.contracts import Contract


def command(argv):
    return subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    assert os.geteuid() == 0 and os.uname().sysname == "Linux"
    os.umask(0o007)  # Match the shared store's service group ownership.
    args.output.mkdir(parents=True, exist_ok=True)
    runs = Runs(Path(os.environ["AI_DEVSECOPS_DATA_DIR"]))
    os.setgid(runs.root.stat().st_gid)
    run = runs.get(args.run_id)
    assert run["plan"]["target"]["package"] == "lodash" and not run.get("approval")
    assert run["source"]["kind"] == "zip"
    with runs.connect() as conn:
        assert (
            conn.execute(
                "SELECT count(*) FROM jobs WHERE state IN ('queued','running','cancelling')"
            ).fetchone()[0]
            == 0
        )
    command(["systemctl", "stop", "ai-devsecops-queue"]).check_returncode()
    queue = Jobs(runs)
    real_client = httpx.Client
    worker_results = []
    observed = []
    background = []
    job = None

    def processes():
        return command(
            ["pgrep", "-a", "-u", "65532", "-f", "DISCONNECT_CANARY_STARTED"]
        )

    class DroppedResponse:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def post(self, url, **kwargs):
            if not url.endswith("/jobs"):
                raise httpx.ConnectError("Injected cancellation connection outage")

            def submit():
                with real_client(timeout=240, trust_env=False) as client:
                    response = client.post(url, **kwargs)
                    response.raise_for_status()
                    worker_results.append(response.json())

            thread = threading.Thread(target=submit)
            background.append(thread)
            thread.start()
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                result = processes()
                if result.returncode == 0:
                    observed.append(result.stdout.strip())
                    raise httpx.ReadError(
                        "Injected lost response after native process started"
                    )
                time.sleep(0.25)
            raise AssertionError("Native canary did not start")

    try:
        contract = Contract(
            tests=[
                {
                    "argv": [
                        "node",
                        "-e",
                        "console.log('DISCONNECT_CANARY_STARTED');require('child_process').spawn(process.execPath,['-e','setInterval(()=>{},1000)']);setInterval(()=>{},1000)",
                    ],
                    "timeout_seconds": 180,
                }
            ],
            memory_mb=256,
            disk_mb=512,
        )
        Workflow(runs).apply(
            args.run_id, Decision(action="contract", contract=contract)
        )
        job = queue.enqueue(args.run_id, Decision(action="baseline"), "acceptance")
        with patch("ai_devsecops.operations.httpx.Client", DroppedResponse):
            try:
                queue.execute(queue.claim())
            except dispatch.RecoveryRequired:
                pass
            else:
                raise AssertionError("Unconfirmed Worker must not finish the job")
        assert observed and processes().returncode == 0
        pending = runs.get(args.run_id)
        assert (
            pending["status"] == "cleanup_pending" and pending.get("approval") is None
        )
        assert queue.get(job["id"])["state"] == "cancelling"
        try:
            delete_run(runs, args.run_id)
        except dispatch.RecoveryRequired:
            pass
        else:
            raise AssertionError("Deletion must wait for cleanup")
        (args.output / "pending.json").write_text(
            json.dumps(
                {
                    "run": pending,
                    "dispatches": dispatch.pending(runs.root),
                    "job": queue.public(queue.get(job["id"])),
                },
                indent=2,
            )
            + "\n"
        )
        command(["systemctl", "start", "ai-devsecops-queue"]).check_returncode()
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            if queue.get(job["id"])["state"] == "interrupted":
                break
            time.sleep(0.5)
        assert queue.get(job["id"])["state"] == "interrupted"
        for thread in background:
            thread.join(10)
            assert not thread.is_alive()
        assert len(worker_results) == 1
        receipt = worker_results[0]
        assert (
            receipt["cancelled"]
            and receipt["cleanup"]["passed"]
            and receipt["sandbox_cleanup"]["passed"]
        )
        assert not dispatch.pending(runs.root) and processes().returncode == 1
        units = json.loads(
            command(
                ["systemctl", "list-units", "--all", "--output=json", "--no-pager"]
            ).stdout
        )
        units = [
            r["unit"]
            for r in units
            if re.fullmatch(r"ai-devsecops-[a-f0-9]{24}\.service", r["unit"])
        ]
        mounts = [
            line
            for line in command(["findmnt", "-rn", "-o", "TARGET"]).stdout.splitlines()
            if "/incoming/worker-" in line
        ]
        assert not units and not mounts
        final = runs.get(args.run_id)
        assert final["status"] == "interrupted" and final.get("approval") is None
        (args.output / "recovered.json").write_text(json.dumps(final, indent=2) + "\n")
        (args.output / "worker.json").write_text(json.dumps(receipt, indent=2) + "\n")
        summary = {
            "run_id": args.run_id,
            "execution_id": job["id"],
            "observed_native_process": observed,
            "unconfirmed_deletion_blocked": True,
            "recovered_by_queue_service": True,
            "remaining_units": units,
            "remaining_mounts": mounts,
            "status": final["status"],
        }
        (args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(summary))
    finally:
        if job:
            cancel_worker(runs.get(args.run_id), "baseline", job["id"], wait=True)
        command(["systemctl", "start", "ai-devsecops-queue"]).check_returncode()


if __name__ == "__main__":
    main()
