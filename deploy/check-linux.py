"""Destructive only to a newly created canary workspace; restarts the idle Worker.

Run as root with worker.env loaded after the HTTP acceptance test. The specified
application run is read only. This verifies native isolation/recovery, not an
additional application baseline or approved candidate.
"""

import argparse
import json
import os
import secrets
import subprocess
import time
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx

from ai_devsecops.analysis.common import binding
from ai_devsecops.service import Runs
from ai_devsecops.worker.api import save_job
from ai_devsecops.worker.contracts import Contract
from ai_devsecops.worker.systemd import SystemdWorkspace
from ai_devsecops.worker.verify import evaluate
from ai_devsecops.worker.volume import JobVolume


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    runs = Runs(Path(os.environ["AI_DEVSECOPS_DATA_DIR"]))
    run = runs.get(args.run_id)
    assert run["status"] == "verified", "Complete application acceptance first"
    original = binding(run)
    receipt = {"scope": "native adapter and deployment recovery", "run_id": args.run_id}
    pin = os.environ["AI_DEVSECOPS_RUNTIME_SHA256"]
    os.environ["AI_DEVSECOPS_RUNTIME_SHA256"] = "0" * 64
    try:
        receipt["wrong_runtime"] = evaluate(runs.root, run, "baseline", check_only=True)
    finally:
        os.environ["AI_DEVSECOPS_RUNTIME_SHA256"] = pin
    assert (
        receipt["wrong_runtime"]["setup_required"]
        and not receipt["wrong_runtime"]["passed"]
    )
    receipt["preflight"] = evaluate(runs.root, run, "baseline", check_only=True)
    assert receipt["preflight"]["passed"]
    os.environ["AI_DEVSECOPS_WORKER_UNIT"] = "ai-devsecops-worker.service"
    with TemporaryDirectory(prefix="worker-", dir=runs.staging) as temporary:
        volume = JobVolume(temporary, 256)
        contract = Contract(tests=[{"argv": ["node", "--test"]}], memory_mb=256)
        sb = SystemdWorkspace(Path(temporary) / "sandbox", contract, pin)
        unit, started = sb.launch(
            ["node", "-e", "setInterval(()=>{},1000)"], ".", 60, {}, daemon=True
        )
        assert started.returncode == 0
        key = binding({"controller_recovery_canary": secrets.token_hex(16)})
        save_job(
            runs.root,
            key,
            {
                "job": key,
                "stage": "baseline",
                "state": "running",
                "scope": "injected controller journal for restart test",
            },
        )
        subprocess.run(
            ["systemctl", "restart", "ai-devsecops-worker.service"],
            check=True,
            timeout=30,
        )
        headers = {"Authorization": "Bearer " + os.environ["AI_DEVSECOPS_WORKER_TOKEN"]}
        with httpx.Client(
            base_url="http://127.0.0.1:8767", trust_env=False, headers=headers
        ) as api:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                try:
                    response = api.get("/jobs/" + key)
                    if response.status_code == 200:
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(0.2)
            else:
                raise RuntimeError("Worker did not recover the interrupted canary")
            interrupted = response.json()
        inactive = (
            subprocess.run(
                ["systemctl", "is-active", "--quiet", unit], check=False
            ).returncode
            != 0
        )
        receipt["restart"] = {
            "managed_unit_stopped": inactive,
            "mount_released": not os.path.ismount(temporary),
            "backing_file_removed": not volume.image.exists(),
            "interrupted_job": interrupted,
        }
        assert inactive and not os.path.ismount(temporary) and not volume.image.exists()
        assert interrupted["setup_required"] and not interrupted["passed"]
        sb.close()
    receipt["application_run_unchanged"] = binding(runs.get(args.run_id)) == original
    assert receipt["application_run_unchanged"]
    args.output.write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"passed": True, "receipt": str(args.output)}))


if __name__ == "__main__":
    main()
