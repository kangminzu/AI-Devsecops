"""Export a self-contained audit bundle, excluding credentials and scanner DB bytes."""

import argparse
import json
import os
import re
from pathlib import Path

from .analysis.common import binding, sha
from .analysis.judge import judge
from .analysis.remediation import compare_security
from .analysis.storage import json_bytes, load
from .jobs import Jobs
from .service import Runs
from .sources import sha256_file


def digests(value):
    if isinstance(value, dict):
        for item in value.values():
            yield from digests(item)
    elif isinstance(value, list):
        for item in value:
            yield from digests(item)
    elif isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value):
        yield value


def export(root, run, output):
    # Refuse to mix records from two runs or overwrite a prior evidence bundle.
    output.mkdir(parents=True, exist_ok=False)
    files = {"run.json": json_bytes(run), "claim-judge.json": json_bytes(judge(run))}
    runs = Runs(root)
    queue = Jobs(runs)
    with runs.connect() as conn:
        job_ids = [
            r[0]
            for r in conn.execute(
                "SELECT id FROM jobs WHERE run_id=? ORDER BY created", (run["run_id"],)
            )
        ]
    jobs = [
        {
            **queue.public(queue.get(identity)),
            "input_hash": queue.get(identity)["input_hash"],
        }
        for identity in job_ids
    ]
    files["jobs.json"] = json_bytes(jobs)
    baseline, candidate = run.get("baseline") or {}, run.get("candidate") or {}
    if baseline.get("security") and candidate.get("security"):
        files["security-comparison.json"] = json_bytes(
            {
                "derivation": "Same security policy applied to stored installed-inventory scans; does not override execution failure",
                "baseline_sha256": binding(baseline),
                "candidate_sha256": binding(candidate),
                "execution_status": run["status"],
                "result": compare_security(
                    baseline["security"], candidate["security"], run["plan"]
                ),
            }
        )
    if run.get("plan"):
        files["diff.patch"] = load(root, run["plan"]["diff_sha256"])
    pending, visited = set(digests(run)) | set(digests(jobs)), set()
    while pending:
        key = pending.pop()
        if key in visited:
            continue
        visited.add(key)
        if (root / "objects" / key).is_file():
            content = load(root, key)
            files["objects/" + key] = content
            try:
                pending.update(set(digests(json.loads(content))) - visited)
            except (ValueError, UnicodeDecodeError):
                pass
    snapshot = root / "snapshots" / (run["source"]["sha256"] + ".zip")
    if snapshot.is_file():
        if sha256_file(snapshot) != run["source"]["sha256"]:
            raise ValueError("Source snapshot digest mismatch")
        files["source.zip"] = snapshot.read_bytes()
    for name, content in files.items():
        dest = output / name
        dest.parent.mkdir(exist_ok=True)
        dest.write_bytes(content)
    manifest = {
        "run_id": run["run_id"],
        "status": run["status"],
        "scope": "Recorded evidence; hashes detect changes but are not third-party signatures",
        "files": {
            name: {"sha256": sha(content), "bytes": len(content)}
            for name, content in files.items()
        },
    }
    (output / "manifest.json").write_bytes(json_bytes(manifest))
    return manifest


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    runs = Runs(Path(os.getenv("AI_DEVSECOPS_DATA_DIR", "data")))
    result = export(runs.root, runs.get(args.run), args.output)
    print(
        json.dumps(
            {
                "run_id": result["run_id"],
                "files": len(result["files"]),
                "output": str(args.output),
            }
        )
    )


if __name__ == "__main__":
    main()
