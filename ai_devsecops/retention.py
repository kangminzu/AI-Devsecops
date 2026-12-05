"""Explicit deletion and bounded retention with reachability-based evidence GC."""

import json
import re
import time
from datetime import UTC, datetime, timedelta

from .admission import store_access
from .analysis.storage import load
from .dispatch import require_settled
from .jobs import Jobs, run_lock
from .sources import SourceError


def delete_run(runs, rid):
    with run_lock(runs, rid):
        require_settled(runs.root, rid)
        if Jobs(runs).latest(rid, active=True):
            raise SourceError("실행 요청을 취소하고 정리가 끝난 뒤 삭제하세요.", 409)
        with runs.connect() as conn:
            conn.execute("DELETE FROM jobs WHERE run_id=?", (rid,))
            conn.execute("DELETE FROM run_workspaces WHERE run_id=?", (rid,))
            conn.execute("DELETE FROM runs WHERE id=?", (rid,))
    return {"deleted": True, "run_id": rid, "storage_cleanup": "next_retention_cycle"}


def collect(runs, days=None):
    with store_access(runs.root, exclusive=True):
        require_settled(runs.root)
        if days is not None:
            if not 1 <= days <= 365:
                raise ValueError("보존 기간은 1~365일입니다.")
            cutoff = (datetime.now(UTC) - timedelta(days=days)).isoformat()
            with runs.connect() as conn:
                expired = [
                    r[0]
                    for r in conn.execute(
                        "SELECT id FROM runs WHERE created<?", (cutoff,)
                    )
                ]
            for rid in expired:
                if not Jobs(runs).latest(rid, active=True):
                    delete_run(runs, rid)
        with runs.connect() as conn:
            documents = [
                json.loads(r[0]) for r in conn.execute("SELECT document FROM runs")
            ]
            job_receipts = [
                r[0]
                for r in conn.execute(
                    "SELECT receipt_sha256 FROM jobs WHERE receipt_sha256 IS NOT NULL"
                )
            ]
        identifiers = {d["run_id"] for d in documents}
        referenced = set()

        def visit(value):
            if isinstance(value, dict):
                for item in value.values():
                    visit(item)
            elif isinstance(value, list):
                for item in value:
                    visit(item)
            elif isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value):
                referenced.add(value)

        visit(documents)
        visit(job_receipts)
        removed = 0
        for path in (runs.root / "worker-jobs").glob("*"):
            if not re.fullmatch("[a-f0-9]{64}", path.name):
                continue
            record = json.loads(path.read_text())
            if record.get("run_id") not in identifiers:
                path.unlink()
                removed += 1
            else:
                visit(record)
        for path in (runs.root / "advisories").glob("*.json"):
            visit(json.loads(path.read_text()))  # public advisory cache only
        # Resolution caches may contain submitted project names; do not extend
        # their lifetime independently of the run's evidence references.
        for path in (runs.root / "resolved").glob("*"):
            if path.is_file():
                path.unlink()
        checked = set()
        while pending := referenced - checked:
            for digest in pending:
                checked.add(digest)
                path = runs.root / "objects" / digest
                if path.is_file():
                    try:
                        visit(json.loads(load(runs.root, digest)))
                    except (ValueError, UnicodeError):
                        pass
        for directory in ("objects", "snapshots", "intake", "worker-cancellations"):
            for path in (runs.root / directory).glob("*"):
                if not path.is_file() or path.is_symlink():
                    continue
                if directory == "intake":
                    keep = path.name in identifiers
                elif directory == "worker-cancellations":
                    with runs.connect() as conn:
                        keep = bool(
                            conn.execute(
                                "SELECT 1 FROM jobs WHERE id=? AND state IN ('queued','running','cancelling')",
                                (path.name,),
                            ).fetchone()
                        )
                    keep = keep or time.time() - path.stat().st_mtime < 7 * 86400
                else:
                    keep = path.stem in referenced
                if not keep:
                    path.unlink()
                    removed += 1
        return {
            "removed_files": removed,
            "remaining_runs": len(documents),
            "retention_days": days,
            "backup_scope": "independent backups must follow the same operator retention policy",
        }
