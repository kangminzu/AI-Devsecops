import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import TypedDict
from uuid import uuid4

import httpx
from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context

from .admission import configured_limit, slot, storage_available
from .recovery import isolated_profile
from .sources import SourceError, download_github, sha256_file


class Intake(TypedDict, total=False):
    source: dict
    path: Path
    profile: dict
    error: str
    stage: str
    http_status: int


class Runs:
    def __init__(self, root: Path, github_transport=None):
        self.root = root.resolve()
        self.snapshots = self.root / "snapshots"
        self.snapshots.mkdir(parents=True, exist_ok=True)
        self.staging = self.root / "incoming"
        self.staging.mkdir(exist_ok=True)
        self.transport = github_transport
        with self.connect() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS runs (
                id TEXT PRIMARY KEY, created TEXT NOT NULL, title TEXT NOT NULL,
                kind TEXT NOT NULL, status TEXT NOT NULL, document TEXT NOT NULL)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS run_workspaces (
                run_id TEXT PRIMARY KEY REFERENCES runs(id), workspace TEXT NOT NULL)""")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS by_workspace ON run_workspaces(workspace)"
            )
            conn.execute("""CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
                action TEXT NOT NULL, request TEXT NOT NULL, actor TEXT NOT NULL,
                input_hash TEXT NOT NULL, state TEXT NOT NULL,
                created TEXT NOT NULL, started TEXT, finished TEXT,
                cancel_requested INTEGER NOT NULL DEFAULT 0, error TEXT,
                receipt_sha256 TEXT)""")
            conn.execute("""CREATE UNIQUE INDEX IF NOT EXISTS one_active_job
                ON jobs(run_id) WHERE state IN ('queued','running','cancelling')""")
            conn.execute("""CREATE TABLE IF NOT EXISTS service_health (
                name TEXT PRIMARY KEY, heartbeat REAL NOT NULL)""")
        graph = StateGraph(Intake)
        graph.add_node("snapshot", self.acquire)
        graph.add_node("profile", self.recover)
        graph.add_edge(START, "snapshot")
        graph.add_conditional_edges(
            "snapshot", lambda state: END if state.get("error") else "profile"
        )
        graph.add_edge("profile", END)
        self.graph = graph.compile()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.root / "runs.sqlite", timeout=15)
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def acquire(self, state):
        source = dict(state["source"])
        if source["kind"] == "github":
            try:
                with httpx.Client(
                    transport=self.transport,
                    proxy=None
                    if self.transport
                    else (os.getenv("HTTPS_PROXY") or os.getenv("https_proxy")),
                    trust_env=self.transport is None,
                    timeout=30,
                    headers={
                        "User-Agent": "AI-DevSecOps-Recovery",
                        "Accept-Encoding": "identity",
                    },
                ) as client:
                    download_github(source, state["path"], client)
            except SourceError as exc:
                return {
                    "source": source,
                    "error": str(exc),
                    "stage": "download" if source.get("commit") else "resolve_commit",
                    "http_status": exc.status,
                }
        source.update(
            sha256=sha256_file(state["path"]), size=state["path"].stat().st_size
        )
        return {"source": source}

    def binary_profile(self, source, path):
        import sys

        from .analysis.process import run_process
        from .analysis.storage import put

        receipt = run_process(
            [sys.executable, "-I", "-m", "ai_devsecops.binary", str(path)],
            timeout_seconds=20,
            stdout_limit=1024 * 1024,
            env={"PATH": os.defpath},
        )
        if receipt.returncode:
            return {
                "stage": "binary_metadata",
                "error": receipt.stderr[-800:],
                "http_status": 422,
            }
        profile = json.loads(receipt.stdout)
        if put(self.root, path.read_bytes()) != source["sha256"]:
            raise ValueError("바이너리 원본 해시가 다릅니다.")
        return {"profile": profile}

    def recover(self, state):
        source, path = state["source"], state["path"]
        if source["kind"] == "binary":
            return self.binary_profile(source, path)
        try:
            profile = isolated_profile(path, source.get("commit"))
        except SourceError as exc:
            return {
                "error": str(exc),
                "stage": "inspect_archive",
                "http_status": exc.status,
            }
        snapshot = self.snapshots / (source["sha256"] + ".zip")
        try:
            os.link(path, snapshot)
        except FileExistsError:
            if sha256_file(snapshot) != source["sha256"]:
                raise RuntimeError("저장된 스냅샷의 SHA-256 검증에 실패했습니다.")
        return {"profile": profile}

    def register(self, source, path, workspace=None, *, defer=False):
        with slot(self.root, "intake"):
            storage_available(self.root)
            with self.connect() as conn:
                if conn.execute("SELECT COUNT(*) FROM runs").fetchone()[
                    0
                ] >= configured_limit("MAX_RUNS", 1000):
                    raise SourceError("서버 작업 보관 한도에 도달했습니다.", 429)
                if workspace and conn.execute(
                    "SELECT COUNT(*) FROM run_workspaces WHERE workspace=?",
                    (workspace,),
                ).fetchone()[0] >= configured_limit("MAX_WORKSPACE_RUNS", 50):
                    raise SourceError(
                        "이 브라우저의 작업 보관 한도에 도달했습니다.", 429
                    )
            if defer:
                return self.reserve(source, path, workspace)
            return self._register(source, path, workspace)

    def reserve(self, source, path, workspace):
        from .analysis.common import binding
        from .jobs import Jobs, now

        rid, identity = uuid4().hex, uuid4().hex
        spool = self.root / "intake"
        spool.mkdir(exist_ok=True)
        os.link(path, spool / rid)
        title = source.get("filename") or source["repository"].removeprefix(
            "https://github.com/"
        )
        run = {
            "run_id": rid,
            "title": title,
            "created_at": now(),
            "source": source,
            "status": "intake_pending",
            "stage": "intake",
            "profile": None,
            "error": None,
        }
        try:
            with self.connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                if conn.execute(
                    "SELECT count(*) FROM jobs WHERE state IN ('queued','running','cancelling')"
                ).fetchone()[0] >= configured_limit("MAX_QUEUED", 32):
                    raise SourceError("실행 대기열이 가득 찼습니다.", 429)
                conn.execute(
                    "INSERT INTO runs VALUES(?,?,?,?,?,?)",
                    (
                        rid,
                        run["created_at"],
                        title,
                        source["kind"],
                        run["status"],
                        json.dumps(run),
                    ),
                )
                if workspace:
                    conn.execute(
                        "INSERT INTO run_workspaces VALUES(?,?)", (rid, workspace)
                    )
                conn.execute(
                    "INSERT INTO jobs(id,run_id,action,request,actor,input_hash,state,created) VALUES(?,?,'intake','{}',?,?,'queued',?)",
                    (identity, rid, workspace or "local_operator", binding(run), now()),
                )
        except BaseException:
            (spool / rid).unlink(missing_ok=True)
            raise
        return {**run, "job": Jobs.public(Jobs(self).get(identity))}, 202

    def complete_intake(self, rid):
        from .execution import checkpoint
        from .operations import Workflow

        run = self.get(rid)
        path = self.root / "intake" / rid
        checkpoint()
        with tracing_context(enabled=False):
            result = self.graph.invoke({"source": run["source"], "path": path})
        checkpoint()
        status = (
            "intake_failed"
            if result.get("error")
            else (
                "report_only" if run["source"]["kind"] == "binary" else "profile_ready"
            )
        )
        proposal = None
        if result.get("profile") and run["source"]["kind"] != "binary":
            from .worker.contracts import propose_for_run

            proposal = propose_for_run(
                self.root, {**run, "source": result["source"], "profile": result["profile"]}
            )
        updated = Workflow(self).record(
            run,
            {
                "source": result["source"],
                "profile": result.get("profile"),
                "contract_proposal": proposal,
                "status": status,
                "error": result.get("error"),
            },
            "intake",
        )
        if not result.get("error"):
            path.unlink(missing_ok=True)
        return updated

    def _register(self, source, path, workspace):
        started = datetime.now(UTC).isoformat()
        with tracing_context(enabled=False):
            result = self.graph.invoke({"source": source, "path": path})
        title = source.get("filename") or source["repository"].removeprefix(
            "https://github.com/"
        )
        run = {
            "run_id": uuid4().hex,
            "title": title,
            "created_at": started,
            "finished_at": datetime.now(UTC).isoformat(),
            "source": result["source"],
            "status": "intake_failed" if result.get("error") else "profile_ready",
            "stage": result.get("stage", "recovery"),
            "error": result.get("error"),
            "profile": result.get("profile"),
        }
        if source["kind"] == "binary" and run["profile"]:
            run["status"] = "report_only"
        elif run["profile"]:
            from .worker.contracts import propose_for_run

            run["contract_proposal"] = propose_for_run(self.root, run)
        with self.connect() as conn:
            conn.execute(
                "INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?)",
                (
                    run["run_id"],
                    started,
                    title,
                    source["kind"],
                    run["status"],
                    json.dumps(run, ensure_ascii=False),
                ),
            )
            if workspace:
                conn.execute(
                    "INSERT INTO run_workspaces VALUES (?, ?)",
                    (run["run_id"], workspace),
                )
        return run, result.get("http_status", 201)

    def owns(self, run_id, workspace):
        with self.connect() as conn:
            return bool(
                conn.execute(
                    "SELECT 1 FROM run_workspaces WHERE run_id=? AND workspace=?",
                    (run_id, workspace),
                ).fetchone()
            )

    def list(self, workspace=None):
        with self.connect() as conn:
            conn.row_factory = sqlite3.Row
            query = "SELECT id AS run_id, created AS created_at, title, kind, status FROM runs "
            if workspace is not None:
                query += "JOIN run_workspaces ON run_workspaces.run_id=runs.id WHERE workspace=? "
            rows = conn.execute(
                query + "ORDER BY created DESC, id DESC LIMIT 100",
                () if workspace is None else (workspace,),
            )
            return [dict(row) for row in rows]

    def get(self, run_id):
        with self.connect() as conn:
            row = conn.execute(
                "SELECT document FROM runs WHERE id=?", (run_id,)
            ).fetchone()
        if row is None:
            raise KeyError(run_id)
        return json.loads(row[0])
