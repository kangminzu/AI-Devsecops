import os
import re
import secrets
from pathlib import Path
from tempfile import NamedTemporaryFile

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .admission import slot, storage_available, store_access
from .analysis.common import sha
from .analysis.storage import load
from .demo import load_demo
from .jobs import ACTIVE, LONG_ACTIONS, Jobs
from .operations import Decision, Workflow, worker_ready
from .public import BodyLimitMiddleware, PublicSettings, RateLimit
from .service import Runs
from .sources import MAX_ARCHIVE, SourceError, github_source

PACKAGE = Path(__file__).parent


class GitHubInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repository: str = Field(max_length=256)
    ref: str = Field(default="", max_length=240)


WORKSPACE_COOKIE = "ai_devsecops_workspace"


def create_app(data_dir=None, github_transport=None, *, local_operator=False):
    app = FastAPI(title="AI-DevSecOps")
    runs = Runs(
        Path(data_dir or os.getenv("AI_DEVSECOPS_DATA_DIR", "data")), github_transport
    )
    workflow = Workflow(runs)
    jobs = Jobs(runs)
    queued = os.getenv("AI_DEVSECOPS_QUEUE") == "1"
    public = PublicSettings.load()
    rate_limit = RateLimit(runs) if public.origin else None
    app.add_middleware(BodyLimitMiddleware)
    if public.host:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=[public.host])
    views = Jinja2Templates(directory=PACKAGE / "templates")
    views.env.globals["labels"] = {
        "profile_ready": "프로필 준비됨",
        "intake_failed": "등록 실패",
        "scan_complete": "스캔 완료",
        "plan_ready": "계획 검토",
        "contract_ready": "계약 저장됨",
        "awaiting_approval": "승인 대기",
        "approved": "승인됨",
        "verified": "재검증 통과",
        "rejected": "승인 거절",
        "report_only": "분석 보고",
        "setup_required": "실행 환경 필요",
        "baseline_failed": "원본 검사 실패",
        "candidate_failed": "후보 검사 실패",
        "cancelled": "실행 취소됨",
        "interrupted": "실행 중단됨",
        "cleanup_pending": "Worker 정리 확인 필요",
    }
    app.mount("/static", StaticFiles(directory=PACKAGE / "static"), name="static")

    @app.exception_handler(SourceError)
    async def input_error(request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=exc.status)

    @app.middleware("http")
    async def headers(request: Request, call_next):
        cookie = request.cookies.get(WORKSPACE_COOKIE, "")
        fresh = not re.fullmatch(r"[a-f0-9]{64}", cookie)
        if fresh:
            cookie = secrets.token_hex(32)
        request.state.workspace = sha(cookie.encode())
        origin = request.headers.get("origin")
        if (
            request.method not in {"GET", "HEAD", "OPTIONS"}
            and origin
            and origin != (public.origin or str(request.base_url).rstrip("/"))
        ):
            return JSONResponse(
                {"detail": "다른 사이트에서 보낸 변경 요청입니다."}, 403
            )
        if rate_limit and request.method not in {"GET", "HEAD", "OPTIONS"}:
            try:
                rate_limit.admit(
                    request.client.host if request.client else "unknown",
                    "intake"
                    if request.url.path
                    in {"/api/runs/github", "/api/runs/zip", "/api/runs/binary"}
                    else "mutation",
                )
            except SourceError as exc:
                return JSONResponse(
                    {"detail": str(exc)},
                    status_code=exc.status,
                    headers={"Retry-After": "60"},
                )
        try:
            with store_access(runs.root):
                response = await call_next(request)
        except SourceError as exc:
            return JSONResponse({"detail": str(exc)}, status_code=exc.status)
        if fresh and (
            request.url.path == "/"
            or request.url.path
            in {"/api/runs/github", "/api/runs/zip", "/api/runs/binary"}
        ):
            response.set_cookie(
                WORKSPACE_COOKIE,
                cookie,
                max_age=90 * 86400,
                httponly=True,
                secure=bool(public.origin) or request.url.scheme == "https",
                samesite="strict",
            )
        if not request.url.path.startswith(("/docs", "/redoc")):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
            )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "private, no-store"
        if public.origin:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.get("/healthz")
    def health():
        return {"status": "alive"}

    @app.get("/readyz")
    def ready():
        import time

        try:
            storage_available(runs.root)
            with runs.connect() as conn:
                row = conn.execute(
                    "SELECT heartbeat FROM service_health WHERE name='queue'"
                ).fetchone()
            if queued and (not row or time.time() - row[0] > 15):
                return JSONResponse({"ready": False}, status_code=503)
            if public.origin and not worker_ready():
                return JSONResponse({"ready": False}, status_code=503)
        except (OSError, SourceError):
            return JSONResponse({"ready": False}, status_code=503)
        return {"ready": True}

    @app.post("/api/runs/github", status_code=201)
    def github(body: GitHubInput, request: Request):
        source = github_source(body.repository, body.ref)
        with NamedTemporaryFile(dir=runs.staging) as tmp:
            run, status = runs.register(
                source, Path(tmp.name), request.state.workspace, defer=queued
            )
        return JSONResponse(run, status_code=status)

    @app.post("/api/runs/binary", status_code=201)
    @app.post("/api/runs/zip", status_code=201)
    async def upload(request: Request, filename: str = "source.zip"):
        kind = request.url.path.rsplit("/", 1)[-1]
        media = "application/octet-stream" if kind == "binary" else "application/zip"
        if request.headers.get("content-type", "").split(";")[0] != media:
            raise HTTPException(415, f"{media} 형식의 요청이 필요합니다.")
        if (
            not filename
            or len(filename) > 240
            or any(c in "/\\" or ord(c) < 32 for c in filename)
        ):
            raise HTTPException(422, "파일 이름이 올바르지 않습니다.")
        with slot(runs.root, "upload", 2), NamedTemporaryFile(dir=runs.staging) as tmp:
            storage_available(runs.root)
            size = 0
            async for chunk in request.stream():
                size += len(chunk)
                if size > MAX_ARCHIVE:
                    raise HTTPException(413, "등록 파일은 최대 96 MiB까지 허용합니다.")
                tmp.write(chunk)
            tmp.flush()
            run, status = await run_in_threadpool(
                runs.register,
                {"kind": kind, "filename": filename},
                Path(tmp.name),
                request.state.workspace,
                defer=queued,
            )
        return JSONResponse(run, status_code=status)

    def get(run_id):
        try:
            run = runs.get(run_id)
            job = jobs.public(jobs.latest(run_id))
            return {**run, **({"job": job} if job else {})}
        except KeyError:
            raise HTTPException(404, "작업을 찾을 수 없습니다.") from None

    @app.post("/api/runs/{run_id}/actions")
    def act(run_id: str, body: Decision, request: Request):
        get(run_id)
        if not local_operator and not runs.owns(run_id, request.state.workspace):
            raise HTTPException(
                403, "작업을 등록한 브라우저 또는 CLI에서 변경할 수 있습니다."
            )
        actor = "local_operator" if local_operator else request.state.workspace
        if queued and body.action in LONG_ACTIONS:
            job = jobs.enqueue(run_id, body, actor)
            return JSONResponse({**get(run_id), "job": job}, status_code=202)
        return workflow.apply(
            run_id,
            body,
            actor=actor,
        )

    def owned_job(run_id, identity, request):
        get(run_id)
        if not local_operator and not runs.owns(run_id, request.state.workspace):
            raise HTTPException(
                403, "작업을 등록한 클라이언트만 실행 요청을 변경할 수 있습니다."
            )
        job = jobs.get(identity)
        if job["run_id"] != run_id:
            raise HTTPException(404, "실행 요청을 찾을 수 없습니다.")
        return job

    @app.delete("/api/runs/{run_id}")
    def remove_run(run_id: str, request: Request):
        from .retention import delete_run

        get(run_id)
        if not local_operator and not runs.owns(run_id, request.state.workspace):
            raise HTTPException(403, "작업을 등록한 클라이언트만 삭제할 수 있습니다.")
        return delete_run(runs, run_id)

    @app.post("/api/runs/{run_id}/jobs/{identity}/cancel")
    def cancel_job(run_id: str, identity: str, request: Request):
        owned_job(run_id, identity, request)
        return jobs.cancel(identity)

    @app.post("/api/runs/{run_id}/jobs/{identity}/retry", status_code=202)
    def retry_job(run_id: str, identity: str, request: Request):
        owned_job(run_id, identity, request)
        return jobs.retry(
            identity, "local_operator" if local_operator else request.state.workspace
        )

    @app.get("/api/runs/{run_id}/diff")
    def diff(run_id: str):
        from fastapi.responses import PlainTextResponse

        run = get(run_id)
        if not run.get("plan"):
            raise HTTPException(404, "아직 패치 계획이 없습니다.")
        return PlainTextResponse(load(runs.root, run["plan"]["diff_sha256"]))

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str):
        return get(run_id)

    @app.get("/api/runs/{run_id}/binary-report")
    def binary_report(run_id: str):
        run = get(run_id)
        if run["source"]["kind"] != "binary" or not run.get("profile"):
            raise HTTPException(404, "완료된 바이너리 정적 프로필이 없습니다.")
        return JSONResponse(
            {
                "schema_version": 1,
                "evidence_class": "static_binary_profile",
                "run_id": run["run_id"],
                "created_at": run["created_at"],
                "source": run["source"],
                "profile": run["profile"],
            },
            headers={
                "Content-Disposition": f'attachment; filename="binary-profile-{run_id}.json"'
            },
        )

    @app.get("/api/runs")
    def list_runs(request: Request):
        return runs.list(None if local_operator else request.state.workspace)

    @app.get("/")
    def home(request: Request):
        return views.TemplateResponse(
            request, "index.html", {"runs": list_runs(request)}
        )

    @app.get("/demo")
    def demo(request: Request):
        return views.TemplateResponse(request, "demo.html", {"demo": load_demo()})

    @app.get("/runs/{run_id}")
    def detail(request: Request, run_id: str):
        run = get(run_id)
        diff = (
            load(runs.root, run["plan"]["diff_sha256"]).decode()
            if run.get("plan")
            else ""
        )
        can_edit = local_operator or runs.owns(run_id, request.state.workspace)
        return views.TemplateResponse(
            request,
            "run.html",
            {
                "run": run,
                "diff": diff,
                "can_edit": can_edit,
                "job_active": bool(run.get("job") and run["job"]["state"] in ACTIVE),
            },
        )

    return app
