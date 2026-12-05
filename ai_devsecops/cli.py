import argparse
import asyncio
import json
import os
import secrets
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import urlsplit

import httpx


def workspace_cookie(url):
    from .analysis.common import sha
    from .web import WORKSPACE_COOKIE

    origin = urlsplit(url)
    if (
        origin.username
        or origin.password
        or not origin.hostname
        or not (
            origin.scheme == "https"
            or origin.scheme == "http"
            and origin.hostname in {"localhost", "127.0.0.1", "::1"}
        )
    ):
        raise ValueError("서버 URL에는 HTTPS 또는 루프백 HTTP 주소가 필요합니다.")
    base = Path(os.getenv("XDG_CONFIG_HOME") or Path.home() / ".config")
    directory = base / "ai-devsecops" / "clients"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = directory / sha(
        str(httpx.URL(url).copy_with(path="/", query=None, fragment=None)).encode()
    )
    if not key.exists():
        with NamedTemporaryFile(dir=directory, mode="w") as tmp:
            tmp.write(secrets.token_hex(32))
            tmp.flush()
            try:
                os.link(tmp.name, key)
            except FileExistsError:
                pass
    return {WORKSPACE_COOKIE: key.read_text()}


async def invoke(args):
    transport = None
    if not args.url:
        from .web import create_app

        transport = httpx.ASGITransport(app=create_app(local_operator=True))
    async with httpx.AsyncClient(
        base_url=args.url or "http://ai-devsecops",
        transport=transport,
        cookies=workspace_cookie(args.url) if args.url else None,
        timeout=600,
        trust_env=False,
    ) as api:
        if args.action == "github":
            response = await api.post(
                "/api/runs/github",
                json={"repository": args.repository, "ref": args.ref},
            )
        elif args.action in {"zip", "binary"}:

            async def chunks():
                with args.file.open("rb") as stream:
                    while block := stream.read(65536):
                        yield block

            response = await api.post(
                "/api/runs/" + args.action,
                params={"filename": args.file.name},
                headers={
                    "Content-Type": "application/zip"
                    if args.action == "zip"
                    else "application/octet-stream"
                },
                content=chunks(),
            )
        elif args.action in {
            "scan",
            "plan",
            "repair",
            "contract",
            "baseline",
            "approve",
            "reject",
            "verify",
        }:
            body = {"action": args.action}
            if args.action == "plan":
                body["candidate_id"] = args.candidate
            if args.action == "repair" and args.file:
                body["source_patch"] = json.loads(args.file.read_text())
            if args.action == "contract":
                body["contract"] = json.loads(args.file.read_text())
            if args.action == "approve":
                body["approval_hash"] = args.hash
            response = await api.post(f"/api/runs/{args.run_id}/actions", json=body)
        elif args.action == "show":
            response = await api.get("/api/runs/" + args.run_id)
        elif args.action == "binary-report":
            response = await api.get(f"/api/runs/{args.run_id}/binary-report")
        elif args.action == "delete":
            response = await api.delete("/api/runs/" + args.run_id)
        elif args.action in {"cancel", "retry"}:
            response = await api.post(
                f"/api/runs/{args.run_id}/jobs/{args.job_id}/{args.action}"
            )
        else:
            response = await api.get("/api/runs")
    print(json.dumps(response.json(), ensure_ascii=False, indent=2))
    payload = response.json()
    return int(
        response.is_error
        or isinstance(payload, dict)
        and (
            payload.get("status", "").endswith("_failed")
            or payload.get("status") == "setup_required"
        )
    )


def main():
    parser = argparse.ArgumentParser(prog="ai-devsecops")
    parser.add_argument("--url", help="실행 중인 AI-DevSecOps 서버 URL")
    commands = parser.add_subparsers(dest="action", required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8766)
    github = commands.add_parser("github")
    github.add_argument("repository")
    github.add_argument("--ref", default="")
    commands.add_parser("zip").add_argument("file", type=Path)
    commands.add_parser("show").add_argument("run_id")
    commands.add_parser(
        "binary-report", help="바이너리 정적 분석 보고서를 JSON으로 출력합니다."
    ).add_argument("run_id")
    commands.add_parser("delete").add_argument("run_id")
    commands.add_parser("list")
    commands.add_parser("queue")
    for action in ("cancel", "retry"):
        command = commands.add_parser(action)
        command.add_argument("run_id")
        command.add_argument("job_id")
    commands.add_parser("binary").add_argument("file", type=Path)
    for action in (
        "scan",
        "plan",
        "repair",
        "contract",
        "baseline",
        "approve",
        "reject",
        "verify",
    ):
        command = commands.add_parser(action)
        command.add_argument("run_id")
        if action == "plan":
            command.add_argument("--candidate")
        if action == "repair":
            command.add_argument("--file", type=Path)
        if action == "contract":
            command.add_argument("file", type=Path)
        if action == "approve":
            command.add_argument("hash")
    commands.add_parser("worker-check").add_argument("run_id")
    worker = commands.add_parser("worker")
    worker.add_argument("--host", default="127.0.0.1")
    worker.add_argument("--port", type=int, default=8767)
    commands.add_parser("prepare-db")
    args = parser.parse_args()
    if args.action == "queue":
        from .jobs import Jobs
        from .service import Runs

        Jobs(Runs(Path(os.getenv("AI_DEVSECOPS_DATA_DIR", "data")))).serve()
        return 0
    if args.action == "worker-check":
        from .service import Runs
        from .worker.verify import evaluate

        try:
            runs = Runs(Path(os.getenv("AI_DEVSECOPS_DATA_DIR", "data")))
            report = evaluate(
                runs.root, runs.get(args.run_id), "baseline", check_only=True
            )
        except (KeyError, ValueError, OSError, RuntimeError) as exc:
            report = {"passed": False, "stage": "preflight", "error": str(exc)}
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return int(not report["passed"])
    if args.action == "prepare-db":
        from .analysis.scanner import prepare_db

        print(prepare_db())
        return 0
    if args.action == "worker":
        import uvicorn

        uvicorn.run(
            "ai_devsecops.worker.api:create_worker",
            factory=True,
            host=args.host,
            port=args.port,
        )
        return 0
    if args.action == "serve":
        import uvicorn

        uvicorn.run(
            "ai_devsecops.web:create_app", factory=True, host=args.host, port=args.port
        )
        return 0
    try:
        return asyncio.run(invoke(args))
    except (OSError, ValueError, httpx.HTTPError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
