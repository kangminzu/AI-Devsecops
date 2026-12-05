"""Fail-closed public entrypoint configuration and process-shared admission."""

import hashlib
import hmac
import os
import re
import secrets
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from .sources import SourceError


@dataclass(frozen=True)
class PublicSettings:
    origin: str = ""
    host: str = ""
    retention_days: int = 0

    @classmethod
    def load(cls):
        if os.getenv("AI_DEVSECOPS_PUBLIC") != "1":
            return cls()
        raw = os.getenv("AI_DEVSECOPS_PUBLIC_URL", "")
        url = urlsplit(raw)
        days = int(os.getenv("AI_DEVSECOPS_RETENTION_DAYS", "0"))
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username
            or url.password
            or url.path not in {"", "/"}
            or url.query
            or url.fragment
        ):
            raise ValueError(
                "공개 운영에는 HTTPS origin인 AI_DEVSECOPS_PUBLIC_URL이 필요합니다."
            )
        if not 1 <= days <= 365:
            raise ValueError(
                "공개 운영의 AI_DEVSECOPS_RETENTION_DAYS를 1~365일로 명시하세요."
            )
        if os.getenv("AI_DEVSECOPS_QUEUE") != "1":
            raise ValueError("공개 운영에는 별도 영속 큐 서비스가 필요합니다.")
        if os.getenv("AI_DEVSECOPS_EGRESS_ENFORCED") != "1":
            raise ValueError(
                "공개 운영 전에 전용 노드의 출구 제한 수용 검사를 완료하세요."
            )
        return cls(raw.rstrip("/"), url.hostname, days)


class RateLimit:
    def __init__(self, runs):
        self.runs = runs
        path = runs.root / "rate-secret"
        try:
            with path.open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(secrets.token_bytes(32))
        except FileExistsError:
            pass
        self.secret = path.read_bytes()
        with runs.connect() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS rate_limits (key TEXT PRIMARY KEY, bucket INTEGER NOT NULL, count INTEGER NOT NULL)"
            )

    def admit(self, address, group):
        window, limit = (3600, 6) if group == "intake" else (60, 60)
        limit = int(os.getenv("AI_DEVSECOPS_RATE_" + group.upper(), str(limit)))
        bucket = int(time.time()) // window * window
        key = hmac.new(
            self.secret, (group + ":" + address).encode(), hashlib.sha256
        ).hexdigest()
        with self.runs.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            # Expire entries without storing client IPs or extending the data lifetime.
            conn.execute(
                "DELETE FROM rate_limits WHERE bucket < ?",
                (int(time.time()) - 7200,),
            )
            row = conn.execute(
                "SELECT bucket,count FROM rate_limits WHERE key=?", (key,)
            ).fetchone()
            count = row[1] if row and row[0] == bucket else 0
            if count >= limit:
                raise SourceError(
                    "요청 한도를 초과했습니다. 잠시 후 다시 시도하세요.", 429
                )
            conn.execute(
                "INSERT OR REPLACE INTO rate_limits VALUES(?,?,?)",
                (key, bucket, count + 1),
            )


class BodyLimitMiddleware:
    """Count streamed bytes before JSON decoding, including chunked requests."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        limit = (
            96 * 1024**2
            if re.fullmatch(r"/api/runs/(zip|binary)", scope["path"])
            else 1024**2
        )
        size = 0
        started = False

        async def bounded():
            nonlocal size
            message = await receive()
            size += len(message.get("body", b""))
            if size > limit:
                from starlette.exceptions import HTTPException

                raise HTTPException(413, "요청 본문 한도를 초과했습니다.")
            return message

        async def track(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, bounded, track)
        except SourceError:
            if started:
                raise
            from starlette.responses import JSONResponse

            await JSONResponse(
                {"detail": "요청 본문 한도를 초과했습니다."}, status_code=413
            )(scope, receive, send)
