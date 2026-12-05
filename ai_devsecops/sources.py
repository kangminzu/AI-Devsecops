"""Acquire immutable source snapshots without checking out or running submitted code."""

import hashlib
import json
import re
from pathlib import Path

import httpx

from .execution import checkpoint

MAX_ARCHIVE = 96 * 1024**2
MAX_METADATA = 2 * 1024**2
SHA = re.compile(r"[0-9a-f]{40}")
REPOSITORY = re.compile(
    r"https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9_.-]{1,100})/?"
)


class SourceError(ValueError):
    def __init__(self, message, status=422):
        super().__init__(message)
        self.status = status


def github_source(url: str, ref: str = "") -> dict:
    match = REPOSITORY.fullmatch(url.strip())
    if not match:
        raise SourceError(
            "공개 GitHub 저장소의 https://github.com/소유자/저장소 주소를 입력하세요."
        )
    owner, name = match.groups()
    name = name.removesuffix(".git")
    if name in {"", ".", ".."}:
        raise SourceError("저장소 이름이 올바르지 않습니다.")
    ref = ref.strip()
    if len(ref) > 240 or any(ord(c) < 32 for c in ref):
        raise SourceError("Git ref 형식이 올바르지 않습니다.")
    return {
        "kind": "github",
        "repository": f"https://github.com/{owner}/{name}",
        "ref": ref or None,
    }


def check_status(response):
    if response.status_code == 404:
        raise SourceError("공개 저장소 또는 지정한 ref를 찾을 수 없습니다.", 404)
    if response.status_code in (403, 429):
        raise SourceError(
            "GitHub가 요청을 제한했습니다. 저장소 공개 여부와 API 한도를 확인하세요.",
            503,
        )
    if response.status_code != 200:
        raise SourceError(f"GitHub가 HTTP {response.status_code}을 반환했습니다.", 502)


def download_github(source, path: Path, client: httpx.Client):
    checkpoint()
    slug = source["repository"].removeprefix("https://github.com/")
    params = {"per_page": 1}
    if source["ref"]:
        params["sha"] = source["ref"]
    try:
        with client.stream(
            "GET",
            f"https://api.github.com/repos/{slug}/commits",
            params=params,
            follow_redirects=False,
        ) as response:
            check_status(response)
            metadata = bytearray()
            for chunk in response.iter_bytes(chunk_size=65536):
                checkpoint()
                metadata.extend(chunk)
                if len(metadata) > MAX_METADATA:
                    raise SourceError(
                        "GitHub commit 응답이 크기 제한을 초과했습니다.", 502
                    )
        rows = json.loads(metadata)
        commit = rows[0]["sha"]
        if not isinstance(commit, str) or not SHA.fullmatch(commit):
            raise ValueError("invalid SHA")
        if SHA.fullmatch(source["ref"] or "") and source["ref"] != commit:
            raise ValueError("different SHA")
    except (httpx.RequestError, OSError) as exc:
        raise SourceError(
            "GitHub API에 연결할 수 없습니다. DNS와 HTTPS 연결을 확인하세요.", 502
        ) from exc
    except SourceError:
        raise
    except (KeyError, IndexError, TypeError, ValueError, RecursionError) as exc:
        raise SourceError(
            "GitHub 응답에서 지정한 commit을 확인할 수 없습니다.", 422
        ) from exc
    source["commit"] = commit
    with path.open("wb") as out:
        try:
            with client.stream(
                "GET",
                f"https://codeload.github.com/{slug}/zip/{commit}",
                follow_redirects=False,
            ) as response:
                check_status(response)
                size = 0
                for chunk in response.iter_bytes(chunk_size=65536):
                    checkpoint()
                    size += len(chunk)
                    if size > MAX_ARCHIVE:
                        raise SourceError(
                            "ZIP 파일은 최대 96 MiB까지 등록할 수 있습니다.", 413
                        )
                    out.write(chunk)
        except httpx.RequestError as exc:
            raise SourceError(
                "고정된 commit의 GitHub ZIP을 내려받지 못했습니다.", 502
            ) from exc


def sha256_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()
