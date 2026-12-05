"""Shared identities, path validation and HTTP contracts; no framework imports."""

import hashlib
import json
from pathlib import PurePosixPath

from pydantic import BaseModel, ConfigDict, Field


def sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def binding(value) -> str:
    return sha(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def safe_path(value: str) -> str:
    p = PurePosixPath(value)
    if (
        not value
        or len(value) > 220
        or p.is_absolute()
        or "\\" in value
        or any(x in {"..", ".", ""} for x in value.split("/"))
        or any(ord(c) < 32 for c in value)
    ):
        raise ValueError("Unsafe source path")
    return value


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Probe(Strict):
    path: str = Field(
        pattern=r"^/([A-Za-z0-9_?=&.%~-][A-Za-z0-9_/?=&.%~-]*)?$", max_length=200
    )
    status: int = Field(ge=200, le=499)
    body_contains: str | None = Field(default=None, max_length=200)
