"""Bounded GETs for public vulnerability IDs. Preserve the bytes behind each citation."""

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import NamedTemporaryFile

import httpx

from .storage import load, put


def get_json(root, cache_key, url, cancel_event=None):
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,120}", cache_key):
        raise ValueError("Invalid advisory cache key")
    if cancel_event is not None and cancel_event.is_set():
        raise ValueError("Advisory request cancelled")
    directory = root / "advisories"
    directory.mkdir(exist_ok=True)
    index = directory / (cache_key + ".json")
    if index.exists():
        cached = json.loads(index.read_text())
        age = datetime.now(UTC) - datetime.fromisoformat(cached["captured_at"])
        if cached["api_url"] == url and timedelta(0) <= age < timedelta(days=1):
            return json.loads(load(root, cached["sha256"])), cached
    with httpx.stream("GET", url, timeout=8, follow_redirects=False) as response:
        response.raise_for_status()
        raw = bytearray()
        for chunk in response.iter_bytes(65536):
            if cancel_event is not None and cancel_event.is_set():
                raise ValueError("Advisory request cancelled")
            raw.extend(chunk)
            if len(raw) > 2 * 1024**2:
                raise ValueError("Advisory response exceeds 2 MiB")
    data = json.loads(raw)
    if not isinstance(data, (dict, list)):
        raise TypeError("Unexpected advisory response")
    cached = {
        "api_url": url,
        "captured_at": datetime.now(UTC).isoformat(),
        "sha256": put(root, raw),
    }
    with NamedTemporaryFile(mode="w", dir=directory, delete=False) as stage:
        json.dump(cached, stage)
    Path(stage.name).replace(index)
    return data, cached
