"""Hourly GitHub release check for the built-in update notifier."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

import httpx

from . import config, db
from .utils import now_ts
from .version import VERSION, VERSION_ID, PROJECT_URL

API_ROOT = "https://api.github.com"
# GitHub is not reachable from every network. These public mirrors take the
# full GitHub URL as a path suffix (and inject a pooled token), so a rate limit
# or a timeout on the official API degrades silently instead of failing.
GH_PROXY_BASES = ("https://gh-proxy.com", "https://gh-proxy.org")
REQUEST_TIMEOUT = 5.0
CHECK_INTERVAL = 3600


class UpdateError(RuntimeError):
    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code
        self.message = message or code


def _meta_get(key: str) -> str:
    row = db.db.query_one("SELECT meta_value FROM meta WHERE meta_key = ?", (key,))
    return str((row or {}).get("meta_value") or "")


def _meta_set(key: str, value: str) -> None:
    try:
        if db.db.dialect == "mysql":
            db.db.execute(
                "INSERT INTO meta (meta_key, meta_value) VALUES (?, ?) "
                "ON DUPLICATE KEY UPDATE meta_value = VALUES(meta_value)",
                (key, value),
            )
        else:
            db.db.execute(
                "INSERT INTO meta (meta_key, meta_value) VALUES (?, ?) "
                "ON CONFLICT(meta_key) DO UPDATE SET meta_value = excluded.meta_value",
                (key, value),
            )
    except Exception as exc:
        print(f"[LynkAuth] could not persist update state: {exc}", flush=True)


def _version_tuple(value: str) -> tuple[int, ...]:
    numbers = re.findall(r"\d+", str(value or ""))
    return tuple(int(item) for item in numbers[:5]) or (0,)


def is_newer(candidate: str, current: str = VERSION) -> bool:
    left = _version_tuple(candidate)
    right = _version_tuple(current)
    length = max(len(left), len(right))
    left = left + (0,) * (length - len(left))
    right = right + (0,) * (length - len(right))
    return left > right


def release_title(item: dict[str, Any]) -> str:
    return str(item.get("name") or item.get("tag_name") or "").strip()


def release_version_id(item: dict[str, Any]) -> str:
    """Take the last dot-separated segment of the release title.

    The release title is the human-facing version (``0.1.26112901``); the last
    segment is the build id that is compared with :data:`VERSION_ID`.
    """
    title = release_title(item).lstrip("vV")
    segment = title.rsplit(".", 1)[-1] if "." in title else title
    digits = "".join(ch for ch in segment if ch.isdigit())
    return digits or "0"


def _published_at(value: Any) -> int:
    text = str(value or "")
    if not text:
        return 0
    try:
        return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())
    except ValueError:
        return 0


def _sources(repo: str) -> list[str]:
    official = f"{API_ROOT}/repos/{repo}/releases?per_page=30"
    return [official] + [f"{base}/{official}" for base in GH_PROXY_BASES]


def _fetch(repo: str) -> list[dict[str, Any]]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "LynkAuth-UpdateCheck",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    last_error = ""
    for url in _sources(repo):
        try:
            with httpx.Client(timeout=REQUEST_TIMEOUT, follow_redirects=True) as client:
                response = client.get(url, headers=headers)
        except Exception as exc:
            last_error = str(exc)
            continue
        if response.status_code == 200:
            try:
                payload = response.json()
            except ValueError as exc:
                last_error = f"invalid JSON: {exc}"
                continue
            return payload if isinstance(payload, list) else []
        if response.status_code == 404:
            raise UpdateError("not_found", "repository or releases not found")
        last_error = f"GitHub replied {response.status_code}"
        # Rate limits and server errors are exactly what the mirrors are for.
    raise UpdateError("request_failed", last_error or "request failed")


def check_now() -> dict[str, Any]:
    cfg = config.cfg()["update"]
    repo = str(cfg.get("repo") or "gongzihanyoyo/LynkAuth")
    channel = str(cfg.get("channel") or "stable")
    checked_at = now_ts()
    if channel == "none":
        result = {
            "checked_at": checked_at,
            "current": VERSION,
            "latest": None,
            "available": False,
            "error": "",
            "channel": channel,
        }
        _meta_set("update.result", json.dumps(result, ensure_ascii=False))
        return result
    try:
        releases = _fetch(repo)
    except UpdateError as exc:
        result = {
            "checked_at": checked_at,
            "current": VERSION,
            "latest": None,
            "available": False,
            "error": exc.code,
            "error_message": exc.message,
            "channel": channel,
        }
        _meta_set("update.result", json.dumps(result, ensure_ascii=False))
        raise
    candidates = []
    for item in releases:
        if not isinstance(item, dict) or item.get("draft"):
            continue
        if channel == "stable" and item.get("prerelease"):
            continue
        if not release_version_id(item) or release_version_id(item) == "0":
            continue
        candidates.append(item)
    candidates.sort(
        key=lambda item: int(release_version_id(item) or 0), reverse=True
    )
    latest = None
    if candidates:
        item = candidates[0]
        tag = str(item.get("tag_name") or "")
        title = release_title(item) or tag
        latest = {
            "tag": tag,
            "version": title.lstrip("vV"),
            "version_id": release_version_id(item),
            "name": item.get("name") or tag,
            "body": item.get("body") or "",
            "published_at": _published_at(item.get("published_at")),
            "url": item.get("html_url") or f"{PROJECT_URL}/releases",
            "prerelease": bool(item.get("prerelease")),
        }
    result = {
        "checked_at": checked_at,
        "current": VERSION,
        "latest": latest,
        "available": bool(
            latest and int(latest.get("version_id") or 0) > int(VERSION_ID or 0)
        ),
        "error": "",
        "channel": channel,
    }
    _meta_set("update.result", json.dumps(result, ensure_ascii=False))
    return result


def cached() -> dict[str, Any] | None:
    raw = _meta_get("update.result")
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def maybe_auto() -> None:
    cfg = config.cfg()["update"]
    if not cfg.get("auto", True) or cfg.get("channel") == "none":
        return
    current = cached()
    if current and now_ts() - int(current.get("checked_at") or 0) < CHECK_INTERVAL:
        return
    try:
        check_now()
    except UpdateError as exc:
        print(f"[LynkAuth] update check failed: {exc.code}", flush=True)
    except Exception as exc:
        print(f"[LynkAuth] update check failed: {exc}", flush=True)
