"""Audit trail writer.

Logs are written synchronously (they are part of the security boundary), then
geolocation enrichment runs in a background task so that a slow third-party API
never delays a request.
"""

from __future__ import annotations

import re
from typing import Any

from . import config, db
from .utils import client_ip, dumps, now_ts, truncate

_SENSITIVE_PARTS = ("password", "secret", "token", "authorization", "cookie")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _printable(value: Any, limit: int) -> str:
    """Normalise a string before it lands in a log line."""
    return _CONTROL.sub(" ", str(value if value is not None else ""))[:limit]


def _clean_detail(value: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "…"
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            lowered = str(key).lower()
            if any(part in lowered for part in _SENSITIVE_PARTS):
                result[str(key)] = "[redacted]"
            else:
                result[str(key)] = _clean_detail(item, depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [_clean_detail(item, depth + 1) for item in value[:50]]
    if isinstance(value, str):
        return _printable(value, 500)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return truncate(str(value), 200)


def record(
    request,
    action: str,
    target: str = "",
    detail: Any = None,
    actor: dict[str, Any] | None = None,
) -> tuple[int | None, str]:
    """Insert an audit row and return ``(row_id, ip)``."""
    cfg = config.cfg()["audit"]
    ip = client_ip(request)
    if not cfg.get("enabled", True):
        return None, ip

    if actor is None:
        session = getattr(request.state, "session", None)
        if session:
            actor = {
                "type": session.get("actor_type", "user"),
                "id": session.get("user_id"),
                "name": session.get("username") or "",
            }
        else:
            actor = {"type": "anonymous", "id": None, "name": ""}

    actor_name = _printable(actor.get("name") or "", 128)
    payload = dumps(_clean_detail(detail), limit=8000) if detail is not None else ""
    try:
        log_id = db.db.execute(
            """
            INSERT INTO audit_logs
                (actor_type, actor_id, actor_name, action, target, ip, location,
                 user_agent, detail, created_at)
            VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, ?)
            """,
            (
                str(actor.get("type") or "anonymous")[:16],
                actor.get("id"),
                actor_name,
                _printable(action, 64),
                _printable(target, 255),
                ip,
                _printable(request.headers.get("user-agent") or "", 255),
                payload,
                now_ts(),
            ),
        )
        return log_id, ip
    except Exception as exc:  # audit must never break the main flow
        print(f"[LynkAuth] failed to write audit log: {exc}", flush=True)
        return None, ip
