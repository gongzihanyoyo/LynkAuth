"""Admin dashboard, mail testing and connectivity checks."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, Request
from pydantic import BaseModel

from .. import auth, cache, config, db, mailer, metrics, recovery, twofactor
from ..errors import ApiError
from ..utils import loads, now_ts, truncate
from ..version import VERSION
from .admin_util import record_admin

router = APIRouter(
    prefix="/api/admin",
    tags=["admin"],
    dependencies=[Depends(auth.require_admin)],
)


class EmailTestPayload(BaseModel):
    to: str = ""
    locale: str = "en"
    kind: str = "code"


class RedisProbe(BaseModel):
    redis: dict[str, Any]


class AdminTotpStart(BaseModel):
    password: str = ""


class AdminTotpCode(BaseModel):
    code: str = ""


class AdminTotpDisable(BaseModel):
    password: str = ""
    code: str = ""


class AdminRecoveryReset(BaseModel):
    password: str = ""


RANGE_KEYS = {"today", "24h", "3d", "7d", "week", "30d", "month", "custom"}


def _range_bounds(key: str, from_ts: int, to_ts: int) -> tuple[int, int, str]:
    now = now_ts()
    local = datetime.now().astimezone()
    today = local.replace(hour=0, minute=0, second=0, microsecond=0)
    if key == "custom" and from_ts > 0 and to_ts > from_ts:
        start, end = int(from_ts), min(int(to_ts), now)
        start = max(start, end - 366 * 86400)
        if start >= end:
            start = end - 86400
        return start, end, "custom"
    if key == "today":
        start = int(today.timestamp())
    elif key == "3d":
        start = now - 3 * 86400
    elif key == "7d":
        start = now - 7 * 86400
    elif key == "week":
        start = int((today - timedelta(days=today.weekday())).timestamp())
    elif key == "30d":
        start = now - 30 * 86400
    elif key == "month":
        start = int(today.replace(day=1).timestamp())
    else:
        key = "24h"
        start = now - 86400
    return max(start, now - 366 * 86400), now, key


def _aggregate_series(series: list[dict[str, Any]], span: int) -> list[dict[str, Any]]:
    if span <= 2 * 86400 or not series:
        return series
    grouped: dict[int, dict[str, float]] = {}
    for point in series:
        ts = int(point["ts"])
        bucket = ts - (ts % 3600)
        item = grouped.setdefault(bucket, {"requests": 0, "oauth": 0, "weighted": 0.0, "weight": 0})
        requests = int(point.get("requests") or 0)
        item["requests"] += requests
        item["oauth"] += int(point.get("oauth") or 0)
        item["weighted"] += float(point.get("latency_ms") or 0) * max(1, requests)
        item["weight"] += max(1, requests)
    return [
        {
            "ts": ts,
            "requests": int(item["requests"]),
            "oauth": int(item["oauth"]),
            "latency_ms": round(item["weighted"] / item["weight"], 1) if item["weight"] else 0,
        }
        for ts, item in sorted(grouped.items())
    ]


@router.get("/overview")
def overview(range: str = "24h", from_ts: int = 0, to_ts: int = 0) -> dict[str, Any]:
    now = now_ts()
    start, end, range_key = _range_bounds(range if range in RANGE_KEYS else "24h", from_ts, to_ts)
    users = db.db.query_one("SELECT COUNT(*) AS n FROM users")
    active_users = db.db.query_one("SELECT COUNT(*) AS n FROM users WHERE status = 'active'")
    clients = db.db.query_one("SELECT COUNT(*) AS n FROM clients")
    enabled_clients = db.db.query_one("SELECT COUNT(*) AS n FROM clients WHERE enabled = 1")
    sessions = db.db.query_one(
        "SELECT COUNT(*) AS n FROM sessions WHERE revoked = 0 AND expires_at > ?", (now,)
    )
    login_row = db.db.query_one(
        "SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'auth.login' AND created_at >= ? AND created_at <= ?",
        (start, end),
    )
    failure_row = db.db.query_one(
        "SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'auth.login_failed' AND created_at >= ? AND created_at <= ?",
        (start, end),
    )
    logs_range = db.db.query_one(
        "SELECT COUNT(*) AS n FROM audit_logs WHERE created_at >= ? AND created_at <= ?",
        (start, end),
    )
    users_new = db.db.query_one(
        "SELECT COUNT(*) AS n FROM users WHERE created_at >= ? AND created_at <= ?", (start, end)
    )
    users_new_7d = db.db.query_one(
        "SELECT COUNT(*) AS n FROM users WHERE created_at > ?", (now - 7 * 86400,)
    )
    locations = db.db.query_all(
        """
        SELECT location, COUNT(*) AS n FROM audit_logs
        WHERE created_at >= ? AND created_at <= ? AND location != ''
        GROUP BY location ORDER BY n DESC LIMIT 10
        """,
        (start, end),
    )
    recent = db.db.query_all(
        """
        SELECT id, actor_type, actor_name, action, target, ip, location, created_at
        FROM audit_logs ORDER BY id DESC LIMIT 10
        """
    )
    usage = metrics.summary(start, end)
    series = _aggregate_series(usage["series"], end - start)
    logins = int((login_row or {}).get("n") or 0)
    failures = int((failure_row or {}).get("n") or 0)
    attempts = logins + failures
    cfg = config.cfg()
    return {
        "version": VERSION,
        "range": {"key": range_key, "start": start, "end": end},
        "stats": {
            "users": int((users or {}).get("n") or 0),
            "active_users": int((active_users or {}).get("n") or 0),
            "users_new_7d": int((users_new_7d or {}).get("n") or 0),
            "users_new_range": int((users_new or {}).get("n") or 0),
            "clients": int((clients or {}).get("n") or 0),
            "enabled_clients": int((enabled_clients or {}).get("n") or 0),
            "sessions": int((sessions or {}).get("n") or 0),
            "logs_24h": int((logs_range or {}).get("n") or 0),
            "logins": logins,
            "login_failures": failures,
            "login_failure_rate": round(failures * 100 / attempts, 1) if attempts else 0,
            "oauth_requests": usage["oauth_requests"],
            "requests": usage["requests"],
            "avg_latency_ms": usage["latency_ms"],
        },
        "series": series,
        "locations": [
            {"location": row.get("location") or "", "count": int(row.get("n") or 0)}
            for row in locations
        ],
        "system": {
            "database": db.db.dialect,
            "redis": cache.cache.state,
            "redis_error": cache.cache.last_error,
            "issuer": cfg["server"]["issuer"],
            "registration": bool(cfg["registration"].get("enabled")),
            "email": bool(cfg["email"].get("enabled")),
            "upstreams": sum(
                1
                for item in cfg.get("upstreams", [])
                if isinstance(item, dict) and item.get("enabled")
            ),
            "admin_username": auth.ADMIN_USERNAME,
            "data_dir": str(config.manager.data_dir()),
        },
        "recent_logs": [
            {
                "id": int(row["id"]),
                "actor_type": row["actor_type"],
                "actor_name": row.get("actor_name") or "",
                "action": row["action"],
                "target": row.get("target") or "",
                "ip": row.get("ip") or "",
                "location": row.get("location") or "",
                "created_at": int(row["created_at"]),
            }
            for row in recent
        ],
    }


@router.post("/email/test")
async def test_email(
    payload: EmailTestPayload, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    locale = payload.locale if payload.locale in config.cfg()["i18n"]["supported"] else "en"
    kind = payload.kind if payload.kind in ("code", "alert", "security", "export") else "code"
    await mailer.send_test(payload.to.strip(), locale, kind)
    record_admin(request, background, "admin.email_test", target=payload.to.strip())
    return {"ok": True}


@router.get("/email/preview")
def preview_email(locale: str = "en", kind: str = "code") -> dict[str, Any]:
    if locale not in config.cfg()["i18n"]["supported"]:
        locale = config.cfg()["i18n"]["default"]
    return mailer.template_preview(
        locale, kind if kind in ("code", "alert", "security", "export") else "code"
    )


@router.get("/totp")
def admin_totp_state() -> dict[str, Any]:
    return {**twofactor.admin_state(), "recovery": recovery.state("admin", 0)}


@router.post("/totp/start")
def admin_totp_start(
    payload: AdminTotpStart, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    result = twofactor.admin_start(payload.password)
    record_admin(request, background, "admin.totp_start")
    return result


@router.post("/totp/confirm")
def admin_totp_confirm(
    payload: AdminTotpCode, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    twofactor.admin_confirm(payload.code)
    codes = recovery.generate("admin", 0)
    record_admin(request, background, "admin.totp_enable")
    return {
        "ok": True,
        "recovery_codes": codes,
        **twofactor.admin_state(),
        "recovery": recovery.state("admin", 0),
    }


@router.post("/totp/disable")
def admin_totp_disable(
    payload: AdminTotpDisable, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    twofactor.admin_disable(payload.password, payload.code)
    record_admin(request, background, "admin.totp_disable")
    return {"ok": True, **twofactor.admin_state()}


@router.post("/recovery")
def admin_recovery_reset(
    payload: AdminRecoveryReset, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    if not twofactor.admin_enabled():
        raise ApiError("totp_not_enabled")
    if not auth.verify_admin_password(payload.password):
        raise ApiError("current_password_invalid")
    codes = recovery.generate("admin", 0)
    record_admin(request, background, "admin.recovery_reset")
    return {"ok": True, "recovery_codes": codes, "recovery": recovery.state("admin", 0)}


@router.post("/redis/test")
def test_redis(payload: RedisProbe) -> dict[str, Any]:
    if not isinstance(payload.redis, dict):
        raise ApiError("validation_failed")
    candidate = payload.redis
    temp = cache.Cache()
    temp.configure(candidate)
    if candidate.get("enabled") and temp.state != "connected":
        raise ApiError("redis_error", message=temp.last_error or "Redis connection failed")
    return {"ok": True, "state": temp.state}
