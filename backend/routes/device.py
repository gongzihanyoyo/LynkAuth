"""User-facing approval for the OAuth 2.0 device authorization grant."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, BackgroundTasks, Request
from pydantic import BaseModel

from .. import audit, auth, cache, config, db, geo, oidc
from ..errors import ApiError
from ..utils import client_ip, now_ts

router = APIRouter(tags=["device"])


class DeviceDecision(BaseModel):
    user_code: str = ""
    approve: bool = True


def normalize_user_code(raw: str) -> str:
    text = "".join(ch for ch in str(raw or "").upper() if ch.isalnum())
    if len(text) != 8:
        return ""
    return text[:4] + "-" + text[4:]


def _rate_limit(request: Request, user_id: int) -> None:
    if not config.cfg()["rate_limit"].get("enabled", True):
        return
    for key in (f"rl:device-user:{user_id}", f"rl:device-ip:{client_ip(request)}"):
        if cache.cache.incr(key, 60) > 10:
            raise ApiError("rate_limited", params={"retry_after": 60})


def _load(raw: str) -> dict[str, Any]:
    user_code = normalize_user_code(raw)
    if not user_code:
        raise ApiError("device_code_invalid")
    row = db.db.query_one("SELECT * FROM device_codes WHERE user_code = ?", (user_code,))
    if not row:
        raise ApiError("device_code_invalid")
    if int(row["expires_at"]) < now_ts():
        raise ApiError("device_code_expired")
    return row


@router.get("/api/device/request")
def device_request(user_code: str, request: Request) -> dict[str, Any]:
    session = auth.require_user(request)
    _rate_limit(request, int(session["user_id"]))
    row = _load(user_code)
    client = oidc.client_row(str(row["client_id"]))
    status = str(row.get("status") or "pending")
    if status == "approved" and int(row.get("user_id") or 0) != int(session["user_id"]):
        raise ApiError("device_code_decided")
    return {
        "user_code": row["user_code"],
        "status": status,
        "expires_at": int(row["expires_at"]),
        "scopes": str(row.get("scope") or "").split(),
        "client": {
            "client_id": row["client_id"],
            "name": (client or {}).get("name") or row["client_id"],
            "description": (client or {}).get("description") or "",
            "logo": (client or {}).get("logo") or "",
            "certification": (client or {}).get("certification") or "",
        },
    }


@router.post("/api/device/decision")
def device_decision(
    payload: DeviceDecision, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    session = auth.require_user(request)
    _rate_limit(request, int(session["user_id"]))
    row = _load(payload.user_code)
    if str(row.get("status") or "pending") != "pending":
        raise ApiError("device_code_decided")
    if payload.approve:
        updated = db.db.execute_rowcount(
            "UPDATE device_codes SET status = 'approved', user_id = ?, auth_time = ? "
            "WHERE id = ? AND status = 'pending'",
            (session["user_id"], now_ts(), row["id"]),
        )
    else:
        updated = db.db.execute_rowcount(
            "UPDATE device_codes SET status = 'denied' WHERE id = ? AND status = 'pending'",
            (row["id"],),
        )
    if updated == 0:
        raise ApiError("device_code_decided")
    log_id, log_ip = audit.record(
        request,
        "oauth.device_approve" if payload.approve else "oauth.device_deny",
        target=str(row["client_id"]),
        detail={"user_code": row["user_code"]},
        actor={"type": "user", "id": int(session["user_id"]), "name": session.get("username", "")},
    )
    geo.schedule(background, log_id, log_ip)
    return {"ok": True, "status": "approved" if payload.approve else "denied"}
