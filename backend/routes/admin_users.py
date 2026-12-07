"""Administrator user overview and audit log explorer."""

from __future__ import annotations

import csv
import io
import json
import time
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response
from pydantic import BaseModel

from .. import auth, db, devices, passkeys, recovery, twofactor, user_account
from ..errors import ApiError
from ..utils import loads, now_ts, truncate
from .admin_util import confirm_admin_password, record_admin

router = APIRouter(
    prefix="/api/admin",
    tags=["admin"],
    dependencies=[Depends(auth.require_admin)],
)


class StatusPayload(BaseModel):
    status: str = "active"
    password: str = ""


class AdminPasswordPayload(BaseModel):
    password: str = ""


class BatchUsersPayload(BaseModel):
    ids: list[int] = []
    action: str = ""
    password: str = ""


def _user_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "username": row["username"],
        "nickname": row.get("nickname") or "",
        "email": row.get("email") or "",
        "email_verified": bool(row.get("email_verified")),
        "avatar": row.get("avatar") or "",
        "locale": row.get("locale") or "",
        "status": row.get("status") or "active",
        "has_password": bool(row.get("password_hash")),
        "created_at": int(row.get("created_at") or 0),
        "updated_at": int(row.get("updated_at") or 0),
        "identities": int(row.get("identities") or 0),
        "totp": bool(row.get("totp_enabled")),
        "deletion_requested_at": int(row.get("deletion_requested_at") or 0),
        "deletion_due_at": int(row.get("deletion_due_at") or 0),
    }


@router.get("/users")
def list_users(q: str = "", page: int = 1, page_size: int = 20) -> dict[str, Any]:
    page = max(1, page)
    page_size = max(1, min(100, page_size))
    offset = (page - 1) * page_size
    where = ""
    params: list[Any] = []
    q = q.strip()
    if q:
        like = f"%{q}%"
        where = "WHERE u.username LIKE ? OR u.nickname LIKE ? OR u.email LIKE ?"
        params = [like, like, like]
    total_row = db.db.query_one(f"SELECT COUNT(*) AS n FROM users u {where}", tuple(params))
    total = int((total_row or {}).get("n") or 0)
    rows = db.db.query_all(
        f"""
        SELECT u.*,
               (SELECT COUNT(*) FROM identities i WHERE i.user_id = u.id) AS identities,
               (SELECT COUNT(*) FROM user_totp t WHERE t.user_id = u.id AND t.enabled = 1) AS totp_enabled
        FROM users u {where}
        ORDER BY u.id DESC LIMIT ? OFFSET ?
        """,
        tuple(params + [page_size, offset]),
    )
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "users": [_user_row(row) for row in rows],
    }


@router.get("/users/{user_id}")
def user_detail(user_id: int) -> dict[str, Any]:
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if not user:
        raise ApiError("not_found")
    identities = db.db.query_all(
        "SELECT provider_key, display_name, email, created_at FROM identities WHERE user_id = ? ORDER BY id",
        (user_id,),
    )
    authorizations = db.db.query_all(
        """
        SELECT a.client_id, a.scope, a.created_at, a.updated_at, c.name
        FROM authorizations a
        LEFT JOIN clients c ON c.client_id = a.client_id
        WHERE a.user_id = ?
        ORDER BY a.updated_at DESC
        """,
        (user_id,),
    )
    device_rows = db.db.query_all(
        """
        SELECT ip, user_agent, label, trusted, first_seen, last_seen
        FROM login_devices WHERE user_id = ?
        ORDER BY last_seen DESC LIMIT 20
        """,
        (user_id,),
    )
    sessions = db.db.query_one(
        "SELECT COUNT(*) AS n FROM sessions WHERE user_id = ? AND revoked = 0 AND expires_at > ?",
        (user_id, now_ts()),
    )
    logs = db.db.query_all(
        """
        SELECT action, target, ip, location, created_at
        FROM audit_logs WHERE actor_type = 'user' AND actor_id = ?
        ORDER BY id DESC LIMIT 10
        """,
        (user_id,),
    )
    return {
        "user": _user_row(user),
        "totp": twofactor.public_state(user_id),
        "recovery": recovery.state("user", user_id),
        "passkeys": passkeys.list_for_user(user_id),
        "identities": [
            {
                "provider_key": row["provider_key"],
                "display_name": row.get("display_name") or "",
                "email": row.get("email") or "",
                "created_at": int(row.get("created_at") or 0),
            }
            for row in identities
        ],
        "authorizations": [
            {
                "client_id": row["client_id"],
                "name": row.get("name") or row["client_id"],
                "scopes": str(row.get("scope") or "").split(),
                "created_at": int(row.get("created_at") or 0),
                "updated_at": int(row.get("updated_at") or 0),
            }
            for row in authorizations
        ],
        "devices": [
            {
                "ip": row.get("ip") or "",
                "user_agent": truncate(row.get("user_agent") or "", 200),
                "label": row.get("label") or "",
                "trusted": bool(row.get("trusted")),
                "device": devices.device_label(row.get("user_agent") or ""),
                "first_seen": int(row.get("first_seen") or 0),
                "last_seen": int(row.get("last_seen") or 0),
            }
            for row in device_rows
        ],
        "active_sessions": int((sessions or {}).get("n") or 0),
        "recent_logs": [
            {
                "action": row["action"],
                "target": row.get("target") or "",
                "ip": row.get("ip") or "",
                "location": row.get("location") or "",
                "created_at": int(row["created_at"]),
            }
            for row in logs
        ],
    }


@router.delete("/users/{user_id}/totp")
def reset_user_totp(
    user_id: int,
    request: Request,
    background: BackgroundTasks,
    payload: AdminPasswordPayload | None = None,
) -> dict[str, Any]:
    confirm_admin_password(request, payload.password if payload else "")
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if not user:
        raise ApiError("not_found")
    db.db.execute("DELETE FROM user_totp WHERE user_id = ?", (user_id,))
    recovery.clear("user", user_id)
    record_admin(
        request,
        background,
        "admin.user_totp_reset",
        target=user["username"],
    )
    return {"ok": True, "totp": twofactor.public_state(user_id)}


@router.post("/users/{user_id}/deletion/cancel")
def cancel_user_deletion(
    user_id: int,
    request: Request,
    background: BackgroundTasks,
    payload: AdminPasswordPayload | None = None,
) -> dict[str, Any]:
    confirm_admin_password(request, payload.password if payload else "")
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if not user:
        raise ApiError("not_found")
    if not int(user.get("deletion_due_at") or 0):
        raise ApiError("not_found")
    db.db.execute(
        "UPDATE users SET deletion_requested_at = 0, deletion_due_at = 0, updated_at = ? "
        "WHERE id = ?",
        (now_ts(), user_id),
    )
    record_admin(
        request, background, "admin.user_deletion_cancel", target=user["username"]
    )
    return {"ok": True}


@router.post("/users/{user_id}/recovery")
def reset_user_recovery(
    user_id: int,
    request: Request,
    background: BackgroundTasks,
    payload: AdminPasswordPayload | None = None,
) -> dict[str, Any]:
    confirm_admin_password(request, payload.password if payload else "")
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if not user:
        raise ApiError("not_found")
    if not twofactor.is_enabled(user_id):
        raise ApiError("totp_not_enabled")
    codes = recovery.generate("user", user_id)
    record_admin(
        request,
        background,
        "admin.user_recovery_reset",
        target=user["username"],
    )
    return {"ok": True, "recovery_codes": codes, "recovery": recovery.state("user", user_id)}


@router.post("/users/{user_id}/status")
def set_user_status(
    user_id: int,
    payload: StatusPayload,
    request: Request,
    background: BackgroundTasks,
) -> dict[str, Any]:
    if payload.status not in ("active", "disabled"):
        raise ApiError("validation_failed", params={"field": "status"})
    confirm_admin_password(request, payload.password)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if not user:
        raise ApiError("not_found")
    db.db.execute(
        "UPDATE users SET status = ?, updated_at = ? WHERE id = ?",
        (payload.status, now_ts(), user_id),
    )
    if payload.status == "disabled":
        auth.revoke_user_grants(user_id)
        # Do not let a previously trusted browser stay "known" after a
        # suspension; re-enabling the account must alert on the next sign-in.
        devices.clear_for_user(user_id)
    record_admin(
        request,
        background,
        "admin.user_status",
        target=user["username"],
        detail={"status": payload.status},
    )
    return {"ok": True, "status": payload.status}


@router.post("/users/{user_id}/logout")
def force_logout(
    user_id: int,
    request: Request,
    background: BackgroundTasks,
    payload: AdminPasswordPayload | None = None,
) -> dict[str, Any]:
    confirm_admin_password(request, payload.password if payload else "")
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if not user:
        raise ApiError("not_found")
    auth.revoke_user_grants(user_id)
    devices.clear_for_user(user_id)
    record_admin(request, background, "admin.user_logout", target=user["username"])
    return {"ok": True}


def _csv_safe(value: Any) -> str:
    """Neutralise spreadsheet formulas in exported cells."""
    text = str(value if value is not None else "")
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _log_filters(
    q: str, action: str, actor_type: str, from_ts: int, to_ts: int
) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if q.strip():
        like = f"%{q.strip()}%"
        clauses.append("(actor_name LIKE ? OR target LIKE ? OR ip LIKE ? OR action LIKE ?)")
        params.extend([like, like, like, like])
    if action.strip():
        clauses.append("action LIKE ?")
        params.append(action.strip() + "%")
    if actor_type.strip() in ("user", "admin", "anonymous", "system"):
        clauses.append("actor_type = ?")
        params.append(actor_type.strip())
    if from_ts > 0:
        clauses.append("created_at >= ?")
        params.append(int(from_ts))
    if to_ts > 0:
        clauses.append("created_at <= ?")
        params.append(int(to_ts))
    where = "WHERE " + " AND ".join(clauses) if clauses else ""
    return where, params


@router.get("/logs")
def list_logs(
    q: str = "",
    action: str = "",
    actor_type: str = "",
    from_ts: int = 0,
    to_ts: int = 0,
    page: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    page = max(1, page)
    page_size = max(1, min(200, page_size))
    offset = (page - 1) * page_size
    where, params = _log_filters(q, action, actor_type, from_ts, to_ts)
    total_row = db.db.query_one(f"SELECT COUNT(*) AS n FROM audit_logs {where}", tuple(params))
    total = int((total_row or {}).get("n") or 0)
    rows = db.db.query_all(
        f"""
        SELECT id, actor_type, actor_id, actor_name, action, target, ip, location,
               user_agent, detail, created_at
        FROM audit_logs {where}
        ORDER BY id DESC LIMIT ? OFFSET ?
        """,
        tuple(params + [page_size, offset]),
    )
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "logs": [
            {
                "id": int(row["id"]),
                "actor_type": row["actor_type"],
                "actor_id": row.get("actor_id"),
                "actor_name": row.get("actor_name") or "",
                "action": row["action"],
                "target": row.get("target") or "",
                "ip": row.get("ip") or "",
                "location": row.get("location") or "",
                "user_agent": truncate(row.get("user_agent") or "", 200),
                "detail": loads(row.get("detail"), {}),
                "created_at": int(row["created_at"]),
            }
            for row in rows
        ],
    }


@router.get("/logs/export")
def export_logs(
    q: str = "",
    action: str = "",
    actor_type: str = "",
    from_ts: int = 0,
    to_ts: int = 0,
    format: str = "csv",
) -> Response:
    where, params = _log_filters(q, action, actor_type, from_ts, to_ts)
    rows = db.db.query_all(
        f"""
        SELECT id, actor_type, actor_id, actor_name, action, target, ip, location,
               user_agent, detail, created_at
        FROM audit_logs {where}
        ORDER BY id DESC LIMIT 50000
        """,
        tuple(params),
    )
    stamp = time.strftime("%Y%m%d-%H%M%S")
    if format == "json":
        body = json.dumps(
            [
                {
                    "id": int(row["id"]),
                    "actor_type": row["actor_type"],
                    "actor_id": row.get("actor_id"),
                    "actor_name": row.get("actor_name") or "",
                    "action": row["action"],
                    "target": row.get("target") or "",
                    "ip": row.get("ip") or "",
                    "location": row.get("location") or "",
                    "user_agent": row.get("user_agent") or "",
                    "detail": loads(row.get("detail"), {}),
                    "created_at": int(row["created_at"]),
                }
                for row in rows
            ],
            ensure_ascii=False,
            indent=2,
        )
        return Response(
            content=body,
            media_type="application/json; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="lynkauth-logs-{stamp}.json"',
                "Cache-Control": "no-store",
            },
        )

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "time_utc",
            "timestamp",
            "actor_type",
            "actor_name",
            "action",
            "target",
            "ip",
            "location",
            "user_agent",
            "detail",
        ]
    )
    for row in rows:
        writer.writerow(
            [
                time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(int(row["created_at"]))),
                int(row["created_at"]),
                _csv_safe(row["actor_type"]),
                _csv_safe(row.get("actor_name")),
                _csv_safe(row["action"]),
                _csv_safe(row.get("target")),
                _csv_safe(row.get("ip")),
                _csv_safe(row.get("location")),
                _csv_safe(row.get("user_agent")),
                _csv_safe(row.get("detail")),
            ]
        )
    # The BOM keeps Excel from mangling non-ASCII text.
    body = "\ufeff" + buffer.getvalue()
    return Response(
        content=body,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="lynkauth-logs-{stamp}.csv"',
            "Cache-Control": "no-store",
        },
    )


class LogCleanupPayload(BaseModel):
    mode: str = "before"
    before_days: int = 90
    password: str = ""


@router.post("/logs/cleanup")
def cleanup_logs(
    payload: LogCleanupPayload, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    confirm_admin_password(request, payload.password)
    if payload.mode == "all":
        deleted = db.db.execute_rowcount("DELETE FROM audit_logs")
    else:
        days = max(1, min(3650, int(payload.before_days or 90)))
        cutoff = now_ts() - days * 86400
        deleted = db.db.execute_rowcount(
            "DELETE FROM audit_logs WHERE created_at < ?", (cutoff,)
        )
    record_admin(
        request,
        background,
        "admin.logs_cleanup",
        detail={"mode": payload.mode, "before_days": payload.before_days, "deleted": deleted},
    )
    return {"ok": True, "deleted": deleted}


def _session_row(row: dict[str, Any], current_id: int | None = None) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "actor_type": row.get("actor_type") or "user",
        "user_id": row.get("user_id"),
        "username": row.get("username") or "",
        "nickname": row.get("nickname") or "",
        "email": row.get("email") or "",
        "ip": row.get("ip") or "",
        "user_agent": truncate(row.get("user_agent") or "", 200),
        "device": devices.device_label(row.get("user_agent") or ""),
        "created_at": int(row.get("created_at") or 0),
        "last_seen": int(row.get("last_seen") or 0),
        "expires_at": int(row.get("expires_at") or 0),
        "current": current_id is not None and int(row["id"]) == int(current_id),
    }


@router.get("/sessions")
def list_sessions(
    request: Request, q: str = "", page: int = 1, page_size: int = 50
) -> dict[str, Any]:
    page = max(1, page)
    page_size = max(1, min(200, page_size))
    offset = (page - 1) * page_size
    where = "WHERE s.revoked = 0 AND s.expires_at > ?"
    params: list[Any] = [now_ts()]
    q = q.strip()
    if q:
        like = f"%{q}%"
        where += " AND (u.username LIKE ? OR u.nickname LIKE ? OR u.email LIKE ? OR s.ip LIKE ?)"
        params.extend([like, like, like, like])
    total_row = db.db.query_one(
        f"SELECT COUNT(*) AS n FROM sessions s LEFT JOIN users u ON u.id = s.user_id {where}",
        tuple(params),
    )
    rows = db.db.query_all(
        f"""
        SELECT s.id, s.actor_type, s.user_id, s.ip, s.user_agent, s.created_at,
               s.last_seen, s.expires_at, u.username, u.nickname, u.email
        FROM sessions s LEFT JOIN users u ON u.id = s.user_id
        {where}
        ORDER BY s.last_seen DESC, s.id DESC LIMIT ? OFFSET ?
        """,
        tuple(params + [page_size, offset]),
    )
    current = auth.load_session(request)
    current_id = int(current["id"]) if current else None
    users_row = db.db.query_one(
        f"SELECT COUNT(DISTINCT s.user_id) AS n FROM sessions s LEFT JOIN users u ON u.id = s.user_id {where}",
        tuple(params),
    )
    return {
        "total": int((total_row or {}).get("n") or 0),
        "users": int((users_row or {}).get("n") or 0),
        "page": page,
        "page_size": page_size,
        "sessions": [_session_row(row, current_id) for row in rows],
    }


@router.post("/sessions/{session_id}/revoke")
def revoke_session(
    session_id: int,
    request: Request,
    background: BackgroundTasks,
    payload: AdminPasswordPayload | None = None,
) -> dict[str, Any]:
    confirm_admin_password(request, payload.password if payload else "")
    row = db.db.query_one(
        """
        SELECT s.id, s.user_id, s.actor_type, u.username
        FROM sessions s LEFT JOIN users u ON u.id = s.user_id WHERE s.id = ?
        """,
        (session_id,),
    )
    if not row:
        raise ApiError("not_found")
    session = auth.load_session(request)
    if session and int(session["id"]) == int(session_id):
        raise ApiError("current_session")
    auth.revoke_session(session_id)
    record_admin(
        request,
        background,
        "admin.session_revoke",
        target=str(row.get("username") or row.get("actor_type") or ""),
        detail={"session": session_id, "user_id": row.get("user_id")},
    )
    return {"ok": True}


@router.post("/users/batch")
def batch_users(
    payload: BatchUsersPayload, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    confirm_admin_password(request, payload.password)
    action = str(payload.action or "")
    if action not in ("enable", "disable", "delete", "logout"):
        raise ApiError("validation_failed", params={"field": "action"})
    ids = list(dict.fromkeys(int(item) for item in payload.ids[:200] if int(item) > 0))
    if not ids:
        raise ApiError("validation_failed", params={"field": "ids"})
    affected = 0
    for user_id in ids:
        user = db.db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
        if not user:
            continue
        if action == "delete":
            user_account.delete_user(user_id, purge_audit=False)
        elif action == "enable":
            db.db.execute(
                "UPDATE users SET status = 'active', updated_at = ? WHERE id = ?",
                (now_ts(), user_id),
            )
        elif action == "disable":
            db.db.execute(
                "UPDATE users SET status = 'disabled', updated_at = ? WHERE id = ?",
                (now_ts(), user_id),
            )
            auth.revoke_user_grants(user_id)
        else:
            auth.revoke_user_grants(user_id)
            devices.clear_for_user(user_id)
        affected += 1
    record_admin(
        request,
        background,
        "admin.user_batch",
        detail={"action": action, "ids": ids, "affected": affected},
    )
    return {"ok": True, "affected": affected}


@router.post("/sessions/batch")
def batch_sessions(
    payload: BatchUsersPayload, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    confirm_admin_password(request, payload.password)
    if payload.action != "revoke":
        raise ApiError("validation_failed", params={"field": "action"})
    current = auth.load_session(request)
    current_id = int(current["id"]) if current else 0
    ids = list(dict.fromkeys(int(item) for item in payload.ids[:500] if int(item) > 0))
    if not ids:
        raise ApiError("validation_failed", params={"field": "ids"})
    affected = 0
    for session_id in ids:
        if session_id == current_id:
            continue
        row = db.db.query_one("SELECT id FROM sessions WHERE id = ?", (session_id,))
        if not row:
            continue
        auth.revoke_session(session_id)
        affected += 1
    record_admin(
        request,
        background,
        "admin.session_batch",
        detail={"ids": ids, "affected": affected},
    )
    return {"ok": True, "affected": affected}


@router.delete("/users/{user_id}")
def delete_user(
    user_id: int,
    request: Request,
    background: BackgroundTasks,
    payload: AdminPasswordPayload | None = None,
) -> dict[str, Any]:
    confirm_admin_password(request, payload.password if payload else "")
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if not user:
        raise ApiError("not_found")
    username = str(user["username"])
    user_account.delete_user(user_id, purge_audit=False)
    record_admin(
        request,
        background,
        "admin.user_delete",
        target=username,
        detail={"email": user.get("email") or ""},
    )
    return {"ok": True}
