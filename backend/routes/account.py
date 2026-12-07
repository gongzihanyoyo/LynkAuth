"""Signed-in user account endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, BackgroundTasks, File, Request, Response, UploadFile
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from .. import (
    auth,
    audit,
    cache,
    config,
    data_export,
    db,
    devices,
    geo,
    mailer,
    media_store,
    passkeys,
    recovery,
    security,
    sensitive,
    twofactor,
    upstream,
    user_account,
)
from ..errors import ApiError
from ..utils import (
    clean_display_name,
    client_ip,
    detect_image,
    is_valid_email,
    loads,
    normalize_email,
    now_ts,
    truncate,
)

router = APIRouter(prefix="/api", tags=["account"])


class ProfilePayload(BaseModel):
    nickname: str | None = None
    locale: str | None = None


class EmailPayload(BaseModel):
    email: str = ""
    code: str = ""
    password: str = ""


class DevicePayload(BaseModel):
    label: str | None = None
    trusted: bool | None = None


class PasskeyStartPayload(BaseModel):
    password: str = ""
    label: str = ""


class PasskeyFinishPayload(BaseModel):
    rid: str = ""
    credential: Any = None
    label: str = ""


class PasskeyLabelPayload(BaseModel):
    label: str = ""


class PasskeyDeletePayload(BaseModel):
    password: str = ""


class RecoveryResetPayload(BaseModel):
    password: str = ""


class DeletePayload(BaseModel):
    password: str = ""
    confirm_text: str = ""
    locale: str = ""


class TotpStartPayload(BaseModel):
    password: str = ""


class TotpCodePayload(BaseModel):
    code: str = ""


class TotpDisablePayload(BaseModel):
    password: str = ""
    code: str = ""


@router.get("/session")
def session_info(request: Request, response: Response) -> dict[str, Any]:
    session = auth.load_session(request)
    if not session:
        return {"authenticated": False, "csrf": ""}
    auth.refresh_csrf_cookie(response, session["csrf"], session["expires_at"])
    return auth.session_public(session, session["csrf"])


@router.get("/me")
def get_me(request: Request) -> dict[str, Any]:
    session = auth.require_user(request)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    if not user:
        raise ApiError("not_authenticated")
    return {"user": auth.public_user(user)}


@router.patch("/me")
def update_me(payload: ProfilePayload, request: Request, background: BackgroundTasks) -> dict[str, Any]:
    session = auth.require_user(request)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    if not user:
        raise ApiError("not_authenticated")
    changes: dict[str, Any] = {}
    if payload.nickname is not None:
        nickname = clean_display_name(payload.nickname, 64)
        if nickname is None:
            raise ApiError("validation_failed", params={"field": "nickname"})
        changes["nickname"] = nickname or user["username"]
    if payload.locale is not None:
        if payload.locale not in config.cfg()["i18n"]["supported"]:
            raise ApiError("validation_failed", params={"field": "locale"})
        changes["locale"] = payload.locale
    if changes:
        changes["updated_at"] = now_ts()
        assignments = ", ".join(f"{key} = ?" for key in changes)
        db.db.execute(
            f"UPDATE users SET {assignments} WHERE id = ?",
            tuple(changes.values()) + (user["id"],),
        )
        log_id, log_ip = audit.record(
            request,
            "user.profile_update",
            target=user["username"],
            detail={"fields": sorted(changes.keys())},
        )
        geo.schedule(background, log_id, log_ip)
    fresh = db.db.query_one("SELECT * FROM users WHERE id = ?", (user["id"],))
    return {"user": auth.public_user(fresh or user)}


@router.post("/me/avatar")
async def upload_avatar(
    request: Request,
    background: BackgroundTasks,
    file: UploadFile = File(...),
) -> dict[str, Any]:
    session = auth.require_user(request)
    max_kb = int(config.cfg()["avatar"].get("max_size_kb") or 512)
    data = await file.read(max_kb * 1024 + 1)
    if len(data) > max_kb * 1024:
        raise ApiError("file_too_large", params={"max_kb": max_kb})
    detected = detect_image(data)
    if not detected:
        raise ApiError("unsupported_file_type")
    _ext, mime = detected
    now = now_ts()
    try:
        media_store.save("avatar", session["user_id"], mime, data)
    except ValueError as exc:
        raise ApiError("unsupported_file_type") from exc
    url = f"/avatar/{session['user_id']}?v={now}"
    db.db.execute(
        "UPDATE users SET avatar = ?, updated_at = ? WHERE id = ?",
        (url, now, session["user_id"]),
    )
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    log_id, log_ip = audit.record(
        request,
        "user.avatar_update",
        target=(user or {}).get("username", ""),
        detail={"size": len(data), "mime": mime},
    )
    geo.schedule(background, log_id, log_ip)
    return {"ok": True, "avatar": url}


@router.delete("/me/avatar")
def delete_avatar(request: Request, background: BackgroundTasks) -> dict[str, Any]:
    session = auth.require_user(request)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    media_store.delete("avatar", session["user_id"])
    db.db.execute(
        "UPDATE users SET avatar = '', updated_at = ? WHERE id = ?",
        (now_ts(), session["user_id"]),
    )
    log_id, log_ip = audit.record(request, "user.avatar_delete", target=(user or {}).get("username", ""))
    geo.schedule(background, log_id, log_ip)
    return {"ok": True}


@router.post("/me/email")
def change_email(
    payload: EmailPayload,
    request: Request,
    response: Response,
    background: BackgroundTasks,
) -> dict[str, Any]:
    session = auth.require_user(request)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    if not user:
        raise ApiError("not_authenticated")
    # Changing the sign-in mailbox is a takeover vector: whoever controls the
    # address can reset the password even after the victim rotates it. Require
    # the account password, notify the old mailbox and drop other sessions.
    sensitive.verify_user_password(request, user, payload.password)
    email = normalize_email(payload.email)
    if not is_valid_email(email):
        raise ApiError("validation_failed", params={"field": "email"})
    taken = db.db.query_one("SELECT id FROM users WHERE email = ?", (email,))
    if taken and int(taken["id"]) != int(session["user_id"]):
        raise ApiError("email_already_used")
    error = mailer.verify_code(email, "bind", payload.code)
    if error:
        raise ApiError(error)

    old_email = str(user.get("email") or "")
    db.db.execute(
        "UPDATE users SET email = ?, email_verified = 1, updated_at = ? WHERE id = ?",
        (email, now_ts(), session["user_id"]),
    )
    auth.revoke_user_sessions(int(user["id"]), except_session_id=session["id"])
    devices.clear_for_user(int(user["id"]))
    auth.rotate_session(request, response)
    if old_email and old_email != email and user.get("email_verified"):
        locale = str(user.get("locale") or config.cfg()["i18n"].get("default") or "en")
        background.add_task(
            mailer.send_security_alert,
            {**user, "email": old_email},
            "email_change",
            locale,
            client_ip(request),
            devices.device_label(request.headers.get("user-agent") or ""),
            email,
        )
    log_id, log_ip = audit.record(
        request,
        "user.email_change",
        target=session.get("username", ""),
        detail={"from": old_email, "email": email, "revoked_sessions": True},
    )
    geo.schedule(background, log_id, log_ip)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    return {"ok": True, "user": auth.public_user(user) if user else None}


@router.get("/me/sessions")
def list_sessions(request: Request) -> dict[str, Any]:
    session = auth.require_user(request)
    now = now_ts()
    rows = db.db.query_all(
        """
        SELECT id, ip, user_agent, created_at, last_seen, expires_at
        FROM sessions
        WHERE user_id = ? AND revoked = 0 AND expires_at > ?
        ORDER BY last_seen DESC, id DESC
        """,
        (session["user_id"], now),
    )
    device_rows = db.db.query_all(
        "SELECT * FROM login_devices WHERE user_id = ? ORDER BY last_seen DESC LIMIT 50",
        (session["user_id"],),
    )
    current_fingerprint = devices.fingerprint(
        client_ip(request), request.headers.get("user-agent") or ""
    )
    return {
        "sessions": [
            {
                "id": int(row["id"]),
                "ip": row.get("ip") or "",
                "user_agent": truncate(row.get("user_agent") or "", 200),
                "device": devices.device_label(row.get("user_agent") or ""),
                "created_at": int(row.get("created_at") or 0),
                "last_seen": int(row.get("last_seen") or 0),
                "expires_at": int(row.get("expires_at") or 0),
                "current": int(row["id"]) == int(session["id"]),
            }
            for row in rows
        ],
        "devices": [
            {
                "id": int(row["id"]),
                "label": row.get("label") or "",
                "device": devices.device_label(row.get("user_agent") or ""),
                "ip": row.get("ip") or "",
                "trusted": bool(row.get("trusted")),
                "first_seen": int(row.get("first_seen") or 0),
                "last_seen": int(row.get("last_seen") or 0),
                "current": str(row.get("fingerprint")) == current_fingerprint,
            }
            for row in device_rows
        ],
    }


@router.post("/me/sessions/{session_id}/revoke")
def revoke_session(
    session_id: int, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    session = auth.require_user(request)
    if int(session_id) == int(session["id"]):
        raise ApiError("current_session")
    row = db.db.query_one(
        "SELECT id FROM sessions WHERE id = ? AND user_id = ?",
        (session_id, session["user_id"]),
    )
    if not row:
        raise ApiError("not_found")
    auth.revoke_session(session_id)
    log_id, log_ip = audit.record(
        request, "user.session_revoke", target=session.get("username", ""), detail={"session": session_id}
    )
    geo.schedule(background, log_id, log_ip)
    return {"ok": True}


@router.post("/me/sessions/revoke-others")
def revoke_other_sessions(request: Request, background: BackgroundTasks) -> dict[str, Any]:
    session = auth.require_user(request)
    auth.revoke_user_sessions(int(session["user_id"]), except_session_id=session["id"])
    log_id, log_ip = audit.record(
        request, "user.session_revoke_others", target=session.get("username", "")
    )
    geo.schedule(background, log_id, log_ip)
    return {"ok": True}


@router.patch("/me/devices/{device_id}")
def update_device(
    device_id: int,
    payload: DevicePayload,
    request: Request,
    response: Response,
    background: BackgroundTasks,
) -> dict[str, Any]:
    session = auth.require_user(request)
    row = db.db.query_one(
        "SELECT * FROM login_devices WHERE id = ? AND user_id = ?",
        (device_id, session["user_id"]),
    )
    if not row:
        raise ApiError("not_found")
    changes: dict[str, Any] = {}
    if payload.label is not None:
        changes["label"] = payload.label.strip()[:64]
    trust_token = ""
    if payload.trusted is not None:
        changes["trusted"] = 1 if payload.trusted else 0
        if payload.trusted:
            trust_token = devices.issue_trust_token(int(session["user_id"]), device_id)
        else:
            changes["trust_token_hash"] = ""
            devices.clear_trust_cookie(response)
    if changes:
        assignments = ", ".join(f"{key} = ?" for key in changes)
        db.db.execute(
            f"UPDATE login_devices SET {assignments} WHERE id = ?",
            tuple(changes.values()) + (device_id,),
        )
        log_id, log_ip = audit.record(
            request,
            "user.device_update",
            target=session.get("username", ""),
            detail={"device": device_id, "fields": sorted(changes.keys())},
        )
        geo.schedule(background, log_id, log_ip)
    if trust_token:
        devices.set_trust_cookie(response, trust_token)
    fresh = db.db.query_one("SELECT * FROM login_devices WHERE id = ?", (device_id,))
    fresh = fresh or row
    return {
        "ok": True,
        "device": {
            "id": int(fresh["id"]),
            "label": fresh.get("label") or "",
            "device": devices.device_label(fresh.get("user_agent") or ""),
            "ip": fresh.get("ip") or "",
            "trusted": bool(fresh.get("trusted")),
            "first_seen": int(fresh.get("first_seen") or 0),
            "last_seen": int(fresh.get("last_seen") or 0),
        },
    }


@router.delete("/me/devices/{device_id}")
def forget_device(
    device_id: int,
    request: Request,
    response: Response,
    background: BackgroundTasks,
) -> dict[str, Any]:
    session = auth.require_user(request)
    row = db.db.query_one(
        "SELECT id FROM login_devices WHERE id = ? AND user_id = ?",
        (device_id, session["user_id"]),
    )
    if not row:
        raise ApiError("not_found")
    db.db.execute("DELETE FROM login_devices WHERE id = ?", (device_id,))
    devices.clear_trust_cookie(response)
    log_id, log_ip = audit.record(
        request, "user.device_forget", target=session.get("username", ""), detail={"device": device_id}
    )
    geo.schedule(background, log_id, log_ip)
    return {"ok": True}


def _passkey_unavailable() -> bool:
    return not passkeys.enabled()


@router.get("/me/passkeys")
def list_passkeys(request: Request) -> dict[str, Any]:
    session = auth.require_user(request)
    return {
        "enabled": passkeys.enabled(),
        "passkeys": passkeys.list_for_user(int(session["user_id"])),
    }


@router.post("/me/passkeys/options")
def passkey_options(
    payload: PasskeyStartPayload, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    session = auth.require_user(request)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    if not user:
        raise ApiError("not_authenticated")
    sensitive.verify_user_password(request, user, payload.password)
    result = passkeys.begin_registration(
        user, payload.password, payload.label, password_verified=True
    )
    log_id, log_ip = audit.record(request, "user.passkey_start", target=user["username"])
    geo.schedule(background, log_id, log_ip)
    return result


@router.post("/me/passkeys")
def create_passkey(
    payload: PasskeyFinishPayload,
    request: Request,
    response: Response,
    background: BackgroundTasks,
) -> dict[str, Any]:
    session = auth.require_user(request)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    if not user:
        raise ApiError("not_authenticated")
    created = passkeys.finish_registration(user, payload.rid, payload.credential, payload.label)
    auth.rotate_session(request, response)
    log_id, log_ip = audit.record(
        request,
        "user.passkey_add",
        target=user["username"],
        detail={"label": created.get("label") or ""},
    )
    geo.schedule(background, log_id, log_ip)
    return {"ok": True, "passkey": created}


@router.patch("/me/passkeys/{passkey_id}")
def rename_passkey(
    passkey_id: int, payload: PasskeyLabelPayload, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    session = auth.require_user(request)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    if not user:
        raise ApiError("not_authenticated")
    updated = passkeys.rename(user, passkey_id, payload.label)
    log_id, log_ip = audit.record(
        request, "user.passkey_rename", target=user["username"], detail={"passkey": passkey_id}
    )
    geo.schedule(background, log_id, log_ip)
    return {"ok": True, "passkey": updated}


@router.post("/me/passkeys/{passkey_id}/delete")
def delete_passkey(
    passkey_id: int,
    payload: PasskeyDeletePayload,
    request: Request,
    response: Response,
    background: BackgroundTasks,
) -> dict[str, Any]:
    session = auth.require_user(request)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    if not user:
        raise ApiError("not_authenticated")
    sensitive.verify_user_password(request, user, payload.password)
    passkeys.delete(user, passkey_id, payload.password, password_verified=True)
    auth.rotate_session(request, response)
    log_id, log_ip = audit.record(
        request, "user.passkey_delete", target=user["username"], detail={"passkey": passkey_id}
    )
    geo.schedule(background, log_id, log_ip)
    return {"ok": True}


@router.get("/me/identities")
def list_identities(request: Request) -> dict[str, Any]:
    session = auth.require_user(request)
    rows = db.db.query_all("SELECT * FROM identities WHERE user_id = ?", (session["user_id"],))
    bound = {row["provider_key"]: row for row in rows}
    providers = []
    seen = set()
    for item in config.cfg().get("upstreams", []):
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or "")
        if not key or key in seen:
            continue
        identity = bound.get(key)
        # Unconfigured or disabled channels stay hidden unless already bound.
        if identity is None and not upstream.is_ready(item):
            continue
        seen.add(key)
        providers.append(
            {
                "key": key,
                "name": item.get("name") or key,
                "icon": item.get("icon") or "generic",
                "enabled": bool(item.get("enabled")),
                "bound": identity is not None,
                "display_name": (identity or {}).get("display_name", ""),
                "email": (identity or {}).get("email", ""),
                "created_at": int((identity or {}).get("created_at") or 0),
            }
        )
    # Identities whose provider was removed from the configuration remain visible.
    for key, identity in bound.items():
        if key in seen:
            continue
        providers.append(
            {
                "key": key,
                "name": key,
                "icon": "generic",
                "enabled": False,
                "bound": True,
                "display_name": identity.get("display_name", ""),
                "email": identity.get("email", ""),
                "created_at": int(identity.get("created_at") or 0),
            }
        )
    return {"providers": providers}


@router.post("/me/identities/{provider_key}/ticket")
def create_bind_ticket(provider_key: str, request: Request) -> dict[str, Any]:
    """Mint a one-time ticket for the upstream bind redirect.

    The bind flow is a top-level navigation, so the CSRF token cannot travel in
    a header; a short-lived single-use ticket keeps it out of URLs and logs.
    """
    session = auth.require_user(request)
    provider = upstream.get_provider(provider_key, include_disabled=False)
    if not provider:
        raise ApiError("upstream_unavailable")
    ticket = security.new_opaque_id()
    cache.cache.set(f"bind-ticket:{ticket}", int(session["user_id"]), 120)
    return {"ticket": ticket, "expires_in": 120}


@router.post("/me/identities/{provider_key}/unbind")
def unbind_identity(
    provider_key: str, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    session = auth.require_user(request)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    if not user:
        raise ApiError("not_authenticated")
    identity = db.db.query_one(
        "SELECT * FROM identities WHERE user_id = ? AND provider_key = ?",
        (user["id"], provider_key),
    )
    if not identity:
        raise ApiError("not_bound")
    other = db.db.query_one(
        "SELECT COUNT(*) AS n FROM identities WHERE user_id = ? AND provider_key != ?",
        (user["id"], provider_key),
    )
    remaining = int((other or {}).get("n") or 0)
    if not user.get("password_hash") and not user.get("email_verified") and remaining == 0:
        raise ApiError("last_login_method")
    db.db.execute("DELETE FROM identities WHERE id = ?", (identity["id"],))
    log_id, log_ip = audit.record(
        request,
        "user.identity_unbind",
        target=user["username"],
        detail={"provider": provider_key},
    )
    geo.schedule(background, log_id, log_ip)
    return {"ok": True}


@router.get("/me/authorizations")
def list_authorizations(request: Request) -> dict[str, Any]:
    session = auth.require_user(request)
    rows = db.db.query_all(
        """
        SELECT a.client_id, a.scope, a.created_at, a.updated_at,
               c.name, c.logo, c.description, c.enabled
        FROM authorizations a
        LEFT JOIN clients c ON c.client_id = a.client_id
        WHERE a.user_id = ?
        ORDER BY a.updated_at DESC
        """,
        (session["user_id"],),
    )
    return {
        "authorizations": [
            {
                "client_id": row["client_id"],
                "name": row.get("name") or row["client_id"],
                "logo": row.get("logo") or "",
                "description": row.get("description") or "",
                "scopes": str(row.get("scope") or "").split(),
                "created_at": int(row.get("created_at") or 0),
                "updated_at": int(row.get("updated_at") or 0),
                "client_enabled": bool(row.get("enabled", 1)),
            }
            for row in rows
        ]
    }


@router.delete("/me/authorizations/{client_id}")
def revoke_authorization(
    client_id: str, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    session = auth.require_user(request)
    client = db.db.query_one("SELECT * FROM clients WHERE client_id = ?", (client_id,))
    db.db.execute(
        "UPDATE access_tokens SET revoked = 1 WHERE user_id = ? AND client_id = ?",
        (session["user_id"], client_id),
    )
    db.db.execute(
        "UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ? AND client_id = ?",
        (session["user_id"], client_id),
    )
    db.db.execute(
        "DELETE FROM authorizations WHERE user_id = ? AND client_id = ?",
        (session["user_id"], client_id),
    )
    log_id, log_ip = audit.record(
        request,
        "user.authorization_revoke",
        target=(client or {}).get("name") or client_id,
        detail={"client_id": client_id},
    )
    geo.schedule(background, log_id, log_ip)
    return {"ok": True}


@router.get("/me/logs")
def my_logs(request: Request, page: int = 1, page_size: int = 20) -> dict[str, Any]:
    session = auth.require_user(request)
    page = max(1, page)
    page_size = max(1, min(100, page_size))
    offset = (page - 1) * page_size
    total_row = db.db.query_one(
        "SELECT COUNT(*) AS n FROM audit_logs WHERE actor_type = 'user' AND actor_id = ?",
        (session["user_id"],),
    )
    total = int((total_row or {}).get("n") or 0)
    rows = db.db.query_all(
        """
        SELECT id, action, target, ip, location, user_agent, detail, created_at
        FROM audit_logs
        WHERE actor_type = 'user' AND actor_id = ?
        ORDER BY id DESC LIMIT ? OFFSET ?
        """,
        (session["user_id"], page_size, offset),
    )
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "logs": [
            {
                "id": int(row["id"]),
                "action": row["action"],
                "target": row["target"],
                "ip": row["ip"],
                "location": row["location"],
                "user_agent": truncate(row.get("user_agent") or "", 160),
                "detail": loads(row.get("detail"), {}),
                "created_at": int(row["created_at"]),
            }
            for row in rows
        ],
    }


@router.get("/me/totp")
def totp_state(request: Request) -> dict[str, Any]:
    session = auth.require_user(request)
    return twofactor.public_state(int(session["user_id"]))


@router.post("/me/totp/start")
def totp_start(
    payload: TotpStartPayload, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    session = auth.require_user(request)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    if not user:
        raise ApiError("not_authenticated")
    sensitive.verify_user_password(request, user, payload.password)
    result = twofactor.start(user, payload.password, password_verified=True)
    log_id, log_ip = audit.record(
        request,
        "user.totp_start",
        target=user["username"],
    )
    geo.schedule(background, log_id, log_ip)
    return result


@router.post("/me/totp/confirm")
def totp_confirm(
    payload: TotpCodePayload,
    request: Request,
    response: Response,
    background: BackgroundTasks,
) -> dict[str, Any]:
    session = auth.require_user(request)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    if not user:
        raise ApiError("not_authenticated")
    twofactor.confirm(user, payload.code)
    auth.rotate_session(request, response)
    codes = recovery.generate("user", int(user["id"]))
    log_id, log_ip = audit.record(
        request,
        "user.totp_enable",
        target=user["username"],
    )
    geo.schedule(background, log_id, log_ip)
    return {
        "ok": True,
        "recovery_codes": codes,
        **twofactor.public_state(int(user["id"])),
        "recovery": recovery.state("user", int(user["id"])),
    }


@router.post("/me/totp/disable")
def totp_disable(
    payload: TotpDisablePayload,
    request: Request,
    response: Response,
    background: BackgroundTasks,
) -> dict[str, Any]:
    session = auth.require_user(request)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    if not user:
        raise ApiError("not_authenticated")
    sensitive.verify_user_password(request, user, payload.password)
    twofactor.disable(
        user, payload.password, payload.code, password_verified=True
    )
    auth.rotate_session(request, response)
    log_id, log_ip = audit.record(
        request,
        "user.totp_disable",
        target=user["username"],
    )
    geo.schedule(background, log_id, log_ip)
    return {"ok": True, **twofactor.public_state(int(user["id"]))}


@router.get("/me/recovery")
def recovery_state(request: Request) -> dict[str, Any]:
    session = auth.require_user(request)
    enabled = twofactor.is_enabled(int(session["user_id"]))
    return {
        "totp_enabled": enabled,
        **recovery.state("user", int(session["user_id"])),
    }


@router.post("/me/recovery")
def reset_recovery_codes(
    payload: RecoveryResetPayload,
    request: Request,
    response: Response,
    background: BackgroundTasks,
) -> dict[str, Any]:
    session = auth.require_user(request)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    if not user:
        raise ApiError("not_authenticated")
    if not twofactor.is_enabled(int(user["id"])):
        raise ApiError("totp_not_enabled")
    sensitive.verify_user_password(request, user, payload.password)
    codes = recovery.generate("user", int(user["id"]))
    auth.rotate_session(request, response)
    log_id, log_ip = audit.record(
        request, "user.recovery_reset", target=user["username"]
    )
    geo.schedule(background, log_id, log_ip)
    return {"ok": True, "recovery_codes": codes, "recovery": recovery.state("user", int(user["id"]))}


@router.post("/me/export")
async def export_my_data(request: Request, background: BackgroundTasks) -> dict[str, Any]:
    session = auth.require_user(request)
    if not config.cfg().get("export", {}).get("enabled", True):
        raise ApiError("export_disabled")
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    if not user:
        raise ApiError("not_authenticated")
    if not user.get("email") or not user.get("email_verified"):
        raise ApiError("email_required")
    if not mailer.configured():
        raise ApiError("email_not_configured")
    filename, payload = await run_in_threadpool(data_export.build_archive, user)
    if len(payload) > 25 * 1024 * 1024:
        raise ApiError("export_too_large")
    locale = str(user.get("locale") or config.cfg()["i18n"].get("default") or "en")
    try:
        await mailer.send_data_export(user, locale, filename, payload)
    except ApiError:
        raise
    except Exception as exc:
        raise ApiError("email_send_failed", params={"reason": truncate(str(exc), 160)}) from exc
    log_id, log_ip = audit.record(
        request,
        "user.data_export",
        target=user["username"],
        detail={"filename": filename, "size": len(payload)},
    )
    geo.schedule(background, log_id, log_ip)
    return {"ok": True, "email": user.get("email") or "", "size": len(payload)}


@router.post("/me/delete")
def request_account_deletion(
    payload: DeletePayload,
    request: Request,
    response: Response,
    background: BackgroundTasks,
) -> dict[str, Any]:
    session = auth.require_user(request)
    cfg = config.cfg()
    deletion_cfg = cfg.get("deletion", {})
    if not deletion_cfg.get("enabled", True):
        raise ApiError("deletion_disabled")
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    if not user:
        raise ApiError("not_authenticated")
    sensitive.verify_user_password(request, user, payload.password)
    locale = payload.locale if payload.locale in cfg["i18n"]["supported"] else cfg["i18n"]["default"]
    if (payload.confirm_text or "").strip() != user_account.confirm_sentence(locale):
        raise ApiError("confirm_mismatch")
    grace_days = int(deletion_cfg.get("grace_days", 7) or 0)
    now = now_ts()
    device_label = devices.device_label(request.headers.get("user-agent") or "")
    if grace_days <= 0:
        username = str(user["username"])
        audit.record(
            request,
            "user.account_delete",
            target=username,
            detail={"immediate": True},
            actor={"type": "user", "id": int(user["id"]), "name": username},
        )
        user_account.delete_user(
            int(user["id"]), bool(deletion_cfg.get("purge_audit", True))
        )
        auth.clear_session_cookies(response)
        return {"deleted": True}

    due_at = now + grace_days * 86400
    db.db.execute(
        "UPDATE users SET deletion_requested_at = ?, deletion_due_at = ?, updated_at = ? "
        "WHERE id = ?",
        (now, due_at, now, user["id"]),
    )
    auth.revoke_user_grants(int(user["id"]))
    if user.get("email") and user.get("email_verified"):
        due_text = datetime.fromtimestamp(due_at, timezone.utc).strftime(
            "%Y-%m-%d %H:%M UTC"
        )
        background.add_task(
            mailer.send_security_alert,
            user,
            "account_deletion",
            locale,
            client_ip(request),
            device_label,
            due_text,
        )
    log_id, log_ip = audit.record(
        request,
        "user.account_delete_request",
        target=user["username"],
        detail={"due_at": due_at, "grace_days": grace_days},
    )
    geo.schedule(background, log_id, log_ip)
    auth.clear_session_cookies(response)
    return {"deleted": False, "due_at": due_at, "grace_days": grace_days}
