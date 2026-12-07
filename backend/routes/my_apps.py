"""Self-service downstream application registration for signed-in users."""

from __future__ import annotations

import secrets
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, BackgroundTasks, File, Request, Response, UploadFile
from pydantic import BaseModel

from .. import audit, auth, config, db, geo, media_store, oidc, security, sensitive
from ..errors import ApiError
from ..utils import detect_image, dumps, loads, now_ts
from .admin_clients import AUTH_METHODS

router = APIRouter(prefix="/api/me/apps", tags=["account"])

MAX_APPS_HARD_LIMIT = 1000


class AppPayload(BaseModel):
    name: str = ""
    description: str = ""
    logo: str = ""
    redirect_uris: list[str] = []
    post_logout_redirect_uris: list[str] = []
    scopes: list[str] = []
    auth_method: str = "client_secret_post"
    pkce_required: bool = True
    enabled: bool = True


class AppPasswordPayload(BaseModel):
    password: str = ""


def _settings() -> dict[str, Any]:
    cfg = config.cfg().get("applications", {}) or {}
    return {
        "enabled": bool(cfg.get("enabled")),
        "require_approval": bool(cfg.get("require_approval", True)),
        "max_per_user": min(MAX_APPS_HARD_LIMIT, int(cfg.get("max_per_user") or 0)),
    }


def _validate_uri(value: str, field: str) -> str:
    text = str(value or "").strip()
    if not text or len(text) > 500:
        raise ApiError("validation_failed", params={"field": field})
    if "*" in text:
        raise ApiError(
            "validation_failed", params={"field": field, "reason": "wildcard_not_allowed"}
        )
    parsed = urlparse(text)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ApiError(
            "validation_failed", params={"field": field, "reason": "invalid_url"}
        )
    if parsed.fragment:
        raise ApiError(
            "validation_failed", params={"field": field, "reason": "fragment_not_allowed"}
        )
    return text


def _validate(payload: AppPayload) -> dict[str, Any]:
    name = payload.name.strip()
    if not name or len(name) > 64 or any(ord(ch) < 32 for ch in name):
        raise ApiError("validation_failed", params={"field": "name"})
    description = payload.description.strip()
    if len(description) > 500:
        raise ApiError("validation_failed", params={"field": "description"})
    # Users may only reference an uploaded local image. Remote URLs are an
    # admin-only feature (and would turn every consent page into a tracker).
    logo = payload.logo.strip()
    if logo and (
        not logo.startswith("/client-logo/")
        or len(logo) > 512
        or ".." in logo
        or "\n" in logo
    ):
        raise ApiError("validation_failed", params={"field": "logo"})
    redirects = [
        _validate_uri(item, "redirect_uris")
        for item in payload.redirect_uris[:20]
        if str(item).strip()
    ]
    if not redirects:
        raise ApiError("validation_failed", params={"field": "redirect_uris"})
    if len(set(redirects)) != len(redirects):
        raise ApiError(
            "validation_failed", params={"field": "redirect_uris", "reason": "duplicate"}
        )
    logout_uris = [
        _validate_uri(item, "post_logout_redirect_uris")
        for item in payload.post_logout_redirect_uris[:20]
        if str(item).strip()
    ]
    scopes = [item for item in payload.scopes if item in oidc.SUPPORTED_SCOPES]
    if not scopes:
        scopes = ["openid"]
    scopes = list(dict.fromkeys(scopes))
    method = payload.auth_method if payload.auth_method in AUTH_METHODS else "client_secret_post"
    return {
        "name": name,
        "description": description,
        "logo": logo,
        "redirect_uris": redirects,
        "post_logout_redirect_uris": logout_uris,
        "scopes": scopes,
        "auth_method": method,
        "pkce_required": bool(payload.pkce_required) or method == "none",
        "enabled": bool(payload.enabled),
    }


def _row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "client_id": row["client_id"],
        "name": row["name"],
        "description": row.get("description") or "",
        "logo": row.get("logo") or "",
        "redirect_uris": loads(row.get("redirect_uris"), []),
        "post_logout_redirect_uris": loads(row.get("post_logout_redirect_uris"), []),
        "scopes": str(row.get("scopes") or "").split(),
        "auth_method": row.get("auth_method") or "client_secret_post",
        "pkce_required": bool(row.get("pkce_required")),
        "enabled": bool(row.get("enabled")),
        "review_status": row.get("review_status") or "approved",
        "review_note": row.get("review_note") or "",
        "certification": row.get("certification") or "",
        "created_at": int(row.get("created_at") or 0),
        "updated_at": int(row.get("updated_at") or 0),
        "has_secret": bool(row.get("secret_hash")),
    }


def _own(user_id: int, app_id: int) -> dict[str, Any]:
    row = db.db.query_one(
        "SELECT * FROM clients WHERE id = ? AND owner_user_id = ?", (app_id, user_id)
    )
    if not row:
        raise ApiError("not_found")
    return row


@router.get("")
def list_my_apps(request: Request) -> dict[str, Any]:
    session = auth.require_user(request)
    settings = _settings()
    rows = db.db.query_all(
        "SELECT * FROM clients WHERE owner_user_id = ? ORDER BY id DESC",
        (session["user_id"],),
    )
    limit = settings["max_per_user"] or MAX_APPS_HARD_LIMIT
    return {
        "settings": settings,
        "can_create": settings["enabled"] and len(rows) < limit,
        "count": len(rows),
        "apps": [_row(row) for row in rows],
    }


@router.post("/logo")
async def upload_logo(
    request: Request, background: BackgroundTasks, file: UploadFile = File(...)
) -> dict[str, Any]:
    auth.require_user(request)
    if not _settings()["enabled"]:
        raise ApiError("app_self_service_disabled")
    max_bytes = 2 * 1024 * 1024
    data = await file.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ApiError("file_too_large", params={"max_kb": max_bytes // 1024})
    detected = detect_image(data)
    if not detected:
        raise ApiError("unsupported_file_type")
    _ext, mime = detected
    token = secrets.token_urlsafe(16).replace("=", "")
    try:
        media_store.save("client", token, mime, data)
    except ValueError as exc:
        raise ApiError("unsupported_file_type") from exc
    log_id, log_ip = audit.record(request, "user.app_logo", target=token)
    geo.schedule(background, log_id, log_ip)
    return {"url": f"/client-logo/{token}?v={now_ts()}"}


@router.post("")
def create_app(
    payload: AppPayload, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    session = auth.require_user(request)
    settings = _settings()
    if not settings["enabled"]:
        raise ApiError("app_self_service_disabled")
    count_row = db.db.query_one(
        "SELECT COUNT(*) AS n FROM clients WHERE owner_user_id = ?",
        (session["user_id"],),
    )
    count = int((count_row or {}).get("n") or 0)
    limit = settings["max_per_user"] or MAX_APPS_HARD_LIMIT
    if count >= limit:
        raise ApiError("app_limit_reached", params={"max": settings["max_per_user"]})
    data = _validate(payload)
    approved = not settings["require_approval"]
    status = "approved" if approved else "pending"
    enabled = 1 if approved and data["enabled"] else 0
    client_id = "lk_" + secrets.token_hex(12)
    while db.db.query_one("SELECT id FROM clients WHERE client_id = ?", (client_id,)):
        client_id = "lk_" + secrets.token_hex(12)
    secret = security.new_client_secret() if data["auth_method"] != "none" else ""
    now = now_ts()
    row_id = db.db.execute(
        """
        INSERT INTO clients
            (client_id, secret_hash, name, description, logo, redirect_uris,
             post_logout_redirect_uris, frontchannel_logout_uri, backchannel_logout_uri,
             scopes, auth_method, pkce_required, enabled, owner_user_id,
             review_status, review_note, reviewed_at, certification, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, '', '', ?, ?, ?, ?, ?, ?, '', 0, '', ?, ?)
        """,
        (
            client_id,
            security.hash_token(secret) if secret else "",
            data["name"],
            data["description"],
            data["logo"],
            dumps(data["redirect_uris"]),
            dumps(data["post_logout_redirect_uris"]),
            " ".join(data["scopes"]),
            data["auth_method"],
            1 if data["pkce_required"] else 0,
            enabled,
            session["user_id"],
            status,
            now,
            now,
        ),
    )
    log_id, log_ip = audit.record(
        request,
        "user.app_create",
        target=data["name"],
        detail={"client_id": client_id, "status": status},
    )
    geo.schedule(background, log_id, log_ip)
    row = db.db.query_one("SELECT * FROM clients WHERE id = ?", (row_id,))
    result: dict[str, Any] = {"app": _row(row or {})}
    if secret:
        result["secret"] = secret
    return result


@router.put("/{app_id}")
def update_app(
    app_id: int,
    payload: AppPayload,
    request: Request,
    background: BackgroundTasks,
) -> dict[str, Any]:
    session = auth.require_user(request)
    settings = _settings()
    if not settings["enabled"]:
        raise ApiError("app_self_service_disabled")
    row = _own(int(session["user_id"]), app_id)
    data = _validate(payload)
    current_status = str(row.get("review_status") or "approved")
    # Enabling/disabling an already approved app does not need a new review.
    if current_status == "approved" and not data["enabled"]:
        status = "approved"
        enabled = 0
    elif current_status == "approved" and settings["require_approval"]:
        status = "pending"
        enabled = 0
    elif current_status == "rejected":
        status = "pending" if settings["require_approval"] else "approved"
        enabled = 1 if status == "approved" and data["enabled"] else 0
    elif current_status == "pending" and not settings["require_approval"]:
        status = "approved"
        enabled = 1 if data["enabled"] else 0
    else:
        status = current_status
        enabled = 1 if status == "approved" and data["enabled"] else 0
    secret_hash = row.get("secret_hash") or ""
    secret = ""
    if data["auth_method"] != "none" and not secret_hash:
        secret = security.new_client_secret()
        secret_hash = security.hash_token(secret)
    db.db.execute(
        """
        UPDATE clients
        SET name = ?, description = ?, logo = ?, redirect_uris = ?,
            post_logout_redirect_uris = ?, scopes = ?, auth_method = ?,
            pkce_required = ?, enabled = ?, review_status = ?, review_note = '',
            secret_hash = ?, updated_at = ?
        WHERE id = ? AND owner_user_id = ?
        """,
        (
            data["name"],
            data["description"],
            data["logo"],
            dumps(data["redirect_uris"]),
            dumps(data["post_logout_redirect_uris"]),
            " ".join(data["scopes"]),
            data["auth_method"],
            1 if data["pkce_required"] else 0,
            enabled,
            status,
            secret_hash,
            now_ts(),
            app_id,
            session["user_id"],
        ),
    )
    if status != "approved" or enabled == 0:
        db.db.execute(
            "UPDATE access_tokens SET revoked = 1 WHERE client_id = ?", (row["client_id"],)
        )
        db.db.execute(
            "UPDATE refresh_tokens SET revoked = 1 WHERE client_id = ?", (row["client_id"],)
        )
    log_id, log_ip = audit.record(
        request,
        "user.app_update",
        target=data["name"],
        detail={"client_id": row["client_id"], "status": status},
    )
    geo.schedule(background, log_id, log_ip)
    fresh = db.db.query_one("SELECT * FROM clients WHERE id = ?", (app_id,))
    result: dict[str, Any] = {"app": _row(fresh or row)}
    if secret:
        result["secret"] = secret
    return result


@router.post("/{app_id}/secret")
def rotate_app_secret(
    app_id: int,
    payload: AppPasswordPayload,
    request: Request,
    background: BackgroundTasks,
) -> dict[str, Any]:
    session = auth.require_user(request)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    if not user:
        raise ApiError("not_authenticated")
    row = _own(int(session["user_id"]), app_id)
    if row.get("auth_method") == "none":
        raise ApiError("validation_failed", params={"field": "auth_method"})
    sensitive.verify_user_password(request, user, payload.password)
    secret = security.new_client_secret()
    db.db.execute(
        "UPDATE clients SET secret_hash = ?, updated_at = ? WHERE id = ? AND owner_user_id = ?",
        (security.hash_token(secret), now_ts(), app_id, session["user_id"]),
    )
    db.db.execute("UPDATE access_tokens SET revoked = 1 WHERE client_id = ?", (row["client_id"],))
    db.db.execute("UPDATE refresh_tokens SET revoked = 1 WHERE client_id = ?", (row["client_id"],))
    log_id, log_ip = audit.record(
        request, "user.app_secret_rotate", target=row["name"], detail={"client_id": row["client_id"]}
    )
    geo.schedule(background, log_id, log_ip)
    return {"ok": True, "secret": secret}


@router.delete("/{app_id}")
def delete_app(
    app_id: int,
    payload: AppPasswordPayload,
    request: Request,
    background: BackgroundTasks,
) -> dict[str, Any]:
    session = auth.require_user(request)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    if not user:
        raise ApiError("not_authenticated")
    row = _own(int(session["user_id"]), app_id)
    sensitive.verify_user_password(request, user, payload.password)
    with db.db.transaction() as tx:
        tx.execute("DELETE FROM auth_codes WHERE client_id = ?", (row["client_id"],))
        tx.execute("DELETE FROM access_tokens WHERE client_id = ?", (row["client_id"],))
        tx.execute("DELETE FROM refresh_tokens WHERE client_id = ?", (row["client_id"],))
        tx.execute("DELETE FROM authorizations WHERE client_id = ?", (row["client_id"],))
        tx.execute("DELETE FROM auth_requests WHERE client_id = ?", (row["client_id"],))
        tx.execute("DELETE FROM clients WHERE id = ?", (app_id,))
    log_id, log_ip = audit.record(
        request, "user.app_delete", target=row["name"], detail={"client_id": row["client_id"]}
    )
    geo.schedule(background, log_id, log_ip)
    return {"ok": True}
