"""Administrator management of downstream OAuth2/OIDC clients."""

from __future__ import annotations

import secrets
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, BackgroundTasks, Depends, File, Request, UploadFile
from pydantic import BaseModel

from .. import auth, db, media_store, oidc, security
from ..errors import ApiError
from ..utils import detect_image, dumps, loads, now_ts
from .admin_util import client_public, confirm_admin_password, record_admin

router = APIRouter(
    prefix="/api/admin",
    tags=["admin"],
    dependencies=[Depends(auth.require_admin)],
)

AUTH_METHODS = {"client_secret_basic", "client_secret_post", "none"}


class AdminPasswordPayload(BaseModel):
    password: str = ""


class BatchClientsPayload(BaseModel):
    ids: list[int] = []
    action: str = ""
    password: str = ""


class ClientPayload(BaseModel):
    name: str = ""
    description: str = ""
    logo: str = ""
    redirect_uris: list[str] = []
    post_logout_redirect_uris: list[str] = []
    frontchannel_logout_uri: str = ""
    backchannel_logout_uri: str = ""
    scopes: list[str] = []
    auth_method: str = "client_secret_post"
    pkce_required: bool = True
    enabled: bool = True
    certification: str = ""


def _validate_uri(value: str, field: str) -> str:
    text = (value or "").strip()
    if not text or len(text) > 500:
        raise ApiError("validation_failed", params={"field": field})
    if "*" in text:
        raise ApiError("validation_failed", params={"field": field, "reason": "wildcard_not_allowed"})
    parsed = urlparse(text)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ApiError("validation_failed", params={"field": field, "reason": "invalid_url"})
    if parsed.fragment:
        raise ApiError("validation_failed", params={"field": field, "reason": "fragment_not_allowed"})
    return text


def _validate(payload: ClientPayload, existing_id: int | None = None) -> dict[str, Any]:
    # Drafts may be saved with missing fields; only enabling demands a complete
    # application, otherwise a half-configured client could never be reviewed.
    enabled = bool(payload.enabled)
    name = payload.name.strip()
    if len(name) > 64 or (not name and enabled):
        raise ApiError("validation_failed", params={"field": "name"})
    description = payload.description.strip()
    if len(description) > 500:
        raise ApiError("validation_failed", params={"field": "description"})
    logo = payload.logo.strip()
    if len(logo) > 512:
        raise ApiError("validation_failed", params={"field": "logo"})
    if logo and not logo.startswith(("http://", "https://", "/")):
        raise ApiError("validation_failed", params={"field": "logo"})
    certification = str(payload.certification or "").strip()
    if len(certification) > 40 or any(
        ord(ch) < 32 or ord(ch) == 127 for ch in certification
    ):
        raise ApiError("validation_failed", params={"field": "certification"})

    redirects = [_validate_uri(item, "redirect_uris") for item in payload.redirect_uris[:20] if str(item).strip()]
    if not redirects and enabled:
        raise ApiError("validation_failed", params={"field": "redirect_uris"})
    if len(set(redirects)) != len(redirects):
        raise ApiError("validation_failed", params={"field": "redirect_uris", "reason": "duplicate"})
    logout_uris = [
        _validate_uri(item, "post_logout_redirect_uris")
        for item in payload.post_logout_redirect_uris[:20]
        if str(item).strip()
    ]
    frontchannel = str(payload.frontchannel_logout_uri or "").strip()
    if frontchannel:
        frontchannel = _validate_uri(frontchannel, "frontchannel_logout_uri")
    backchannel = str(payload.backchannel_logout_uri or "").strip()
    if backchannel:
        backchannel = _validate_uri(backchannel, "backchannel_logout_uri")

    scopes = [item for item in payload.scopes if item in oidc.SUPPORTED_SCOPES]
    if not scopes and enabled:
        raise ApiError("validation_failed", params={"field": "scopes"})
    if len(set(scopes)) != len(scopes):
        scopes = list(dict.fromkeys(scopes))

    method = payload.auth_method if payload.auth_method in AUTH_METHODS else "client_secret_post"
    pkce_required = bool(payload.pkce_required) or method == "none"
    return {
        "name": name,
        "description": description,
        "logo": logo,
        "redirect_uris": redirects,
        "post_logout_redirect_uris": logout_uris,
        "frontchannel_logout_uri": frontchannel,
        "backchannel_logout_uri": backchannel,
        "scopes": scopes,
        "auth_method": method,
        "pkce_required": pkce_required,
        "enabled": bool(payload.enabled),
        "certification": certification,
    }


@router.get("/clients")
def list_clients(status: str = "all") -> dict[str, Any]:
    where = ""
    params: tuple = ()
    if status == "enabled":
        where = "WHERE c.enabled = 1 AND c.review_status = 'approved'"
    elif status == "disabled":
        where = "WHERE c.enabled = 0 AND c.review_status = 'approved'"
    elif status == "pending":
        where = "WHERE c.review_status = 'pending'"
    elif status == "rejected":
        where = "WHERE c.review_status = 'rejected'"
    rows = db.db.query_all(
        f"""
        SELECT c.*, u.username AS owner_username
        FROM clients c LEFT JOIN users u ON u.id = c.owner_user_id
        {where}
        ORDER BY c.id DESC
        """,
    )
    return {"clients": [client_public(row) for row in rows]}


@router.post("/clients")
def create_client(
    payload: ClientPayload, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    data = _validate(payload)
    client_id = "lk_" + secrets.token_hex(12)
    while db.db.query_one("SELECT id FROM clients WHERE client_id = ?", (client_id,)):
        client_id = "lk_" + secrets.token_hex(12)
    secret = security.new_client_secret()
    now = now_ts()
    row_id = db.db.execute(
        """
        INSERT INTO clients
            (client_id, secret_hash, name, description, logo, redirect_uris,
             post_logout_redirect_uris, frontchannel_logout_uri, backchannel_logout_uri,
             scopes, auth_method, pkce_required, enabled, owner_user_id,
             review_status, review_note, reviewed_at, certification, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'approved', '', ?, ?, ?, ?)
        """,
        (
            client_id,
            security.hash_token(secret),
            data["name"],
            data["description"],
            data["logo"],
            dumps(data["redirect_uris"]),
            dumps(data["post_logout_redirect_uris"]),
            data["frontchannel_logout_uri"],
            data["backchannel_logout_uri"],
            " ".join(data["scopes"]),
            data["auth_method"],
            1 if data["pkce_required"] else 0,
            1 if data["enabled"] else 0,
            now,
            data["certification"],
            now,
            now,
        ),
    )
    record_admin(
        request,
        background,
        "admin.client_create",
        target=data["name"],
        detail={"client_id": client_id, "scopes": data["scopes"]},
    )
    row = db.db.query_one("SELECT * FROM clients WHERE id = ?", (row_id,))
    return {"client": client_public(row or {}), "secret": secret}


@router.put("/clients/{client_row_id}")
def update_client(
    client_row_id: int,
    payload: ClientPayload,
    request: Request,
    background: BackgroundTasks,
) -> dict[str, Any]:
    row = db.db.query_one("SELECT * FROM clients WHERE id = ?", (client_row_id,))
    if not row:
        raise ApiError("not_found")
    data = _validate(payload, client_row_id)
    secret = ""
    secret_hash = row.get("secret_hash") or ""
    if data["auth_method"] != "none" and not secret_hash:
        secret = security.new_client_secret()
        secret_hash = security.hash_token(secret)
    db.db.execute(
        """
        UPDATE clients
        SET name = ?, description = ?, logo = ?, redirect_uris = ?,
            post_logout_redirect_uris = ?, frontchannel_logout_uri = ?,
            backchannel_logout_uri = ?, scopes = ?, auth_method = ?,
            pkce_required = ?, enabled = ?, certification = ?, secret_hash = ?,
            updated_at = ?
        WHERE id = ?
        """,
        (
            data["name"],
            data["description"],
            data["logo"],
            dumps(data["redirect_uris"]),
            dumps(data["post_logout_redirect_uris"]),
            data["frontchannel_logout_uri"],
            data["backchannel_logout_uri"],
            " ".join(data["scopes"]),
            data["auth_method"],
            1 if data["pkce_required"] else 0,
            1 if data["enabled"] else 0,
            data["certification"],
            secret_hash,
            now_ts(),
            client_row_id,
        ),
    )
    if not data["enabled"]:
        db.db.execute(
            "UPDATE access_tokens SET revoked = 1 WHERE client_id = ?", (row["client_id"],)
        )
        db.db.execute(
            "UPDATE refresh_tokens SET revoked = 1 WHERE client_id = ?", (row["client_id"],)
        )
    record_admin(
        request,
        background,
        "admin.client_update",
        target=data["name"],
        detail={"client_id": row["client_id"]},
    )
    fresh = db.db.query_one("SELECT * FROM clients WHERE id = ?", (client_row_id,))
    result: dict[str, Any] = {"client": client_public(fresh or row)}
    if secret:
        result["secret"] = secret
    return result


@router.post("/clients/{client_row_id}/secret")
def rotate_secret(
    client_row_id: int, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    row = db.db.query_one("SELECT * FROM clients WHERE id = ?", (client_row_id,))
    if not row:
        raise ApiError("not_found")
    secret = security.new_client_secret()
    db.db.execute(
        "UPDATE clients SET secret_hash = ?, updated_at = ? WHERE id = ?",
        (security.hash_token(secret), now_ts(), client_row_id),
    )
    db.db.execute("UPDATE access_tokens SET revoked = 1 WHERE client_id = ?", (row["client_id"],))
    db.db.execute("UPDATE refresh_tokens SET revoked = 1 WHERE client_id = ?", (row["client_id"],))
    record_admin(
        request,
        background,
        "admin.client_secret_rotate",
        target=row["name"],
        detail={"client_id": row["client_id"]},
    )
    return {"ok": True, "secret": secret}


class ReviewPayload(BaseModel):
    status: str = ""
    note: str = ""


@router.post("/clients/{client_row_id}/review")
def review_client(
    client_row_id: int,
    payload: ReviewPayload,
    request: Request,
    background: BackgroundTasks,
) -> dict[str, Any]:
    if payload.status not in ("approved", "rejected", "pending"):
        raise ApiError("validation_failed", params={"field": "status"})
    row = db.db.query_one("SELECT * FROM clients WHERE id = ?", (client_row_id,))
    if not row:
        raise ApiError("not_found")
    note = str(payload.note or "").strip()[:500]
    enabled = 1 if payload.status == "approved" else 0
    db.db.execute(
        "UPDATE clients SET review_status = ?, review_note = ?, reviewed_at = ?, "
        "enabled = ?, updated_at = ? WHERE id = ?",
        (payload.status, note, now_ts(), enabled, now_ts(), client_row_id),
    )
    if not enabled:
        db.db.execute(
            "UPDATE access_tokens SET revoked = 1 WHERE client_id = ?", (row["client_id"],)
        )
        db.db.execute(
            "UPDATE refresh_tokens SET revoked = 1 WHERE client_id = ?", (row["client_id"],)
        )
    record_admin(
        request,
        background,
        "admin.client_review",
        target=row["name"],
        detail={"status": payload.status, "note": note},
    )
    fresh = db.db.query_one("SELECT * FROM clients WHERE id = ?", (client_row_id,))
    return {"ok": True, "client": client_public(fresh or row)}


@router.post("/clients/batch")
def batch_clients(
    payload: BatchClientsPayload, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    """Apply one review/state action to several applications at once."""
    confirm_admin_password(request, payload.password)
    action = str(payload.action or "")
    if action not in ("enable", "disable", "approve", "reject", "delete"):
        raise ApiError("validation_failed", params={"field": "action"})
    ids = list(dict.fromkeys(int(item) for item in payload.ids[:200] if int(item) > 0))
    if not ids:
        raise ApiError("validation_failed", params={"field": "ids"})
    affected = 0
    for client_row_id in ids:
        row = db.db.query_one("SELECT * FROM clients WHERE id = ?", (client_row_id,))
        if not row:
            continue
        client_id = row["client_id"]
        if action == "delete":
            with db.db.transaction() as tx:
                tx.execute("DELETE FROM auth_codes WHERE client_id = ?", (client_id,))
                tx.execute("DELETE FROM access_tokens WHERE client_id = ?", (client_id,))
                tx.execute("DELETE FROM refresh_tokens WHERE client_id = ?", (client_id,))
                tx.execute("DELETE FROM authorizations WHERE client_id = ?", (client_id,))
                tx.execute("DELETE FROM auth_requests WHERE client_id = ?", (client_id,))
                tx.execute("DELETE FROM clients WHERE id = ?", (client_row_id,))
        elif action == "approve":
            db.db.execute(
                "UPDATE clients SET review_status = 'approved', reviewed_at = ?, "
                "enabled = 1, updated_at = ? WHERE id = ?",
                (now_ts(), now_ts(), client_row_id),
            )
        elif action == "reject":
            db.db.execute(
                "UPDATE clients SET review_status = 'rejected', reviewed_at = ?, "
                "enabled = 0, updated_at = ? WHERE id = ?",
                (now_ts(), now_ts(), client_row_id),
            )
            db.db.execute(
                "UPDATE access_tokens SET revoked = 1 WHERE client_id = ?", (client_id,)
            )
            db.db.execute(
                "UPDATE refresh_tokens SET revoked = 1 WHERE client_id = ?", (client_id,)
            )
        elif action == "enable":
            db.db.execute(
                "UPDATE clients SET enabled = 1, updated_at = ? WHERE id = ?",
                (now_ts(), client_row_id),
            )
        else:
            db.db.execute(
                "UPDATE clients SET enabled = 0, updated_at = ? WHERE id = ?",
                (now_ts(), client_row_id),
            )
            db.db.execute(
                "UPDATE access_tokens SET revoked = 1 WHERE client_id = ?", (client_id,)
            )
            db.db.execute(
                "UPDATE refresh_tokens SET revoked = 1 WHERE client_id = ?", (client_id,)
            )
        affected += 1
    record_admin(
        request,
        background,
        "admin.client_batch",
        detail={"action": action, "ids": ids, "affected": affected},
    )
    return {"ok": True, "affected": affected}


@router.post("/clients/logo")
async def upload_client_logo(
    request: Request, background: BackgroundTasks, file: UploadFile = File(...)
) -> dict[str, Any]:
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
    record_admin(request, background, "admin.client_logo", target=token)
    return {"url": f"/client-logo/{token}?v={now_ts()}"}


@router.delete("/clients/{client_row_id}")
def delete_client(
    client_row_id: int,
    request: Request,
    background: BackgroundTasks,
    payload: AdminPasswordPayload | None = None,
) -> dict[str, Any]:
    confirm_admin_password(request, payload.password if payload else "")
    row = db.db.query_one("SELECT * FROM clients WHERE id = ?", (client_row_id,))
    if not row:
        raise ApiError("not_found")
    client_id = row["client_id"]
    with db.db.transaction() as tx:
        tx.execute("DELETE FROM auth_codes WHERE client_id = ?", (client_id,))
        tx.execute("DELETE FROM access_tokens WHERE client_id = ?", (client_id,))
        tx.execute("DELETE FROM refresh_tokens WHERE client_id = ?", (client_id,))
        tx.execute("DELETE FROM authorizations WHERE client_id = ?", (client_id,))
        tx.execute("DELETE FROM auth_requests WHERE client_id = ?", (client_id,))
        tx.execute("DELETE FROM clients WHERE id = ?", (client_row_id,))
    record_admin(
        request,
        background,
        "admin.client_delete",
        target=row["name"],
        detail={"client_id": client_id},
    )
    return {"ok": True}
