"""Administrator management of announcements and upstream providers."""

from __future__ import annotations

import re
import secrets
from typing import Any
from urllib.parse import parse_qsl

from fastapi import APIRouter, BackgroundTasks, Depends, File, Request, UploadFile
from pydantic import BaseModel

from .. import auth, config, db, media_store, upstream
from ..errors import ApiError
from ..utils import detect_image, now_ts
from ..version import VERSION
from .admin_util import (
    KEY_RE,
    clean_http_url,
    clean_localized,
    clean_text,
    confirm_admin_password,
    record_admin,
)

router = APIRouter(
    prefix="/api/admin",
    tags=["admin"],
    dependencies=[Depends(auth.require_admin)],
)

MAPPING_KEYS = ("id", "username", "name", "email", "email_verified", "avatar")


def _public_upstream(item: dict[str, Any]) -> dict[str, Any]:
    """Mask the client secret on every response; reveal has no plaintext path."""
    public = dict(item)
    public["client_secret_set"] = bool(public.get("client_secret"))
    public["client_secret"] = ""
    return public


def _validate_announcement(payload: dict[str, Any], existing: dict[str, Any] | None = None) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ApiError("validation_failed")
    title = clean_localized(payload.get("title"), 200, "title")
    content = clean_localized(payload.get("content"), 50000, "content")
    if not any(value.strip() for value in title.values()):
        raise ApiError("validation_failed", params={"field": "title"})
    if not any(value.strip() for value in content.values()):
        raise ApiError("validation_failed", params={"field": "content"})
    if sum(len(value) for value in content.values()) > 120000:
        raise ApiError("validation_failed", params={"field": "content"})
    level = payload.get("level") if payload.get("level") in ("info", "warning", "critical") else "info"
    now = now_ts()
    return {
        "id": existing.get("id") if existing else secrets.token_hex(8),
        "title": title,
        "content": content,
        "level": level,
        "enabled": bool(payload.get("enabled", True)),
        "dismissible": bool(payload.get("dismissible", True)),
        "allow_html": bool(payload.get("allow_html", False)),
        "created_at": int(existing.get("created_at") or now) if existing else now,
        "updated_at": now,
    }


@router.get("/announcements")
def list_announcements() -> dict[str, Any]:
    items = [item for item in config.cfg().get("announcements", []) if isinstance(item, dict)]
    items.sort(key=lambda item: int(item.get("created_at") or 0), reverse=True)
    return {"announcements": items}


@router.post("/announcements")
def create_announcement(
    payload: dict[str, Any], request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    item = _validate_announcement(payload)
    if item["allow_html"]:
        # Raw HTML reaches every user's page, so publishing it needs a fresh
        # administrator password confirmation.
        confirm_admin_password(request, str(payload.get("admin_password") or ""))
    items = [entry for entry in config.cfg().get("announcements", []) if isinstance(entry, dict)]
    items.append(item)
    config.manager.update_section("announcements", items)
    record_admin(
        request,
        background,
        "admin.announcement_create",
        target=item["id"],
        detail={
            "level": item["level"],
            "allow_html": item["allow_html"],
            "enabled": item["enabled"],
        },
    )
    return {"announcement": item}


@router.put("/announcements/{announcement_id}")
def update_announcement(
    announcement_id: str,
    payload: dict[str, Any],
    request: Request,
    background: BackgroundTasks,
) -> dict[str, Any]:
    items = [entry for entry in config.cfg().get("announcements", []) if isinstance(entry, dict)]
    existing = next((entry for entry in items if entry.get("id") == announcement_id), None)
    if not existing:
        raise ApiError("not_found")
    updated = _validate_announcement(payload, existing)
    if updated["allow_html"]:
        confirm_admin_password(request, str(payload.get("admin_password") or ""))
    items = [updated if entry.get("id") == announcement_id else entry for entry in items]
    config.manager.update_section("announcements", items)
    record_admin(
        request,
        background,
        "admin.announcement_update",
        target=announcement_id,
        detail={
            "level": updated["level"],
            "allow_html": updated["allow_html"],
            "enabled": updated["enabled"],
        },
    )
    return {"announcement": updated}


@router.delete("/announcements/{announcement_id}")
def delete_announcement(
    announcement_id: str, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    items = [entry for entry in config.cfg().get("announcements", []) if isinstance(entry, dict)]
    if not any(entry.get("id") == announcement_id for entry in items):
        raise ApiError("not_found")
    config.manager.update_section(
        "announcements", [entry for entry in items if entry.get("id") != announcement_id]
    )
    db.db.execute(
        "DELETE FROM announcement_dismissals WHERE announcement_id = ?", (announcement_id,)
    )
    record_admin(request, background, "admin.announcement_delete", target=announcement_id)
    return {"ok": True}


# ---------------------------------------------------------------- upstreams
class UpstreamPayload(BaseModel):
    key: str = ""
    name: str = ""
    preset: str = "custom"
    icon: str = "generic"
    enabled: bool = False
    client_id: str = ""
    client_secret: str = ""
    # Set by the editor when an unlocked administrator clears the field, so an
    # empty value means "delete" instead of "keep the stored secret".
    client_secret_clear: bool | None = None
    authorization_url: str = ""
    token_url: str = ""
    userinfo_url: str = ""
    email_url: str = ""
    scopes: str = ""
    auth_style: str = "post"
    pkce: bool = False
    auto_register: bool = True
    trust_email: bool = False
    extra_authorize_params: str = ""
    mapping: dict[str, str] = {}


class AdminPasswordPayload(BaseModel):
    password: str = ""


class DiscoverPayload(BaseModel):
    issuer: str = ""


def _validate_upstream(payload: UpstreamPayload, existing: dict[str, Any] | None = None) -> dict[str, Any]:
    key = payload.key.strip().lower()
    if existing:
        key = str(existing.get("key") or key)
    if not key and not payload.enabled:
        # Drafts get a stable placeholder key so they can be saved and edited.
        key = "up_" + secrets.token_hex(4)
    if not KEY_RE.match(key):
        raise ApiError("validation_failed", params={"field": "key"})
    name = clean_text(payload.name, 64, "name", allow_empty=not payload.enabled)
    auth_url = clean_http_url(payload.authorization_url, "authorization_url")
    token_url = clean_http_url(payload.token_url, "token_url")
    userinfo_url = clean_http_url(payload.userinfo_url, "userinfo_url")
    email_url = clean_http_url(payload.email_url, "email_url")
    if payload.enabled and (not payload.client_id.strip() or not auth_url or not token_url or not userinfo_url):
        raise ApiError("validation_failed", params={"field": "upstream", "reason": "incomplete"})
    scopes = clean_text(payload.scopes, 500, "scopes")
    if payload.enabled and not scopes:
        raise ApiError("validation_failed", params={"field": "scopes"})
    extra = clean_text(payload.extra_authorize_params, 500, "extra_authorize_params")
    if extra:
        try:
            parse_qsl(extra, strict_parsing=True)
        except ValueError as exc:
            raise ApiError("settings_invalid", params={"field": "extra_authorize_params"}) from exc
    icon_raw = str(payload.icon or "").strip()
    if icon_raw in ("github", "microsoft", "generic"):
        icon = icon_raw
    elif re.fullmatch(r"/channel-icon/[A-Za-z0-9_-]{6,64}", icon_raw):
        icon = icon_raw
    elif icon_raw:
        icon = clean_http_url(icon_raw, "icon")
    else:
        icon = "generic"
    mapping = {}
    for field in MAPPING_KEYS:
        value = str((payload.mapping or {}).get(field) or "")
        if len(value) > 200:
            raise ApiError("validation_failed", params={"field": f"mapping.{field}"})
        mapping[field] = value
    now = now_ts()
    return {
        "id": existing.get("id") if existing else secrets.token_hex(8),
        "key": key,
        "name": name,
        "preset": payload.preset if payload.preset in ("github", "microsoft", "custom") else "custom",
        "icon": icon,
        "enabled": bool(payload.enabled),
        "client_id": payload.client_id.strip(),
        "client_secret": (
            ""
            if bool(payload.client_secret_clear)
            else (
                existing.get("client_secret", "")
                if existing and not payload.client_secret
                else payload.client_secret
            )
        ),
        "authorization_url": auth_url,
        "token_url": token_url,
        "userinfo_url": userinfo_url,
        "email_url": email_url,
        "scopes": scopes,
        "auth_style": payload.auth_style if payload.auth_style in ("post", "basic") else "post",
        "pkce": bool(payload.pkce),
        "auto_register": bool(payload.auto_register),
        "trust_email": bool(payload.trust_email),
        "extra_authorize_params": extra,
        "mapping": mapping,
        "created_at": int(existing.get("created_at") or now) if existing else now,
        "updated_at": now,
    }


@router.post("/upstreams/icon")
async def upload_upstream_icon(
    request: Request,
    background: BackgroundTasks,
    file: UploadFile = File(...),
) -> dict[str, Any]:
    max_bytes = 1024 * 1024
    data = await file.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ApiError("file_too_large", params={"max_kb": max_bytes // 1024})
    detected = detect_image(data)
    if not detected:
        raise ApiError("unsupported_file_type")
    _ext, mime = detected
    token = secrets.token_urlsafe(12).replace("=", "")
    try:
        media_store.save("channel", token, mime, data)
    except ValueError as exc:
        raise ApiError("unsupported_file_type") from exc
    record_admin(
        request,
        background,
        "admin.upstream_icon",
        target=token,
        detail={"size": len(data), "mime": mime},
    )
    return {"url": f"/channel-icon/{token}"}


class UpstreamEnabledPayload(BaseModel):
    enabled: bool = False


@router.post("/upstreams/{upstream_id}/enabled")
def set_upstream_enabled(
    upstream_id: str,
    payload: UpstreamEnabledPayload,
    request: Request,
    background: BackgroundTasks,
) -> dict[str, Any]:
    items = [item for item in config.cfg().get("upstreams", []) if isinstance(item, dict)]
    existing = next((item for item in items if item.get("id") == upstream_id), None)
    if not existing:
        raise ApiError("not_found")
    if payload.enabled:
        complete = (
            existing.get("client_id")
            and existing.get("authorization_url")
            and existing.get("token_url")
            and existing.get("userinfo_url")
            and existing.get("scopes")
        )
        if not complete:
            raise ApiError("upstream_incomplete")
    updated = dict(existing)
    updated["enabled"] = bool(payload.enabled)
    updated["updated_at"] = now_ts()
    items = [updated if item.get("id") == upstream_id else item for item in items]
    config.manager.update_section("upstreams", items)
    record_admin(
        request,
        background,
        "admin.upstream_status",
        target=str(existing.get("key")),
        detail={"enabled": bool(payload.enabled)},
    )
    return {"upstream": _public_upstream(updated)}


@router.get("/upstreams")
def list_upstreams() -> dict[str, Any]:
    items = []
    for raw in config.cfg().get("upstreams", []):
        if not isinstance(raw, dict):
            continue
        items.append(_public_upstream(raw))
    return {
        "upstreams": items,
        "presets": upstream.presets(),
        "supported_mapping_fields": list(MAPPING_KEYS),
    }


@router.post("/upstreams")
def create_upstream(
    payload: UpstreamPayload, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    items = [item for item in config.cfg().get("upstreams", []) if isinstance(item, dict)]
    key = payload.key.strip().lower()
    if any(item.get("key") == key for item in items):
        raise ApiError("validation_failed", params={"field": "key", "reason": "duplicate"})
    item = _validate_upstream(payload)
    if any(entry.get("key") == item["key"] for entry in items):
        raise ApiError("validation_failed", params={"field": "key", "reason": "duplicate"})
    items.append(item)
    config.manager.update_section("upstreams", items)
    record_admin(request, background, "admin.upstream_create", target=item["key"])
    return {"upstream": _public_upstream(item)}


@router.put("/upstreams/{upstream_id}")
def update_upstream(
    upstream_id: str,
    payload: UpstreamPayload,
    request: Request,
    background: BackgroundTasks,
) -> dict[str, Any]:
    items = [item for item in config.cfg().get("upstreams", []) if isinstance(item, dict)]
    existing = next((item for item in items if item.get("id") == upstream_id), None)
    if not existing:
        raise ApiError("not_found")
    if payload.key and payload.key.strip().lower() != str(existing.get("key")):
        raise ApiError("validation_failed", params={"field": "key", "reason": "immutable"})
    item = _validate_upstream(payload, existing)
    items = [item if entry.get("id") == upstream_id else entry for entry in items]
    config.manager.update_section("upstreams", items)
    record_admin(request, background, "admin.upstream_update", target=item["key"])
    return {"upstream": _public_upstream(item)}


@router.post("/upstreams/{upstream_id}/secret")
def reveal_upstream_secret(
    upstream_id: str, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    """Return one upstream's client secret after the settings page was unlocked."""
    session = auth.require_admin(request)
    if not auth.unlock_token_valid(session.get("id"), request.headers.get("x-unlock-token")):
        raise ApiError("unlock_required")
    items = [item for item in config.cfg().get("upstreams", []) if isinstance(item, dict)]
    existing = next((item for item in items if item.get("id") == upstream_id), None)
    if not existing:
        raise ApiError("not_found")
    record_admin(
        request,
        background,
        "admin.upstream_secret_reveal",
        target=str(existing.get("key")),
    )
    return {"client_secret": str(existing.get("client_secret") or "")}


@router.delete("/upstreams/{upstream_id}")
def delete_upstream(
    upstream_id: str,
    request: Request,
    background: BackgroundTasks,
    payload: AdminPasswordPayload | None = None,
) -> dict[str, Any]:
    confirm_admin_password(request, payload.password if payload else "")
    items = [item for item in config.cfg().get("upstreams", []) if isinstance(item, dict)]
    existing = next((item for item in items if item.get("id") == upstream_id), None)
    if not existing:
        raise ApiError("not_found")
    bound = db.db.query_one(
        "SELECT COUNT(*) AS n FROM identities WHERE provider_key = ?", (existing.get("key"),)
    )
    if int((bound or {}).get("n") or 0) > 0:
        raise ApiError("provider_in_use")
    config.manager.update_section(
        "upstreams", [item for item in items if item.get("id") != upstream_id]
    )
    icon = str(existing.get("icon") or "")
    if icon.startswith("/channel-icon/"):
        try:
            media_store.delete("channel", icon.rsplit("/", 1)[-1])
        except Exception:
            pass
    record_admin(request, background, "admin.upstream_delete", target=str(existing.get("key")))
    return {"ok": True}


@router.post("/upstreams/discover")
async def discover_upstream(payload: DiscoverPayload) -> dict[str, Any]:
    try:
        return await upstream.discover(payload.issuer)
    except upstream.UpstreamError as exc:
        raise ApiError("validation_failed", message=exc.detail or exc.code) from exc
