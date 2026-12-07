"""Public, unauthenticated endpoints used by every page."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

from .. import auth, captcha, cache, config, db, mailer, markdown_render, passkeys, upstream
from ..errors import ApiError
from ..utils import locale_from_request, now_ts, pick_localized
from ..version import VERSION

router = APIRouter(prefix="/api/public", tags=["public"])


@router.get("/config")
def public_config(request: Request) -> dict[str, Any]:
    cfg = config.cfg()
    brand = cfg["brand"]
    supported = cfg["i18n"]["supported"]
    default_locale = cfg["i18n"]["default"]
    locale = locale_from_request(request, supported, default_locale)

    footer_links = []
    for link in brand.get("footer_links", []):
        if not isinstance(link, dict):
            continue
        # An empty label for the active language hides the link entirely
        # instead of falling back to another language.
        label = pick_localized(link.get("label"), locale, default_locale, strict=True)
        if not label:
            continue
        footer_links.append(
            {
                "id": link.get("id", ""),
                "label": label,
                "type": link.get("type", "external"),
                "doc": link.get("doc", ""),
                "url": link.get("url", ""),
                "new_tab": bool(link.get("new_tab")),
            }
        )

    upstreams = []
    for item in cfg.get("upstreams", []):
        if not upstream.is_ready(item):
            continue
        upstreams.append(
            {
                "key": item.get("key", ""),
                "name": item.get("name") or item.get("key"),
                "icon": item.get("icon") or "generic",
            }
        )

    return {
        "version": VERSION,
        "locale": locale,
        "locales": supported,
        "default_locale": default_locale,
        "brand": {
            "name": brand.get("name") or "LynkAuth",
            "tagline": pick_localized(
                brand.get("tagline"), locale, default_locale, strict=True
            ),
            "logo": brand.get("logo") or "",
            "background_image": brand.get("background_image") or "",
            "theme_color": brand.get("theme_color") or "#5b7cfa",
            "footer_text": brand.get("footer_text") or "",
            "footer_links": footer_links,
            "login_features": [
                pick_localized(item.get("text"), locale, default_locale, strict=True)
                for item in brand.get("login_features", [])
                if isinstance(item, dict)
                and pick_localized(item.get("text"), locale, default_locale, strict=True)
            ],
        },
        "registration": {
            "enabled": bool(cfg["registration"].get("enabled")),
            "require_email": bool(cfg["registration"].get("require_email")),
        },
        "email": {
            "enabled": bool(cfg["email"].get("enabled")),
            "domain_mode": cfg["email"].get("domain_mode", "none"),
            "login_code": bool(cfg["email"].get("enabled")) and bool(cfg["email"].get("login_code", True)),
        },
        "password_reset": {
            "enabled": bool(cfg.get("password_reset", {}).get("enabled"))
            and bool(cfg["email"].get("enabled")),
        },
        "password_policy": cfg["password_policy"],
        "username_policy": {
            "min_length": cfg["username_policy"].get("min_length", 3),
            "max_length": cfg["username_policy"].get("max_length", 32),
            "pattern": cfg["username_policy"].get("pattern", ""),
        },
        "avatar": {
            "max_size_kb": cfg["avatar"].get("max_size_kb", 512),
            "size_px": cfg["avatar"].get("size_px", 256),
        },
        "captcha": captcha.public_config(),
        "passkeys": {
            "enabled": passkeys.enabled(),
            "skip_totp": passkeys.skip_totp(),
        },
        "export": {
            "enabled": bool(cfg.get("export", {}).get("enabled", True))
            and bool(cfg["email"].get("enabled"))
            and mailer.configured(),
        },
        "deletion": {
            "enabled": bool(cfg.get("deletion", {}).get("enabled", True)),
            "grace_days": int(cfg.get("deletion", {}).get("grace_days", 7) or 0),
            "allow_cancel": bool(cfg.get("deletion", {}).get("allow_cancel", True)),
        },
        "upstreams": upstreams,
        "terms": {
            "mode": brand.get("terms", {}).get("mode", "internal"),
            "url": brand.get("terms", {}).get("url", ""),
        },
        "privacy": {
            "mode": brand.get("privacy", {}).get("mode", "internal"),
            "url": brand.get("privacy", {}).get("url", ""),
        },
    }


@router.get("/announcements")
def announcements(request: Request) -> dict[str, Any]:
    cfg = config.cfg()
    supported = cfg["i18n"]["supported"]
    default_locale = cfg["i18n"]["default"]
    locale = locale_from_request(request, supported, default_locale)

    session = auth.load_session(request)
    dismissed_ids: set[str] = set()
    if session and session.get("user_id"):
        rows = db.db.query_all(
            "SELECT announcement_id FROM announcement_dismissals WHERE user_id = ?",
            (session["user_id"],),
        )
        dismissed_ids = {row["announcement_id"] for row in rows}

    result = []
    for item in cfg.get("announcements", []):
        if not isinstance(item, dict) or not item.get("enabled"):
            continue
        ann_id = str(item.get("id") or "")
        if not ann_id:
            continue
        updated_at = int(item.get("updated_at") or 0)
        allow_html = bool(item.get("allow_html"))
        cache_key = f"ann:{ann_id}:{locale}:{updated_at}:{int(allow_html)}"
        rendered = cache.cache.get(cache_key)
        if not isinstance(rendered, str):
            rendered = markdown_render.render_markdown(
                pick_localized(item.get("content"), locale, default_locale), allow_html=allow_html
            )
            cache.cache.set(cache_key, rendered, 600)
        result.append(
            {
                "id": ann_id,
                "level": item.get("level") or "info",
                "dismissible": bool(item.get("dismissible", True)),
                "title": pick_localized(item.get("title"), locale, default_locale),
                "html": rendered,
                "created_at": int(item.get("created_at") or 0),
                "dismissed": ann_id in dismissed_ids,
            }
        )
    result.sort(key=lambda item: item["created_at"], reverse=True)
    return {"announcements": result}


@router.post("/announcements/{announcement_id}/dismiss")
def dismiss_announcement(announcement_id: str, request: Request) -> dict[str, Any]:
    session = auth.require_user(request)
    exists = any(
        isinstance(item, dict) and str(item.get("id")) == announcement_id
        for item in config.cfg().get("announcements", [])
    )
    if not exists:
        raise ApiError("not_found")
    try:
        db.db.execute(
            "INSERT INTO announcement_dismissals (user_id, announcement_id, created_at) VALUES (?, ?, ?)",
            (session["user_id"], announcement_id, now_ts()),
        )
    except Exception:
        pass
    return {"ok": True}


@router.get("/page/{doc}")
def legal_page(doc: str, request: Request) -> dict[str, Any]:
    if doc not in ("terms", "privacy"):
        raise ApiError("not_found")
    cfg = config.cfg()
    brand = cfg["brand"]
    page = brand.get(doc) or {}
    locale = locale_from_request(request, cfg["i18n"]["supported"], cfg["i18n"]["default"])
    if page.get("mode") == "external":
        return {
            "doc": doc,
            "mode": "external",
            "url": page.get("url") or "",
            "title": pick_localized(page.get("title"), locale, cfg["i18n"]["default"]),
        }
    return {
        "doc": doc,
        "mode": "internal",
        "title": pick_localized(page.get("title"), locale, cfg["i18n"]["default"]),
        "html": markdown_render.render_markdown(
            pick_localized(page.get("content"), locale, cfg["i18n"]["default"]), allow_html=False
        ),
        "updated_at": int(page.get("updated_at") or 0),
    }


@router.get("/health")
def health() -> dict[str, Any]:
    return {
        "ok": db.db.ping(),
        "database": db.db.dialect,
        "redis": cache.cache.state,
        "time": now_ts(),
    }
