"""Administrator settings, branding uploads and password changes."""

from __future__ import annotations

import base64
import copy
import re
import secrets
import time
from typing import Any
from pathlib import Path
from urllib.parse import urlparse

from fastapi import APIRouter, BackgroundTasks, Depends, File, Request, UploadFile
from pydantic import BaseModel

from .. import auth, cache, config, db, media_store, passkeys, security
from ..errors import ApiError
from ..utils import (
    client_ip,
    detect_image,
    is_valid_email,
    now_ts,
    password_error_detail,
)
from ..version import VERSION
from .admin_util import (
    COLOR_RE,
    clean_cidrs,
    clean_domains,
    clean_http_url,
    clean_int,
    clean_localized,
    clean_text,
    record_admin,
)

router = APIRouter(
    prefix="/api/admin",
    tags=["admin"],
    dependencies=[Depends(auth.require_admin)],
)

EDITABLE_SECTIONS = {
    "brand",
    "server",
    "database",
    "redis",
    "session",
    "tokens",
    "registration",
    "password_policy",
    "username_policy",
    "avatar",
    "password_reset",
    "export",
    "deletion",
    "backup",
    "update",
    "geo",
    "mcp",
    "passkey",
    "email",
    "captcha",
    "audit",
    "rate_limit",
    "i18n",
    "storage",
    "security",
    "applications",
}

READABLE_SECTIONS = EDITABLE_SECTIONS | {"storage"}
COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{3,32}$")
HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
PREFIX_RE = re.compile(r"^[A-Za-z0-9:_-]{1,32}$")


class PasswordChange(BaseModel):
    current: str = ""
    new: str = ""


class DatabaseProbe(BaseModel):
    database: dict[str, Any]


class RevealPayload(BaseModel):
    password: str = ""


# Fields whose value must never leave the server unless the administrator just
# re-authenticated. Paths are relative to the section name in the first item.
SECRET_PATHS: tuple[str, ...] = (
    "email.smtp.password",
    "email.resend.api_key",
    "captcha.cap.secret_key",
    "captcha.turnstile.secret_key",
    "redis.password",
    "database.mysql.password",
    "backup.webdav.password",
    "backup.s3.secret_key",
    "backup.password",
    "security.secret_key",
)


def _get_path(data: Any, path: str) -> Any:
    node = data
    for key in path.split("."):
        if not isinstance(node, dict):
            return None
        node = node.get(key)
    return node


def _set_path(data: dict[str, Any], path: str, value: Any) -> None:
    keys = path.split(".")
    node = data
    for key in keys[:-1]:
        child = node.get(key)
        if not isinstance(child, dict):
            child = {}
            node[key] = child
        node = child
    node[keys[-1]] = value


def mask_sections(sections: dict[str, Any]) -> tuple[dict[str, Any], dict[str, bool]]:
    """Replace every secret with an empty string and report what is configured."""
    masked = copy.deepcopy(sections)
    configured: dict[str, bool] = {}
    for path in SECRET_PATHS:
        section, rest = path.split(".", 1)
        if section not in masked:
            continue
        current = _get_path(masked[section], rest)
        if isinstance(current, str) and current:
            configured[path] = True
            _set_path(masked[section], rest, "")
    # MCP token hashes are never sent to the browser; the token page uses its
    # own endpoints that only return metadata.
    if isinstance(masked.get("mcp"), dict):
        masked["mcp"]["tokens"] = []
        masked["mcp"]["enabled"] = bool(masked["mcp"].get("enabled"))
    return masked, configured


def _retain_secrets(section: str, sanitized: dict[str, Any], old: dict[str, Any]) -> None:
    """Empty secret means "leave the stored value alone"."""
    for path in SECRET_PATHS:
        prefix, rest = path.split(".", 1)
        if prefix != section:
            continue
        incoming = _get_path(sanitized, rest)
        if isinstance(incoming, str) and incoming == "":
            previous = _get_path(old, rest)
            if isinstance(previous, str) and previous:
                _set_path(sanitized, rest, previous)


def _reveal_sections() -> dict[str, Any]:
    cfg = config.cfg()
    sections = {
        key_name: copy.deepcopy(cfg[key_name])
        for key_name in READABLE_SECTIONS
        if key_name in cfg
    }
    # The root encryption key and token hashes are not "settings"; they are
    # managed by dedicated flows and never serialized to a browser.
    if isinstance(sections.get("security"), dict):
        sections["security"]["secret_key"] = ""
    if isinstance(sections.get("mcp"), dict):
        sections["mcp"]["tokens"] = []
    return sections


@router.get("/settings")
def get_settings(request: Request) -> dict[str, Any]:
    cfg = config.cfg()
    session = auth.require_admin(request)
    unlocked = auth.unlock_token_valid(
        session.get("id", ""), request.headers.get("x-unlock-token")
    )
    raw = {key: copy.deepcopy(cfg[key]) for key in READABLE_SECTIONS if key in cfg}
    if unlocked:
        sections = _reveal_sections()
        _masked, secrets = mask_sections(raw)
        return {
            "sections": sections,
            "secrets": secrets,
            "unlocked": True,
            "meta": {
                "version": VERSION,
                "admin_username": auth.ADMIN_USERNAME,
                "issuer": cfg["server"]["issuer"],
                "database": db.db.dialect,
                "redis": cache.cache.state,
                "redis_error": cache.cache.last_error,
                "data_dir": str(config.manager.data_dir()),
                "passkeys_available": passkeys.available(),
                "passkey_rp_id": passkeys.rp_id(),
            },
        }
    sections, secrets = mask_sections(raw)
    return {
        "sections": sections,
        "secrets": secrets,
        "unlocked": False,
        "meta": {
            "version": VERSION,
            "admin_username": auth.ADMIN_USERNAME,
            "issuer": cfg["server"]["issuer"],
            "database": db.db.dialect,
            "redis": cache.cache.state,
            "redis_error": cache.cache.last_error,
            "data_dir": str(config.manager.data_dir()),
            "passkeys_available": passkeys.available(),
            "passkey_rp_id": passkeys.rp_id(),
        },
    }


@router.post("/settings/reveal")
def reveal_settings(
    payload: RevealPayload, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    """Return the unmasked sections after a fresh administrator password check."""
    from .admin_util import confirm_admin_password

    session = auth.require_admin(request)
    confirm_admin_password(request, payload.password)
    token = auth.issue_unlock_token(session.get("id", ""))
    sections = _reveal_sections()
    record_admin(
        request,
        background,
        "admin.secrets_reveal",
        detail={"sections": sorted(sections)},
    )
    return {"sections": sections, "unlock_token": token, "unlocked": True, "expires_in": auth.UNLOCK_TTL}


@router.post("/settings/lock")
def lock_settings(request: Request) -> dict[str, Any]:
    session = auth.require_admin(request)
    auth.drop_unlock_token(session.get("id", ""))
    return {"ok": True}



def _merged(section: str, payload: Any) -> Any:
    """Merge a submitted section over the live one, then fill new defaults."""
    base = config._merge(config.cfg()[section], payload)
    return config._merge(config.DEFAULT_CONFIG[section], base)


def _sanitize_brand(payload: dict[str, Any]) -> dict[str, Any]:
    old = config.cfg()["brand"]
    merged = _merged("brand", payload)
    name = clean_text(merged.get("name"), 64, "brand.name", allow_empty=False)
    theme_color = str(merged.get("theme_color") or "").strip()
    if not COLOR_RE.match(theme_color):
        raise ApiError("settings_invalid", params={"field": "brand.theme_color"})
    def image_value(raw: Any, field: str) -> str:
        value = str(raw or "").strip()
        if not value:
            return ""
        if value.startswith("data:image/"):
            if len(value) > 6_000_000:
                raise ApiError("settings_invalid", params={"field": field, "reason": "too_large"})
            if not re.match(r"^data:image/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$", value):
                raise ApiError("settings_invalid", params={"field": field, "reason": "invalid_image"})
            return value
        if len(value) > 512:
            raise ApiError("settings_invalid", params={"field": field, "reason": "too_long"})
        if not value.startswith("/") and not value.startswith("http://") and not value.startswith("https://"):
            raise ApiError("settings_invalid", params={"field": field})
        return value

    logo = image_value(merged.get("logo"), "brand.logo")
    background = image_value(merged.get("background_image"), "brand.background_image")
    tagline = clean_localized(merged.get("tagline"), 120, "brand.tagline")
    footer_text = clean_text(merged.get("footer_text"), 500, "brand.footer_text")

    links_payload = merged.get("footer_links")
    if not isinstance(links_payload, list):
        links_payload = []
    if len(links_payload) > 20:
        raise ApiError("settings_invalid", params={"field": "brand.footer_links"})
    links = []
    for raw in links_payload:
        if not isinstance(raw, dict):
            continue
        link_type = raw.get("type") if raw.get("type") in ("doc", "external") else "external"
        doc = raw.get("doc") if raw.get("doc") in ("terms", "privacy") else ""
        url = clean_text(raw.get("url"), 1000, "brand.footer_links.url")
        if link_type == "doc" and not doc:
            raise ApiError("settings_invalid", params={"field": "brand.footer_links.doc"})
        if link_type == "external" and not url:
            raise ApiError("settings_invalid", params={"field": "brand.footer_links.url"})
        if link_type == "external":
            clean_http_url(url, "brand.footer_links.url", allow_empty=False)
        links.append(
            {
                "id": clean_text(raw.get("id") or secrets.token_hex(4), 64, "brand.footer_links.id", allow_empty=False),
                "label": clean_localized(raw.get("label"), 80, "brand.footer_links.label"),
                "type": link_type,
                "doc": doc,
                "url": url,
                "new_tab": bool(raw.get("new_tab")),
            }
        )

    def page(name: str) -> dict[str, Any]:
        raw = merged.get(name) if isinstance(merged.get(name), dict) else {}
        mode = raw.get("mode") if raw.get("mode") in ("internal", "external") else "internal"
        url = clean_text(raw.get("url"), 1000, f"brand.{name}.url")
        if mode == "external":
            clean_http_url(url, f"brand.{name}.url", allow_empty=False)
        title = clean_localized(raw.get("title"), 100, f"brand.{name}.title")
        content = clean_localized(raw.get("content"), 50000, f"brand.{name}.content")
        changed = (
            mode != old.get(name, {}).get("mode")
            or url != old.get(name, {}).get("url")
            or title != old.get(name, {}).get("title")
            or content != old.get(name, {}).get("content")
        )
        return {
            "mode": mode,
            "url": url,
            "title": title,
            "content": content,
            "updated_at": now_ts() if changed else int(old.get(name, {}).get("updated_at") or 0),
        }

    robots_raw = merged.get("robots_txt")
    if robots_raw is None:
        robots_txt = config.DEFAULT_ROBOTS
    else:
        robots_txt = str(robots_raw).replace("\r\n", "\n")[:4000]

    features_raw = merged.get("login_features")
    if not isinstance(features_raw, list):
        features_raw = []
    if len(features_raw) > 10:
        raise ApiError("settings_invalid", params={"field": "brand.login_features"})
    login_features = []
    for raw in features_raw:
        if not isinstance(raw, dict):
            continue
        text = clean_localized(raw.get("text"), 160, "brand.login_features.text")
        if not any(value for value in text.values()):
            continue
        login_features.append(
            {
                "id": clean_text(raw.get("id") or secrets.token_hex(4), 32, "brand.login_features.id", allow_empty=False),
                "text": text,
            }
        )

    return {
        "name": name,
        "tagline": tagline,
        "logo": logo or "/media/logo.png",
        "background_image": background,
        "theme_color": theme_color,
        "footer_text": footer_text,
        "login_features": login_features,
        "footer_links": links,
        "robots_txt": robots_txt,
        "terms": page("terms"),
        "privacy": page("privacy"),
    }


def _sanitize_server(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("server", payload)
    issuer = clean_http_url(merged.get("issuer"), "server.issuer", allow_empty=False).rstrip("/")
    parsed = urlparse(issuer)
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ApiError("issuer_invalid", params={"field": "server.issuer"})
    port = clean_int(merged.get("port"), "server.port", 1, 65535)
    ip_payload = merged.get("ip") if isinstance(merged.get("ip"), dict) else {}
    mode = ip_payload.get("mode") if ip_payload.get("mode") in ("auto", "header", "remote") else "auto"
    header = clean_text(ip_payload.get("header") or "X-Forwarded-For", 64, "server.ip.header", allow_empty=False)
    if not HEADER_NAME_RE.match(header):
        raise ApiError("settings_invalid", params={"field": "server.ip.header"})
    try:
        index = int(ip_payload.get("index", -1))
    except (TypeError, ValueError):
        index = -1
    if index < -1 or index > 10:
        raise ApiError("settings_invalid", params={"field": "server.ip.index"})
    return {
        "host": clean_text(merged.get("host") or "127.0.0.1", 255, "server.host", allow_empty=False),
        "port": port,
        "issuer": issuer,
        "cookie_secure": bool(merged.get("cookie_secure")),
        "enforce_host": bool(merged.get("enforce_host", False)),
        "ip": {
            "mode": mode,
            "header": header,
            "index": index,
            "trusted_proxies": clean_cidrs(ip_payload.get("trusted_proxies")),
        },
    }


def _sanitize_database(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("database", payload)
    kind = merged.get("type") if merged.get("type") in ("sqlite", "mysql") else "sqlite"
    # The SQLite file is always <data_dir>/sqlite.db; no user-supplied path.
    sqlite_path = "sqlite.db"
    mysql_raw = merged.get("mysql") if isinstance(merged.get("mysql"), dict) else {}
    mysql = {
        "host": clean_text(mysql_raw.get("host"), 255, "database.mysql.host", allow_empty=False),
        "port": clean_int(mysql_raw.get("port"), "database.mysql.port", 1, 65535),
        "user": clean_text(mysql_raw.get("user"), 128, "database.mysql.user"),
        "password": str(mysql_raw.get("password") or ""),
        "database": clean_text(mysql_raw.get("database"), 64, "database.mysql.database", allow_empty=False),
        "charset": clean_text(mysql_raw.get("charset") or "utf8mb4", 32, "database.mysql.charset", allow_empty=False),
    }
    if not re.match(r"^[A-Za-z0-9_]{1,64}$", mysql["database"]):
        raise ApiError("settings_invalid", params={"field": "database.mysql.database"})
    return {"type": kind, "sqlite_path": sqlite_path, "mysql": mysql}


def _sanitize_redis(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("redis", payload)
    prefix = clean_text(merged.get("prefix") or "lynkauth:", 32, "redis.prefix", allow_empty=False)
    if not PREFIX_RE.match(prefix):
        raise ApiError("settings_invalid", params={"field": "redis.prefix"})
    return {
        "enabled": bool(merged.get("enabled")),
        "host": clean_text(merged.get("host") or "127.0.0.1", 255, "redis.host", allow_empty=False),
        "port": clean_int(merged.get("port"), "redis.port", 1, 65535),
        "password": str(merged.get("password") or ""),
        "db": clean_int(merged.get("db"), "redis.db", 0, 15),
        "prefix": prefix,
        "timeout": clean_int(merged.get("timeout") or 3, "redis.timeout", 1, 30),
    }


def _sanitize_session(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("session", payload)
    cookie_name = clean_text(
        merged.get("cookie_name") or "lynkauth_session", 32, "session.cookie_name", allow_empty=False
    )
    if not COOKIE_NAME_RE.match(cookie_name):
        raise ApiError("settings_invalid", params={"field": "session.cookie_name"})
    same_site = merged.get("same_site") if merged.get("same_site") in ("lax", "strict", "none") else "lax"
    return {
        "ttl_hours": clean_int(merged.get("ttl_hours"), "session.ttl_hours", 1, 8760),
        "remember_ttl_hours": clean_int(
            merged.get("remember_ttl_hours"), "session.remember_ttl_hours", 1, 8760
        ),
        "idle_timeout_hours": clean_int(
            merged.get("idle_timeout_hours", 168), "session.idle_timeout_hours", 0, 8760
        ),
        "cookie_name": cookie_name,
        "same_site": same_site,
    }


def _sanitize_tokens(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("tokens", payload)
    return {
        "access_ttl": clean_int(merged.get("access_ttl"), "tokens.access_ttl", 60, 2592000),
        "refresh_ttl": clean_int(merged.get("refresh_ttl"), "tokens.refresh_ttl", 300, 31536000),
        "id_ttl": clean_int(merged.get("id_ttl"), "tokens.id_ttl", 60, 2592000),
        "code_ttl": clean_int(merged.get("code_ttl"), "tokens.code_ttl", 30, 3600),
    }


def _sanitize_policies(section: str, payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged(section, payload)
    if section == "registration":
        return {"enabled": bool(merged.get("enabled")), "require_email": bool(merged.get("require_email"))}
    if section == "password_policy":
        minimum = clean_int(merged.get("min_length"), "password_policy.min_length", 6, 128)
        maximum = clean_int(merged.get("max_length"), "password_policy.max_length", minimum, 256)
        return {
            "min_length": minimum,
            "max_length": maximum,
            "min_classes": clean_int(
                merged.get("min_classes", 3), "password_policy.min_classes", 0, 4
            ),
        }
    if section == "username_policy":
        minimum = clean_int(merged.get("min_length"), "username_policy.min_length", 1, 64)
        maximum = clean_int(merged.get("max_length"), "username_policy.max_length", minimum, 64)
        pattern = clean_text(merged.get("pattern"), 200, "username_policy.pattern", allow_empty=False)
        try:
            compiled = re.compile(pattern)
        except re.error as exc:
            raise ApiError("settings_invalid", params={"field": "username_policy.pattern"}) from exc
        # Reject constructs that turn a username check into a backtracking
        # bomb: nested quantifiers are the common ReDoS shape, and a short
        # probe catches the rest before the pattern reaches anonymous input.
        if re.search(r"\([^)]*[+*][^)]*\)\s*[+*{]", pattern) or re.search(
            r"\[[^\]]*\][+*]\s*[+*]", pattern
        ):
            raise ApiError(
                "settings_invalid",
                params={"field": "username_policy.pattern", "reason": "unsafe_pattern"},
            )
        started = time.perf_counter()
        for probe in ("a" * 32, "a" * 31 + "!", "0" * 32, "A" * 16 + "-"):
            compiled.fullmatch(probe)
        if time.perf_counter() - started > 0.05:
            raise ApiError(
                "settings_invalid",
                params={"field": "username_policy.pattern", "reason": "unsafe_pattern"},
            )
        return {"min_length": minimum, "max_length": maximum, "pattern": pattern}
    return {
        "max_size_kb": clean_int(merged.get("max_size_kb"), "avatar.max_size_kb", 32, 10240),
        "size_px": clean_int(merged.get("size_px"), "avatar.size_px", 32, 512),
    }


def _sanitize_email(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("email", payload)
    mode = merged.get("mode") if merged.get("mode") in ("smtp", "resend", "console") else "smtp"
    from_address = clean_text(merged.get("from_address"), 254, "email.from_address")
    if from_address and not is_valid_email(from_address):
        raise ApiError("settings_invalid", params={"field": "email.from_address"})
    reply_to = clean_text(merged.get("reply_to"), 254, "email.reply_to")
    if reply_to and not is_valid_email(reply_to):
        raise ApiError("settings_invalid", params={"field": "email.reply_to"})

    smtp_raw = merged.get("smtp") if isinstance(merged.get("smtp"), dict) else {}
    smtp_security = smtp_raw.get("security") if smtp_raw.get("security") in ("ssl", "starttls", "none") else "ssl"
    smtp = {
        "host": clean_text(smtp_raw.get("host"), 255, "email.smtp.host"),
        "port": clean_int(smtp_raw.get("port"), "email.smtp.port", 1, 65535),
        "username": clean_text(smtp_raw.get("username"), 254, "email.smtp.username"),
        "password": str(smtp_raw.get("password") or ""),
        "security": smtp_security,
        "timeout": clean_int(smtp_raw.get("timeout") or 15, "email.smtp.timeout", 3, 120),
    }
    resend_raw = merged.get("resend") if isinstance(merged.get("resend"), dict) else {}
    resend = {
        "api_key": str(resend_raw.get("api_key") or ""),
        "endpoint": clean_http_url(
            resend_raw.get("endpoint") or "https://api.resend.com/emails",
            "email.resend.endpoint",
            allow_empty=False,
        ),
    }

    def template_set(key: str, defaults: dict[str, dict[str, str]]) -> dict[str, dict[str, str]]:
        raw_set = merged.get(key) if isinstance(merged.get(key), dict) else {}
        result: dict[str, dict[str, str]] = {}
        for locale in config.cfg()["i18n"]["supported"]:
            raw = raw_set.get(locale) if isinstance(raw_set.get(locale), dict) else {}
            fallback = defaults.get(locale) or defaults["en"]
            result[locale] = {
                "subject": clean_text(
                    raw.get("subject") or fallback["subject"],
                    200,
                    f"email.{key}.subject",
                    allow_empty=False,
                ),
                "html": str(raw.get("html") or fallback["html"])[:50000],
                "text": str(raw.get("text") or fallback["text"])[:20000],
            }
        return result

    return {
        "enabled": bool(merged.get("enabled")),
        "mode": mode,
        "from_name": clean_text(merged.get("from_name"), 100, "email.from_name"),
        "from_address": from_address,
        "reply_to": reply_to,
        "smtp": smtp,
        "resend": resend,
        "code_ttl_minutes": clean_int(merged.get("code_ttl_minutes"), "email.code_ttl_minutes", 1, 120),
        "code_length": clean_int(merged.get("code_length"), "email.code_length", 4, 10),
        "max_attempts": clean_int(merged.get("max_attempts"), "email.max_attempts", 1, 20),
        "resend_interval": clean_int(merged.get("resend_interval"), "email.resend_interval", 0, 3600),
        "domain_mode": merged.get("domain_mode")
        if merged.get("domain_mode") in ("none", "whitelist", "blacklist")
        else "none",
        "domains": clean_domains(merged.get("domains")),
        "templates": template_set("templates", config.DEFAULT_EMAIL_TEMPLATES),
        "login_alert": bool(merged.get("login_alert")),
        "alert_templates": template_set("alert_templates", config.DEFAULT_ALERT_TEMPLATES),
        "security_templates": template_set(
            "security_templates", config.DEFAULT_SECURITY_TEMPLATES
        ),
        "export_templates": template_set("export_templates", config.DEFAULT_EXPORT_TEMPLATES),
        "login_code": bool(merged.get("login_code", True)),
        "security_alert": bool(merged.get("security_alert", True)),
    }


def _sanitize_captcha(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("captcha", payload)
    provider = merged.get("provider") if merged.get("provider") in ("none", "cap", "turnstile") else "none"
    cap = merged.get("cap") if isinstance(merged.get("cap"), dict) else {}
    turnstile = merged.get("turnstile") if isinstance(merged.get("turnstile"), dict) else {}
    endpoint = clean_http_url(cap.get("endpoint"), "captcha.cap.endpoint")
    scenarios = merged.get("scenarios") if isinstance(merged.get("scenarios"), dict) else {}
    return {
        "provider": provider,
        "cap": {
            "endpoint": endpoint.rstrip("/"),
            "site_key": clean_text(cap.get("site_key"), 128, "captcha.cap.site_key"),
            "secret_key": str(cap.get("secret_key") or ""),
        },
        "turnstile": {
            "site_key": clean_text(turnstile.get("site_key"), 128, "captcha.turnstile.site_key"),
            "secret_key": str(turnstile.get("secret_key") or ""),
        },
        "scenarios": {
            "login": bool(scenarios.get("login")),
            "register": bool(scenarios.get("register")),
            "email_code": bool(scenarios.get("email_code")),
            "sensitive": bool(scenarios.get("sensitive", True)),
        },
    }


def _sanitize_audit(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("audit", payload)
    return {
        "enabled": bool(merged.get("enabled")),
        "retention_days": clean_int(merged.get("retention_days"), "audit.retention_days", 0, 3650),
    }


def _sanitize_rate_limit(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("rate_limit", payload)
    return {
        "enabled": bool(merged.get("enabled")),
        "login_per_minute": clean_int(merged.get("login_per_minute"), "rate_limit.login_per_minute", 0, 10000),
        "register_per_hour": clean_int(merged.get("register_per_hour"), "rate_limit.register_per_hour", 0, 10000),
        "email_code_per_hour": clean_int(
            merged.get("email_code_per_hour"), "rate_limit.email_code_per_hour", 0, 10000
        ),
        "email_code_per_email_hour": clean_int(
            merged.get("email_code_per_email_hour"),
            "rate_limit.email_code_per_email_hour",
            0,
            10000,
        ),
        "token_per_minute": clean_int(merged.get("token_per_minute"), "rate_limit.token_per_minute", 0, 100000),
        "token_ip_per_minute": clean_int(
            merged.get("token_ip_per_minute"), "rate_limit.token_ip_per_minute", 0, 200000
        ),
    }


def _sanitize_password_reset(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("password_reset", payload)
    return {"enabled": bool(merged.get("enabled"))}


def _sanitize_mcp(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("mcp", payload)
    return {
        "enabled": bool(merged.get("enabled")),
        "tool_prefix": bool(merged.get("tool_prefix")),
    }


def _sanitize_passkey(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("passkey", payload)
    return {
        "enabled": bool(merged.get("enabled", True)),
        "skip_totp": bool(merged.get("skip_totp", False)),
    }


def _sanitize_export(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("export", payload)
    return {"enabled": bool(merged.get("enabled", True))}


def _sanitize_deletion(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("deletion", payload)
    return {
        "enabled": bool(merged.get("enabled", True)),
        "grace_days": clean_int(merged.get("grace_days", 7), "deletion.grace_days", 0, 365),
        "allow_cancel": bool(merged.get("allow_cancel", True)),
        "purge_audit": bool(merged.get("purge_audit", True)),
    }


def _clean_schedules(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    result: list[dict[str, Any]] = []
    for item in raw[:50]:
        if not isinstance(item, dict):
            continue
        frequency = item.get("frequency")
        if frequency not in ("daily", "weekly", "monthly", "yearly"):
            raise ApiError("settings_invalid", params={"field": "backup.schedules.frequency"})
        result.append(
            {
                "id": str(item.get("id") or secrets.token_hex(4))[:32],
                "frequency": frequency,
                "weekday": clean_int(item.get("weekday", 1), "backup.schedules.weekday", 1, 7),
                "day": clean_int(item.get("day", 1), "backup.schedules.day", 1, 31),
                "month": clean_int(item.get("month", 1), "backup.schedules.month", 1, 12),
                "hour": clean_int(item.get("hour", 0), "backup.schedules.hour", 0, 23),
                "minute": clean_int(item.get("minute", 0), "backup.schedules.minute", 0, 59),
                "second": clean_int(item.get("second", 0), "backup.schedules.second", 0, 59),
                "last_run": clean_int(
                    item.get("last_run") or 0, "backup.schedules.last_run", 0, 2**53
                ),
            }
        )
    return result


def _sanitize_backup(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("backup", payload)
    scope = merged.get("scope") if isinstance(merged.get("scope"), dict) else {}
    destination = merged.get("destination") if merged.get("destination") in ("local", "webdav", "s3") else "local"
    webdav = merged.get("webdav") if isinstance(merged.get("webdav"), dict) else {}
    s3 = merged.get("s3") if isinstance(merged.get("s3"), dict) else {}
    webdav_url = clean_http_url(webdav.get("url"), "backup.webdav.url")
    if destination == "webdav" and not webdav_url:
        raise ApiError("settings_invalid", params={"field": "backup.webdav.url", "reason": "required"})
    s3_endpoint = clean_http_url(s3.get("endpoint"), "backup.s3.endpoint")
    bucket = clean_text(s3.get("bucket"), 128, "backup.s3.bucket")
    if destination == "s3" and (not bucket or not str(s3.get("access_key") or "").strip()):
        raise ApiError("settings_invalid", params={"field": "backup.s3.bucket", "reason": "required"})
    return {
        "scope": {
            "config": bool(scope.get("config", True)),
            "database": bool(scope.get("database", True)),
            "data": bool(scope.get("data", True)),
        },
        "destination": destination,
        "webdav": {
            "url": webdav_url,
            "username": clean_text(webdav.get("username"), 200, "backup.webdav.username"),
            "password": str(webdav.get("password") or ""),
            "path": clean_text(webdav.get("path") or "lynkauth", 200, "backup.webdav.path"),
        },
        "s3": {
            "endpoint": s3_endpoint,
            "region": clean_text(s3.get("region") or "us-east-1", 64, "backup.s3.region"),
            "bucket": bucket,
            "access_key": clean_text(s3.get("access_key"), 200, "backup.s3.access_key"),
            "secret_key": str(s3.get("secret_key") or ""),
            "prefix": clean_text(s3.get("prefix") or "lynkauth", 200, "backup.s3.prefix"),
            "path_style": bool(s3.get("path_style", True)),
        },
        "password": str(merged.get("password") or "")[:200],
        "auto": bool(merged.get("auto")),
        "schedules": _clean_schedules(merged.get("schedules")),
    }


def _sanitize_update(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("update", payload)
    return {
        "auto": bool(merged.get("auto", True)),
        "channel": merged.get("channel") if merged.get("channel") in ("all", "stable", "none") else "stable",
        "repo": str(config.cfg()["update"].get("repo") or "gongzihanyoyo/LynkAuth"),
    }


def _sanitize_geo(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("geo", payload)
    mode = merged.get("mode") if merged.get("mode") in ("dbip", "xxapi", "custom") else "dbip"
    endpoint = clean_text(merged.get("endpoint"), 500, "geo.endpoint")
    if mode == "xxapi":
        endpoint = "https://v2.xxapi.cn/api/ip"
    if mode == "custom":
        from .admin_util import ensure_public_host

        endpoint = ensure_public_host(
            clean_http_url(endpoint, "geo.endpoint", allow_empty=False),
            "geo.endpoint",
        )
    if mode == "dbip":
        endpoint = ""
    expression = clean_text(
        merged.get("expression") or "data.country+data.city", 200, "geo.expression"
    )
    return {
        "enabled": bool(merged.get("enabled", True)),
        "mode": mode,
        "endpoint": endpoint,
        "expression": expression,
        "rate_per_second": clean_int(
            merged.get("rate_per_second", 50), "geo.rate_per_second", 1, 50
        ),
        "timeout": clean_int(merged.get("timeout", 5), "geo.timeout", 1, 30),
        "cache_ttl": clean_int(merged.get("cache_ttl", 86400), "geo.cache_ttl", 60, 2592000),
    }


def _sanitize_security(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("security", payload)
    raw_extra = merged.get("csp_extra")
    extra: list[str] = []
    if isinstance(raw_extra, list):
        for item in raw_extra[:20]:
            value = str(item or "").strip().rstrip("/")
            if not value:
                continue
            if not re.match(r"^(https?://)?[A-Za-z0-9.*:-]+$", value):
                raise ApiError(
                    "settings_invalid",
                    params={"field": "security.csp_extra", "reason": "invalid_origin"},
                )
            if value not in extra:
                extra.append(value)
    return {
        "csp_extra": extra,
        "allow_private_outbound": bool(merged.get("allow_private_outbound", True)),
    }


def _sanitize_applications(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("applications", payload)
    maximum = clean_int(
        merged.get("max_per_user"), "applications.max_per_user", 0, 1000, 5
    )
    return {
        "enabled": bool(merged.get("enabled")),
        "require_approval": bool(merged.get("require_approval", True)),
        "max_per_user": maximum,
    }


def _sanitize_storage(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("storage", payload)
    mode = merged.get("image_mode") if merged.get("image_mode") in ("database", "filesystem") else "database"
    return {
        "data_dir": str(config.cfg()["storage"].get("data_dir") or "data"),
        "image_mode": mode,
    }


def _sanitize_i18n(payload: dict[str, Any]) -> dict[str, Any]:
    merged = _merged("i18n", payload)
    supported = [
        item
        for item in merged.get("supported", [])
        if item in config.SUPPORTED_LOCALES
    ]
    if not supported:
        supported = list(config.SUPPORTED_LOCALES)
    default = merged.get("default") if merged.get("default") in supported else supported[0]
    return {"default": default, "supported": supported}


def _sanitize_section(section: str, payload: dict[str, Any]) -> dict[str, Any]:
    if section == "brand":
        return _sanitize_brand(payload)
    if section == "server":
        return _sanitize_server(payload)
    if section == "database":
        return _sanitize_database(payload)
    if section == "redis":
        return _sanitize_redis(payload)
    if section == "session":
        return _sanitize_session(payload)
    if section == "tokens":
        return _sanitize_tokens(payload)
    if section in ("registration", "password_policy", "username_policy", "avatar"):
        return _sanitize_policies(section, payload)
    if section == "email":
        return _sanitize_email(payload)
    if section == "captcha":
        return _sanitize_captcha(payload)
    if section == "audit":
        return _sanitize_audit(payload)
    if section == "geo":
        return _sanitize_geo(payload)
    if section == "export":
        return _sanitize_export(payload)
    if section == "deletion":
        return _sanitize_deletion(payload)
    if section == "backup":
        return _sanitize_backup(payload)
    if section == "update":
        return _sanitize_update(payload)
    if section == "rate_limit":
        return _sanitize_rate_limit(payload)
    if section == "i18n":
        return _sanitize_i18n(payload)
    if section == "storage":
        return _sanitize_storage(payload)
    if section == "security":
        return _sanitize_security(payload)
    if section == "password_reset":
        return _sanitize_password_reset(payload)
    if section == "mcp":
        return _sanitize_mcp(payload)
    if section == "passkey":
        return _sanitize_passkey(payload)
    if section == "applications":
        return _sanitize_applications(payload)
    raise ApiError("validation_failed", params={"field": "section"})


def _probe_database(candidate: dict[str, Any]) -> tuple[bool, str]:
    ok, message = db.db.probe(candidate)
    if not ok:
        return False, message
    temp = db.Database()
    probe = copy.deepcopy(candidate)
    scratch: Path | None = None
    if probe.get("type", "sqlite") == "sqlite":
        scratch = config.manager.data_dir() / f".probe-schema-{secrets.token_hex(6)}.db"
        probe["sqlite_path"] = scratch.name
    try:
        temp.configure(probe)
        temp.init_schema()
        return True, ""
    except Exception as exc:
        return False, str(exc)[:300]
    finally:
        temp.close_thread_connection()
        if scratch is not None:
            try:
                scratch.unlink(missing_ok=True)
            except OSError:
                pass


@router.put("/settings/{section}")
def update_settings(
    section: str,
    payload: dict[str, Any],
    request: Request,
    background: BackgroundTasks,
) -> dict[str, Any]:
    if section not in EDITABLE_SECTIONS:
        raise ApiError("validation_failed", params={"field": "section"})
    if not isinstance(payload, dict):
        raise ApiError("validation_failed")
    supplied_password = str(payload.pop("admin_password", "") or "")
    payload.pop("captcha_token", None)
    session = auth.require_admin(request)
    unlocked = auth.unlock_token_valid(
        session.get("id", ""), request.headers.get("x-unlock-token")
    )
    sanitized = _sanitize_section(section, payload)
    old = copy.deepcopy(config.cfg()[section])
    if isinstance(sanitized, dict):
        # Sanitizers return only fields they own (MCP tokens and the server
        # secret key are managed elsewhere); carry the rest over untouched.
        for key, value in old.items():
            sanitized.setdefault(key, copy.deepcopy(value))
        if not unlocked:
            _retain_secrets(section, sanitized, old)
    restart_required = False
    warning = ""

    if section == "captcha":
        # The captcha switch decides whether logins/registrations can be
        # automated; require a fresh password confirmation like other
        # anti-automation controls.
        from .admin_util import confirm_admin_password

        confirm_admin_password(request, supplied_password)

    if section == "server" and str(old.get("issuer") or "") != str(
        sanitized.get("issuer") or ""
    ):
        # Changing the issuer invalidates every token and can silently break
        # every relying party; require a fresh password confirmation.
        from .admin_util import confirm_admin_password

        confirm_admin_password(request, supplied_password)

    if section == "database":
        ok, message = _probe_database(sanitized)
        if not ok:
            raise ApiError("database_error", message=message or "database connection failed")
        config.manager.update_section(section, sanitized)
        db.db.configure(config.cfg()["database"])
        db.db.init_schema()
        auth.revoke_session(getattr(request.state, "session", {}).get("id", 0))
        record_admin(request, background, "admin.settings_update", target="database", detail={"type": sanitized["type"]})
        return {
            "ok": True,
            "section": sanitized,
            "relogin_required": True,
            "meta": {"database": db.db.dialect},
        }

    config.manager.update_section(section, sanitized)

    if section == "redis":
        cache.cache.configure(config.cfg()["redis"])
        if config.cfg()["redis"].get("enabled") and cache.cache.state != "connected":
            warning = cache.cache.last_error or "Redis is unavailable; using in-memory fallback."
    if section == "server":
        restart_required = (
            old.get("host") != sanitized.get("host") or int(old.get("port") or 0) != int(sanitized.get("port") or 0)
        )

    record_admin(
        request,
        background,
        "admin.settings_update",
        target=section,
        detail={"fields": sorted(sanitized.keys())},
    )
    # Never echo the stored object back: `sanitized` still carries secrets that
    # `_retain_secrets` refilled, and the raw `security.secret_key`. Writes
    # return a masked copy; `/settings/reveal` remains the only plaintext path.
    public_section: Any = sanitized
    secrets: dict[str, bool] = {}
    if isinstance(sanitized, dict):
        masked = copy.deepcopy(sanitized)
        if section == "security":
            masked["secret_key"] = ""
        if section == "mcp":
            masked["tokens"] = []
        masked_sections, secrets = mask_sections({section: masked})
        public_section = masked_sections.get(section, {})
    return {
        "ok": True,
        "section": public_section,
        "secrets": secrets,
        "restart_required": restart_required,
        "warning": warning,
        "meta": {
            "database": db.db.dialect,
            "redis": cache.cache.state,
            "issuer": config.cfg()["server"]["issuer"],
        },
    }


@router.post("/network/ip-test")
def network_ip_test(request: Request) -> dict[str, Any]:
    """Echo how the server resolves this request's client address.

    Administrators use it to verify proxy headers and `trusted_proxies` without
    reading logs: the response shows the socket peer, the configured strategy,
    the headers the proxy forwarded and the address the app actually uses.
    """
    ip_cfg = config.cfg()["server"].get("ip") or {}
    sensitive = ("cookie", "authorization", "x-csrf-token", "x-unlock-token", "x-captcha-token")
    headers: dict[str, str] = {}
    for key, value in request.headers.items():
        lowered = key.lower()
        if lowered in sensitive or lowered.startswith("sec-"):
            continue
        headers[lowered] = str(value)[:500]
    return {
        "peer": request.client.host if request.client else "",
        "resolved": client_ip(request),
        "configured": {
            "mode": ip_cfg.get("mode") or "auto",
            "header": ip_cfg.get("header") or "X-Forwarded-For",
            "index": int(ip_cfg.get("index") if ip_cfg.get("index") is not None else -1),
            "trusted_proxies": list(ip_cfg.get("trusted_proxies") or []),
        },
        "headers": headers,
    }


@router.post("/database/test")
def test_database(payload: DatabaseProbe) -> dict[str, Any]:
    if not isinstance(payload.database, dict):
        raise ApiError("validation_failed")
    candidate = _sanitize_database(payload.database)
    ok, message = _probe_database(candidate)
    if not ok:
        raise ApiError("database_error", message=message or "database connection failed")
    return {"ok": True, "message": "Connection succeeded and the schema is present."}


@router.post("/password")
def change_admin_password(
    payload: PasswordChange, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    if not auth.verify_admin_password(payload.current):
        raise ApiError("current_password_invalid")
    policy_error, policy_params = password_error_detail(payload.new)
    if policy_error:
        raise ApiError(policy_error, params=policy_params)
    config.manager.set_admin_password(payload.new)
    session = auth.load_session(request)
    auth.revoke_admin_sessions(except_session_id=session["id"] if session else None)
    record_admin(request, background, "admin.password_change")
    return {"ok": True}


@router.post("/branding/{kind}")
async def upload_branding(
    kind: str,
    request: Request,
    background: BackgroundTasks,
    file: UploadFile = File(...),
) -> dict[str, Any]:
    if kind not in ("logo", "background"):
        raise ApiError("not_found")
    max_bytes = 3 * 1024 * 1024
    data = await file.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ApiError("file_too_large", params={"max_kb": max_bytes // 1024})
    detected = detect_image(data)
    if not detected:
        raise ApiError("unsupported_file_type")
    _ext, mime = detected
    now = now_ts()
    try:
        media_store.save("brand", kind, mime, data)
    except ValueError as exc:
        raise ApiError("unsupported_file_type") from exc
    url = f"/branding/{kind}?v={now}"
    brand = copy.deepcopy(config.cfg()["brand"])
    if kind == "logo":
        brand["logo"] = url
    else:
        brand["background_image"] = url
    config.manager.update_section("brand", brand)
    record_admin(
        request,
        background,
        "admin.branding_upload",
        target=kind,
        detail={"size": len(data), "mime": mime},
    )
    return {"ok": True, "url": url, "kind": kind}
