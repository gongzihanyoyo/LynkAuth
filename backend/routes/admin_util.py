"""Shared helpers for administrator endpoints."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any
from urllib.parse import urlparse

from fastapi import BackgroundTasks, Request

from .. import audit, auth, config, db, geo
from ..errors import ApiError
from ..utils import client_ip

COLOR_RE = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251})\.[A-Za-z]{2,24}$")
KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")


def admin_session(request: Request) -> dict[str, Any]:
    return auth.require_admin(request)


def confirm_admin_password(request: Request, password: str) -> None:
    """Require a fresh administrator password before a destructive action.

    Failures are counted per session + IP; five wrong attempts lock the prompt
    for fifteen minutes. Successful checks clear the counters.
    """
    session = auth.require_admin(request)
    key = f"{session.get('id')}:{client_ip(request)}"
    remaining = auth.admin_password_locked(key)
    if remaining > 0:
        raise ApiError("admin_locked", params={"retry_after": remaining})
    from .. import captcha

    # The sensitive scenario is on by default; this also throttles password
    # guessing on every admin prompt when a provider is configured.
    captcha.verify_blocking(
        "sensitive", request.headers.get("x-captcha-token"), client_ip(request)
    )
    if not auth.verify_admin_password(password or ""):
        left = auth.record_admin_password_failure(key)
        raise ApiError(
            "current_password_invalid",
            params={"attempts_left": left} if left else {"retry_after": auth.ADMIN_LOCK_SECONDS},
        )
    auth.clear_admin_password_failures(key)


def record_admin(
    request: Request,
    background: BackgroundTasks | None,
    action: str,
    target: str = "",
    detail: Any = None,
) -> None:
    log_id, ip = audit.record(request, action, target=target, detail=detail)
    if background is not None:
        geo.schedule(background, log_id, ip)


def clean_http_url(value: Any, field: str, allow_empty: bool = True, require_https: bool = False) -> str:
    text = str(value or "").strip()
    if not text:
        if allow_empty:
            return ""
        raise ApiError("settings_invalid", params={"field": field, "reason": "required"})
    parsed = urlparse(text)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ApiError("settings_invalid", params={"field": field, "reason": "invalid_url"})
    if require_https and parsed.scheme != "https":
        raise ApiError("settings_invalid", params={"field": field, "reason": "https_required"})
    if parsed.fragment:
        raise ApiError("settings_invalid", params={"field": field, "reason": "fragment_not_allowed"})
    return text


def ensure_public_host(url: str, field: str) -> str:
    """Reject a URL whose host resolves to a loopback/private address.

    Used by settings that make the server fetch a URL (IP geolocation). This is
    an administrator-level SSRF guard, not a substitute for network policy.
    """
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if not host:
        raise ApiError("settings_invalid", params={"field": field, "reason": "invalid_url"})
    try:
        addresses = {
            item[4][0]
            for item in socket.getaddrinfo(host, parsed.port or 443, proto=socket.IPPROTO_TCP)
        }
    except OSError as exc:
        raise ApiError(
            "settings_invalid", params={"field": field, "reason": "unresolvable_host"}
        ) from exc
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        ):
            raise ApiError(
                "settings_invalid", params={"field": field, "reason": "private_address"}
            )
    return url


def clean_text(value: Any, max_length: int, field: str = "", allow_empty: bool = True) -> str:
    text = str(value if value is not None else "").strip()
    if not text and not allow_empty:
        raise ApiError("settings_invalid", params={"field": field, "reason": "required"})
    if len(text) > max_length:
        raise ApiError("settings_invalid", params={"field": field, "reason": "too_long"})
    return text


def clean_bool(value: Any) -> bool:
    return bool(value)


def clean_localized(value: Any, max_length: int, field: str = "") -> dict[str, str]:
    supported = config.cfg()["i18n"]["supported"]
    result: dict[str, str] = {}
    if not isinstance(value, dict):
        return result
    for locale in supported:
        text = str(value.get(locale) or "")
        if len(text) > max_length:
            raise ApiError("settings_invalid", params={"field": field, "reason": "too_long"})
        result[locale] = text
    return result


def clean_int(value: Any, field: str, minimum: int, maximum: int, default: int = 0) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ApiError("settings_invalid", params={"field": field, "reason": "not_a_number"})
    if number < minimum or number > maximum:
        raise ApiError("settings_invalid", params={"field": field, "reason": "out_of_range"})
    return number


def clean_cidrs(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    result = []
    for entry in value[:100]:
        text = str(entry).strip()
        if not text:
            continue
        try:
            result.append(str(ipaddress.ip_network(text, strict=False)))
        except ValueError:
            raise ApiError("settings_invalid", params={"field": "server.ip.trusted_proxies", "reason": "invalid_cidr"})
    return result


def clean_domains(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    result = []
    for entry in value[:500]:
        text = str(entry).strip().lower().lstrip("@").strip(".")
        if not text:
            continue
        if not DOMAIN_RE.match(text):
            raise ApiError("settings_invalid", params={"field": "email.domains", "reason": "invalid_domain"})
        if text not in result:
            result.append(text)
    return result


def client_public(row: dict[str, Any], include_secret: bool = False) -> dict[str, Any]:
    from ..utils import loads

    data = {
        "id": int(row["id"]),
        "client_id": row["client_id"],
        "name": row["name"],
        "description": row.get("description") or "",
        "logo": row.get("logo") or "",
        "redirect_uris": loads(row.get("redirect_uris"), []),
        "post_logout_redirect_uris": loads(row.get("post_logout_redirect_uris"), []),
        "frontchannel_logout_uri": row.get("frontchannel_logout_uri") or "",
        "backchannel_logout_uri": row.get("backchannel_logout_uri") or "",
        "scopes": str(row.get("scopes") or "").split(),
        "auth_method": row.get("auth_method") or "client_secret_post",
        "pkce_required": bool(row.get("pkce_required")),
        "enabled": bool(row.get("enabled")),
        "owner_user_id": int(row.get("owner_user_id") or 0),
        "owner_username": row.get("owner_username") or "",
        "review_status": row.get("review_status") or "approved",
        "review_note": row.get("review_note") or "",
        "reviewed_at": int(row.get("reviewed_at") or 0),
        "certification": row.get("certification") or "",
        "created_at": int(row.get("created_at") or 0),
        "updated_at": int(row.get("updated_at") or 0),
        "has_secret": bool(row.get("secret_hash")),
    }
    if include_secret:
        data["secret_hint"] = "only shown when created or rotated"
    return data


def table_columns(table: str) -> list[str]:
    allowed = set(db.TABLE_NAMES)
    if table not in allowed:
        raise ApiError("validation_failed", params={"field": "table"})
    return db.db.table_columns(table)
