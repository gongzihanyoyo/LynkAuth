"""Remember sign-in devices and warn users about new ones."""

from __future__ import annotations

import hashlib
import secrets
from typing import Any

from . import config, db, geo, mailer, security
from .utils import client_ip, now_ts

DEVICE_COOKIE = "lynkauth_device"
TRUST_TTL = 365 * 86400

BROWSERS = [
    ("Edg/", "Edge"),
    ("OPR/", "Opera"),
    ("Chrome/", "Chrome"),
    ("CriOS/", "Chrome"),
    ("Firefox/", "Firefox"),
    ("FxiOS/", "Firefox"),
    ("Safari/", "Safari"),
    ("MicroMessenger/", "WeChat"),
    ("curl/", "curl"),
    ("python-requests", "Python"),
    ("Go-http-client", "Go"),
]

SYSTEMS = [
    ("Windows NT 10", "Windows"),
    ("Windows", "Windows"),
    ("iPhone", "iOS"),
    ("iPad", "iOS"),
    ("Android", "Android"),
    ("Mac OS X", "macOS"),
    ("CrOS", "ChromeOS"),
    ("Linux", "Linux"),
]


def device_label(user_agent: str) -> str:
    """Turn a raw user agent into a short human readable label."""
    text = str(user_agent or "")
    if not text:
        return "Unknown device"
    browser = next((name for token, name in BROWSERS if token in text), "")
    system = next((name for token, name in SYSTEMS if token in text), "")
    if browser and system:
        return f"{browser} · {system}"
    if browser or system:
        return browser or system
    return text[:48]


def fingerprint(ip: str, user_agent: str) -> str:
    material = f"{ip.strip().lower()}|{str(user_agent or '').strip()}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def is_new(user_id: int, ip: str, user_agent: str) -> bool:
    row = db.db.query_one(
        "SELECT id FROM login_devices WHERE user_id = ? AND fingerprint = ?",
        (user_id, fingerprint(ip, user_agent)),
    )
    return row is None


def cookie_name() -> tuple[str, bool]:
    from .auth import cookie_settings

    _name, secure, _same_site, _ttl = cookie_settings()
    if secure:
        return "__Host-" + DEVICE_COOKIE, True
    return DEVICE_COOKIE, False


def is_trusted(user_id: int, user_agent: str, token: str = "") -> bool:
    """A trusted device needs a secret cookie in addition to the user agent.

    The UA is fully client-controlled, so on its own it cannot distinguish a
    returning browser from an attacker who copied the header.
    """
    if not token:
        return False
    row = db.db.query_one(
        "SELECT id FROM login_devices WHERE user_id = ? AND user_agent = ? "
        "AND trusted = 1 AND trust_token_hash = ?",
        (
            user_id,
            str(user_agent or "")[:255],
            security.hash_token(str(token)),
        ),
    )
    return row is not None


def issue_trust_token(user_id: int, device_id: int) -> str:
    token = secrets.token_urlsafe(32)
    db.db.execute(
        "UPDATE login_devices SET trust_token_hash = ? WHERE id = ? AND user_id = ?",
        (security.hash_token(token), device_id, user_id),
    )
    return token


def set_trust_cookie(response, token: str) -> None:
    name, secure = cookie_name()
    response.set_cookie(
        name,
        token,
        max_age=TRUST_TTL,
        path="/",
        httponly=True,
        secure=secure,
        samesite="lax",
    )


def clear_trust_cookie(response) -> None:
    name, secure = cookie_name()
    response.delete_cookie(name, path="/", secure=secure, samesite="lax")


def request_token(request) -> str:
    name, _secure = cookie_name()
    return str(request.cookies.get(name) or "")


def remember(user_id: int, ip: str, user_agent: str) -> None:
    now = now_ts()
    fp = fingerprint(ip, user_agent)
    existing = db.db.query_one(
        "SELECT id FROM login_devices WHERE user_id = ? AND fingerprint = ?", (user_id, fp)
    )
    if existing:
        db.db.execute(
            "UPDATE login_devices SET last_seen = ?, ip = ?, user_agent = ? WHERE id = ?",
            (now, ip[:64], str(user_agent or "")[:255], existing["id"]),
        )
        return
    try:
        db.db.execute(
            """
            INSERT INTO login_devices (user_id, fingerprint, ip, user_agent, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (user_id, fp, ip[:64], str(user_agent or "")[:255], now, now),
        )
    except Exception:
        # A concurrent request may have inserted the same fingerprint already.
        pass


def schedule(background, request, user: dict[str, Any] | None) -> None:
    """Record the device and e-mail the user when it has never been seen before."""
    if background is None or not user or not user.get("id"):
        return
    ip = client_ip(request)
    user_agent = request.headers.get("user-agent") or ""
    snapshot = dict(user)
    background.add_task(
        _track,
        int(user["id"]),
        ip,
        user_agent,
        snapshot,
        request_token(request),
    )


async def _track(
    user_id: int,
    ip: str,
    user_agent: str,
    user: dict[str, Any],
    trust_token: str = "",
) -> None:
    try:
        first_time = is_new(user_id, ip, user_agent)
        trusted = is_trusted(user_id, user_agent, trust_token)
        remember(user_id, ip, user_agent)
        if not first_time or trusted:
            return
        cfg = config.cfg()
        if not cfg["email"].get("login_alert"):
            return
        if not user.get("email") or not user.get("email_verified"):
            return
        if not mailer.configured():
            return
        location = await geo.lookup(ip)
        locale = str(user.get("locale") or cfg["i18n"].get("default") or "en")
        await mailer.send_login_alert(
            user=user,
            ip=ip,
            location=location,
            device=device_label(user_agent),
            locale=locale,
        )
    except Exception as exc:  # never break the sign-in flow because of an alert
        print(f"[LynkAuth] new-device alert failed: {exc}", flush=True)


def clear_for_user(user_id: int) -> None:
    db.db.execute("DELETE FROM login_devices WHERE user_id = ?", (user_id,))
