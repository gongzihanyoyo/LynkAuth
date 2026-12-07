"""Session handling shared by the web UI and the API."""

from __future__ import annotations

from typing import Any

from fastapi import Request, Response

from . import config, db, security
from .errors import ApiError
from .utils import client_ip, now_ts

ADMIN_USERNAME = "admin"
CSRF_COOKIE = "lynkauth_csrf"
ADMIN_FAIL_LIMIT = 5
ADMIN_LOCK_SECONDS = 900
UNLOCK_TTL = 1800


def cookie_settings() -> tuple[str, bool, str, int]:
    session_cfg = config.cfg()["session"]
    server_cfg = config.cfg()["server"]
    secure = bool(server_cfg.get("cookie_secure")) or str(server_cfg.get("issuer", "")).startswith(
        "https://"
    )
    same_site = str(session_cfg.get("same_site") or "lax").lower()
    if same_site == "none" and not secure:
        same_site = "lax"
    name = str(session_cfg.get("cookie_name") or "lynkauth_session")
    # ``__Host-`` forbids a Domain attribute and forces Path=/ + Secure, which
    # stops a compromised sibling subdomain from tossing a session cookie.
    if secure and not name.startswith("__Host-"):
        name = "__Host-" + name
    return name, secure, same_site, int(session_cfg.get("ttl_hours") or 72)


def csrf_cookie_name() -> str:
    _name, secure, _same_site, _ttl = cookie_settings()
    return ("__Host-" + CSRF_COOKIE) if secure else CSRF_COOKIE


def load_session(request: Request) -> dict[str, Any] | None:
    """Read the session cookie (if any) and hydrate it from the database."""
    cached = getattr(request.state, "session", None)
    if cached is not None or getattr(request.state, "session_checked", False):
        return cached

    request.state.session_checked = True
    cookie_name, _, _, _ = cookie_settings()
    raw_token = request.cookies.get(cookie_name)
    if not raw_token:
        request.state.session = None
        return None

    token_hash = security.hash_token(raw_token)
    now = now_ts()
    row = db.db.query_one(
        """
        SELECT s.id AS session_id, s.actor_type, s.user_id, s.csrf, s.expires_at,
               s.last_seen, s.ip, s.created_at AS session_created_at, s.auth_time,
               u.username, u.nickname, u.email, u.email_verified,
               u.avatar, u.locale, u.status, u.password_hash, u.created_at AS user_created_at
        FROM sessions s
        LEFT JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ? AND s.revoked = 0 AND s.expires_at > ?
        """,
        (token_hash, now),
    )
    if not row:
        request.state.session = None
        return None

    # Idle timeout: a "remember me" cookie must not stay usable forever just
    # because its absolute expiry is far away.
    idle_hours = int(config.cfg()["session"].get("idle_timeout_hours") or 0)
    last_seen = int(row.get("last_seen") or 0)
    if idle_hours > 0 and last_seen and now - last_seen > idle_hours * 3600:
        try:
            revoke_session(int(row["session_id"]))
        except Exception:
            pass
        request.state.session = None
        return None

    actor_type = row["actor_type"]
    if actor_type == "user":
        if not row.get("username") or row.get("status") != "active":
            request.state.session = None
            return None
    elif actor_type != "admin":
        request.state.session = None
        return None

    user = None
    if actor_type == "user":
        user = {
            "id": int(row["user_id"]),
            "username": row["username"],
            "nickname": row.get("nickname") or row["username"],
            "email": row.get("email") or "",
            "email_verified": bool(row.get("email_verified")),
            "avatar": row.get("avatar") or "",
            "locale": row.get("locale") or "",
            "status": row.get("status") or "active",
            "has_password": bool(row.get("password_hash")),
            "created_at": int(row.get("user_created_at") or 0),
        }

    session = {
        "id": int(row["session_id"]),
        "actor_type": actor_type,
        "user_id": int(row["user_id"]) if row.get("user_id") is not None else None,
        "csrf": row["csrf"],
        "expires_at": int(row["expires_at"]),
        "created_at": int(row.get("session_created_at") or 0),
        "auth_time": int(row.get("auth_time") or row.get("session_created_at") or 0),
        "is_admin": actor_type == "admin",
        "username": ADMIN_USERNAME if actor_type == "admin" else (user or {}).get("username", ""),
        "user": user,
    }

    if now - int(row.get("last_seen") or 0) > 300:
        try:
            db.db.execute("UPDATE sessions SET last_seen = ? WHERE id = ?", (now, session["id"]))
        except Exception:
            pass

    request.state.session = session
    return session


def require_session(request: Request) -> dict[str, Any]:
    session = load_session(request)
    if not session:
        raise ApiError("not_authenticated")
    return session


def require_user(request: Request) -> dict[str, Any]:
    session = require_session(request)
    if session["actor_type"] != "user" or not session.get("user"):
        raise ApiError("forbidden")
    return session


def require_admin(request: Request) -> dict[str, Any]:
    session = require_session(request)
    if not session.get("is_admin"):
        raise ApiError("admin_only")
    return session


def create_session(
    request: Request,
    actor_type: str,
    user_id: int | None,
    remember: bool = False,
) -> tuple[str, str, int]:
    session_cfg = config.cfg()["session"]
    ttl_hours = int(session_cfg["remember_ttl_hours"] if remember else session_cfg["ttl_hours"])
    now = now_ts()
    expires_at = now + ttl_hours * 3600
    token = security.new_session_token()
    csrf = security.new_csrf_token()
    db.db.execute(
        """
        INSERT INTO sessions
            (token_hash, actor_type, user_id, csrf, ip, user_agent, created_at,
             auth_time, expires_at, last_seen, revoked)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
        """,
        (
            security.hash_token(token),
            actor_type,
            user_id,
            csrf,
            client_ip(request)[:64],
            (request.headers.get("user-agent") or "")[:255],
            now,
            now,
            expires_at,
            now,
        ),
    )
    return token, csrf, expires_at


def rotate_session(request: Request, response: Response) -> dict[str, Any] | None:
    """Issue a fresh session token for the current session and revoke the old one.

    Called after sensitive changes (password, e-mail, passkey). The absolute
    expiry and the authentication time are preserved; the CSRF token is reused so
    pages do not have to refresh it.
    """
    session = load_session(request)
    if not session:
        return None
    now = now_ts()
    token = security.new_session_token()
    new_id = db.db.execute(
        """
        INSERT INTO sessions
            (token_hash, actor_type, user_id, csrf, ip, user_agent, created_at,
             auth_time, expires_at, last_seen, revoked)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
        """,
        (
            security.hash_token(token),
            session["actor_type"],
            session.get("user_id"),
            session["csrf"],
            client_ip(request)[:64],
            (request.headers.get("user-agent") or "")[:255],
            now,
            int(session.get("auth_time") or now),
            int(session["expires_at"]),
            now,
        ),
    )
    revoke_session(int(session["id"]))
    set_session_cookies(response, token, session["csrf"], int(session["expires_at"]))
    return {**session, "id": int(new_id), "token": token}


def set_session_cookies(response: Response, token: str, csrf: str, expires_at: int) -> None:
    cookie_name, secure, same_site, _ = cookie_settings()
    max_age = max(0, expires_at - now_ts())
    response.set_cookie(
        cookie_name,
        token,
        max_age=max_age,
        httponly=True,
        secure=secure,
        samesite=same_site,
        path="/",
    )
    response.set_cookie(
        csrf_cookie_name(),
        csrf,
        max_age=max_age,
        httponly=False,
        secure=secure,
        samesite=same_site,
        path="/",
    )


def refresh_csrf_cookie(response: Response, csrf: str, expires_at: int) -> None:
    _, secure, same_site, _ = cookie_settings()
    response.set_cookie(
        csrf_cookie_name(),
        csrf,
        max_age=max(0, expires_at - now_ts()),
        httponly=False,
        secure=secure,
        samesite=same_site,
        path="/",
    )


def clear_session_cookies(response: Response) -> None:
    cookie_name, secure, same_site, _ = cookie_settings()
    response.delete_cookie(cookie_name, path="/", secure=secure, samesite=same_site)
    response.delete_cookie(csrf_cookie_name(), path="/", secure=secure, samesite=same_site)


def public_user(user: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(user["id"]),
        "username": user["username"],
        "nickname": user.get("nickname") or user["username"],
        "email": user.get("email") or "",
        "email_verified": bool(user.get("email_verified")),
        "avatar": user.get("avatar") or "",
        "locale": user.get("locale") or "",
        "status": user.get("status") or "active",
        "has_password": bool(user.get("password_hash")),
        "created_at": int(user.get("created_at") or 0),
    }


def revoke_session(session_id: int) -> None:
    db.db.execute("UPDATE sessions SET revoked = 1 WHERE id = ?", (session_id,))


def revoke_by_cookie(request: Request) -> None:
    cookie_name, _, _, _ = cookie_settings()
    raw_token = request.cookies.get(cookie_name)
    if raw_token:
        db.db.execute(
            "UPDATE sessions SET revoked = 1 WHERE token_hash = ?",
            (security.hash_token(raw_token),),
        )


def revoke_user_sessions(user_id: int, except_session_id: int | None = None) -> None:
    if except_session_id is None:
        db.db.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (user_id,))
    else:
        db.db.execute(
            "UPDATE sessions SET revoked = 1 WHERE user_id = ? AND id != ?",
            (user_id, except_session_id),
        )


def revoke_user_tokens(user_id: int) -> None:
    """Revoke every OAuth access/refresh token issued to a user."""
    now = now_ts()
    db.db.execute(
        "UPDATE access_tokens SET revoked = 1 WHERE user_id = ? AND revoked = 0", (user_id,)
    )
    db.db.execute(
        "UPDATE refresh_tokens SET revoked = 1, revoked_at = ? WHERE user_id = ? AND revoked = 0",
        (now, user_id),
    )


def revoke_user_grants(user_id: int, except_session_id: int | None = None) -> None:
    """Cut every credential a user holds, on the web and for downstream apps.

    Password changes, administrator force-logout and account suspension used to
    clear web sessions only, leaving access tokens valid for up to an hour and
    refresh tokens for a month. Downstream applications therefore kept working
    for an attacker whose session had supposedly been terminated.
    """
    revoke_user_sessions(user_id, except_session_id=except_session_id)
    revoke_user_tokens(user_id)
    db.db.execute(
        "UPDATE login_challenges SET consumed = 1 WHERE user_id = ? AND consumed = 0",
        (user_id,),
    )


def revoke_admin_sessions(except_session_id: int | None = None) -> None:
    if except_session_id is None:
        db.db.execute("UPDATE sessions SET revoked = 1 WHERE actor_type = 'admin'")
    else:
        db.db.execute(
            "UPDATE sessions SET revoked = 1 WHERE actor_type = 'admin' AND id != ?",
            (except_session_id,),
        )


def verify_admin_password(password: str) -> bool:
    """Verify against the PBKDF2 hash stored in config.json."""
    stored = str(config.cfg().get("admin", {}).get("password_hash") or "")
    if not stored:
        return False
    return security.verify_password(password, stored)


def admin_password_locked(key: str) -> int:
    """Return remaining lock seconds for an administrator password prompt."""
    from . import cache

    raw = cache.cache.get(f"admin:pwd-lock:{key}")
    try:
        until = int(raw or 0)
    except (TypeError, ValueError):
        until = 0
    return max(0, until - now_ts())


def record_admin_password_failure(key: str) -> int:
    """Count a wrong password; return remaining attempts before a lock."""
    from . import cache

    count = cache.cache.incr(f"admin:pwd-fail:{key}", ADMIN_LOCK_SECONDS)
    if count >= ADMIN_FAIL_LIMIT:
        cache.cache.set(
            f"admin:pwd-lock:{key}", now_ts() + ADMIN_LOCK_SECONDS, ADMIN_LOCK_SECONDS
        )
        cache.cache.delete(f"admin:pwd-fail:{key}")
        return 0
    return max(0, ADMIN_FAIL_LIMIT - count)


def clear_admin_password_failures(key: str) -> None:
    from . import cache

    cache.cache.delete(f"admin:pwd-fail:{key}")
    cache.cache.delete(f"admin:pwd-lock:{key}")


# ------------------------------------------------------- sensitive unlock
def issue_unlock_token(session_id: int | str) -> str:
    """Create a short-lived token that keeps settings unmasked across routes.

    The token lives in the server-side cache, not in a cookie, so a stolen
    browser profile cannot silently restore the unlocked state after a reload.
    """
    import secrets

    from . import cache

    token = secrets.token_urlsafe(32)
    cache.cache.set(f"admin:unlock:{session_id}", token, UNLOCK_TTL)
    return token


def unlock_token_valid(session_id: int | str, token: str | None) -> bool:
    if not token:
        return False
    from . import cache

    stored = cache.cache.get(f"admin:unlock:{session_id}")
    return bool(stored) and security.constant_time_compare(str(stored), str(token))


def drop_unlock_token(session_id: int | str) -> None:
    from . import cache

    cache.cache.delete(f"admin:unlock:{session_id}")


def session_public(session: dict[str, Any], csrf: str | None = None) -> dict[str, Any]:
    return {
        "authenticated": True,
        "actor_type": session["actor_type"],
        "is_admin": bool(session.get("is_admin")),
        "user": session.get("user"),
        "username": session.get("username"),
        "csrf": csrf if csrf is not None else session.get("csrf", ""),
        "expires_at": session.get("expires_at", 0),
    }
