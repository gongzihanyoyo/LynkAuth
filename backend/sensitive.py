"""Password re-authentication for sensitive signed-in actions.

Every endpoint that asks a signed-in user for their current password funnels
through :func:`verify_user_password`. Failures are counted per session + IP so
a hijacked cookie cannot be used as an offline-ish password oracle, and the
same path enforces the optional human-verification challenge.
"""

from __future__ import annotations

from typing import Any

from fastapi import Request

from . import auth, cache, captcha, security
from .errors import ApiError
from .utils import client_ip, now_ts

FAIL_LIMIT = 5
LOCK_SECONDS = 900


def _key(request: Request, session: dict[str, Any]) -> str:
    return f"{session.get('id')}:{client_ip(request)}"


def _locked(key: str) -> int:
    raw = cache.cache.get(f"sensitive:lock:{key}")
    try:
        until = int(raw or 0)
    except (TypeError, ValueError):
        until = 0
    return max(0, until - now_ts())


def verify_user_password(
    request: Request,
    user: dict[str, Any],
    password: str,
    *,
    allow_empty_hash: bool = True,
) -> None:
    """Validate the account password, counting failures and locking the prompt."""
    session = auth.require_user(request)
    key = _key(request, session)
    remaining = _locked(key)
    if remaining > 0:
        raise ApiError("sensitive_locked", params={"retry_after": remaining})
    captcha.verify_blocking(
        "sensitive", request.headers.get("x-captcha-token"), client_ip(request)
    )
    stored = str(user.get("password_hash") or "")
    if not stored:
        # SSO-created accounts have no password to check. Silently passing the
        # check would let a stolen session change the e-mail address, TOTP,
        # passkeys or delete the account; require a password first (the reset
        # flow is e-mail verified).
        raise ApiError("password_required")
    if not password or not security.verify_password(password, stored):
        count = cache.cache.incr(f"sensitive:fail:{key}", LOCK_SECONDS)
        if count >= FAIL_LIMIT:
            cache.cache.set(
                f"sensitive:lock:{key}", now_ts() + LOCK_SECONDS, LOCK_SECONDS
            )
            cache.cache.delete(f"sensitive:fail:{key}")
            raise ApiError("sensitive_locked", params={"retry_after": LOCK_SECONDS})
        raise ApiError(
            "current_password_invalid",
            params={"attempts_left": max(0, FAIL_LIMIT - count)},
        )
    cache.cache.delete(f"sensitive:fail:{key}")
    cache.cache.delete(f"sensitive:lock:{key}")
