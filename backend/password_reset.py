"""Password recovery: email verification code, optional TOTP, then new password.

The flow is split into small steps so that the new password is only ever sent
after both factors have been verified:

1. ``request``  - send a reset code to the address on file (never reveals whether
   the address exists);
2. ``verify``   - check the code and issue a short-lived reset ticket;
3. ``verify_totp`` - optional second factor for accounts with TOTP enabled;
4. ``complete`` - store the new password and revoke every existing session.
"""

from __future__ import annotations

import secrets
from typing import Any

from . import config, db, mailer, security, twofactor
from .errors import ApiError
from .utils import now_ts, password_error_detail

TICKET_TTL = 900
MAX_ATTEMPTS = 5


def enabled() -> bool:
    cfg = config.cfg()
    return bool(cfg.get("password_reset", {}).get("enabled")) and bool(
        cfg["email"].get("enabled")
    )


def _ticket_hash(ticket: str) -> str:
    return security.hash_token(ticket)


def _user_by_email(email: str) -> dict[str, Any] | None:
    lowered = (email or "").strip().lower()
    if not lowered:
        return None
    return db.db.query_one(
        "SELECT * FROM users WHERE lower(email) = ? ORDER BY id LIMIT 1", (lowered,)
    )


async def request(email: str, locale: str, ip: str) -> None:
    """Send a reset code. Missing addresses are silently ignored."""
    if not enabled():
        raise ApiError("reset_disabled")
    user = _user_by_email(email)
    if not user or user.get("status") != "active":
        return
    await mailer.send_code(
        email=user["email"],
        purpose="reset",
        locale=locale,
        username=str(user.get("nickname") or user.get("username") or ""),
        ip=ip,
        user_id=int(user["id"]),
    )


def verify(email: str, code: str) -> dict[str, Any]:
    if not enabled():
        raise ApiError("reset_disabled")
    user = _user_by_email(email)
    if not user or user.get("status") != "active":
        raise ApiError("invalid_code")
    error = mailer.verify_code(str(user["email"]), "reset", code)
    if error:
        raise ApiError(error)

    ticket = secrets.token_urlsafe(32)
    now = now_ts()
    db.db.execute(
        "UPDATE password_resets SET consumed = 1 WHERE user_id = ? AND consumed = 0",
        (int(user["id"]),),
    )
    db.db.execute(
        """
        INSERT INTO password_resets
            (ticket_hash, user_id, verified, attempts, created_at, expires_at, consumed)
        VALUES (?, ?, 0, 0, ?, ?, 0)
        """,
        (_ticket_hash(ticket), int(user["id"]), now, now + TICKET_TTL),
    )
    return {
        "ticket": ticket,
        "totp_required": twofactor.is_enabled(int(user["id"])),
        "expires_in": TICKET_TTL,
    }


def _load(ticket: str) -> dict[str, Any]:
    if not ticket:
        raise ApiError("reset_expired")
    row = db.db.query_one(
        "SELECT * FROM password_resets WHERE ticket_hash = ?",
        (_ticket_hash(ticket),),
    )
    if not row or row.get("consumed") or int(row.get("expires_at") or 0) < now_ts():
        raise ApiError("reset_expired")
    return row


def verify_totp(ticket: str, code: str) -> dict[str, Any]:
    if not enabled():
        raise ApiError("reset_disabled")
    row = _load(ticket)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (row["user_id"],))
    if not user or user.get("status") != "active":
        raise ApiError("reset_expired")
    # A code consumed by a sign-in or another sensitive action must not be
    # replayable here; ``verify_code_for_user`` advances ``last_counter``.
    counter = twofactor.verify_code_for_user(int(user["id"]), code)
    if counter is None:
        attempts = int(row.get("attempts") or 0) + 1
        db.db.execute(
            "UPDATE password_resets SET attempts = ? WHERE id = ?", (attempts, row["id"])
        )
        if attempts >= MAX_ATTEMPTS:
            db.db.execute(
                "UPDATE password_resets SET consumed = 1 WHERE id = ?", (row["id"],)
            )
            raise ApiError("totp_locked")
        raise ApiError("totp_invalid")
    db.db.execute("UPDATE password_resets SET verified = 1 WHERE id = ?", (row["id"],))
    return {"ok": True, "verified": True}


def complete(ticket: str, password: str) -> dict[str, Any]:
    if not enabled():
        raise ApiError("reset_disabled")
    row = _load(ticket)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (row["user_id"],))
    if not user or user.get("status") != "active":
        raise ApiError("reset_expired")
    if twofactor.is_enabled(int(user["id"])) and not row.get("verified"):
        raise ApiError("totp_required")
    error, params = password_error_detail(password)
    if error:
        raise ApiError(error, params=params)
    db.db.execute(
        "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
        (security.hash_password(password), now_ts(), int(user["id"])),
    )
    db.db.execute(
        "UPDATE password_resets SET consumed = 1 WHERE user_id = ? AND consumed = 0",
        (int(user["id"]),),
    )
    from . import devices

    devices.clear_for_user(int(user["id"]))
    return user
