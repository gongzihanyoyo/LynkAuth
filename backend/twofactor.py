"""TOTP two-factor authentication and pending login challenges."""

from __future__ import annotations

from typing import Any

from . import auth, config, db, recovery, security
from .errors import ApiError
from .utils import client_ip, now_ts, safe_next_url

CHALLENGE_TTL = 300
CHALLENGE_ATTEMPTS = 5


# ------------------------------------------------------------------ storage
def row_for(user_id: int) -> dict[str, Any] | None:
    return db.db.query_one("SELECT * FROM user_totp WHERE user_id = ?", (user_id,))


def is_enabled(user_id: int) -> bool:
    row = row_for(user_id)
    return bool(row and row.get("enabled"))


def public_state(user_id: int) -> dict[str, Any]:
    row = row_for(user_id)
    enabled = bool(row and row.get("enabled"))
    return {
        "enabled": enabled,
        "confirmed_at": int((row or {}).get("confirmed_at") or 0) if enabled else 0,
        "pending": bool(row and not row.get("enabled")),
    }


def _secret_of(row: dict[str, Any]) -> str:
    try:
        return security.decrypt_secret(str(row.get("secret") or ""))
    except Exception as exc:  # corrupted key or ciphertext
        raise ApiError("totp_unavailable") from exc


def _verify_password(user: dict[str, Any], password: str) -> None:
    stored = str(user.get("password_hash") or "")
    if not stored:
        return
    if not password or not security.verify_password(password, stored):
        raise ApiError("current_password_invalid")


# ------------------------------------------------------------------- manage
def start(
    user: dict[str, Any], password: str, password_verified: bool = False
) -> dict[str, Any]:
    """Create (or replace) a pending TOTP secret for the signed-in user."""
    if not password_verified:
        _verify_password(user, password)
    if is_enabled(int(user["id"])):
        raise ApiError("totp_already_enabled")
    secret = security.new_totp_secret()
    issuer = str(config.cfg()["brand"].get("name") or "LynkAuth")
    account = str(user.get("username") or user.get("email") or "user")
    uri = security.totp_uri(secret, account, issuer)
    now = now_ts()
    encrypted = security.encrypt_secret(secret)
    if db.db.dialect == "mysql":
        db.db.execute(
            """
            INSERT INTO user_totp (user_id, secret, enabled, last_counter, created_at, confirmed_at)
            VALUES (?, ?, 0, 0, ?, 0)
            ON DUPLICATE KEY UPDATE secret = VALUES(secret), enabled = 0,
                last_counter = 0, created_at = VALUES(created_at), confirmed_at = 0
            """,
            (user["id"], encrypted, now),
        )
    else:
        db.db.execute(
            """
            INSERT INTO user_totp (user_id, secret, enabled, last_counter, created_at, confirmed_at)
            VALUES (?, ?, 0, 0, ?, 0)
            ON CONFLICT(user_id) DO UPDATE SET
                secret = excluded.secret,
                enabled = 0,
                last_counter = 0,
                created_at = excluded.created_at,
                confirmed_at = 0
            """,
            (user["id"], encrypted, now),
        )
    return {"secret": secret, "otpauth": uri, "issuer": issuer, "account": account}


def confirm(user: dict[str, Any], code: str) -> None:
    row = row_for(int(user["id"]))
    if not row or row.get("enabled"):
        raise ApiError("totp_not_pending")
    counter = security.verify_totp(_secret_of(row), code)
    if counter is None:
        raise ApiError("totp_invalid")
    db.db.execute(
        "UPDATE user_totp SET enabled = 1, last_counter = ?, confirmed_at = ? WHERE user_id = ?",
        (counter, now_ts(), user["id"]),
    )


def disable(
    user: dict[str, Any],
    password: str,
    code: str,
    password_verified: bool = False,
) -> None:
    row = row_for(int(user["id"]))
    if not row or not row.get("enabled"):
        raise ApiError("totp_not_enabled")
    if not password_verified:
        _verify_password(user, password)
    # Disabling already requires the account password, so replay protection is
    # not applied here: a user may legitimately turn 2FA off in the same window.
    counter = security.verify_totp(_secret_of(row), code)
    if counter is None:
        raise ApiError("totp_invalid")
    db.db.execute("DELETE FROM user_totp WHERE user_id = ?", (user["id"],))
    recovery.clear("user", int(user["id"]))


# ------------------------------------------------------------------- login
def verify_code_for_user(user_id: int, code: str, after: int | None = None) -> int | None:
    """Validate a TOTP code for an account and remember the used counter."""
    row = row_for(user_id)
    if not row or not row.get("enabled"):
        raise ApiError("totp_not_enabled")
    if after is None:
        after = int(row.get("last_counter") or 0)
    counter = security.verify_totp(_secret_of(row), code, after=after)
    if counter is not None:
        db.db.execute(
            "UPDATE user_totp SET last_counter = ? WHERE user_id = ?", (counter, user_id)
        )
    return counter


def create_challenge(
    actor_type: str,
    actor_id: int | None,
    remember: bool,
    next_url: str | None,
    request,
) -> str:
    ticket = security.new_opaque_id()
    now = now_ts()
    db.db.execute("DELETE FROM login_challenges WHERE expires_at < ?", (now - 86400,))
    db.db.execute(
        """
        INSERT INTO login_challenges
            (ticket_hash, actor_type, user_id, remember, next_url, ip, user_agent,
             attempts, created_at, expires_at, consumed)
        VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 0)
        """,
        (
            security.hash_token(ticket),
            actor_type,
            actor_id,
            1 if remember else 0,
            safe_next_url(next_url, str(config.cfg()["server"].get("issuer") or ""))
            or "/console",
            client_ip(request)[:64],
            (request.headers.get("user-agent") or "")[:255],
            now,
            now + CHALLENGE_TTL,
        ),
    )
    return ticket


def load_challenge(ticket: str) -> dict[str, Any]:
    if not ticket:
        raise ApiError("totp_expired")
    row = db.db.query_one(
        "SELECT * FROM login_challenges WHERE ticket_hash = ?",
        (security.hash_token(ticket),),
    )
    if not row or row.get("consumed"):
        raise ApiError("totp_expired")
    if int(row["expires_at"]) <= now_ts():
        db.db.execute("UPDATE login_challenges SET consumed = 1 WHERE id = ?", (row["id"],))
        raise ApiError("totp_expired")
    if int(row.get("attempts") or 0) >= CHALLENGE_ATTEMPTS:
        raise ApiError("totp_locked")
    return row


def verify_challenge(row: dict[str, Any], code: str) -> dict[str, Any]:
    """Validate the TOTP code for a pending challenge and return the user row."""
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (row["user_id"],))
    if not user:
        raise ApiError("totp_expired")
    if user.get("status") != "active":
        raise ApiError("account_disabled")
    totp = row_for(int(user["id"]))
    if not totp or not totp.get("enabled"):
        raise ApiError("totp_not_enabled")
    counter = security.verify_totp(
        _secret_of(totp), code, after=int(totp.get("last_counter") or 0)
    )
    if counter is None:
        attempts = int(row.get("attempts") or 0) + 1
        db.db.execute(
            "UPDATE login_challenges SET attempts = ? WHERE id = ?", (attempts, row["id"])
        )
        if attempts >= CHALLENGE_ATTEMPTS:
            db.db.execute(
                "UPDATE login_challenges SET consumed = 1 WHERE id = ?", (row["id"],)
            )
            raise ApiError("totp_locked")
        raise ApiError("totp_invalid")
    db.db.execute(
        "UPDATE user_totp SET last_counter = ? WHERE user_id = ?", (counter, user["id"])
    )
    db.db.execute(
        "UPDATE login_challenges SET consumed = 1 WHERE id = ? AND consumed = 0", (row["id"],)
    )
    return user


def challenge_remember(row: dict[str, Any]) -> bool:
    return bool(row.get("remember"))


def challenge_actor(row: dict[str, Any]) -> str:
    return str(row.get("actor_type") or "user")


def consume_challenge(row: dict[str, Any]) -> None:
    db.db.execute(
        "UPDATE login_challenges SET consumed = 1 WHERE id = ? AND consumed = 0",
        (row["id"],),
    )


def register_challenge_failure(row: dict[str, Any]) -> None:
    """Count a failed second-factor attempt and lock the ticket when exhausted."""
    attempts = int(row.get("attempts") or 0) + 1
    db.db.execute(
        "UPDATE login_challenges SET attempts = ? WHERE id = ?", (attempts, row["id"])
    )
    if attempts >= CHALLENGE_ATTEMPTS:
        consume_challenge(row)
        raise ApiError("totp_locked")


# -------------------------------------------------------------- admin TOTP
def _admin_cfg() -> dict[str, Any]:
    return config.cfg().setdefault("admin", {})


def _admin_secret() -> str:
    row = _admin_cfg()
    try:
        return security.decrypt_secret(str(row.get("totp_secret") or ""))
    except Exception as exc:
        raise ApiError("totp_unavailable") from exc


def _verify_admin_password(password: str) -> None:
    if not auth.verify_admin_password(password):
        raise ApiError("current_password_invalid")


def admin_enabled() -> bool:
    return bool(_admin_cfg().get("totp_enabled"))


def admin_state() -> dict[str, Any]:
    row = _admin_cfg()
    enabled = bool(row.get("totp_enabled"))
    return {
        "enabled": enabled,
        "confirmed_at": int(row.get("totp_confirmed_at") or 0) if enabled else 0,
        "pending": bool(row.get("totp_secret")) and not enabled,
    }


def admin_start(password: str) -> dict[str, Any]:
    _verify_admin_password(password)
    if admin_enabled():
        raise ApiError("totp_already_enabled")
    secret = security.new_totp_secret()
    issuer = str(config.cfg()["brand"].get("name") or "LynkAuth")
    account = "admin"
    config.manager.set_admin_totp(security.encrypt_secret(secret), False, 0, 0)
    return {
        "secret": secret,
        "otpauth": security.totp_uri(secret, account, issuer),
        "issuer": issuer,
        "account": account,
    }


def admin_confirm(code: str) -> None:
    row = _admin_cfg()
    if row.get("totp_enabled") or not row.get("totp_secret"):
        raise ApiError("totp_not_pending")
    counter = security.verify_totp(_admin_secret(), code)
    if counter is None:
        raise ApiError("totp_invalid")
    config.manager.set_admin_totp(
        str(row.get("totp_secret")), True, counter, now_ts()
    )


def admin_disable(password: str, code: str) -> None:
    _verify_admin_password(password)
    if not admin_enabled():
        raise ApiError("totp_not_enabled")
    if security.verify_totp(_admin_secret(), code) is None:
        raise ApiError("totp_invalid")
    config.manager.set_admin_totp("", False, 0, 0)
    recovery.clear("admin", 0)


def admin_verify_login(code: str) -> None:
    row = _admin_cfg()
    if not row.get("totp_enabled") or not row.get("totp_secret"):
        raise ApiError("totp_not_enabled")
    counter = security.verify_totp(
        _admin_secret(), code, after=int(row.get("totp_last_counter") or 0)
    )
    if counter is None:
        raise ApiError("totp_invalid")
    config.manager.set_admin_totp(
        str(row.get("totp_secret")),
        True,
        counter,
        int(row.get("totp_confirmed_at") or 0),
    )


def verify_admin_challenge(row: dict[str, Any], code: str) -> None:
    try:
        admin_verify_login(code)
    except ApiError as exc:
        if exc.code != "totp_invalid":
            raise
        attempts = int(row.get("attempts") or 0) + 1
        db.db.execute(
            "UPDATE login_challenges SET attempts = ? WHERE id = ?", (attempts, row["id"])
        )
        if attempts >= CHALLENGE_ATTEMPTS:
            db.db.execute(
                "UPDATE login_challenges SET consumed = 1 WHERE id = ?", (row["id"],)
            )
            raise ApiError("totp_locked") from exc
        raise
    db.db.execute(
        "UPDATE login_challenges SET consumed = 1 WHERE id = ? AND consumed = 0", (row["id"],)
    )


def challenge_next(row: dict[str, Any]) -> str:
    return str(row.get("next_url") or "/console")
