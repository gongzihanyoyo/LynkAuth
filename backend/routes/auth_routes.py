"""Sign-in, registration, verification codes and password changes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, BackgroundTasks, Request, Response
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from .. import (
    auth,
    audit,
    captcha,
    config,
    db,
    devices,
    geo,
    mailer,
    passkeys,
    password_reset,
    recovery,
    security,
    sensitive,
    twofactor,
    user_account,
)
from ..errors import ApiError
from ..utils import (
    client_ip,
    domain_allowed,
    is_valid_email,
    locale_from_request,
    normalize_email,
    now_ts,
    password_error_detail,
    username_error,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginPayload(BaseModel):
    username: str = ""
    password: str = ""
    captcha_token: str = ""
    remember: bool = False
    next: str = ""


class EmailLoginPayload(BaseModel):
    email: str = ""
    code: str = ""
    remember: bool = False
    next: str = ""


class TotpLoginPayload(BaseModel):
    ticket: str = ""
    code: str = ""


class RecoveryLoginPayload(BaseModel):
    ticket: str = ""
    code: str = ""


class ResetRequestPayload(BaseModel):
    email: str = ""
    captcha_token: str = ""


class ResetVerifyPayload(BaseModel):
    email: str = ""
    code: str = ""


class ResetTotpPayload(BaseModel):
    ticket: str = ""
    code: str = ""


class ResetCompletePayload(BaseModel):
    ticket: str = ""
    password: str = ""


class RegisterPayload(BaseModel):
    username: str = ""
    password: str = ""
    email: str = ""
    code: str = ""
    captcha_token: str = ""
    remember: bool = False


class EmailCodePayload(BaseModel):
    email: str = ""
    purpose: str = "login"
    locale: str = ""
    captcha_token: str = ""


class PasskeyVerifyPayload(BaseModel):
    rid: str = ""
    credential: Any = None
    remember: bool = False
    next: str = ""


class PasswordPayload(BaseModel):
    current: str = ""
    new: str = ""


def _rate_limit(bucket: str, limit: int, window: int) -> None:
    if not config.cfg()["rate_limit"].get("enabled", True):
        return
    if limit <= 0:
        return
    count = __import__("backend.cache", fromlist=["cache"]).cache.incr(bucket, window)
    if count > limit:
        raise ApiError("rate_limited", params={"retry_after": window})


def _login_limits(ip: str, identifier: str) -> None:
    cfg = config.cfg()["rate_limit"]
    limit = int(cfg.get("login_per_minute") or 10)
    _rate_limit(f"rl:login-ip:{ip}", limit, 60)
    if identifier:
        _rate_limit(f"rl:login-user:{identifier.lower()}", limit, 60)


def _issue_session(
    request: Request,
    response: Response,
    actor_type: str,
    user_id: int | None,
    remember: bool,
) -> dict[str, Any]:
    auth.revoke_by_cookie(request)
    token, csrf, expires_at = auth.create_session(request, actor_type, user_id, remember)
    auth.set_session_cookies(response, token, csrf, expires_at)
    if actor_type == "admin":
        session = {
            "actor_type": "admin",
            "is_admin": True,
            "user_id": None,
            "username": auth.ADMIN_USERNAME,
            "user": None,
            "expires_at": expires_at,
            "csrf": csrf,
        }
    else:
        user = db.db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
        session = {
            "actor_type": "user",
            "is_admin": False,
            "user_id": user_id,
            "username": user["username"] if user else "",
            "user": _public_user(user) if user else None,
            "expires_at": expires_at,
            "csrf": csrf,
        }
    result = auth.session_public(session, csrf)
    result["redirect"] = "/admin" if actor_type == "admin" else "/console"
    return result


def _public_user(user: dict[str, Any]) -> dict[str, Any]:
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


def _deletion_login_gate(user: dict[str, Any]) -> bool:
    """Apply the self-service deletion cooling-off policy.

    Returns True when a pending deletion was cancelled by this login. Raises
    when the account is inside its cooling-off period and cancellation is off.
    """
    due_at = int(user.get("deletion_due_at") or 0)
    if due_at <= 0:
        return False
    cfg = config.cfg().get("deletion", {})
    if not cfg.get("enabled", True):
        db.db.execute(
            "UPDATE users SET deletion_requested_at = 0, deletion_due_at = 0 WHERE id = ?",
            (user["id"],),
        )
        return False
    if due_at <= now_ts():
        user_account.delete_user(int(user["id"]))
        raise ApiError("account_deleted")
    if cfg.get("allow_cancel", True):
        db.db.execute(
            "UPDATE users SET deletion_requested_at = 0, deletion_due_at = 0, updated_at = ? "
            "WHERE id = ?",
            (now_ts(), user["id"]),
        )
        return True
    raise ApiError("account_deleting")


def _complete_user_login(
    request: Request,
    response: Response,
    background: BackgroundTasks,
    user: dict[str, Any],
    remember: bool,
    next_url: str,
    method: str,
) -> dict[str, Any]:
    """Issue a session, or ask for the second factor when TOTP is enabled."""
    if twofactor.is_enabled(int(user["id"])):
        ticket = twofactor.create_challenge(
            "user", int(user["id"]), remember, next_url, request
        )
        return {
            "totp_required": True,
            "ticket": ticket,
            "expires_in": twofactor.CHALLENGE_TTL,
        }
    result = _issue_session(request, response, "user", int(user["id"]), remember)
    devices.schedule(background, request, user)
    log_id, log_ip = audit.record(
        request,
        "auth.login",
        target=user["username"],
        detail={"method": method},
        actor={"type": "user", "id": int(user["id"]), "name": user["username"]},
    )
    geo.schedule(background, log_id, log_ip)
    return result


@router.post("/login")
def login(
    payload: LoginPayload,
    request: Request,
    response: Response,
    background: BackgroundTasks,
) -> dict[str, Any]:
    # Thread-pool execution: PBKDF2 with 300k rounds must never block the loop.
    ip = client_ip(request)
    identifier = (payload.username or "").strip()
    _login_limits(ip, identifier)
    captcha.verify_blocking("login", payload.captcha_token, ip)

    if not identifier or not payload.password:
        raise ApiError("invalid_credentials")

    if identifier.lower() == auth.ADMIN_USERNAME:
        lock_key = f"login:{ip}"
        remaining = auth.admin_password_locked(lock_key)
        if remaining > 0:
            raise ApiError("admin_locked", params={"retry_after": remaining})
        if not auth.verify_admin_password(payload.password):
            auth.record_admin_password_failure(lock_key)
            # Spend the same time a real PBKDF2 check would take so the fixed
            # "admin" name is not distinguishable by latency alone.
            security.verify_password(payload.password, security.DUMMY_PASSWORD_HASH)
            log_id, log_ip = audit.record(
                request,
                "auth.login_failed",
                target="admin",
                detail={"reason": "bad_password"},
                actor={"type": "anonymous", "id": None, "name": auth.ADMIN_USERNAME},
            )
            geo.schedule(background, log_id, log_ip)
            raise ApiError("invalid_credentials")
        auth.clear_admin_password_failures(lock_key)
        if twofactor.admin_enabled():
            ticket = twofactor.create_challenge(
                "admin", None, payload.remember, payload.next, request
            )
            return {
                "totp_required": True,
                "ticket": ticket,
                "expires_in": twofactor.CHALLENGE_TTL,
            }
        result = _issue_session(request, response, "admin", None, payload.remember)
        log_id, log_ip = audit.record(
            request,
            "auth.login",
            target="admin",
            actor={"type": "admin", "id": None, "name": auth.ADMIN_USERNAME},
        )
        geo.schedule(background, log_id, log_ip)
        return result

    user = db.db.query_one(
        "SELECT * FROM users WHERE username_lower = ?", (identifier.lower(),)
    )
    if not user and "@" in identifier:
        user = db.db.query_one(
            "SELECT * FROM users WHERE email = ? AND email != ''", (normalize_email(identifier),)
        )
    if not user or not user.get("password_hash"):
        # Unknown account and password-less account are indistinguishable: both
        # take one PBKDF2 round trip and return the same error.
        security.verify_password(payload.password, security.DUMMY_PASSWORD_HASH)
        log_id, log_ip = audit.record(
            request,
            "auth.login_failed",
            target=identifier,
            detail={"reason": "unknown_user"},
            actor={"type": "anonymous", "id": None, "name": identifier},
        )
        geo.schedule(background, log_id, log_ip)
        raise ApiError("invalid_credentials")
    if not security.verify_password(payload.password, str(user["password_hash"])):
        log_id, log_ip = audit.record(
            request,
            "auth.login_failed",
            target=identifier,
            detail={"reason": "bad_password"},
            actor={"type": "anonymous", "id": None, "name": identifier},
        )
        geo.schedule(background, log_id, log_ip)
        raise ApiError("invalid_credentials")
    # Only reveal a suspension to somebody who proved they know the password.
    if user.get("status") != "active":
        raise ApiError("account_disabled")
    cancelled = _deletion_login_gate(user)
    result = _complete_user_login(
        request, response, background, user, payload.remember, payload.next, "password"
    )
    if cancelled:
        result["deletion_cancelled"] = True
    return result


@router.post("/login-email")
def login_with_email(
    payload: EmailLoginPayload,
    request: Request,
    response: Response,
    background: BackgroundTasks,
) -> dict[str, Any]:
    ip = client_ip(request)
    email = normalize_email(payload.email)
    _login_limits(ip, email)
    cfg = config.cfg()
    if not cfg["email"].get("enabled") or not cfg["email"].get("login_code", True):
        raise ApiError("login_code_disabled")
    error = mailer.verify_code(email, "login", payload.code)
    if error:
        audit.record(
            request,
            "auth.login_failed",
            target=email,
            detail={"reason": error, "method": "email_code"},
            actor={"type": "anonymous", "id": None, "name": email},
        )
        raise ApiError(error if error != "invalid_code" else "invalid_credentials")

    user = db.db.query_one("SELECT * FROM users WHERE email = ? AND email != ''", (email,))
    if not user or not user.get("email_verified"):
        raise ApiError("invalid_credentials")
    if user.get("status") != "active":
        raise ApiError("account_disabled")
    cancelled = _deletion_login_gate(user)
    result = _complete_user_login(
        request, response, background, user, payload.remember, payload.next, "email_code"
    )
    if cancelled:
        result["deletion_cancelled"] = True
    return result


@router.post("/password-reset/request")
async def password_reset_request(
    payload: ResetRequestPayload,
    request: Request,
    background: BackgroundTasks,
) -> dict[str, Any]:
    if not password_reset.enabled():
        raise ApiError("reset_disabled")
    ip = client_ip(request)
    _rate_limit(f"rl:reset-ip:{ip}", 6, 600)
    await captcha.verify("email_code", payload.captcha_token, ip)
    email = normalize_email(payload.email)
    if not is_valid_email(email):
        raise ApiError("validation_failed", params={"field": "email"})
    _rate_limit(f"rl:reset-email:{email}", 3, 600)
    locale = locale_from_request(
        request, config.cfg()["i18n"]["supported"], config.cfg()["i18n"]["default"]
    )
    await password_reset.request(email, locale, ip)
    log_id, log_ip = audit.record(
        request, "auth.password_reset_request", target=email
    )
    geo.schedule(background, log_id, log_ip)
    return {"ok": True}


@router.post("/password-reset/verify")
def password_reset_verify(
    payload: ResetVerifyPayload,
    request: Request,
    background: BackgroundTasks,
) -> dict[str, Any]:
    ip = client_ip(request)
    _rate_limit(f"rl:reset-verify-ip:{ip}", 20, 600)
    email = normalize_email(payload.email)
    result = password_reset.verify(email, payload.code.strip())
    log_id, log_ip = audit.record(
        request, "auth.password_reset_verify", target=email
    )
    geo.schedule(background, log_id, log_ip)
    return result


@router.post("/password-reset/totp")
def password_reset_totp(
    payload: ResetTotpPayload,
    request: Request,
    background: BackgroundTasks,
) -> dict[str, Any]:
    ip = client_ip(request)
    _rate_limit(f"rl:reset-totp-ip:{ip}", 20, 600)
    result = password_reset.verify_totp(payload.ticket, payload.code.strip())
    log_id, log_ip = audit.record(request, "auth.password_reset_totp")
    geo.schedule(background, log_id, log_ip)
    return result


@router.post("/password-reset/complete")
def password_reset_complete(
    payload: ResetCompletePayload,
    request: Request,
    background: BackgroundTasks,
) -> dict[str, Any]:
    ip = client_ip(request)
    _rate_limit(f"rl:reset-complete-ip:{ip}", 10, 600)
    user = password_reset.complete(payload.ticket, payload.password)
    auth.revoke_user_grants(int(user["id"]))
    log_id, log_ip = audit.record(
        request,
        "auth.password_reset",
        target=user["username"],
        actor={"type": "user", "id": int(user["id"]), "name": user["username"]},
    )
    geo.schedule(background, log_id, log_ip)
    return {"ok": True, "redirect": "/login?reset=1"}


@router.post("/login/totp")
def login_with_totp(
    payload: TotpLoginPayload,
    request: Request,
    response: Response,
    background: BackgroundTasks,
) -> dict[str, Any]:
    ip = client_ip(request)
    _rate_limit(f"rl:totp-ip:{ip}", 20, 60)
    row = twofactor.load_challenge(payload.ticket)
    remember = twofactor.challenge_remember(row)
    if twofactor.challenge_actor(row) == "admin":
        twofactor.verify_admin_challenge(row, payload.code)
        result = _issue_session(request, response, "admin", None, remember)
        log_id, log_ip = audit.record(
            request,
            "auth.login",
            target="admin",
            detail={"method": "totp"},
            actor={"type": "admin", "id": None, "name": auth.ADMIN_USERNAME},
        )
        geo.schedule(background, log_id, log_ip)
        return result
    user = twofactor.verify_challenge(row, payload.code)
    cancelled = _deletion_login_gate(user)
    result = _issue_session(
        request, response, "user", int(user["id"]), remember
    )
    if cancelled:
        result["deletion_cancelled"] = True
    devices.schedule(background, request, user)
    log_id, log_ip = audit.record(
        request,
        "auth.login",
        target=user["username"],
        detail={"method": "totp"},
        actor={"type": "user", "id": int(user["id"]), "name": user["username"]},
    )
    geo.schedule(background, log_id, log_ip)
    return result


@router.post("/login/recovery")
def login_with_recovery(
    payload: RecoveryLoginPayload,
    request: Request,
    response: Response,
    background: BackgroundTasks,
) -> dict[str, Any]:
    ip = client_ip(request)
    _rate_limit(f"rl:recovery-ip:{ip}", 20, 60)
    row = twofactor.load_challenge(payload.ticket)
    remember = twofactor.challenge_remember(row)
    if twofactor.challenge_actor(row) == "admin":
        if not recovery.verify("admin", 0, payload.code):
            twofactor.register_challenge_failure(row)
            raise ApiError("recovery_invalid")
        twofactor.consume_challenge(row)
        result = _issue_session(request, response, "admin", None, remember)
        log_id, log_ip = audit.record(
            request,
            "auth.login",
            target="admin",
            detail={"method": "recovery_code"},
            actor={"type": "admin", "id": None, "name": auth.ADMIN_USERNAME},
        )
        geo.schedule(background, log_id, log_ip)
        return result

    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (row["user_id"],))
    if not user:
        raise ApiError("totp_expired")
    if user.get("status") != "active":
        raise ApiError("account_disabled")
    cancelled = _deletion_login_gate(user)
    if not recovery.verify("user", int(user["id"]), payload.code):
        twofactor.register_challenge_failure(row)
        raise ApiError("recovery_invalid")
    twofactor.consume_challenge(row)
    result = _issue_session(request, response, "user", int(user["id"]), remember)
    if cancelled:
        result["deletion_cancelled"] = True
    devices.schedule(background, request, user)
    if user.get("email") and user.get("email_verified") and config.cfg()["email"].get(
        "security_alert", True
    ):
        background.add_task(
            mailer.send_security_alert,
            user,
            "recovery_code",
            str(user.get("locale") or config.cfg()["i18n"].get("default") or "en"),
            ip,
            devices.device_label(request.headers.get("user-agent") or ""),
            str(recovery.remaining("user", int(user["id"]))),
        )
    log_id, log_ip = audit.record(
        request,
        "auth.login",
        target=user["username"],
        detail={"method": "recovery_code"},
        actor={"type": "user", "id": int(user["id"]), "name": user["username"]},
    )
    geo.schedule(background, log_id, log_ip)
    return result


@router.post("/login/passkey/options")
def passkey_login_options(request: Request) -> dict[str, Any]:
    ip = client_ip(request)
    _rate_limit(f"rl:passkey-ip:{ip}", 30, 60)
    return passkeys.begin_authentication()


@router.post("/login/passkey")
def login_with_passkey(
    payload: PasskeyVerifyPayload,
    request: Request,
    response: Response,
    background: BackgroundTasks,
) -> dict[str, Any]:
    ip = client_ip(request)
    _rate_limit(f"rl:passkey-ip:{ip}", 30, 60)
    user, user_verified = passkeys.finish_authentication(payload.rid, payload.credential)
    cancelled = _deletion_login_gate(user)
    # A passkey that proved user verification (biometric or PIN) is at least as
    # strong as a TOTP code, so the second factor can be skipped when enabled.
    if twofactor.is_enabled(int(user["id"])) and not (
        passkeys.skip_totp() and user_verified
    ):
        ticket = twofactor.create_challenge(
            "user", int(user["id"]), payload.remember, payload.next, request
        )
        return {
            "totp_required": True,
            "ticket": ticket,
            "expires_in": twofactor.CHALLENGE_TTL,
            "deletion_cancelled": cancelled,
        }
    result = _issue_session(request, response, "user", int(user["id"]), payload.remember)
    if cancelled:
        result["deletion_cancelled"] = True
    devices.schedule(background, request, user)
    log_id, log_ip = audit.record(
        request,
        "auth.login",
        target=user["username"],
        detail={"method": "passkey"},
        actor={"type": "user", "id": int(user["id"]), "name": user["username"]},
    )
    geo.schedule(background, log_id, log_ip)
    return result


@router.post("/register")
async def register(
    payload: RegisterPayload,
    request: Request,
    response: Response,
    background: BackgroundTasks,
) -> dict[str, Any]:
    cfg = config.cfg()
    if not cfg["registration"].get("enabled"):
        raise ApiError("registration_disabled")
    ip = client_ip(request)
    _rate_limit(f"rl:register:{ip}", int(cfg["rate_limit"].get("register_per_hour") or 5), 3600)
    await captcha.verify("register", payload.captcha_token, ip)

    username = payload.username.strip()
    error = username_error(username)
    if error:
        raise ApiError(error)
    pw_error, pw_params = password_error_detail(payload.password)
    if pw_error:
        raise ApiError(pw_error, params=pw_params)
    if db.db.query_one("SELECT id FROM users WHERE username_lower = ?", (username.lower(),)):
        raise ApiError("username_taken")

    email = normalize_email(payload.email)
    require_email = bool(cfg["registration"].get("require_email"))
    if not email and require_email:
        raise ApiError("validation_failed", params={"field": "email"})
    if email:
        if not is_valid_email(email):
            raise ApiError("validation_failed", params={"field": "email"})
        allowed, reason = domain_allowed(email)
        if not allowed:
            raise ApiError(reason or "email_domain_not_allowed")
        if db.db.query_one("SELECT id FROM users WHERE email = ?", (email,)):
            raise ApiError("email_already_used")
        code_error = mailer.verify_code(email, "register", payload.code)
        if code_error:
            raise ApiError(code_error)
    elif require_email:
        raise ApiError("validation_failed", params={"field": "email"})

    now = now_ts()
    password_hash = await run_in_threadpool(security.hash_password, payload.password)
    try:
        user_id = db.db.execute(
            """
            INSERT INTO users
                (username, username_lower, email, email_verified, password_hash, nickname,
                 avatar, locale, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, '', '', 'active', ?, ?)
            """,
            (
                username,
                username.lower(),
                email or None,
                1 if email else 0,
                password_hash,
                username,
                now,
                now,
            ),
        )
    except Exception as exc:
        if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
            if db.db.query_one("SELECT id FROM users WHERE username_lower = ?", (username.lower(),)):
                raise ApiError("username_taken") from exc
            raise ApiError("email_already_used") from exc
        raise

    result = _issue_session(request, response, "user", user_id, payload.remember)
    devices.schedule(background, request, result.get("user"))
    log_id, log_ip = audit.record(
        request,
        "auth.register",
        target=username,
        detail={"email": email or "", "require_email": require_email},
        actor={"type": "user", "id": user_id, "name": username},
    )
    geo.schedule(background, log_id, log_ip)
    return result


@router.post("/email-code")
async def send_email_code(
    payload: EmailCodePayload,
    request: Request,
    background: BackgroundTasks,
) -> dict[str, Any]:
    cfg = config.cfg()
    email = normalize_email(payload.email)
    purpose = payload.purpose if payload.purpose in mailer.PURPOSES else "login"
    ip = client_ip(request)
    locale = payload.locale or locale_from_request(
        request, cfg["i18n"]["supported"], cfg["i18n"]["default"]
    )
    if locale not in cfg["i18n"]["supported"]:
        locale = cfg["i18n"]["default"]

    await captcha.verify("email_code", payload.captcha_token, ip)

    if purpose == "login" and (
        not cfg["email"].get("enabled") or not cfg["email"].get("login_code", True)
    ):
        raise ApiError("login_code_disabled")
    if purpose == "reset" and not cfg.get("password_reset", {}).get("enabled"):
        raise ApiError("reset_disabled")

    if not is_valid_email(email):
        raise ApiError("validation_failed", params={"field": "email"})
    allowed, reason = domain_allowed(email)
    if not allowed:
        raise ApiError(reason or "email_domain_not_allowed")

    user = db.db.query_one("SELECT * FROM users WHERE email = ?", (email,))
    session = auth.load_session(request)

    if purpose == "register":
        if not cfg["registration"].get("enabled"):
            raise ApiError("registration_disabled")
        if user:
            raise ApiError("email_already_used")
    elif purpose == "bind":
        if not session or session["actor_type"] != "user":
            raise ApiError("not_authenticated")
        if user and int(user["id"]) != int(session["user_id"]):
            raise ApiError("email_already_used")
        if user and int(user["id"]) == int(session["user_id"]) and user.get("email_verified"):
            raise ApiError("email_already_used")
    else:
        # Do not reveal whether an address has an account.
        if not user or not user.get("email_verified"):
            audit.record(
                request,
                "auth.email_code_skipped",
                target=email,
                detail={"purpose": purpose, "reason": "no_verified_account"},
            )
            return {"ok": True, "expires_in": int(cfg["email"].get("code_ttl_minutes") or 10) * 60, "cooldown": int(cfg["email"].get("resend_interval") or 60)}

    try:
        result = await mailer.send_code(
            email,
            purpose,
            locale,
            username=(user or {}).get("username") or "",
            ip=ip,
            user_id=int(session["user_id"]) if session and session.get("user_id") else None,
        )
    except ApiError as exc:
        audit.record(
            request,
            "auth.email_code_failed",
            target=email,
            detail={"purpose": purpose, "error": exc.code},
        )
        raise

    log_id, log_ip = audit.record(
        request,
        "auth.email_code_sent",
        target=email,
        detail={"purpose": purpose},
    )
    geo.schedule(background, log_id, log_ip)
    return result


@router.post("/logout")
def logout(request: Request, response: Response, background: BackgroundTasks) -> dict[str, Any]:
    session = auth.load_session(request)
    if session:
        auth.revoke_session(session["id"])
        log_id, log_ip = audit.record(request, "auth.logout")
        geo.schedule(background, log_id, log_ip)
    auth.clear_session_cookies(response)
    return {"ok": True}


@router.post("/password")
def change_password(
    payload: PasswordPayload,
    request: Request,
    response: Response,
    background: BackgroundTasks,
) -> dict[str, Any]:
    session = auth.require_user(request)
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    if not user:
        raise ApiError("not_authenticated")
    if user.get("password_hash"):
        sensitive.verify_user_password(request, user, payload.current)
    error, params = password_error_detail(payload.new)
    if error:
        raise ApiError(error, params=params)
    db.db.execute(
        "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
        (security.hash_password(payload.new), now_ts(), user["id"]),
    )
    auth.revoke_user_grants(int(user["id"]), except_session_id=session["id"])
    auth.rotate_session(request, response)
    if user.get("email") and user.get("email_verified"):
        locale = str(user.get("locale") or config.cfg()["i18n"].get("default") or "en")
        background.add_task(
            mailer.send_security_alert,
            user,
            "password_change",
            locale,
            client_ip(request),
            devices.device_label(request.headers.get("user-agent") or ""),
        )
    log_id, log_ip = audit.record(request, "user.password_change", target=user["username"])
    geo.schedule(background, log_id, log_ip)
    return {"ok": True}
