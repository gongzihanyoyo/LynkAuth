"""OAuth 2.0 / OpenID Connect provider endpoints."""

from __future__ import annotations

import re
import secrets
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlunparse

import jwt as pyjwt
from fastapi import APIRouter, BackgroundTasks, Body, Form, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from .. import audit, auth, cache, config, db, geo, oidc, rp_logout, security
from ..errors import ApiError
from ..utils import client_ip, now_ts, safe_next_url

router = APIRouter(tags=["oauth"])

PKCE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43,128}$")
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
# A rotated refresh token may legitimately be presented twice when a client
# retries a request in flight. A longer gap means the token leaked.
REFRESH_REUSE_GRACE = 15
DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
DEVICE_CODE_TTL = 600
DEVICE_POLL_INTERVAL = 5
USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ"


def _json_error(error: str, description: str = "", status: int = 400, headers: dict | None = None) -> JSONResponse:
    payload: dict[str, Any] = {"error": error}
    if description:
        payload["error_description"] = description
    merged = dict(NO_STORE)
    if headers:
        merged.update(headers)
    return JSONResponse(payload, status_code=status, headers=merged)


def _redirect_error(redirect_uri: str, state: str, error: str, description: str = "") -> RedirectResponse:
    url = oidc.redirect_error(
        redirect_uri, state, error, description, iss=oidc.issuer()
    )
    return RedirectResponse(url, status_code=302, headers={"Cache-Control": "no-store"})


@router.get("/.well-known/openid-configuration")
@router.get("/.well-known/oauth-authorization-server")
def discovery() -> dict[str, Any]:
    return oidc.discovery_document()


@router.get("/oauth/jwks")
def jwks() -> dict[str, Any]:
    return security.public_jwks()


# ------------------------------------------------------------------ authorize
def _strip_prompt_login(url: str) -> str:
    """Remove prompt values that would immediately bounce the user back here."""
    parsed = urlparse(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    output: list[tuple[str, str]] = []
    for key, value in pairs:
        if key == "prompt":
            values = [item for item in value.split() if item not in ("login", "select_account")]
            if values:
                output.append((key, " ".join(values)))
        else:
            output.append((key, value))
    return urlunparse(
        (parsed.scheme, parsed.netloc, parsed.path, parsed.params, urlencode(output), parsed.fragment)
    )


def _issue_code(
    client: dict[str, Any],
    user_id: int,
    redirect_uri: str,
    scope: str,
    nonce: str,
    challenge: str,
    method: str,
    auth_time: int,
) -> str:
    code = security.new_authorization_code()
    ttl = int(config.cfg()["tokens"].get("code_ttl") or 600)
    now = now_ts()
    db.db.execute(
        """
        INSERT INTO auth_codes
            (code_hash, client_id, user_id, redirect_uri, scope, nonce,
             code_challenge, code_challenge_method, auth_time, created_at, expires_at, used)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
        """,
        (
            security.hash_token(code),
            client["client_id"],
            user_id,
            redirect_uri,
            scope,
            nonce,
            challenge,
            method,
            auth_time,
            now,
            now + ttl,
        ),
    )
    return code


def _success_url(redirect_uri: str, code: str, state: str) -> str:
    params: list[tuple[str, str]] = [("code", code)]
    if state:
        params.append(("state", state))
    params.append(("iss", oidc.issuer()))
    parsed = urlparse(redirect_uri)
    existing = parse_qsl(parsed.query, keep_blank_values=True)
    return urlunparse(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            urlencode(existing + params),
            parsed.fragment,
        )
    )


def _success_redirect(redirect_uri: str, code: str, state: str) -> RedirectResponse:
    return RedirectResponse(
        _success_url(redirect_uri, code, state),
        status_code=302,
        headers={"Cache-Control": "no-store"},
    )


def _covered(user_id: int, client_id: str, scopes: list[str]) -> bool:
    row = db.db.query_one(
        "SELECT scope FROM authorizations WHERE user_id = ? AND client_id = ?",
        (user_id, client_id),
    )
    if not row:
        return False
    granted = set(str(row["scope"] or "").split())
    return set(scopes).issubset(granted)


@router.get("/oauth/authorize")
def authorize(request: Request) -> Response:
    params = request.query_params
    client_id = params.get("client_id", "")
    redirect_uri = params.get("redirect_uri", "")
    state = params.get("state", "")
    if not client_id:
        return _json_error("invalid_request", "client_id is required")
    client = oidc.client_row(client_id)
    if not client:
        return _json_error("invalid_client", "unknown client", 400)
    if not redirect_uri:
        return _json_error("invalid_request", "redirect_uri is required")
    if not oidc.valid_redirect_uri(client, redirect_uri):
        return _json_error("invalid_request", "redirect_uri is not registered")
    if not client.get("enabled") or str(client.get("review_status") or "approved") != "approved":
        return _redirect_error(redirect_uri, state, "access_denied", "client is not approved")

    if params.get("response_type") != "code":
        return _redirect_error(
            redirect_uri, state, "unsupported_response_type", "only response_type=code is supported"
        )

    try:
        scopes = oidc.normalize_scope(params.get("scope"), client)
    except ValueError as exc:
        return _redirect_error(redirect_uri, state, "invalid_scope", f"scope not allowed: {exc}")
    scope = " ".join(scopes)

    challenge = (params.get("code_challenge") or "").strip()
    method = (params.get("code_challenge_method") or "").strip()
    pkce_required = bool(client.get("pkce_required")) or client.get("auth_method") == "none"
    if challenge:
        if method != "S256" or not PKCE_CHALLENGE_RE.match(challenge):
            return _redirect_error(
                redirect_uri, state, "invalid_request", "only S256 PKCE challenges are supported"
            )
    elif pkce_required:
        return _redirect_error(
            redirect_uri, state, "invalid_request", "code_challenge is required for this client"
        )

    nonce = params.get("nonce", "")[:500]
    prompt_values = set(str(params.get("prompt") or "").split())
    login_hint = str(params.get("login_hint") or "").strip()[:255]
    max_age: int | None = None
    raw_max_age = params.get("max_age")
    if raw_max_age not in (None, ""):
        try:
            max_age = int(raw_max_age)
        except (TypeError, ValueError):
            return _redirect_error(redirect_uri, state, "invalid_request", "max_age must be an integer")
        if max_age < 0:
            return _redirect_error(redirect_uri, state, "invalid_request", "max_age must not be negative")
    session = auth.load_session(request)

    def fresh_enough(row: dict[str, Any] | None) -> bool:
        if max_age is None:
            return True
        if not row:
            return False
        authenticated_at = int(row.get("auth_time") or row.get("created_at") or 0)
        return now_ts() - authenticated_at <= max_age

    if "none" in prompt_values:
        if not session or session["actor_type"] != "user":
            return _redirect_error(redirect_uri, state, "login_required")
        if not fresh_enough(session):
            return _redirect_error(redirect_uri, state, "login_required")
        if not _covered(int(session["user_id"]), client_id, scopes):
            return _redirect_error(redirect_uri, state, "consent_required")
        code = _issue_code(
            client,
            int(session["user_id"]),
            redirect_uri,
            scope,
            nonce,
            challenge,
            method,
            int(session.get("auth_time") or session.get("created_at") or now_ts()),
        )
        return _success_redirect(redirect_uri, code, state)

    current_path = request.url.path
    query = request.url.query
    original = current_path + ("?" + query if query else "")
    must_login = (
        not session
        or session["actor_type"] != "user"
        or "login" in prompt_values
        or "select_account" in prompt_values
        or not fresh_enough(session)
    )
    if must_login:
        next_url = safe_next_url(_strip_prompt_login(original), oidc.issuer())
        login_params: list[tuple[str, str]] = [("next", next_url or "/console")]
        if login_hint:
            login_params.append(("login_hint", login_hint))
        return RedirectResponse(
            "/login?" + urlencode(login_params), status_code=302, headers={"Cache-Control": "no-store"}
        )

    user_id = int(session["user_id"])
    if "consent" not in prompt_values and _covered(user_id, client_id, scopes):
        code = _issue_code(
            client,
            user_id,
            redirect_uri,
            scope,
            nonce,
            challenge,
            method,
            int(session.get("auth_time") or session.get("created_at") or now_ts()),
        )
        log_id, log_ip = audit.record(
            request, "oauth.authorize", target=client["name"], detail={"scope": scope, "silent": True}
        )
        return _success_redirect(redirect_uri, code, state)

    rid = security.new_opaque_id()
    ttl = min(900, int(config.cfg()["tokens"].get("code_ttl") or 600))
    now = now_ts()
    db.db.execute("DELETE FROM auth_requests WHERE expires_at < ?", (now,))
    db.db.execute(
        """
        INSERT INTO auth_requests
            (rid, client_id, redirect_uri, scope, state, nonce, code_challenge,
             code_challenge_method, user_id, prompt, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            rid,
            client_id,
            redirect_uri,
            scope,
            state,
            nonce,
            challenge,
            method,
            user_id,
            "consent",
            now,
            now + ttl,
        ),
    )
    return RedirectResponse(
        f"/authorize?rid={rid}", status_code=302, headers={"Cache-Control": "no-store"}
    )


def _load_auth_request(rid: str, user_id: int) -> dict[str, Any]:
    row = db.db.query_one("SELECT * FROM auth_requests WHERE rid = ?", (rid,))
    if not row:
        raise ApiError("invalid_request", message="Authorization request not found.")
    if int(row["expires_at"]) < now_ts():
        db.db.execute("DELETE FROM auth_requests WHERE rid = ?", (rid,))
        raise ApiError("invalid_request", message="Authorization request expired.")
    if int(row["user_id"]) != int(user_id):
        raise ApiError("forbidden")
    return row


@router.get("/api/oauth/authorize/request/{rid}")
def authorize_request_info(rid: str, request: Request) -> dict[str, Any]:
    session = auth.require_user(request)
    row = _load_auth_request(rid, int(session["user_id"]))
    client = oidc.client_row(row["client_id"])
    if (
        not client
        or not client.get("enabled")
        or str(client.get("review_status") or "approved") != "approved"
    ):
        raise ApiError("invalid_client")
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))
    return {
        "rid": rid,
        "client": {
            "client_id": client["client_id"],
            "name": client["name"],
            "description": client.get("description") or "",
            "logo": client.get("logo") or "",
            "certification": client.get("certification") or "",
        },
        "scopes": str(row["scope"]).split(),
        "user": auth.public_user(user) if user else None,
        "already_authorized": _covered(int(session["user_id"]), client["client_id"], str(row["scope"]).split()),
    }


@router.post("/api/oauth/authorize/decision")
def authorize_decision(
    request: Request, background: BackgroundTasks, payload: dict[str, Any] = Body(...)
) -> dict[str, Any]:
    session = auth.require_user(request)
    if not isinstance(payload, dict):
        raise ApiError("invalid_request")
    rid = str(payload.get("rid") or "")
    approve = bool(payload.get("approve"))
    remember = bool(payload.get("remember", True))
    row = _load_auth_request(rid, int(session["user_id"]))
    client = oidc.client_row(row["client_id"])
    if not client:
        raise ApiError("invalid_client")

    db.db.execute("DELETE FROM auth_requests WHERE rid = ?", (rid,))
    if not approve:
        log_id, log_ip = audit.record(
            request, "oauth.consent_denied", target=client["name"], detail={"scope": row["scope"]}
        )
        geo.schedule(background, log_id, log_ip)
        return {
            "redirect": oidc.redirect_error(
                row["redirect_uri"], row["state"], "access_denied", iss=oidc.issuer()
            )
        }

    now = now_ts()
    if remember:
        existing = db.db.query_one(
            "SELECT * FROM authorizations WHERE user_id = ? AND client_id = ?",
            (session["user_id"], client["client_id"]),
        )
        if existing:
            merged = sorted(
                set(str(existing["scope"] or "").split()) | set(str(row["scope"]).split())
            )
            db.db.execute(
                "UPDATE authorizations SET scope = ?, updated_at = ? WHERE id = ?",
                (" ".join(merged), now, existing["id"]),
            )
        else:
            db.db.execute(
                """
                INSERT INTO authorizations (user_id, client_id, scope, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (session["user_id"], client["client_id"], row["scope"], now, now),
            )
    code = _issue_code(
        client,
        int(session["user_id"]),
        row["redirect_uri"],
        row["scope"],
        row["nonce"],
        row["code_challenge"],
        row["code_challenge_method"],
        session.get("auth_time") or session.get("created_at") or now,
    )
    log_id, log_ip = audit.record(
        request,
        "oauth.consent_approved",
        target=client["name"],
        detail={"scope": row["scope"], "remember": remember},
    )
    geo.schedule(background, log_id, log_ip)
    return {
        "redirect": _success_url(row["redirect_uri"], code, row["state"])
    }


# ---------------------------------------------------------------------- token
def _client_auth(request: Request, form: dict[str, Any]) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    basic = oidc.parse_basic_auth(request.headers.get("authorization"))
    client_id = basic[0] if basic else str(form.get("client_id") or "")
    secret = basic[1] if basic else str(form.get("client_secret") or "")
    if not client_id:
        return None, _json_error(
            "invalid_client", "client_id is required", 401, {"WWW-Authenticate": 'Basic realm="LynkAuth"'}
        )
    client = oidc.client_row(client_id)
    if (
        not client
        or not client.get("enabled")
        or str(client.get("review_status") or "approved") != "approved"
    ):
        return None, _json_error(
            "invalid_client", "unknown or disabled client", 401, {"WWW-Authenticate": 'Basic realm="LynkAuth"'}
        )
    if client.get("auth_method") == "none":
        if secret:
            # A public client must not look like a confidential one. Silently
            # accepting a secret makes integrators believe it protects them.
            return None, _json_error(
                "invalid_client",
                "this client is public and must not send a client_secret",
                401,
                {"WWW-Authenticate": 'Basic realm="LynkAuth"'},
            )
        return client, None
    if not secret:
        return None, _json_error(
            "invalid_client", "client_secret is required", 401, {"WWW-Authenticate": 'Basic realm="LynkAuth"'}
        )
    if not oidc.verify_client_secret(client, secret):
        return None, _json_error(
            "invalid_client", "client authentication failed", 401, {"WWW-Authenticate": 'Basic realm="LynkAuth"'}
        )
    return client, None


def _form_value(form: dict[str, Any], key: str) -> str:
    value = form.get(key)
    return str(value) if value is not None else ""


def _client_id_hint(request: Request, form: dict[str, Any]) -> str:
    """Read the claimed client_id without verifying the secret."""
    basic = oidc.parse_basic_auth(request.headers.get("authorization"))
    raw = basic[0] if basic else str(form.get("client_id") or "")
    return raw.strip()[:64]


def _token_rate_limit(request: Request, form: dict[str, Any]) -> JSONResponse | None:
    """Limit before client authentication, so wrong secrets and junk requests count.

    Two buckets: per source IP (protects the CPU) and per claimed client_id
    (protects a single client from being brute-forced).
    """
    rate_cfg = config.cfg()["rate_limit"]
    if not rate_cfg.get("enabled", True):
        return None
    retry = {"Retry-After": "60"}
    ip_limit = int(rate_cfg.get("token_ip_per_minute") or 0)
    if ip_limit > 0:
        ip = client_ip(request) or "unknown"
        if cache.cache.incr(f"rl:token-ip:{ip}", 60) > ip_limit:
            return _json_error("temporarily_unavailable", "too many token requests", 429, retry)
    client_limit = int(rate_cfg.get("token_per_minute") or 0)
    client_id = _client_id_hint(request, form)
    if client_limit > 0 and client_id:
        if cache.cache.incr(f"rl:token:{client_id}", 60) > client_limit:
            return _json_error("temporarily_unavailable", "too many token requests", 429, retry)
    return None


@router.post("/oauth/token")
def token(
    request: Request,
    background: BackgroundTasks,
    grant_type: str = Form(""),
    code: str = Form(""),
    redirect_uri: str = Form(""),
    code_verifier: str = Form(""),
    refresh_token: str = Form(""),
    device_code: str = Form(""),
    client_id: str = Form(""),
    client_secret: str = Form(""),
) -> Response:
    # A plain ``def`` endpoint runs in the thread pool: the handler executes
    # synchronous database calls and a 300k-round PBKDF2 verification, neither
    # of which belongs on the event loop.
    form = {
        "grant_type": grant_type,
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
        "refresh_token": refresh_token,
        "device_code": device_code,
        "client_id": client_id,
        "client_secret": client_secret,
    }

    limited = _token_rate_limit(request, form)
    if limited is not None:
        return limited

    client, error_response = _client_auth(request, form)
    if error_response is not None:
        return error_response
    assert client is not None

    if grant_type == "authorization_code":
        return _grant_authorization_code(request, form, client, background)
    if grant_type == "refresh_token":
        return _grant_refresh_token(request, form, client, background)
    if grant_type == DEVICE_CODE_GRANT:
        return _grant_device_code(request, form, client, background)
    return _json_error("unsupported_grant_type", grant_type or "grant_type is required")


def _grant_authorization_code(
    request: Request, form: dict[str, Any], client: dict[str, Any], background: BackgroundTasks
) -> Response:
    code = _form_value(form, "code")
    redirect_uri = _form_value(form, "redirect_uri")
    verifier = _form_value(form, "code_verifier")
    if not code:
        return _json_error("invalid_request", "code is required")
    if not redirect_uri:
        return _json_error("invalid_request", "redirect_uri is required")
    row = db.db.query_one(
        "SELECT * FROM auth_codes WHERE code_hash = ?", (security.hash_token(code),)
    )
    if not row or int(row["used"]):
        return _json_error("invalid_grant", "authorization code is invalid or already used")
    if int(row["expires_at"]) < now_ts():
        return _json_error("invalid_grant", "authorization code expired")
    if row["client_id"] != client["client_id"]:
        return _json_error("invalid_grant", "authorization code was issued to another client")
    if redirect_uri != row["redirect_uri"]:
        return _json_error("invalid_grant", "redirect_uri does not match")
    if row.get("code_challenge"):
        if not security.verify_pkce(verifier, row.get("code_challenge"), row.get("code_challenge_method")):
            return _json_error("invalid_grant", "PKCE verification failed")
    elif client.get("auth_method") == "none" or client.get("pkce_required"):
        return _json_error("invalid_grant", "PKCE is required")

    updated = db.db.execute_rowcount(
        "UPDATE auth_codes SET used = 1 WHERE id = ? AND used = 0", (row["id"],)
    )
    if updated == 0:
        return _json_error("invalid_grant", "authorization code is invalid or already used")

    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (row["user_id"],))
    if not user or user.get("status") != "active":
        return _json_error("invalid_grant", "user is not available")
    scope = str(row["scope"])
    payload = oidc.token_payload(
        user,
        client["client_id"],
        scope,
        int(row["auth_time"]),
        str(row.get("nonce") or ""),
        "offline_access" in scope.split(),
    )
    now = now_ts()
    db.db.execute(
        "UPDATE authorizations SET updated_at = ? WHERE user_id = ? AND client_id = ?",
        (now, row["user_id"], client["client_id"]),
    )
    log_id, log_ip = audit.record(
        request,
        "oauth.token",
        target=client["name"],
        detail={"grant_type": "authorization_code", "scope": scope},
        actor={"type": "user", "id": int(user["id"]), "name": user["username"]},
    )
    geo.schedule(background, log_id, log_ip)
    return JSONResponse(payload, headers=NO_STORE)


def _revoke_refresh_family(
    row: dict[str, Any], request: Request, background: BackgroundTasks | None = None
) -> None:
    """A rotated refresh token came back: treat the whole family as compromised."""
    now = now_ts()
    family = str(row.get("family_id") or "")
    if family:
        db.db.execute(
            "UPDATE refresh_tokens SET revoked = 1, revoked_at = ? "
            "WHERE family_id = ? AND revoked = 0",
            (now, family),
        )
    db.db.execute(
        "UPDATE access_tokens SET revoked = 1 WHERE user_id = ? AND client_id = ? AND revoked = 0",
        (row["user_id"], row["client_id"]),
    )
    log_id, log_ip = audit.record(
        request,
        "oauth.refresh_reuse",
        target=str(row["client_id"]),
        detail={"family_id": family, "user_id": int(row["user_id"])},
        actor={"type": "user", "id": int(row["user_id"]), "name": str(row["user_id"])},
    )
    if background is not None:
        geo.schedule(background, log_id, log_ip)


def _grant_refresh_token(
    request: Request, form: dict[str, Any], client: dict[str, Any], background: BackgroundTasks
) -> Response:
    raw = _form_value(form, "refresh_token")
    if not raw:
        return _json_error("invalid_request", "refresh_token is required")
    row = db.db.query_one(
        "SELECT * FROM refresh_tokens WHERE token_hash = ?", (security.hash_token(raw),)
    )
    if not row:
        return _json_error("invalid_grant", "refresh token is invalid or expired")
    if row["client_id"] != client["client_id"]:
        return _json_error("invalid_grant", "refresh token was issued to another client")
    now = now_ts()
    if int(row["revoked"]):
        replaced = str(row.get("replaced_by") or "")
        revoked_at = int(row.get("revoked_at") or 0)
        # Reuse detection: a rotated token presented again outside the retry
        # window means somebody replayed a stolen copy. Kill the family.
        if replaced and now - revoked_at > REFRESH_REUSE_GRACE:
            _revoke_refresh_family(row, request, background)
        return _json_error("invalid_grant", "refresh token is invalid or expired")
    if int(row["expires_at"]) < now:
        return _json_error("invalid_grant", "refresh token is invalid or expired")

    updated = db.db.execute_rowcount(
        "UPDATE refresh_tokens SET revoked = 1, revoked_at = ? WHERE id = ? AND revoked = 0",
        (now, row["id"]),
    )
    if updated == 0:
        return _json_error("invalid_grant", "refresh token was already used")
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (row["user_id"],))
    if not user or user.get("status") != "active":
        return _json_error("invalid_grant", "user is not available")
    scope = str(row["scope"])
    payload = oidc.token_payload(
        user,
        client["client_id"],
        scope,
        int(row["auth_time"]),
        "",
        "offline_access" in scope.split(),
        refresh_family=str(row.get("family_id") or ""),
    )
    issued = str(payload.get("refresh_token") or "")
    if issued:
        db.db.execute(
            "UPDATE refresh_tokens SET replaced_by = ? WHERE id = ?",
            (security.hash_token(issued), row["id"]),
        )
    db.db.execute(
        "UPDATE authorizations SET updated_at = ? WHERE user_id = ? AND client_id = ?",
        (now, row["user_id"], client["client_id"]),
    )
    log_id, log_ip = audit.record(
        request,
        "oauth.token",
        target=client["name"],
        detail={"grant_type": "refresh_token"},
        actor={"type": "user", "id": int(user["id"]), "name": user["username"]},
    )
    geo.schedule(background, log_id, log_ip)
    return JSONResponse(payload, headers=NO_STORE)


# ------------------------------------------------------------- device grant
def _new_user_code() -> str:
    raw = "".join(secrets.choice(USER_CODE_ALPHABET) for _ in range(8))
    return raw[:4] + "-" + raw[4:]


@router.post("/oauth/device_authorization")
def device_authorization(
    request: Request,
    background: BackgroundTasks,
    client_id: str = Form(""),
    client_secret: str = Form(""),
    scope: str = Form(""),
) -> Response:
    form = {"client_id": client_id, "client_secret": client_secret, "scope": scope}
    limited = _token_rate_limit(request, form)
    if limited is not None:
        return limited
    client, error_response = _client_auth(request, form)
    if error_response is not None:
        return error_response
    assert client is not None
    try:
        scopes = oidc.normalize_scope(scope, client)
    except ValueError as exc:
        return _json_error("invalid_scope", f"scope not allowed: {exc}")
    raw_code = security.new_device_code()
    user_code = _new_user_code()
    for _attempt in range(5):
        if not db.db.query_one("SELECT id FROM device_codes WHERE user_code = ?", (user_code,)):
            break
        user_code = _new_user_code()
    now = now_ts()
    db.db.execute("DELETE FROM device_codes WHERE expires_at < ?", (now - 86400,))
    db.db.execute(
        """
        INSERT INTO device_codes
            (device_code_hash, user_code, client_id, scope, status, user_id,
             interval_seconds, last_polled, auth_time, created_at, expires_at)
        VALUES (?, ?, ?, ?, 'pending', NULL, ?, 0, 0, ?, ?)
        """,
        (
            security.hash_token(raw_code),
            user_code,
            client["client_id"],
            " ".join(scopes),
            DEVICE_POLL_INTERVAL,
            now,
            now + DEVICE_CODE_TTL,
        ),
    )
    log_id, log_ip = audit.record(
        request,
        "oauth.device_authorization",
        target=client["name"],
        detail={"scope": " ".join(scopes)},
    )
    geo.schedule(background, log_id, log_ip)
    base = oidc.issuer()
    return JSONResponse(
        {
            "device_code": raw_code,
            "user_code": user_code,
            "verification_uri": base + "/device",
            "verification_uri_complete": base + "/device?user_code=" + quote(user_code, safe=""),
            "expires_in": DEVICE_CODE_TTL,
            "interval": DEVICE_POLL_INTERVAL,
        },
        headers=NO_STORE,
    )


def _grant_device_code(
    request: Request, form: dict[str, Any], client: dict[str, Any], background: BackgroundTasks
) -> Response:
    raw = _form_value(form, "device_code")
    if not raw:
        return _json_error("invalid_request", "device_code is required")
    row = db.db.query_one(
        "SELECT * FROM device_codes WHERE device_code_hash = ?", (security.hash_token(raw),)
    )
    if not row or row["client_id"] != client["client_id"]:
        return _json_error("invalid_grant", "device_code is invalid")
    now = now_ts()
    status = str(row.get("status") or "pending")
    if status == "used":
        return _json_error("invalid_grant", "device_code was already used")
    if status == "denied":
        return _json_error("access_denied", "the user denied the request")
    if int(row["expires_at"]) < now:
        return _json_error("expired_token", "device_code expired")
    interval = max(1, int(row.get("interval_seconds") or DEVICE_POLL_INTERVAL))
    last_polled = int(row.get("last_polled") or 0)
    if last_polled and now - last_polled < interval:
        db.db.execute(
            "UPDATE device_codes SET interval_seconds = ? WHERE id = ?",
            (min(60, interval + 5), row["id"]),
        )
        return _json_error("slow_down", "poll less frequently")
    db.db.execute("UPDATE device_codes SET last_polled = ? WHERE id = ?", (now, row["id"]))
    if status == "pending":
        return _json_error("authorization_pending", "the user has not approved yet")
    if status != "approved":
        return _json_error("invalid_grant", "device_code is invalid")

    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (row["user_id"],))
    if not user or user.get("status") != "active":
        return _json_error("access_denied", "user is not available")
    updated = db.db.execute_rowcount(
        "UPDATE device_codes SET status = 'used' WHERE id = ? AND status = 'approved'",
        (row["id"],),
    )
    if updated == 0:
        return _json_error("invalid_grant", "device_code was already used")
    scope = str(row["scope"])
    payload = oidc.token_payload(
        user,
        client["client_id"],
        scope,
        int(row.get("auth_time") or row.get("created_at") or now),
        "",
        "offline_access" in scope.split(),
    )
    log_id, log_ip = audit.record(
        request,
        "oauth.token",
        target=client["name"],
        detail={"grant_type": "device_code", "scope": scope},
        actor={"type": "user", "id": int(user["id"]), "name": user["username"]},
    )
    geo.schedule(background, log_id, log_ip)
    return JSONResponse(payload, headers=NO_STORE)


# ------------------------------------------------------------------- userinfo
@router.api_route("/oauth/userinfo", methods=["GET", "POST"])
def userinfo(request: Request, access_token: str = Form("")) -> Response:
    header = request.headers.get("authorization", "")
    token_value = ""
    if header.lower().startswith("bearer "):
        token_value = header[7:].strip()
    if not token_value and request.method == "POST":
        token_value = str(access_token or "")
    if not token_value:
        return _json_error(
            "invalid_token", "missing access token", 401, {"WWW-Authenticate": 'Bearer realm="LynkAuth"'}
        )
    found = oidc.access_token_user(token_value)
    if not found:
        return _json_error(
            "invalid_token", "access token is invalid or expired", 401, {"WWW-Authenticate": 'Bearer error="invalid_token"'}
        )
    token_info, user = found
    if "openid" not in str(token_info["scope"]).split():
        return _json_error(
            "insufficient_scope", "openid scope is required", 403, {"WWW-Authenticate": 'Bearer error="insufficient_scope"'}
        )
    claims = oidc.user_claims(user, str(token_info["scope"]))
    return JSONResponse(claims, headers=NO_STORE)


# --------------------------------------------------------------------- revoke
@router.post("/oauth/revoke")
def revoke(
    request: Request,
    background: BackgroundTasks,
    token: str = Form(""),
    client_id: str = Form(""),
    client_secret: str = Form(""),
) -> Response:
    form = {"token": token, "client_id": client_id, "client_secret": client_secret}
    client, error_response = _client_auth(request, form)
    if error_response is not None:
        return error_response
    assert client is not None
    if client.get("auth_method") == "none":
        # RFC 7662 introspection is for protected resources; a public client
        # has no credentials to prove it may read token metadata.
        return _json_error("invalid_client", "introspection requires a confidential client", 401)
    raw = token
    if not raw:
        return JSONResponse({"ok": True}, headers=NO_STORE)
    hashed = security.hash_token(raw)

    access = db.db.query_one(
        "SELECT id, client_id, user_id, scope FROM access_tokens WHERE token_hash = ?", (hashed,)
    )
    if access and access["client_id"] == client["client_id"]:
        db.db.execute("UPDATE access_tokens SET revoked = 1 WHERE id = ?", (access["id"],))
        log_id, log_ip = audit.record(
            request,
            "oauth.revoke",
            target=client["name"],
            detail={"token_type": "access_token", "scope": access["scope"]},
        )
        geo.schedule(background, log_id, log_ip)
        return JSONResponse({"ok": True}, headers=NO_STORE)

    refresh = db.db.query_one(
        "SELECT id, client_id, user_id, scope, family_id FROM refresh_tokens WHERE token_hash = ?",
        (hashed,),
    )
    if refresh and refresh["client_id"] == client["client_id"]:
        now = now_ts()
        family = str(refresh.get("family_id") or "")
        if family:
            db.db.execute(
                "UPDATE refresh_tokens SET revoked = 1, revoked_at = ? "
                "WHERE family_id = ? AND revoked = 0",
                (now, family),
            )
        else:
            db.db.execute(
                "UPDATE refresh_tokens SET revoked = 1, revoked_at = ? WHERE id = ?",
                (now, refresh["id"]),
            )
        log_id, log_ip = audit.record(
            request,
            "oauth.revoke",
            target=client["name"],
            detail={"token_type": "refresh_token", "scope": refresh["scope"]},
        )
        geo.schedule(background, log_id, log_ip)
        return JSONResponse({"ok": True}, headers=NO_STORE)

    return JSONResponse({"ok": True}, headers=NO_STORE)


# ----------------------------------------------------------------- introspect
@router.post("/oauth/introspect")
def introspect(
    request: Request,
    token: str = Form(""),
    client_id: str = Form(""),
    client_secret: str = Form(""),
) -> Response:
    form = {"token": token, "client_id": client_id, "client_secret": client_secret}
    client, error_response = _client_auth(request, form)
    if error_response is not None:
        return error_response
    assert client is not None
    raw = token
    if not raw:
        return JSONResponse({"active": False}, headers=NO_STORE)
    hashed = security.hash_token(raw)

    found = oidc.access_token_user(raw)
    if found:
        token_info, user = found
        if token_info["client_id"] != client["client_id"]:
            return JSONResponse({"active": False}, headers=NO_STORE)
        return JSONResponse(
            {
                "active": True,
                "scope": token_info["scope"],
                "client_id": token_info["client_id"],
                "username": user["username"],
                "token_type": "Bearer",
                "exp": token_info["expires_at"],
                "sub": str(user["id"]),
                "aud": client["client_id"],
                "iss": oidc.issuer(),
            },
            headers=NO_STORE,
        )

    row = db.db.query_one(
        "SELECT * FROM refresh_tokens WHERE token_hash = ? AND revoked = 0 AND expires_at > ?",
        (hashed, now_ts()),
    )
    if row and row["client_id"] == client["client_id"]:
        return JSONResponse(
            {
                "active": True,
                "scope": row["scope"],
                "client_id": row["client_id"],
                "token_type": "refresh_token",
                "exp": int(row["expires_at"]),
                "sub": str(row["user_id"]),
                "aud": client["client_id"],
                "iss": oidc.issuer(),
            },
            headers=NO_STORE,
        )
    return JSONResponse({"active": False}, headers=NO_STORE)


# --------------------------------------------------------------------- logout
def _frontchannel_csp(nonce: str, uris: list[str]) -> str:
    """CSP for the sign-out bridge page: its frames and inline script.

    The default policy restricts frames to this origin and inline scripts to a
    nonce, which silently broke front-channel logout (the page never redirected
    and "Continue" did nothing) — allow the registered RP origins here only.
    """
    from ..app import _csp_policy

    policy = _csp_policy(nonce)
    origins: list[str] = []
    for uri in uris:
        parsed = urlparse(uri)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            origin = f"{parsed.scheme}://{parsed.netloc}"
            if origin not in origins:
                origins.append(origin)
    if origins:
        policy = policy.replace(
            "frame-src 'self' blob:", "frame-src 'self' blob: " + " ".join(origins)
        )
    return policy



@router.get("/oauth/logout")
def logout(
    request: Request,
    background: BackgroundTasks,
    id_token_hint: str = "",
    post_logout_redirect_uri: str = "",
    state: str = "",
    client_id: str = "",
) -> Response:
    session = auth.load_session(request)
    user_id: int | None = None
    if session and session.get("actor_type") == "user" and session.get("user_id"):
        user_id = int(session["user_id"])
    # A bare GET must not be a cross-site logout weapon. Only a signed
    # id_token_hint proves that the caller is an RP acting for this user;
    # without one we clear the local cookie but keep the server session and
    # never broadcast back-channel logout to every application.
    claims: dict | None = None
    if id_token_hint:
        try:
            claims = security.decode_jwt(
                id_token_hint, audience=None, issuer=oidc.issuer()
            )
        except Exception:
            claims = None
    hinted_user = 0
    if claims:
        try:
            hinted_user = int(str(claims.get("sub") or "0"))
        except ValueError:
            hinted_user = 0
    revoked = False
    if session and claims and (
        (user_id and hinted_user == user_id)
        or (session.get("is_admin") and hinted_user == 0)
    ):
        auth.revoke_by_cookie(request)
        revoked = True
    # Otherwise the server-side session stays valid; the response below only
    # removes the browser cookie.
    target = "/login?logged_out=1"
    if post_logout_redirect_uri:
        resolved_client = client_id
        if not resolved_client and id_token_hint:
            try:
                claims = security.decode_jwt(
                    id_token_hint, audience=None, issuer=oidc.issuer()
                )
                aud = claims.get("aud")
                if isinstance(aud, list):
                    aud = aud[0] if aud else ""
                resolved_client = str(aud or "")
            except Exception:
                resolved_client = ""
        if resolved_client:
            client = oidc.client_row(resolved_client)
            if client and oidc.valid_post_logout_uri(client, post_logout_redirect_uri):
                target = post_logout_redirect_uri
                if state:
                    parsed = urlparse(target)
                    pairs = parse_qsl(parsed.query, keep_blank_values=True) + [("state", state)]
                    target = urlunparse(
                        (parsed.scheme, parsed.netloc, parsed.path, parsed.params, urlencode(pairs), parsed.fragment)
                    )
    # Only announce the sign-out when the server session was really revoked.
    if revoked and user_id:
        background.add_task(rp_logout.send_backchannel, user_id)
        frontchannel = rp_logout.frontchannel_uris(user_id)
        if frontchannel:
            nonce = str(getattr(request.state, "csp_nonce", "") or "")
            response = HTMLResponse(
                rp_logout.render_frontchannel_page(frontchannel, target, nonce),
                headers={
                    "Cache-Control": "no-store",
                    "Content-Security-Policy": _frontchannel_csp(nonce, frontchannel),
                },
            )
            auth.clear_session_cookies(response)
            return response
    response = RedirectResponse(target, status_code=302, headers={"Cache-Control": "no-store"})
    auth.clear_session_cookies(response)
    return response
