"""Third-party login start/callback endpoints."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, BackgroundTasks, Request
from fastapi.responses import RedirectResponse

from .. import (
    audit,
    auth,
    cache,
    config,
    db,
    devices,
    geo,
    oidc,
    security,
    twofactor,
    upstream,
)
from ..utils import now_ts, safe_next_url

router = APIRouter(prefix="/oauth/upstream", tags=["upstream"])


def _login_redirect(error: str = "", provider: str = "") -> RedirectResponse:
    target = "/login"
    params = []
    if error:
        params.append("error=" + quote(error, safe=""))
    if provider:
        params.append("provider=" + quote(provider, safe=""))
    if params:
        target += "?" + "&".join(params)
    return RedirectResponse(target, status_code=302, headers={"Cache-Control": "no-store"})


def _set_state_cookie(response: RedirectResponse, state: str) -> None:
    _, secure, same_site, _ = auth.cookie_settings()
    response.set_cookie(
        "lynkauth_upstream_state",
        state,
        max_age=600,
        httponly=True,
        secure=secure,
        samesite=same_site,
        path="/oauth/upstream",
    )


def _console_redirect(**params: str) -> RedirectResponse:
    query = "&".join(f"{key}={quote(value, safe='')}" for key, value in params.items() if value)
    target = "/console" + ("?" + query if query else "")
    return RedirectResponse(target, status_code=302, headers={"Cache-Control": "no-store"})


@router.get("/{provider_key}/start")
def start(provider_key: str, request: Request) -> RedirectResponse:
    cfg = config.cfg()
    provider = upstream.get_provider(provider_key, include_disabled=False)
    if not provider or not provider.get("client_id"):
        return _login_redirect("upstream_unavailable", provider_key)
    mode = request.query_params.get("mode", "login")
    if mode not in ("login", "bind"):
        mode = "login"
    session = auth.load_session(request)
    if mode == "bind":
        if not session or session["actor_type"] != "user":
            next_url = quote("/console", safe="")
            return RedirectResponse(
                f"/login?next={next_url}", status_code=302, headers={"Cache-Control": "no-store"}
            )
        ticket = request.query_params.get("ticket", "")
        expected = cache.cache.get(f"bind-ticket:{ticket}") if ticket else None
        if not ticket or str(expected or "") != str(session["user_id"]):
            return _console_redirect(bind_error="csrf_failed")
        cache.cache.delete(f"bind-ticket:{ticket}")
    if not session:
        session_user_id = None
    else:
        session_user_id = session.get("user_id")

    verifier = ""
    challenge = ""
    if provider.get("pkce"):
        verifier, challenge = upstream.new_pkce_pair()

    state = security.new_opaque_id()
    now = now_ts()
    db.db.execute("DELETE FROM upstream_states WHERE expires_at < ?", (now,))
    db.db.execute(
        """
        INSERT INTO upstream_states
            (id, provider_key, mode, next_url, code_verifier, link_user_id, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            state,
            provider_key,
            mode,
            safe_next_url(request.query_params.get("next"), oidc.issuer()) or "/console",
            verifier,
            session_user_id if mode == "bind" else None,
            now,
            now + 600,
        ),
    )
    redirect_uri = oidc.issuer() + f"/oauth/upstream/{quote(provider_key, safe='')}/callback"
    try:
        url = upstream.build_authorize_url(provider, state, redirect_uri, challenge)
    except upstream.UpstreamError:
        return _login_redirect("upstream_unavailable", provider_key)
    response = RedirectResponse(url, status_code=302, headers={"Cache-Control": "no-store"})
    _set_state_cookie(response, state)
    return response


@router.get("/{provider_key}/callback")
async def callback(
    provider_key: str,
    request: Request,
    background: BackgroundTasks,
):
    state = request.query_params.get("state", "")
    code = request.query_params.get("code", "")
    query_error = request.query_params.get("error", "")
    if not state or request.cookies.get("lynkauth_upstream_state", "") != state:
        return _login_redirect("upstream_state_invalid", provider_key)
    row = db.db.query_one("SELECT * FROM upstream_states WHERE id = ?", (state,))
    if not row:
        return _login_redirect("upstream_state_invalid", provider_key)
    db.db.execute("DELETE FROM upstream_states WHERE id = ?", (state,))
    if int(row["expires_at"]) < now_ts() or row["provider_key"] != provider_key:
        return _login_redirect("upstream_state_invalid", provider_key)
    if query_error or not code:
        return _login_redirect("upstream_exchange_failed", provider_key)

    provider = upstream.get_provider(provider_key, include_disabled=False)
    if not provider:
        return _login_redirect("upstream_unavailable", provider_key)
    redirect_uri = oidc.issuer() + f"/oauth/upstream/{quote(provider_key, safe='')}/callback"
    try:
        identity = await upstream.fetch_identity(
            provider, code, redirect_uri, str(row.get("code_verifier") or "")
        )
    except upstream.UpstreamError as exc:
        print(f"[LynkAuth] upstream {provider_key} failed: {exc.code} {exc.detail}", flush=True)
        audit.record(
            request,
            "auth.upstream_failed",
            target=provider_key,
            detail={"reason": exc.code, "detail": exc.detail},
        )
        return _login_redirect("upstream_exchange_failed", provider_key)

    if row["mode"] == "bind":
        session = auth.load_session(request)
        if (
            not session
            or session["actor_type"] != "user"
            or not row.get("link_user_id")
            or int(session["user_id"]) != int(row["link_user_id"])
        ):
            return _login_redirect("not_authenticated", provider_key)
        try:
            upstream.link_identity(int(session["user_id"]), provider_key, identity)
        except upstream.UpstreamError as exc:
            return _console_redirect(bind_error=exc.code, provider=provider_key)
        log_id, log_ip = audit.record(
            request,
            "user.identity_bind",
            target=session.get("username", ""),
            detail={"provider": provider_key, "subject": identity["subject"]},
        )
        geo.schedule(background, log_id, log_ip)
        return _console_redirect(bind="ok", provider=provider_key)

    existing = db.db.query_one(
        "SELECT * FROM identities WHERE provider_key = ? AND subject = ?",
        (provider_key, identity["subject"]),
    )
    if existing:
        user = db.db.query_one("SELECT * FROM users WHERE id = ?", (existing["user_id"],))
        if not user:
            return _login_redirect("upstream_exchange_failed", provider_key)
        if user.get("status") != "active":
            return _login_redirect("account_disabled", provider_key)
        db.db.execute(
            "UPDATE identities SET display_name = ?, email = ?, avatar = ? WHERE id = ?",
            (
                (identity.get("name") or identity.get("username") or "")[:255],
                (identity.get("email") or "")[:255],
                identity.get("avatar") or "",
                existing["id"],
            ),
        )
        is_new = False
    else:
        if not provider.get("auto_register", True):
            return _login_redirect("upstream_not_bound", provider_key)
        user = upstream.create_user_from_identity(identity, provider_key)
        if not user:
            return _login_redirect("upstream_exchange_failed", provider_key)
        is_new = True

    if user.get("status") != "active":
        return _login_redirect("account_disabled", provider_key)
    next_url = str(row.get("next_url") or "/console")
    if not is_new and twofactor.is_enabled(int(user["id"])):
        ticket = twofactor.create_challenge(
            "user", int(user["id"]), False, next_url, request
        )
        target = "/login?totp_ticket=" + quote(ticket, safe="") + "&next=" + quote(next_url, safe="")
        return RedirectResponse(target, status_code=302, headers={"Cache-Control": "no-store"})
    token, csrf, expires_at = auth.create_session(request, "user", int(user["id"]), False)
    log_id, log_ip = audit.record(
        request,
        "auth.register" if is_new else "auth.login",
        target=user["username"],
        detail={"method": "upstream", "provider": provider_key},
        actor={"type": "user", "id": int(user["id"]), "name": user["username"]},
    )
    geo.schedule(background, log_id, log_ip)
    if not is_new:
        devices.schedule(background, request, user)
    response = RedirectResponse(next_url, status_code=302, headers={"Cache-Control": "no-store"})
    auth.set_session_cookies(response, token, csrf, expires_at)
    return response
