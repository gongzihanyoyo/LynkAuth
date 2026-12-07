"""FastAPI application factory, middleware, static routing and startup."""

from __future__ import annotations

import os
import secrets
import sqlite3
import threading
import time
import traceback
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import urlparse

import pymysql
from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.middleware.gzip import GZipMiddleware

from . import auth, backup, cache, config, db, media_store, metrics, update_check, user_account
from .errors import ApiError
from .routes import (
    account,
    admin_backups,
    admin_clients,
    admin_content,
    admin_geo,
    admin_misc,
    admin_settings,
    admin_update,
    admin_users,
    auth_routes,
    device,
    mcp_routes,
    my_apps,
    oauth,
    public,
    upstream_routes,
)
from .utils import now_ts
from .version import COPYRIGHT, PROJECT_LABEL, VERSION

FRONTEND_DIR = config.BASE_DIR / "frontend"
CSRF_EXEMPT = {
    "/api/auth/login",
    "/api/auth/login-email",
    "/api/auth/login/passkey/options",
    "/api/auth/login/passkey",
    "/api/auth/login/totp",
    "/api/auth/login/recovery",
    "/api/auth/register",
    "/api/auth/password-reset/request",
    "/api/auth/password-reset/verify",
    "/api/auth/password-reset/totp",
    "/api/auth/password-reset/complete",
}
MAX_BODY = 10 * 1024 * 1024
PAGE_FILES = {
    "/login": "login.html",
    "/register": "register.html",
    "/console": "console.html",
    "/admin": "admin.html",
    "/authorize": "authorize.html",
    "/legal": "legal.html",
    "/reset-password": "reset.html",
    "/device": "device.html",
}
_stop_event = threading.Event()


def print_banner() -> None:
    cfg = config.cfg()
    server = cfg["server"]
    host = os.environ.get("LYNKAUTH_HOST", "").strip() or (server.get("host") or "127.0.0.1")
    try:
        port = int(os.environ.get("LYNKAUTH_PORT", "").strip() or (server.get("port") or 2501))
    except ValueError:
        port = int(server.get("port") or 2501)
    redis_state = cache.cache.state
    if redis_state == "connected":
        redis_label = "connected"
    elif redis_state == "unavailable":
        redis_label = "unavailable (memory fallback)"
    else:
        redis_label = "disabled"
    print("----------", flush=True)
    print(f"{cfg['brand']['name']} version {VERSION}", flush=True)
    print(COPYRIGHT, flush=True)
    print(f"Powered by LynkAuth - {PROJECT_LABEL}", flush=True)
    print("----------", flush=True)
    print(f"Listening:      http://{host}:{port}", flush=True)
    print(f"Issuer:         {cfg['server']['issuer']}", flush=True)
    print(f"Admin UserName: {auth.ADMIN_USERNAME}", flush=True)
    initial = str(getattr(config.manager, "initial_password", "") or "")
    if initial:
        # The only time a clear-text administrator password is ever printed.
        print(f"Admin Password: {initial}    (generated once, change it after signing in)", flush=True)
        config.manager.initial_password = ""
    else:
        print("Admin Password: stored as a PBKDF2 hash (not printed)", flush=True)
    print(f"Database:       {db.db.dialect}", flush=True)
    print(f"Redis:          {redis_label}", flush=True)
    print("----------", flush=True)


def _maintenance_tick() -> None:
    cfg = config.cfg()
    now = now_ts()
    try:
        db.db.execute("DELETE FROM sessions WHERE expires_at < ?", (now - 7 * 86400,))
        db.db.execute("DELETE FROM sessions WHERE revoked = 1 AND last_seen < ?", (now - 7 * 86400,))
        db.db.execute("DELETE FROM auth_codes WHERE expires_at < ?", (now - 86400,))
        db.db.execute("DELETE FROM access_tokens WHERE expires_at < ?", (now - 86400,))
        db.db.execute("DELETE FROM refresh_tokens WHERE expires_at < ?", (now - 86400,))
        db.db.execute("DELETE FROM email_codes WHERE expires_at < ?", (now - 86400,))
        db.db.execute("DELETE FROM auth_requests WHERE expires_at < ?", (now,))
        db.db.execute("DELETE FROM upstream_states WHERE expires_at < ?", (now,))
        db.db.execute("DELETE FROM login_challenges WHERE expires_at < ?", (now - 86400,))
        db.db.execute("DELETE FROM password_resets WHERE expires_at < ?", (now - 86400,))
        db.db.execute("DELETE FROM device_codes WHERE expires_at < ?", (now - 86400,))
        retention = int(cfg["audit"].get("retention_days") or 0)
        if retention > 0:
            db.db.execute(
                "DELETE FROM audit_logs WHERE created_at < ?", (now - retention * 86400,)
            )
        metrics.flush()
        metrics.cleanup()
        user_account.process_due_deletions()
        backup.run_due()
        update_check.maybe_auto()
        if db.db.dialect == "sqlite":
            db.db.execute("PRAGMA optimize")
    except Exception as exc:
        print(f"[LynkAuth] maintenance task failed: {exc}", flush=True)


def _maintenance_loop(stop: threading.Event) -> None:
    while not stop.wait(60):
        _maintenance_tick()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    config.manager.ensure_dirs()
    db.db.configure(config.cfg()["database"])
    db.db.init_schema()
    if not db.db.ping():
        raise RuntimeError("database is not reachable")
    print_banner()
    _stop_event.clear()
    worker = threading.Thread(target=_maintenance_loop, args=(_stop_event,), daemon=True)
    worker.start()
    try:
        yield
    finally:
        _stop_event.set()
        metrics.flush()


# Origins the human-verification widgets need, always allowed. They are part of
# the product, not of the operator's configuration: enabling Turnstile or Cap
# in the admin panel must never require touching `security.csp_extra`.
TURNSTILE_ORIGIN = "https://challenges.cloudflare.com"


def _csp_policy(nonce: str = "") -> str:
    cfg = config.cfg()
    extras: list[str] = []
    for item in cfg.get("security", {}).get("csp_extra", []) or []:
        value = str(item or "").strip().rstrip("/")
        if not value:
            continue
        if not value.startswith(("http://", "https://")):
            value = "https://" + value
        extras.append(value)
    # Turnstile loads its script, renders a cross-origin iframe and performs
    # XHR from this single origin. Allow it unconditionally so switching the
    # provider never breaks the page.
    extras.append(TURNSTILE_ORIGIN)
    # Cap ships its widget and both WASM modules with the app, but the
    # challenge API lives on an operator-provided endpoint.
    captcha = cfg.get("captcha", {})
    cap_endpoint = str((captcha.get("cap") or {}).get("endpoint") or "").strip()
    if cap_endpoint:
        parsed = urlparse(cap_endpoint)
        if parsed.scheme and parsed.netloc:
            extras.append(f"{parsed.scheme}://{parsed.netloc}")
    unique: list[str] = []
    for value in extras:
        if value not in unique:
            unique.append(value)
    external = (" " + " ".join(unique)) if unique else ""
    # Cap renders its challenge inside an `about:srcdoc` iframe whose inline
    # bootstrap script inherits this document's policy. A per-response nonce
    # lets that one script run without opening `'unsafe-inline'`.
    nonce_source = f" 'nonce-{nonce}'" if nonce else ""
    return "; ".join(
        [
            "default-src 'self'",
            # `blob:` lets the bundled Cap widget bootstrap its worker; the
            # script can only be produced by same-origin code that already runs.
            "script-src 'self' 'wasm-unsafe-eval' blob:" + external + nonce_source,
            "style-src 'self' 'unsafe-inline'" + external,
            # Announcements may embed remote images by design (no per-image
            # allow-list work for the operator), hence the broad `https:`.
            "img-src 'self' data: blob: https:" + external,
            "font-src 'self' data:" + external,
            "connect-src 'self'" + external,
            "frame-src 'self' blob:" + external,
            "media-src 'self' data: blob:" + external,
            "worker-src 'self' blob:" + external,
            "frame-ancestors 'self'",
            "form-action 'self'",
            "base-uri 'none'",
            "object-src 'none'",
        ]
    )


def _host_matches(host: str, issuer: str) -> bool:
    """Compare the Host header with the issuer authority (exact, case-insensitive)."""
    if not host:
        return False
    try:
        parsed = urlparse(issuer.rstrip("/"))
    except ValueError:
        return True
    if not parsed.netloc:
        return True
    return host.strip().lower() == parsed.netloc.lower()


def _same_origin(value: str, issuer: str, host: str = "") -> bool:
    if not value:
        return True
    try:
        parsed = urlparse(value)
        base = urlparse(issuer.rstrip("/"))
    except ValueError:
        return False
    if not parsed.netloc:
        return False
    if host and parsed.netloc.lower() == host.lower():
        return True
    return parsed.scheme == base.scheme and parsed.netloc.lower() == base.netloc.lower()


def _log_error(context: str, exc: BaseException) -> None:
    """Keep full tracebacks on disk instead of in container logs."""
    try:
        directory = config.manager.data_dir() / "logs"
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / "error.log"
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with path.open("a", encoding="utf-8") as handle:
            handle.write(f"[{stamp}] {context}: {type(exc).__name__}: {exc}\n")
            handle.write(traceback.format_exc())
            handle.write("\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except Exception:
        pass


def create_app() -> FastAPI:
    config.manager.ensure_dirs()
    for directory in ("pages", "css", "js", "media"):
        (FRONTEND_DIR / directory).mkdir(parents=True, exist_ok=True)

    app = FastAPI(
        title="LynkAuth",
        version=VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    # Keep small JSON responses (which carry CSRF tokens) out of the
    # compressor; this removes the practical BREACH surface without hurting
    # static asset delivery.
    app.add_middleware(GZipMiddleware, minimum_size=8192)

    @app.middleware("http")
    async def security_and_csrf(request: Request, call_next):
        # Per-response nonce for the one inline script Cap injects into its
        # srcdoc iframe; HTML pages expose it through a <meta> tag.
        request.state.csp_nonce = secrets.token_urlsafe(18)
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > MAX_BODY:
                    return JSONResponse(
                        ApiError("file_too_large", 413, params={"max_mb": MAX_BODY // (1024 * 1024)}).payload(),
                        status_code=413,
                    )
            except ValueError:
                pass

        path = request.url.path
        method = request.method.upper()
        server_cfg = config.cfg()["server"]
        issuer = server_cfg["issuer"]
        if (
            server_cfg.get("enforce_host", False)
            and path != "/api/public/health"
            and not _host_matches(request.headers.get("host", ""), issuer)
        ):
            return JSONResponse(
                ApiError("host_mismatch").payload(),
                status_code=421,
                headers={"Cache-Control": "no-store"},
            )
        if method in ("POST", "PUT", "PATCH", "DELETE") and path.startswith("/api/"):
            check = request.headers.get("origin", "") or request.headers.get("referer", "")
            if check and not _same_origin(check, issuer, request.headers.get("host", "")):
                return JSONResponse(
                    ApiError("csrf_failed").payload(),
                    status_code=403,
                    headers={"Cache-Control": "no-store"},
                )
        if (
            method in ("POST", "PUT", "PATCH", "DELETE")
            and path.startswith("/api/")
            and path not in CSRF_EXEMPT
        ):
            try:
                session = await run_in_threadpool(auth.load_session, request)
            except Exception:
                session = None
            if session:
                supplied = request.headers.get("x-csrf-token", "")
                if not supplied or supplied != session.get("csrf", ""):
                    return JSONResponse(
                        ApiError("csrf_failed").payload(),
                        status_code=403,
                        headers={"Cache-Control": "no-store"},
                    )
                if path.startswith("/api/admin") and config.cfg()["rate_limit"].get("enabled", True):
                    from . import cache as cache_module

                    bucket = "read" if method == "GET" else "write"
                    limit = 240 if bucket == "read" else 40
                    count = cache_module.cache.incr(f"rl:admin:{session['id']}:{bucket}", 60)
                    if count > limit:
                        return JSONResponse(
                            ApiError("rate_limited", params={"retry_after": 60}).payload(),
                            status_code=429,
                            headers={"Retry-After": "60", "Cache-Control": "no-store"},
                        )

        started = time.perf_counter()
        try:
            response = await call_next(request)
        except RuntimeError as exc:
            if "No response returned" in str(exc):
                return Response(status_code=499)
            raise
        finally:
            metrics.record(path, (time.perf_counter() - started) * 1000)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"
        )
        response.headers.setdefault("X-XSS-Protection", "0")
        response.headers.setdefault(
            "Content-Security-Policy",
            _csp_policy(getattr(request.state, "csp_nonce", "")),
        )
        if path.startswith("/api/") or path.startswith("/oauth/") or path.startswith("/.well-known/"):
            response.headers.setdefault("Cache-Control", "no-store")
        elif path in PAGE_FILES or path == "/":
            response.headers.setdefault("Cache-Control", "no-cache")
        return response

    @app.exception_handler(ApiError)
    async def api_error_handler(_request: Request, exc: ApiError):
        return JSONResponse(exc.payload(), status_code=exc.status, headers=exc.headers or None)

    @app.exception_handler(RequestValidationError)
    async def validation_handler(_request: Request, exc: RequestValidationError):
        return JSONResponse(
            {
                "error": {
                    "code": "validation_failed",
                    "message": "The submitted data is invalid.",
                    "params": {"errors": jsonable_encoder(exc.errors())[:20]},
                }
            },
            status_code=422,
        )

    @app.exception_handler(sqlite3.Error)
    @app.exception_handler(pymysql.err.MySQLError)
    async def database_error_handler(_request: Request, exc: Exception):
        _log_error("database", exc)
        print(f"[LynkAuth] database error: {type(exc).__name__}", flush=True)
        return JSONResponse(ApiError("database_error").payload(), status_code=503)

    @app.exception_handler(Exception)
    async def unhandled_error_handler(_request: Request, exc: Exception):
        _log_error("unhandled", exc)
        print(f"[LynkAuth] unhandled error: {type(exc).__name__}", flush=True)
        return JSONResponse(
            {"error": {"code": "internal_error", "message": "Internal server error."}},
            status_code=500,
        )

    app.include_router(public.router)
    app.include_router(auth_routes.router)
    app.include_router(account.router)
    app.include_router(my_apps.router)
    app.include_router(oauth.router)
    app.include_router(device.router)
    app.include_router(upstream_routes.router)
    app.include_router(admin_settings.router)
    app.include_router(admin_clients.router)
    app.include_router(admin_content.router)
    app.include_router(admin_users.router)
    app.include_router(admin_backups.router)
    app.include_router(admin_misc.router)
    app.include_router(admin_geo.router)
    app.include_router(admin_update.router)
    app.include_router(mcp_routes.router)
    app.include_router(mcp_routes.admin_router)

    @app.get("/robots.txt", include_in_schema=False)
    def robots_txt():
        content = str(config.cfg()["brand"].get("robots_txt") or config.DEFAULT_ROBOTS)
        return Response(
            content=content,
            media_type="text/plain; charset=utf-8",
            headers={"Cache-Control": "public, max-age=300"},
        )

    app.mount("/media", StaticFiles(directory=str(FRONTEND_DIR / "media")), name="media")
    app.mount("/css", StaticFiles(directory=str(FRONTEND_DIR / "css")), name="css")
    app.mount("/js", StaticFiles(directory=str(FRONTEND_DIR / "js")), name="js")
    def page_response(request: Request, filename: str) -> Response:
        path = FRONTEND_DIR / "pages" / filename
        if not path.is_file():
            return JSONResponse({"error": "not found"}, status_code=404)
        try:
            html = path.read_text(encoding="utf-8")
        except OSError:
            return JSONResponse({"error": "not found"}, status_code=404)
        nonce = str(getattr(request.state, "csp_nonce", "") or "")
        if nonce:
            # captcha.js reads this and hands it to Cap, which stamps it on the
            # inline bootstrap script inside its `about:srcdoc` iframe.
            marker = "<head>"
            index = html.find(marker)
            if index != -1:
                tag = f'<meta name="csp-nonce" content="{nonce}">'
                html = html[: index + len(marker)] + tag + html[index + len(marker) :]
        return Response(
            content=html,
            media_type="text/html; charset=utf-8",
            headers={"Cache-Control": "no-cache"},
        )

    def make_page_handler(name: str):
        def handler(request: Request) -> Response:
            return page_response(request, name)

        return handler

    for route, filename in PAGE_FILES.items():
        app.add_api_route(
            route,
            make_page_handler(filename),
            methods=["GET"],
            include_in_schema=False,
        )

    @app.get("/", include_in_schema=False)
    def root(request: Request):
        session = auth.load_session(request)
        if session:
            target = "/admin" if session.get("is_admin") else "/console"
        else:
            target = "/login"
        return RedirectResponse(target, status_code=302)

    def image_response(group: str, key: str | int) -> Response:
        try:
            stored = media_store.load(group, key)  # type: ignore[arg-type]
        except ValueError:
            stored = None
        if not stored:
            return Response(status_code=404)
        mime, raw = stored
        return Response(
            content=raw,
            media_type=mime,
            headers={"Cache-Control": "public, max-age=86400"},
        )

    @app.get("/avatar/{user_id}", include_in_schema=False)
    def user_avatar(user_id: int):
        return image_response("avatar", user_id)

    @app.get("/branding/{kind}", include_in_schema=False)
    def brand_asset(kind: str):
        if kind not in ("logo", "background"):
            return Response(status_code=404)
        return image_response("brand", kind)

    @app.get("/channel-icon/{token}", include_in_schema=False)
    def channel_icon(token: str):
        return image_response("channel", token)

    @app.get("/client-logo/{token}", include_in_schema=False)
    def client_logo(token: str):
        return image_response("client", token)

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon():
        icon = FRONTEND_DIR / "media" / "favicon.ico"
        if icon.is_file():
            return FileResponse(icon)
        logo = FRONTEND_DIR / "media" / "logo.png"
        if logo.is_file():
            return FileResponse(logo)
        return JSONResponse({"error": "not found"}, status_code=404)

    return app


app = create_app()
