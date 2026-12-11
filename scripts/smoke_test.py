"""End-to-end smoke test for LynkAuth.

Run with:  python scripts/smoke_test.py

It starts the ASGI application in-process against a temporary SQLite database
and exercises registration, login, email binding, client management, the full
authorization-code + PKCE flow, userinfo, refresh, revocation and logout.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import zipfile
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent.parent
TEMP = Path(tempfile.mkdtemp(prefix="lynkauth-test-"))
CONFIG_PATH = TEMP / "config.json"
CONFIG_PATH.write_text(
    json.dumps(
        {
            "server": {"issuer": "http://testserver"},
            "database": {"type": "sqlite", "sqlite_path": "sqlite.db"},
            "storage": {"data_dir": str(TEMP / "data")},
            "email": {
                "enabled": True,
                "mode": "console",
                "from_address": "noreply@example.com",
                "from_name": "LynkAuth Test",
            },
            "audit": {"geo_enabled": False},
            "registration": {"enabled": True, "require_email": False},
            # The suite signs in far more often than a person would.
            "rate_limit": {
                "enabled": True,
                "login_per_minute": 500,
                "register_per_hour": 200,
                "email_code_per_hour": 200,
                "email_code_per_email_hour": 200,
                "token_per_minute": 5000,
            },
        }
    ),
    encoding="utf-8",
)
os.environ["LYNKAUTH_CONFIG"] = str(CONFIG_PATH)
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402

from backend import backup as backup_module  # noqa: E402
from backend import update_check as update_module  # noqa: E402
from backend import auth, config, db, geo as geo_module, mailer, mcp_server, metrics, netguard, oidc, security  # noqa: E402
from backend.version import VERSION  # noqa: E402
from backend.app import app  # noqa: E402
from backend.routes import oauth as oauth_routes  # noqa: E402
from backend.utils import clean_display_name, now_ts, safe_next_url  # noqa: E402

config.manager.set_admin_password("admin")

failures: list[str] = []
checks = 0


def check(condition: bool, label: str, extra: object = "") -> None:
    global checks
    checks += 1
    if condition:
        print(f"  ok   {label}")
    else:
        failures.append(label)
        print(f"  FAIL {label}  {extra}")


def expect_status(response, status: int, label: str) -> None:
    body = ""
    try:
        body = response.text[:400]
    except Exception:
        pass
    check(response.status_code == status, f"{label} (status {response.status_code})", body)


def csrf(client: TestClient) -> str:
    return client.get("/api/session").json().get("csrf", "")


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)[:64]
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def main() -> int:
    with TestClient(app) as user, TestClient(app) as admin, TestClient(app) as victim:
        print("\n[public]")
        response = user.get("/", follow_redirects=False)
        expect_status(response, 302, "root redirects when anonymous")
        check(response.headers.get("location", "").endswith("/login"), "root -> login")

        response = user.get("/api/public/config")
        expect_status(response, 200, "public config")
        public = response.json()
        check(public["brand"]["name"] == "LynkAuth", "brand name")
        check(public["captcha"]["provider"] == "none", "captcha disabled by default")

        response = user.get("/.well-known/openid-configuration")
        expect_status(response, 200, "discovery")
        discovery = response.json()
        check(discovery["issuer"] == "http://testserver", "issuer")
        check("S256" in discovery["code_challenge_methods_supported"], "PKCE advertised")
        check(
            "urn:ietf:params:oauth:grant-type:device_code"
            in discovery["grant_types_supported"],
            "device grant advertised",
        )
        check(
            discovery["device_authorization_endpoint"].endswith("/oauth/device_authorization"),
            "device authorization endpoint advertised",
        )
        check(discovery["backchannel_logout_supported"] is True, "back-channel logout advertised")
        check(discovery["frontchannel_logout_supported"] is True, "front-channel logout advertised")

        response = user.get("/oauth/jwks")
        expect_status(response, 200, "jwks")
        check(response.json()["keys"][0]["alg"] == "RS256", "RS256 key")

        print("\n[registration]")
        response = user.post(
            "/api/auth/register",
            json={"username": "admin", "password": "Passw0rd!", "email": "", "code": "", "captcha_token": ""},
        )
        check(
            response.status_code == 400 and response.json()["error"]["code"] == "username_reserved",
            "admin username is reserved",
            response.text[:200],
        )

        response = user.post(
            "/api/auth/register",
            json={
                "username": "weakuser",
                "password": "abcd1234",
                "email": "",
                "code": "",
                "captcha_token": "",
            },
        )
        check(
            response.status_code == 400
            and response.json()["error"]["code"] == "password_needs_classes"
            and response.json()["error"].get("params", {}).get("count") == 3,
            "password must use three character classes",
            response.text[:200],
        )

        response = user.post(
            "/api/auth/register",
            json={"username": "alice", "password": "Passw0rd!", "email": "", "code": "", "captcha_token": ""},
        )
        expect_status(response, 200, "register alice")
        session = response.json()
        check(session["user"]["username"] == "alice", "registered user")
        check(bool(session["csrf"]), "csrf issued")
        alice_id = int(session["user"]["id"])

        expect_status(user.get("/api/me"), 200, "me after register")

        print("\n[csrf]")
        response = user.patch("/api/me", json={"nickname": "Alice"})
        check(
            response.status_code == 403 and response.json()["error"]["code"] == "csrf_failed",
            "mutation without CSRF is rejected",
            response.text[:200],
        )
        response = user.patch(
            "/api/me", json={"nickname": "Alice"}, headers={"X-CSRF-Token": session["csrf"]}
        )
        expect_status(response, 200, "mutation with CSRF")

        print("\n[email bind]")
        email = "alice@example.com"
        code, _expires = __import__("backend.mailer", fromlist=["issue_code"]).issue_code(email, "bind")
        response = user.post(
            "/api/me/email",
            json={"email": email, "code": code, "password": "Passw0rd!"},
            headers={"X-CSRF-Token": session["csrf"]},
        )
        expect_status(response, 200, "bind email")
        check(response.json()["user"]["email"] == email, "email stored")
        check(response.json()["user"]["email_verified"] is True, "email verified")

        print("\n[admin]")
        response = admin.post(
            "/api/auth/login",
            json={"username": "admin", "password": "wrong", "captcha_token": ""},
        )
        check(response.status_code == 401, "bad admin password rejected")
        response = admin.post(
            "/api/auth/login",
            json={"username": "admin", "password": "admin", "captcha_token": ""},
        )
        expect_status(response, 200, "admin login")
        admin_session = response.json()
        check(admin_session["is_admin"] is True, "admin flag")
        admin_csrf = admin_session["csrf"]

        response = admin.post(
            "/api/admin/clients",
            json={"name": "Test"},
        )
        check(response.status_code == 403, "admin mutation without CSRF rejected")

        response = admin.put(
            "/api/admin/settings/brand",
            json={"name": "LynkAuth Cloud"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "update brand settings")
        check(config.cfg()["brand"]["name"] == "LynkAuth Cloud", "brand updated in memory")
        saved = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        check(saved["brand"]["name"] == "LynkAuth Cloud", "brand persisted to config.json")

        print("\n[client]")
        client_payload = {
            "name": "Demo App",
            "description": "Smoke test client",
            "logo": "",
            "redirect_uris": ["http://localhost:9999/callback"],
            "post_logout_redirect_uris": ["http://localhost:9999/bye"],
            "scopes": ["openid", "profile", "email", "offline_access"],
            "auth_method": "client_secret_post",
            "pkce_required": True,
            "enabled": True,
        }
        response = admin.post(
            "/api/admin/clients", json=client_payload, headers={"X-CSRF-Token": admin_csrf}
        )
        expect_status(response, 200, "create client")
        created = response.json()
        client_id = created["client"]["client_id"]
        client_secret = created["secret"]
        check(client_id.startswith("lk_"), "client id prefix")
        check(bool(client_secret), "client secret returned once")

        response = admin.get("/api/admin/clients")
        expect_status(response, 200, "list clients")
        listed = response.json()["clients"][0]
        check("secret" not in listed and listed["has_secret"], "secret is not listed")
        # Drafts may omit required fields; only enabling demands completeness.
        response = admin.post(
            "/api/admin/clients",
            json={"name": "", "enabled": False},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "draft client with no required fields")
        draft_client = response.json()["client"]
        check(draft_client["enabled"] is False, "draft client stays disabled")
        response = admin.post(
            "/api/admin/clients",
            json={"name": "Incomplete", "enabled": True},
            headers={"X-CSRF-Token": admin_csrf},
        )
        check(
            response.status_code == 400,
            "enabling an incomplete client is still rejected",
        )
        admin.request(
            "DELETE",
            "/api/admin/clients/" + str(draft_client["id"]),
            json={"password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        client_pk = created["client"]["id"]
        response = admin.post(
            "/api/admin/clients/batch",
            json={"ids": [client_pk], "action": "disable", "password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "client batch disable")
        check(response.json()["affected"] == 1, "client batch reports the affected count")
        row = db.db.query_one("SELECT enabled FROM clients WHERE id = ?", (client_pk,))
        check(int(row["enabled"]) == 0, "batch disable turned the application off")
        response = admin.post(
            "/api/admin/clients/batch",
            json={"ids": [client_pk], "action": "enable", "password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "client batch enable")
        response = admin.post(
            "/api/admin/clients/batch",
            json={"ids": [client_pk], "action": "nope", "password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        check(response.status_code == 400, "client batch rejects unknown actions")

        print("\n[authorize]")
        redirect_uri = "http://localhost:9999/callback"
        verifier, challenge = pkce_pair()
        params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "openid profile email offline_access",
            "state": "state-123",
            "nonce": "nonce-456",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        response = victim.get(
            "/oauth/authorize", params={**params, "redirect_uri": "http://evil.example/cb"}, follow_redirects=False
        )
        check(response.status_code == 400, "unregistered redirect_uri rejected")

        response = user.get("/oauth/authorize", params=params, follow_redirects=False)
        expect_status(response, 302, "authorize redirects to consent")
        location = response.headers["location"]
        check(location.startswith("/authorize?rid="), "consent page location", location)
        rid = parse_qs(urlparse(location).query)["rid"][0]

        response = user.get(f"/api/oauth/authorize/request/{rid}")
        expect_status(response, 200, "consent request info")
        info = response.json()
        check(info["client"]["client_id"] == client_id, "consent client")
        check("openid" in info["scopes"], "consent scopes")

        response = user.post(
            "/api/oauth/authorize/decision",
            json={"rid": rid, "approve": True, "remember": True},
            headers={"X-CSRF-Token": session["csrf"]},
        )
        expect_status(response, 200, "approve consent")
        redirect = response.json()["redirect"]
        parsed = urlparse(redirect)
        query = parse_qs(parsed.query)
        check(parsed.netloc == "localhost:9999", "redirect back to client")
        check(query.get("state") == ["state-123"], "state preserved")
        check(query.get("iss") == ["http://testserver"], "issuer in response")
        code_value = query["code"][0]

        print("\n[token]")
        response = user.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code_value,
                "redirect_uri": redirect_uri,
                "client_id": client_id,
                "client_secret": client_secret,
                "code_verifier": verifier,
            },
        )
        expect_status(response, 200, "code exchange")
        tokens = response.json()
        check(tokens["token_type"] == "Bearer", "token type")
        check("id_token" in tokens, "id_token issued")
        check("refresh_token" in tokens, "refresh token issued")

        claims = security.decode_jwt(
            tokens["id_token"], audience=client_id, issuer="http://testserver"
        )
        check(claims["sub"] == str(session["user"]["id"]), "id_token sub")
        check(claims["nonce"] == "nonce-456", "id_token nonce")
        check(claims["email"] == email, "id_token email")
        check("at_hash" in claims, "id_token at_hash")

        response = user.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code_value,
                "redirect_uri": redirect_uri,
                "client_id": client_id,
                "client_secret": client_secret,
                "code_verifier": verifier,
            },
        )
        check(response.status_code == 400, "authorization code is single use")

        print("\n[userinfo]")
        access = tokens["access_token"]
        response = user.get("/oauth/userinfo", headers={"Authorization": f"Bearer {access}"})
        expect_status(response, 200, "userinfo")
        claims = response.json()
        check(claims["preferred_username"] == "alice", "userinfo username")
        check(claims["email"] == email, "userinfo email")
        check(claims["email_verified"] is True, "userinfo email_verified")

        response = user.get("/oauth/userinfo", headers={"Authorization": "Bearer nope"})
        check(response.status_code == 401, "invalid access token rejected")

        print("\n[refresh]")
        response = user.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        expect_status(response, 200, "refresh")
        refreshed = response.json()
        check(refreshed["refresh_token"] != tokens["refresh_token"], "refresh token rotated")
        response = user.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": tokens["refresh_token"],
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        check(response.status_code == 400, "old refresh token rejected")

        print("\n[revoke]")
        response = user.post(
            "/oauth/revoke",
            data={
                "token": refreshed["access_token"],
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        expect_status(response, 200, "revoke access token")
        response = user.get(
            "/oauth/userinfo", headers={"Authorization": f"Bearer {refreshed['access_token']}"}
        )
        check(response.status_code == 401, "revoked token rejected")

        print("\n[oidc authorize parameters]")
        response = user.get(
            "/oauth/authorize",
            params={**params, "prompt": "select_account", "login_hint": "alice@example.com"},
            follow_redirects=False,
        )
        expect_status(response, 302, "select_account forces sign-in")
        location = response.headers["location"]
        check(location.startswith("/login?"), "select_account goes to login", location)
        check("login_hint=alice%40example.com" in location, "login_hint forwarded")
        check("select_account" not in location, "select_account stripped from next")
        response = user.get(
            "/oauth/authorize", params={**params, "max_age": "abc"}, follow_redirects=False
        )
        check(
            response.status_code == 302
            and "error=invalid_request" in response.headers.get("location", ""),
            "invalid max_age rejected",
        )
        db.db.execute(
            "UPDATE sessions SET auth_time = ? WHERE user_id = ?", (now_ts() - 7200, alice_id)
        )
        response = user.get(
            "/oauth/authorize", params={**params, "max_age": "60"}, follow_redirects=False
        )
        check(
            response.status_code == 302 and response.headers["location"].startswith("/login?"),
            "stale authentication forces sign-in for max_age",
        )
        response = user.get(
            "/oauth/authorize",
            params={**params, "prompt": "none", "max_age": "60"},
            follow_redirects=False,
        )
        check(
            response.status_code == 302 and "login_required" in response.headers["location"],
            "prompt=none reports login_required for max_age",
        )
        db.db.execute("UPDATE sessions SET auth_time = ? WHERE user_id = ?", (now_ts(), alice_id))

        print("\n[device authorization]")
        device_grant = "urn:ietf:params:oauth:grant-type:device_code"
        response = user.post(
            "/oauth/device_authorization",
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "scope": "openid profile email offline_access",
            },
        )
        expect_status(response, 200, "device authorization")
        device = response.json()
        check(device["verification_uri"].endswith("/device"), "device verification uri")
        check(len(device["user_code"]) == 9, "device user code format")
        check(device["interval"] >= 1, "device polling interval")
        response = user.post(
            "/oauth/token",
            data={
                "grant_type": device_grant,
                "device_code": device["device_code"],
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        check(
            response.status_code == 400
            and response.json()["error"] == "authorization_pending",
            "device code pending before approval",
        )
        response = user.get(f"/api/device/request?user_code={device['user_code']}")
        expect_status(response, 200, "device request lookup")
        check(response.json()["client"]["name"] == "Demo App", "device client name")
        response = user.post(
            "/api/device/decision",
            json={"user_code": device["user_code"], "approve": True},
            headers={"X-CSRF-Token": session["csrf"]},
        )
        expect_status(response, 200, "approve device code")
        response = user.post(
            "/oauth/token",
            data={
                "grant_type": device_grant,
                "device_code": device["device_code"],
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        check(
            response.status_code == 400 and response.json()["error"] == "slow_down",
            "device polling is rate limited",
        )
        db.db.execute(
            "UPDATE device_codes SET last_polled = 0, interval_seconds = 1 WHERE user_code = ?",
            (device["user_code"],),
        )
        response = user.post(
            "/oauth/token",
            data={
                "grant_type": device_grant,
                "device_code": device["device_code"],
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        expect_status(response, 200, "device code exchange")
        device_tokens = response.json()
        check("refresh_token" in device_tokens, "device flow issues refresh token")
        response = user.get(
            "/oauth/userinfo",
            headers={"Authorization": f"Bearer {device_tokens['access_token']}"},
        )
        expect_status(response, 200, "device token works")
        response = user.post(
            "/oauth/token",
            data={
                "grant_type": device_grant,
                "device_code": device["device_code"],
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        check(response.status_code == 400, "device code is single use")

        response = user.post(
            "/oauth/device_authorization",
            data={"client_id": client_id, "client_secret": client_secret, "scope": "openid"},
        )
        denied = response.json()
        user.post(
            "/api/device/decision",
            json={"user_code": denied["user_code"], "approve": False},
            headers={"X-CSRF-Token": session["csrf"]},
        )
        response = user.post(
            "/oauth/token",
            data={
                "grant_type": device_grant,
                "device_code": denied["device_code"],
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        check(
            response.status_code == 400 and response.json()["error"] == "access_denied",
            "denied device code rejected",
        )

        print("\n[token rate limit]")
        config.cfg()["rate_limit"]["token_per_minute"] = 3
        statuses = []
        limited = None
        try:
            for _ in range(4):
                limited = user.post(
                    "/oauth/token",
                    data={
                        "grant_type": "refresh_token",
                        "refresh_token": "nope",
                        "client_id": "lk_probe",
                        "client_secret": "nope",
                    },
                )
                statuses.append(limited.status_code)
        finally:
            config.cfg()["rate_limit"]["token_per_minute"] = 5000
        check(statuses[:3] == [401, 401, 401], "bad client secrets are unauthorized", statuses)
        check(statuses[3] == 429, "bad client secrets are rate limited", statuses)
        check(
            limited is not None and limited.headers.get("retry-after") == "60",
            "rate limit sends Retry-After",
        )

        print("\n[logout channels]")
        logout_payload = {
            **client_payload,
            "frontchannel_logout_uri": "http://localhost:9999/frontchannel",
            "backchannel_logout_uri": "http://localhost:9999/backchannel",
        }
        response = admin.put(
            f"/api/admin/clients/{created['client']['id']}",
            json=logout_payload,
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "configure logout channels")
        check(
            response.json()["client"]["backchannel_logout_uri"]
            == "http://localhost:9999/backchannel",
            "back-channel URI stored",
        )
        token = oauth_routes.rp_logout.build_logout_token(client_id, alice_id)
        claims = security.decode_jwt(token, audience=client_id, issuer="http://testserver")
        check(claims["sub"] == str(alice_id), "logout token subject")
        check(
            "http://schemas.openid.net/event/backchannel-logout" in claims["events"],
            "logout token event",
        )
        notified: list[int] = []

        async def fake_backchannel(user_id: int) -> None:
            notified.append(user_id)

        original_notify = oauth_routes.rp_logout.send_backchannel
        oauth_routes.rp_logout.send_backchannel = fake_backchannel
        try:
            response = victim.post(
                "/api/auth/login",
                json={"username": "alice", "password": "Passw0rd!", "captcha_token": ""},
            )
            expect_status(response, 200, "login for logout test")
            # A bare cross-site GET must not be a logout weapon: the local
            # cookie is cleared, but the server session survives and no
            # relying party is notified.
            response = victim.get("/oauth/logout", follow_redirects=False)
            check(response.status_code == 302, "bare logout only clears the cookie")
            check(notified == [], "bare logout does not notify relying parties")
            response = victim.post(
                "/api/auth/login",
                json={"username": "alice", "password": "Passw0rd!", "captcha_token": ""},
            )
            expect_status(response, 200, "login for hinted logout")
            response = victim.get(
                "/oauth/logout",
                params={"id_token_hint": token},
                follow_redirects=False,
            )
        finally:
            oauth_routes.rp_logout.send_backchannel = original_notify
        expect_status(response, 200, "front-channel logout page")
        check(
            "http://localhost:9999/frontchannel" in response.text,
            "front-channel iframe rendered",
        )
        check(
            '<script nonce="' in response.text,
            "front-channel page script carries the CSP nonce",
        )
        check(
            "http://localhost:9999" in response.headers.get("content-security-policy", ""),
            "front-channel CSP allows the relying-party origin",
        )
        check(
            'id="continue"' in response.text and 'href="#"' not in response.text,
            "continue link has a real destination",
        )
        check(notified == [alice_id], "back-channel logout notified", notified)

        print("\n[announcements]")
        response = admin.post(
            "/api/admin/announcements",
            json={
                "title": {"en": "Maintenance", "zh-CN": "维护通知"},
                "content": {"en": "Hello **world** <script>alert(1)</script>", "zh-CN": "你好"},
                "level": "info",
                "enabled": True,
                "dismissible": True,
                "allow_html": False,
            },
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "create announcement")
        announcement = response.json()["announcement"]
        response = user.get("/api/public/announcements?locale=en")
        expect_status(response, 200, "public announcements")
        items = response.json()["announcements"]
        check(len(items) == 1, "one announcement")
        html = items[0]["html"]
        check("<script" not in html.lower(), "script stripped", html)
        check("<strong>world</strong>" in html, "markdown rendered", html)

        response = user.post(
            f"/api/public/announcements/{announcement['id']}/dismiss",
            headers={"X-CSRF-Token": session["csrf"]},
        )
        expect_status(response, 200, "dismiss announcement")
        items = user.get("/api/public/announcements?locale=en").json()["announcements"]
        check(items[0]["dismissed"] is True, "dismissal recorded")

        response = admin.post(
            "/api/admin/announcements",
            json={
                "title": {"en": "HTML", "zh-CN": "HTML"},
                "content": {"en": "<b>bold</b>", "zh-CN": "<b>粗体</b>"},
                "level": "info",
                "enabled": False,
                "dismissible": True,
                "allow_html": True,
            },
            headers={"X-CSRF-Token": admin_csrf},
        )
        check(
            response.status_code == 400,
            "raw HTML announcement requires the admin password",
        )
        response = admin.post(
            "/api/admin/announcements",
            json={
                "title": {"en": "HTML", "zh-CN": "HTML"},
                "content": {"en": "<b>bold</b>", "zh-CN": "<b>粗体</b>"},
                "level": "info",
                "enabled": False,
                "dismissible": True,
                "allow_html": True,
                "admin_password": "admin",
            },
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "raw HTML announcement with the password")
        html_id = response.json()["announcement"]["id"]
        admin.request(
            "DELETE",
            "/api/admin/announcements/" + html_id,
            headers={"X-CSRF-Token": admin_csrf},
        )

        print("\n[audit and backup]")
        response = admin.get("/api/admin/logs?page_size=200")
        expect_status(response, 200, "admin logs")
        actions = {row["action"] for row in response.json()["logs"]}
        check("auth.register" in actions, "registration audited")
        check("oauth.token" in actions, "token issuance audited")
        check("admin.client_create" in actions, "client creation audited")

        response = admin.post("/api/admin/backups", headers={"X-CSRF-Token": admin_csrf})
        expect_status(response, 200, "create backup")
        backup_name = response.json()["backup"]["name"]
        response = admin.get("/api/admin/backups")
        check(any(item["name"] == backup_name for item in response.json()["backups"]), "backup listed")

        response = admin.get("/api/admin/overview")
        expect_status(response, 200, "overview")
        overview = response.json()
        check(overview["stats"]["users"] >= 1, "overview users")
        check(overview["stats"]["clients"] >= 1, "overview clients")

        print("\n[logout]")
        response = user.post("/api/auth/logout", headers={"X-CSRF-Token": session["csrf"]})
        expect_status(response, 200, "logout")
        response = user.get("/api/me")
        check(response.status_code == 401, "session revoked after logout")

        print("\n[login again]")
        response = user.post(
            "/api/auth/login",
            json={"username": "alice", "password": "Passw0rd!", "captcha_token": ""},
        )
        expect_status(response, 200, "login with password")
        new_csrf = response.json()["csrf"]

        response = user.post(
            "/api/auth/password",
            json={"current": "Passw0rd!", "new": "NewPassw0rd!"},
            headers={"X-CSRF-Token": new_csrf},
        )
        expect_status(response, 200, "change password")

        # --- passwordless (SSO) accounts cannot skip re-authentication ------
        db.db.execute("UPDATE users SET password_hash = '' WHERE id = ?", (alice_id,))
        response = user.post(
            "/api/me/email",
            json={"email": "other@example.com", "code": "", "password": ""},
            headers={"X-CSRF-Token": new_csrf},
        )
        check(
            response.status_code == 400
            and response.json()["error"]["code"] == "password_required",
            "passwordless account is asked to set a password first",
        )
        db.db.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (security.hash_password("NewPassw0rd!"), alice_id),
        )

        user.post("/api/auth/logout", headers={"X-CSRF-Token": new_csrf})
        response = user.post(
            "/api/auth/login",
            json={"username": "alice", "password": "NewPassw0rd!", "captcha_token": ""},
        )
        expect_status(response, 200, "login with new password")
        final = response.json()
        final_csrf = final["csrf"]
        user_id = final["user"]["id"]

        print("\n[page routes]")
        response = user.get("/login")
        expect_status(response, 200, "clean login route")
        check("text/html" in response.headers.get("content-type", ""), "login is html")
        response = user.get("/admin")
        expect_status(response, 200, "clean admin route")
        response = user.get("/pages/admin.html?tab=1", follow_redirects=False)
        check(response.status_code == 404, "legacy page route removed")
        response = user.get("/api/public/page/terms")
        expect_status(response, 200, "legal page api")
        check("<h1>" in response.json().get("html", ""), "legal markdown rendered")

        print("\n[sessions, devices and token lifecycle]")
        response = victim.post(
            "/api/auth/login",
            json={"username": "alice", "password": "NewPassw0rd!", "captcha_token": ""},
        )
        expect_status(response, 200, "second session login")
        response = user.get("/api/me/sessions")
        expect_status(response, 200, "list own sessions")
        payload = response.json()
        check(len(payload["sessions"]) == 2, "two active sessions listed")
        current_rows = [item for item in payload["sessions"] if item["current"]]
        check(len(current_rows) == 1, "exactly one current session")
        check(all(item["device"] for item in payload["sessions"]), "sessions carry device labels")
        other = next(item for item in payload["sessions"] if not item["current"])
        response = user.post(
            f"/api/me/sessions/{other['id']}/revoke", headers={"X-CSRF-Token": final_csrf}
        )
        expect_status(response, 200, "revoke another session")
        check(victim.get("/api/me").status_code == 401, "revoked session is rejected")
        response = user.post(
            f"/api/me/sessions/{current_rows[0]['id']}/revoke",
            headers={"X-CSRF-Token": final_csrf},
        )
        check(
            response.status_code == 400 and response.json()["error"]["code"] == "current_session",
            "current session cannot be revoked",
        )
        response = user.get("/api/me/sessions")
        devices = response.json()["devices"]
        check(len(devices) >= 1, "known devices listed")
        response = user.patch(
            f"/api/me/devices/{devices[0]['id']}",
            json={"label": "Smoke device", "trusted": True},
            headers={"X-CSRF-Token": final_csrf},
        )
        expect_status(response, 200, "rename and trust device")
        check(response.json()["device"]["label"] == "Smoke device", "device label saved")
        check(response.json()["device"]["trusted"] is True, "device marked trusted")
        response = user.post(
            "/api/me/sessions/revoke-others", headers={"X-CSRF-Token": final_csrf}
        )
        expect_status(response, 200, "revoke other sessions")

        response = admin.get("/api/admin/sessions?q=alice")
        expect_status(response, 200, "admin lists sessions")
        admin_sessions = response.json()
        check(admin_sessions["total"] >= 1, "admin sees the user session")
        check(admin_sessions["users"] >= 1, "admin session user count")
        victim.post(
            "/api/auth/login",
            json={"username": "alice", "password": "NewPassw0rd!", "captcha_token": ""},
        )
        rows = admin.get("/api/admin/sessions?q=alice").json()["sessions"]
        target = next(item for item in rows if item["actor_type"] == "user")
        response = admin.post(
            f"/api/admin/sessions/{target['id']}/revoke",
            json={"password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "admin kicks a session")
        check(victim.get("/api/me").status_code == 401, "kicked session is rejected")

        access_fixture, _ = oidc.issue_access_token(user_id, client_id, "openid")
        response = user.get(
            "/oauth/userinfo", headers={"Authorization": f"Bearer {access_fixture}"}
        )
        expect_status(response, 200, "fixture access token is valid")
        before_sessions = user.get("/api/me/sessions").json()["sessions"]
        before_current = next(item["id"] for item in before_sessions if item["current"])
        response = user.post(
            "/api/auth/password",
            json={"current": "NewPassw0rd!", "new": "NewPassw0rd!"},
            headers={"X-CSRF-Token": final_csrf},
        )
        expect_status(response, 200, "password change")
        after_sessions = user.get("/api/me/sessions").json()["sessions"]
        after_current = next(item["id"] for item in after_sessions if item["current"])
        check(after_current != before_current, "password change rotates the session")
        old_row = db.db.query_one("SELECT revoked FROM sessions WHERE id = ?", (before_current,))
        check(int(old_row["revoked"]) == 1, "rotated session is revoked")
        check(user.get("/api/me").status_code == 200, "rotated session keeps the user signed in")
        response = user.get(
            "/oauth/userinfo", headers={"Authorization": f"Bearer {access_fixture}"}
        )
        check(response.status_code == 401, "password change revokes access tokens")

        refresh_fixture, _ = oidc.issue_refresh_token(
            user_id, client_id, "openid offline_access", int(time.time()), ""
        )
        response = user.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh_fixture,
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        expect_status(response, 200, "fixture refresh token rotates")
        rotated = response.json()["refresh_token"]
        oauth_routes.REFRESH_REUSE_GRACE = -1
        response = user.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh_fixture,
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        check(response.status_code == 400, "replayed refresh token rejected")
        response = user.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": rotated,
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        check(response.status_code == 400, "token family revoked after replay")
        oauth_routes.REFRESH_REUSE_GRACE = 15
        reuse_row = db.db.query_one(
            "SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'oauth.refresh_reuse'"
        )
        check(int(reuse_row["n"]) >= 1, "refresh reuse is audited")

        print("\n[passkeys]")
        response = user.get("/api/me/passkeys")
        expect_status(response, 200, "passkey state")
        check(response.json()["enabled"] is True, "passkeys enabled by default")
        check(response.json()["passkeys"] == [], "no passkeys yet")
        response = user.post(
            "/api/me/passkeys/options",
            json={"password": "NewPassw0rd!", "label": "Smoke key"},
            headers={"X-CSRF-Token": final_csrf},
        )
        expect_status(response, 200, "passkey registration options")
        options = response.json()
        check(bool(options["rid"]), "passkey challenge id")
        check(bool(options["options"]["challenge"]), "passkey challenge")
        check(options["options"]["rp"]["id"] == "testserver", "passkey rp id")
        check(options["options"]["user"]["name"] == "alice", "passkey user name")
        response = user.post(
            "/api/me/passkeys/options",
            json={"password": "wrong", "label": ""},
            headers={"X-CSRF-Token": final_csrf},
        )
        check(response.status_code == 400, "passkey enrolment requires the password")
        response = user.post("/api/auth/login/passkey/options", json={})
        expect_status(response, 200, "passkey login options")
        check(bool(response.json()["options"]["challenge"]), "login challenge issued")
        response = user.post("/api/auth/login/passkey", json={"rid": "nope", "credential": {}})
        check(response.status_code == 400, "invalid assertion rejected")

        response = admin.put(
            "/api/admin/settings/passkey",
            json={"enabled": False, "skip_totp": True},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "disable passkeys")
        check(
            user.get("/api/public/config").json()["passkeys"]["enabled"] is False,
            "public config hides passkeys",
        )
        check(
            user.get("/api/me/passkeys").json()["enabled"] is False,
            "console reports passkeys disabled",
        )
        response = user.post(
            "/api/me/passkeys/options",
            json={"password": "NewPassw0rd!", "label": ""},
            headers={"X-CSRF-Token": final_csrf},
        )
        check(
            response.status_code == 400
            and response.json()["error"]["code"] == "passkey_disabled",
            "enrolment rejected while disabled",
        )
        admin.put(
            "/api/admin/settings/passkey",
            json={"enabled": True, "skip_totp": True},
            headers={"X-CSRF-Token": admin_csrf},
        )
        sections = admin.get("/api/admin/settings").json()["sections"]
        check("refresh_rotate" not in sections["tokens"], "dead refresh_rotate setting removed")
        check(sections["passkey"]["enabled"] is True, "passkey settings persisted")

        print("\n[email change hardening]")
        code, _expires = mailer.issue_code("hijack@example.com", "bind")
        response = user.post(
            "/api/me/email",
            json={"email": "hijack@example.com", "code": code, "password": "wrong"},
            headers={"X-CSRF-Token": final_csrf},
        )
        check(
            response.status_code == 400
            and response.json()["error"]["code"] == "current_password_invalid",
            "email change requires the current password",
        )
        row = db.db.query_one(
            "SELECT consumed FROM email_codes WHERE email = ? AND purpose = 'bind' "
            "ORDER BY id DESC LIMIT 1",
            ("hijack@example.com",),
        )
        check(int(row["consumed"]) == 0, "verification code is not consumed on failure")

        print("\n[session idle timeout and login enumeration]")
        check(
            security.DUMMY_PASSWORD_HASH.startswith("pbkdf2_sha256$"),
            "dummy password hash prepared for unknown accounts",
        )
        response = victim.post(
            "/api/auth/register",
            json={
                "username": "idleuser",
                "password": "Passw0rd!",
                "email": "",
                "code": "",
                "captcha_token": "",
            },
        )
        expect_status(response, 200, "register idle test user")
        idle_id = int(response.json()["user"]["id"])
        config.cfg()["session"]["idle_timeout_hours"] = 1
        db.db.execute(
            "UPDATE sessions SET last_seen = ? WHERE user_id = ?", (now_ts() - 7200, idle_id)
        )
        check(victim.get("/api/me").status_code == 401, "idle session is rejected")
        config.cfg()["session"]["idle_timeout_hours"] = 168

        response = admin.post(
            f"/api/admin/users/{idle_id}/status",
            json={"status": "disabled", "password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "disable idle test user")
        response = victim.post(
            "/api/auth/login",
            json={"username": "idleuser", "password": "WrongPass1", "captcha_token": ""},
        )
        check(
            response.status_code == 401
            and response.json()["error"]["code"] == "invalid_credentials",
            "disabled account hides behind invalid credentials",
        )
        response = victim.post(
            "/api/auth/login",
            json={"username": "idleuser", "password": "Passw0rd!", "captcha_token": ""},
        )
        check(
            response.status_code == 403
            and response.json()["error"]["code"] == "account_disabled",
            "disabled account is revealed only after the password",
        )
        admin.post(
            f"/api/admin/users/{idle_id}/status",
            json={"status": "active", "password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )

        print("\n[two-factor authentication]")
        response = user.get("/api/me/totp")
        expect_status(response, 200, "totp state")
        check(response.json()["enabled"] is False, "totp disabled initially")

        response = user.post(
            "/api/me/totp/start",
            json={"password": "NewPassw0rd!"},
            headers={"X-CSRF-Token": final_csrf},
        )
        expect_status(response, 200, "totp start")
        started = response.json()
        secret = started["secret"]
        check(started["otpauth"].startswith("otpauth://totp/"), "otpauth uri")
        check("secret=" + secret in started["otpauth"], "secret embedded in uri")

        base_counter = security.totp_counter()
        code0 = security.totp_code(secret, base_counter)
        response = user.post(
            "/api/me/totp/confirm",
            json={"code": code0},
            headers={"X-CSRF-Token": final_csrf},
        )
        expect_status(response, 200, "totp confirm")
        check(response.json()["enabled"] is True, "totp enabled")
        recovery_codes = response.json().get("recovery_codes") or []
        check(len(recovery_codes) == 10, "ten recovery codes issued")
        check(all(len(item) == 11 and item[5] == "-" for item in recovery_codes), "recovery code format")
        response = user.get("/api/me/recovery")
        check(response.json()["remaining"] == 10, "recovery codes counted")

        user.post("/api/auth/logout", headers={"X-CSRF-Token": final_csrf})
        response = user.post(
            "/api/auth/login",
            json={"username": "alice", "password": "NewPassw0rd!", "captcha_token": ""},
        )
        expect_status(response, 200, "password step accepted")
        challenge = response.json()
        check(challenge.get("totp_required") is True, "totp challenge issued")
        ticket = challenge["ticket"]
        check("/api/me" and user.get("/api/me").status_code == 401, "no session before totp")

        response = user.post("/api/auth/login/totp", json={"ticket": ticket, "code": "000000"})
        check(
            response.status_code == 400 and response.json()["error"]["code"] == "totp_invalid",
            "wrong totp code rejected",
        )

        code1 = security.totp_code(secret, base_counter + 1)
        response = user.post("/api/auth/login/totp", json={"ticket": ticket, "code": code1})
        expect_status(response, 200, "totp login")
        totp_csrf = response.json()["csrf"]
        check(response.json()["user"]["username"] == "alice", "totp login user")

        user.post("/api/auth/logout", headers={"X-CSRF-Token": totp_csrf})
        response = user.post(
            "/api/auth/login",
            json={"username": "alice", "password": "NewPassw0rd!", "captcha_token": ""},
        )
        ticket = response.json()["ticket"]
        response = user.post(
            "/api/auth/login/recovery",
            json={"ticket": ticket, "code": recovery_codes[0]},
        )
        expect_status(response, 200, "login with recovery code")
        recovery_csrf = response.json()["csrf"]
        check(user.get("/api/me/recovery").json()["remaining"] == 9, "recovery code consumed")
        row = db.db.query_one(
            "SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'auth.login' "
            "AND detail LIKE '%recovery_code%'"
        )
        check(int(row["n"]) >= 1, "recovery login audited")

        user.post("/api/auth/logout", headers={"X-CSRF-Token": recovery_csrf})
        response = user.post(
            "/api/auth/login",
            json={"username": "alice", "password": "NewPassw0rd!", "captcha_token": ""},
        )
        ticket = response.json()["ticket"]
        response = user.post(
            "/api/auth/login/recovery", json={"ticket": ticket, "code": recovery_codes[0]}
        )
        check(response.status_code == 400, "used recovery code rejected")
        response = user.post(
            "/api/auth/login/recovery", json={"ticket": ticket, "code": recovery_codes[1]}
        )
        expect_status(response, 200, "second recovery code accepted")
        recovery_csrf = response.json()["csrf"]

        response = user.post(
            "/api/me/recovery",
            json={"password": "NewPassw0rd!"},
            headers={"X-CSRF-Token": recovery_csrf},
        )
        expect_status(response, 200, "reset recovery codes")
        new_codes = response.json().get("recovery_codes") or []
        check(len(new_codes) == 10, "reset issues ten codes")
        check(new_codes != recovery_codes, "reset replaces the codes")

        user.post("/api/auth/logout", headers={"X-CSRF-Token": recovery_csrf})
        response = user.post(
            "/api/auth/login",
            json={"username": "alice", "password": "NewPassw0rd!", "captcha_token": ""},
        )
        ticket = response.json()["ticket"]
        response = user.post(
            "/api/auth/login/recovery", json={"ticket": ticket, "code": recovery_codes[1]}
        )
        check(response.status_code == 400, "old recovery batch invalidated")
        response = user.post(
            "/api/auth/login/recovery", json={"ticket": ticket, "code": new_codes[0]}
        )
        expect_status(response, 200, "new recovery code accepted")
        recovery_csrf = response.json()["csrf"]

        # Disabling re-checks the current code; reset the replay counter so the
        # test does not have to wait for the next 30-second window.
        db.db.execute(
            "UPDATE user_totp SET last_counter = 0 WHERE user_id = ?", (alice_id,)
        )
        code2 = security.totp_code(secret, security.totp_counter())
        response = user.post(
            "/api/me/totp/disable",
            json={"password": "NewPassw0rd!", "code": code2},
            headers={"X-CSRF-Token": recovery_csrf},
        )
        expect_status(response, 200, "totp disable")
        check(response.json()["enabled"] is False, "totp disabled again")
        check(user.get("/api/me/recovery").json()["remaining"] == 0, "recovery codes cleared with totp")

        print("\n[new device alerts]")
        db.db.execute("DELETE FROM login_devices WHERE user_id = ?", (user_id,))
        config.cfg()["email"]["login_alert"] = True
        user.post("/api/auth/logout", headers={"X-CSRF-Token": totp_csrf})
        response = user.post(
            "/api/auth/login",
            json={"username": "alice", "password": "NewPassw0rd!", "captcha_token": ""},
        )
        expect_status(response, 200, "login with alerts enabled")
        device_row = db.db.query_one(
            "SELECT COUNT(*) AS n FROM login_devices WHERE user_id = ?", (user_id,)
        )
        check(int(device_row["n"]) >= 1, "login device recorded")
        config.cfg()["email"]["login_alert"] = False

        response = admin.get("/api/admin/email/preview?locale=en&kind=alert")
        expect_status(response, 200, "alert template preview")
        check("new sign-in" in response.json()["subject"].lower(), "alert subject rendered")
        check("{device}" not in response.json()["html"], "alert placeholders replaced")

        print("\n[delete user]")
        response = victim.post(
            "/api/auth/register",
            json={
                "username": "bob",
                "password": "Passw0rd!",
                "email": "",
                "code": "",
                "captcha_token": "",
            },
        )
        expect_status(response, 200, "register victim")
        victim_id = response.json()["user"]["id"]
        response = admin.get("/api/admin/users?q=bob")
        check(any(item["id"] == victim_id for item in response.json()["users"]), "victim listed")
        response = admin.request(
            "DELETE",
            f"/api/admin/users/{victim_id}",
            json={"password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "delete user")
        response = victim.get("/api/me")
        check(response.status_code == 401, "deleted user session revoked")
        response = admin.get("/api/admin/users?q=bob")
        check(response.json()["total"] == 0, "deleted user gone")
        response = admin.request(
            "DELETE",
            f"/api/admin/users/{victim_id}",
            json={"password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        check(response.status_code == 404, "deleting again is 404")

        print("\n[image storage]")
        png = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
        )
        response = admin.put(
            "/api/admin/settings/storage",
            json={"image_mode": "filesystem"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "switch images to data folder")
        check(config.cfg()["storage"]["image_mode"] == "filesystem", "filesystem mode saved")

        user_csrf = user.get("/api/session").json().get("csrf", "")
        response = user.post(
            "/api/me/avatar",
            files={"file": ("avatar.png", png, "image/png")},
            headers={"X-CSRF-Token": user_csrf},
        )
        expect_status(response, 200, "avatar upload in filesystem mode")
        avatar_url = response.json()["avatar"].split("?")[0]
        avatar_dir = TEMP / "data" / "images" / "avatars"
        check(any(avatar_dir.glob("*")) if avatar_dir.is_dir() else False, "avatar file written")
        response = user.get(avatar_url)
        expect_status(response, 200, "avatar served from file")
        check(response.headers.get("content-type", "").startswith("image/"), "avatar mime from file")

        response = admin.put(
            "/api/admin/settings/storage",
            json={"image_mode": "database"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "switch images back to database")
        response = user.post(
            "/api/me/avatar",
            files={"file": ("avatar.png", png, "image/png")},
            headers={"X-CSRF-Token": user_csrf},
        )
        expect_status(response, 200, "avatar upload in database mode")
        check(not any(avatar_dir.glob("*")) if avatar_dir.is_dir() else True, "file removed after db save")
        row = db.db.query_one("SELECT COUNT(*) AS n FROM user_avatars WHERE user_id = ?", (user_id,))
        check(int(row["n"]) == 1, "avatar row present in database")

        print("\n[channel icon and quick toggle]")
        admin.put(
            "/api/admin/settings/storage",
            json={"image_mode": "filesystem"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        response = admin.post(
            "/api/admin/upstreams/icon",
            files={"file": ("icon.png", png, "image/png")},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "channel icon upload")
        icon_url = response.json()["url"]
        check(icon_url.startswith("/channel-icon/"), "channel icon url")
        response = admin.get(icon_url)
        expect_status(response, 200, "channel icon served")
        icon_dir = TEMP / "data" / "images" / "channels"
        check(any(icon_dir.glob("*")) if icon_dir.is_dir() else False, "channel icon file written")

        upstream_payload = {
            "key": "smokeprov",
            "name": "Smoke Provider",
            "preset": "custom",
            "icon": icon_url,
            "enabled": False,
            "client_id": "client",
            "client_secret": "smoke-upstream-secret",
            "authorization_url": "https://example.com/auth",
            "token_url": "https://example.com/token",
            "userinfo_url": "https://example.com/userinfo",
            "email_url": "",
            "scopes": "openid",
            "auth_style": "post",
            "pkce": False,
            "auto_register": True,
            "trust_email": False,
            "extra_authorize_params": "",
            "mapping": {"id": "sub", "username": "preferred_username", "name": "name", "email": "email", "email_verified": "email_verified", "avatar": "picture"},
        }
        response = admin.post(
            "/api/admin/upstreams", json=upstream_payload, headers={"X-CSRF-Token": admin_csrf}
        )
        expect_status(response, 200, "create upstream")
        upstream_id = response.json()["upstream"]["id"]
        check(
            response.json()["upstream"]["client_secret"] == ""
            and response.json()["upstream"]["client_secret_set"] is True,
            "upstream write response hides the client secret",
        )
        response = admin.post(
            f"/api/admin/upstreams/{upstream_id}/enabled",
            json={"enabled": True},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "quick enable upstream")
        check(response.json()["upstream"]["enabled"] is True, "upstream enabled")
        check(
            "smoke-upstream-secret" not in response.text,
            "enable response never echoes the client secret",
        )
        # Draft upstreams can be saved with no key/name and stay disabled.
        response = admin.post(
            "/api/admin/upstreams",
            json={"key": "", "name": "", "enabled": False},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "draft upstream without key or name")
        draft_upstream = response.json()["upstream"]
        check(draft_upstream["key"].startswith("up_"), "draft upstream gets a stable key")
        check(draft_upstream["enabled"] is False, "draft upstream stays disabled")
        # Clearing an unlocked secret field must really delete it.
        clear_payload = dict(upstream_payload)
        clear_payload.update({"key": "clearme", "name": "Clear Me"})
        response = admin.post(
            "/api/admin/upstreams", json=clear_payload, headers={"X-CSRF-Token": admin_csrf}
        )
        expect_status(response, 200, "create upstream for secret clearing")
        clear_id = response.json()["upstream"]["id"]
        clear_payload["client_secret"] = ""
        clear_payload["client_secret_clear"] = True
        response = admin.put(
            f"/api/admin/upstreams/{clear_id}",
            json=clear_payload,
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "clear upstream client secret")
        check(
            response.json()["upstream"]["client_secret_set"] is False,
            "clearing the secret really removes it",
        )
        # LynkAuth can discover itself without an outbound request.
        response = admin.post(
            "/api/admin/upstreams/discover",
            json={"issuer": "http://testserver"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "self discovery document")
        check(
            response.json()["authorization_endpoint"] == "http://testserver/oauth/authorize",
            "self discovery returns the local endpoints",
        )
        admin.request(
            "DELETE",
            "/api/admin/upstreams/" + clear_id,
            json={"password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        admin.request(
            "DELETE",
            "/api/admin/upstreams/" + draft_upstream["id"],
            json={"password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        binder = TestClient(app)
        response = binder.post(
            "/api/auth/login",
            json={"username": "alice", "password": "NewPassw0rd!", "captcha_token": ""},
        )
        expect_status(response, 200, "login for bind ticket")
        bind_csrf = response.json()["csrf"]
        response = binder.post(
            "/api/me/identities/smokeprov/ticket",
            headers={"X-CSRF-Token": bind_csrf},
        )
        expect_status(response, 200, "create bind ticket")
        bind_ticket = response.json()["ticket"]
        response = binder.get(
            "/oauth/upstream/smokeprov/start?mode=bind&ticket=" + bind_ticket,
            follow_redirects=False,
        )
        check(response.status_code == 302, "bind ticket starts the provider redirect")
        response = binder.get(
            "/oauth/upstream/smokeprov/start?mode=bind&ticket=" + bind_ticket,
            follow_redirects=False,
        )
        check(
            "bind_error=" in response.headers.get("location", ""),
            "bind ticket is single use",
        )

        print("\n[login code switch]")
        config.cfg()["email"]["login_code"] = False
        response = user.get("/api/public/config")
        check(response.json()["email"]["login_code"] is False, "public login code flag")
        response = user.post(
            "/api/auth/login-email",
            json={"email": "alice@example.com", "code": "123456"},
        )
        check(
            response.status_code == 400
            and response.json()["error"]["code"] == "login_code_disabled",
            "email login rejected when disabled",
        )
        config.cfg()["email"]["login_code"] = True

        print("\n[admin two-factor]")
        response = admin.get("/api/admin/totp")
        expect_status(response, 200, "admin totp state")
        check(response.json()["enabled"] is False, "admin totp off initially")
        response = admin.post(
            "/api/admin/totp/start",
            json={"password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "admin totp start")
        admin_secret = response.json()["secret"]
        admin_counter = security.totp_counter()
        response = admin.post(
            "/api/admin/totp/confirm",
            json={"code": security.totp_code(admin_secret, admin_counter)},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "admin totp confirm")
        check(response.json()["enabled"] is True, "admin totp enabled")

        admin.post("/api/auth/logout", headers={"X-CSRF-Token": admin_csrf})
        response = admin.post(
            "/api/auth/login",
            json={"username": "admin", "password": "admin", "captcha_token": ""},
        )
        expect_status(response, 200, "admin password step")
        check(response.json().get("totp_required") is True, "admin totp challenge")
        admin_ticket = response.json()["ticket"]
        response = admin.post(
            "/api/auth/login/totp",
            json={"ticket": admin_ticket, "code": security.totp_code(admin_secret, admin_counter + 1)},
        )
        expect_status(response, 200, "admin totp login")
        admin_csrf = response.json()["csrf"]
        check(response.json()["is_admin"] is True, "admin session after totp")

        response = admin.post(
            "/api/admin/totp/disable",
            json={
                "password": "admin",
                "code": security.totp_code(admin_secret, security.totp_counter()),
            },
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "admin totp disable")
        check(response.json()["enabled"] is False, "admin totp disabled again")

        print("\n[user details and totp reset]")
        user_csrf = user.get("/api/session").json().get("csrf", "")
        response = user.post(
            "/api/me/totp/start",
            json={"password": "NewPassw0rd!"},
            headers={"X-CSRF-Token": user_csrf},
        )
        expect_status(response, 200, "start user totp again")
        user_secret = response.json()["secret"]
        response = user.post(
            "/api/me/totp/confirm",
            json={"code": security.totp_code(user_secret, security.totp_counter())},
            headers={"X-CSRF-Token": user_csrf},
        )
        expect_status(response, 200, "confirm user totp again")

        response = admin.get(f"/api/admin/users/{user_id}")
        expect_status(response, 200, "admin user detail")
        detail = response.json()
        check(detail["user"]["id"] == user_id, "detail user id")
        check(detail["totp"]["enabled"] is True, "detail shows totp")
        check(isinstance(detail["devices"], list), "detail devices")

        response = admin.request(
            "DELETE",
            f"/api/admin/users/{user_id}/totp",
            json={"password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "reset user totp")
        check(response.json()["totp"]["enabled"] is False, "user totp removed")
        response = user.get("/api/me/totp")
        check(response.json()["enabled"] is False, "user sees totp disabled")

        print("\n[robots.txt]")
        response = admin.put(
            "/api/admin/settings/brand",
            json={"robots_txt": "User-agent: *\nDisallow: /smoke"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "save robots")
        response = admin.get("/robots.txt")
        expect_status(response, 200, "robots endpoint")
        check("Disallow: /smoke" in response.text, "robots content served")

        print("\n[mcp]")
        config.cfg()["mcp"] = {
            "enabled": True,
            "tool_prefix": False,
            "tokens": [
                {
                    "id": "smoke-token",
                    "note": "Smoke test",
                    "access": "full",
                    "token_hash": hashlib.sha256(
                        b"smoke-token-0123456789abcdefghij"
                    ).hexdigest(),
                    "hint": "ghij",
                    "created_at": now_ts(),
                    "expires_at": 0,
                    "last_used_at": 0,
                }
            ],
        }
        mcp_headers = {"Authorization": "Bearer smoke-token-0123456789abcdefghij"}

        def mcp(payload: dict) -> dict:
            return admin.post("/mcp", json=payload, headers=mcp_headers)

        response = mcp(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}},
            }
        )
        expect_status(response, 200, "mcp initialize")
        check(
            response.json()["result"]["serverInfo"]["name"] == "lynkauth",
            "mcp server info",
        )
        response = mcp({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        expect_status(response, 200, "mcp tools list")
        tools = [item["name"] for item in response.json()["result"]["tools"]]
        check("system_status" in tools and "create_upstream" in tools, "mcp tool set")
        check(len(tools) == len(mcp_server.PUBLIC_TOOL_NAMES), "mcp tool count")

        response = admin.post(
            "/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"}
        )
        check(response.status_code == 401, "mcp requires bearer token")

        def call_tool(name: str, arguments: dict) -> dict:
            reply = mcp(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": name, "arguments": arguments},
                }
            )
            result = reply.json()["result"]
            check(not result.get("isError"), f"mcp tool {name}")
            return json.loads(result["content"][0]["text"])

        status = call_tool("system_status", {})
        check(status["database"]["users"] >= 1, "mcp status users")
        settings = call_tool("get_settings", {"section": "mcp"})
        check(settings["values"]["tokens"] == [], "mcp settings hide token hashes")

        created = call_tool(
            "create_upstream",
            {
                "key": "mcpprov",
                "name": "MCP Provider",
                "client_id": "abc",
                "authorization_url": "https://example.com/auth",
                "token_url": "https://example.com/token",
                "userinfo_url": "https://example.com/userinfo",
                "scopes": "openid",
            },
        )
        mcp_upstream_id = created["upstream"]["id"]
        renamed = call_tool(
            "update_upstream",
            {"id": mcp_upstream_id, "values": {"name": "MCP Renamed"}},
        )
        check(renamed["upstream"]["name"] == "MCP Renamed", "mcp update upstream")
        enabled = call_tool(
            "set_upstream_enabled", {"id": mcp_upstream_id, "enabled": True}
        )
        check(enabled["upstream"]["enabled"] is True, "mcp enable upstream")
        listing = call_tool("list_upstreams", {})
        check(
            any(item["key"] == "mcpprov" for item in listing["upstreams"]),
            "mcp upstream listed",
        )
        deleted = call_tool("delete_upstream", {"id": mcp_upstream_id})
        check(deleted["ok"] is True, "mcp delete upstream")

        mcp_client = call_tool(
            "create_client",
            {
                "name": "MCP Client",
                "redirect_uris": ["https://mcp.example/cb"],
                "scopes": ["openid", "profile"],
            },
        )
        check(bool(mcp_client.get("secret")), "mcp client secret once")
        mcp_client_id = mcp_client["client"]["id"]
        mcp_updated = call_tool(
            "update_client", {"id": mcp_client_id, "values": {"name": "MCP Client 2"}}
        )
        check(mcp_updated["client"]["name"] == "MCP Client 2", "mcp update client")
        mcp_deleted = call_tool("delete_client", {"id": mcp_client_id})
        check(mcp_deleted["ok"] is True, "mcp delete client")

        updated = call_tool(
            "update_settings",
            {"section": "password_policy", "values": {"min_length": 9}},
        )
        check(updated["values"]["min_length"] == 9, "mcp update settings")
        config.manager.update_section(
            "password_policy", {**config.cfg()["password_policy"], "min_length": 8}
        )

        print("\n[mcp access levels]")
        config.cfg()["mcp"]["tokens"][0]["access"] = "readonly"
        response = mcp({"jsonrpc": "2.0", "id": 20, "method": "tools/list"})
        names = [item["name"] for item in response.json()["result"]["tools"]]
        check("create_upstream" not in names, "readonly hides write tools")
        check(len(names) == len(mcp_server.READONLY_TOOLS), "readonly tool count")
        response = mcp(
            {
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {"name": "create_upstream", "arguments": {"key": "x", "name": "x"}},
            }
        )
        check(
            response.json()["result"].get("isError") is True
            and "mcp_read_only" in response.json()["result"]["content"][0]["text"],
            "readonly blocks writes",
        )
        response = mcp(
            {
                "jsonrpc": "2.0",
                "id": 22,
                "method": "tools/call",
                "params": {"name": "system_status", "arguments": {}},
            }
        )
        check(response.json()["result"].get("isError") is False, "readonly allows reads")

        config.cfg()["mcp"]["tokens"][0]["access"] = "limited"
        response = mcp(
            {
                "jsonrpc": "2.0",
                "id": 23,
                "method": "tools/call",
                "params": {
                    "name": "update_settings",
                    "arguments": {"section": "server", "values": {"cookie_secure": False}},
                },
            }
        )
        check(
            response.json()["result"].get("isError") is True
            and "mcp_restricted" in response.json()["result"]["content"][0]["text"],
            "limited blocks server section",
        )

        config.cfg()["mcp"]["tokens"][0]["access"] = "full"
        response = mcp(
            {
                "jsonrpc": "2.0",
                "id": 24,
                "method": "tools/call",
                "params": {
                    "name": "update_settings",
                    "arguments": {"section": "server", "values": {"cookie_secure": False}},
                },
            }
        )
        check(response.json()["result"].get("isError") is False, "full allows server section")

        print("\n[mcp tool prefix]")
        config.cfg()["mcp"]["tokens"][0]["access"] = "limited"
        config.cfg()["mcp"]["tool_prefix"] = True
        response = mcp({"jsonrpc": "2.0", "id": 25, "method": "tools/list"})
        names = [item["name"] for item in response.json()["result"]["tools"]]
        check(all(name.startswith("lynkauth_") for name in names), "tool prefix applied")
        response = mcp(
            {
                "jsonrpc": "2.0",
                "id": 26,
                "method": "tools/call",
                "params": {"name": "lynkauth_system_status", "arguments": {}},
            }
        )
        check(response.json()["result"].get("isError") is False, "prefixed tool call works")
        response = mcp(
            {
                "jsonrpc": "2.0",
                "id": 27,
                "method": "tools/call",
                "params": {"name": "system_status", "arguments": {}},
            }
        )
        check(
            "Unknown tool" in response.json()["result"]["content"][0]["text"],
            "unprefixed name rejected",
        )
        config.cfg()["mcp"]["tool_prefix"] = False

        users_page = call_tool("list_users", {"query": "alice"})
        check(users_page["total"] >= 1, "mcp list users")
        logs_page = call_tool("list_audit_logs", {"limit": 5})
        check(isinstance(logs_page["logs"], list) and logs_page["logs"], "mcp audit logs")
        response = admin.get("/mcp")
        check(response.status_code == 405, "mcp GET is 405")

        print("\n[upstream visibility]")
        response = admin.get("/api/public/config")
        keys = [item["key"] for item in response.json()["upstreams"]]
        check("smokeprov" in keys, "ready upstream is public")
        config.cfg()["upstreams"] = [
            {**item, "enabled": False} if item.get("key") == "smokeprov" else item
            for item in config.cfg()["upstreams"]
        ]
        response = admin.get("/api/public/config")
        keys = [item["key"] for item in response.json()["upstreams"]]
        check("smokeprov" not in keys, "disabled upstream hidden")
        response = user.get("/api/me/identities")
        check(
            "smokeprov" not in [item["key"] for item in response.json()["providers"]],
            "disabled upstream hidden in console",
        )
        response = admin.get("/api/admin/settings")
        check(response.status_code == 200, "admin settings still available")

        print("\n[password reset]")
        config.cfg()["password_reset"] = {"enabled": True}
        response = user.post(
            "/api/auth/password-reset/request", json={"email": "alice@example.com"}
        )
        expect_status(response, 200, "request reset code")
        reset_code, _expires = mailer.issue_code("alice@example.com", "reset")
        response = user.post(
            "/api/auth/password-reset/verify",
            json={"email": "alice@example.com", "code": reset_code},
        )
        expect_status(response, 200, "verify reset code")
        check(response.json()["totp_required"] is False, "reset without totp")
        reset_ticket = response.json()["ticket"]
        response = user.post(
            "/api/auth/password-reset/complete",
            json={"ticket": reset_ticket, "password": "ResetPass123"},
        )
        expect_status(response, 200, "complete reset")
        check(
            user.get("/api/me").status_code == 401,
            "reset revoked old sessions",
        )
        response = user.post(
            "/api/auth/login",
            json={"username": "alice", "password": "ResetPass123", "captcha_token": ""},
        )
        expect_status(response, 200, "login with reset password")

        # The second round exercises the TOTP gate.
        user.post(
            "/api/auth/login",
            json={"username": "alice", "password": "ResetPass123", "captcha_token": ""},
        )
        user_csrf = user.get("/api/session").json().get("csrf", "")
        response = user.post(
            "/api/me/totp/start",
            json={"password": "ResetPass123"},
            headers={"X-CSRF-Token": user_csrf},
        )
        expect_status(response, 200, "start totp before reset")
        reset_secret = response.json()["secret"]
        response = user.post(
            "/api/me/totp/confirm",
            json={"code": security.totp_code(reset_secret, security.totp_counter())},
            headers={"X-CSRF-Token": user_csrf},
        )
        expect_status(response, 200, "confirm totp before reset")

        user.post(
            "/api/auth/password-reset/request", json={"email": "alice@example.com"}
        )
        reset_code, _expires = mailer.issue_code("alice@example.com", "reset")
        response = user.post(
            "/api/auth/password-reset/verify",
            json={"email": "alice@example.com", "code": reset_code},
        )
        expect_status(response, 200, "verify reset code with totp")
        check(response.json()["totp_required"] is True, "reset requires totp")
        reset_ticket = response.json()["ticket"]
        response = user.post(
            "/api/auth/password-reset/complete",
            json={"ticket": reset_ticket, "password": "FinalPass456"},
        )
        check(
            response.status_code == 400
            and response.json()["error"]["code"] == "totp_required",
            "reset blocked before totp",
        )
        response = user.post(
            "/api/auth/password-reset/totp",
            json={
                "ticket": reset_ticket,
                "code": security.totp_code(
                    reset_secret, security.totp_counter() + 1
                ),
            },
        )
        expect_status(response, 200, "reset totp step")
        response = user.post(
            "/api/auth/password-reset/complete",
            json={"ticket": reset_ticket, "password": "FinalPass456"},
        )
        expect_status(response, 200, "complete reset with totp")

        config.cfg()["password_reset"] = {"enabled": False}
        response = user.post(
            "/api/auth/password-reset/request", json={"email": "alice@example.com"}
        )
        check(
            response.status_code == 400
            and response.json()["error"]["code"] == "reset_disabled",
            "reset disabled rejects request",
        )

        print("\n[audit export and cleanup]")
        response = admin.get("/api/admin/logs/export?format=csv")
        expect_status(response, 200, "export logs csv")
        check("attachment" in response.headers.get("content-disposition", ""), "csv is attachment")
        check("action" in response.text.splitlines()[0], "csv header")
        db.db.execute(
            """
            INSERT INTO audit_logs
                (actor_type, actor_id, actor_name, action, target, ip, location,
                 user_agent, detail, created_at)
            VALUES ('user', NULL, 'smoke', 'smoke.formula', '=1+1', '', '', '', '', ?)
            """,
            (int(time.time()),),
        )
        response = admin.get("/api/admin/logs/export?format=csv")
        check("'=1+1" in response.text, "csv formula neutralised")

        response = admin.get("/api/admin/logs/export?format=json")
        expect_status(response, 200, "export logs json")
        check(isinstance(response.json(), list), "json export list")

        old_ts = 1
        db.db.execute(
            """
            INSERT INTO audit_logs
                (actor_type, actor_id, actor_name, action, target, ip, location,
                 user_agent, detail, created_at)
            VALUES ('system', NULL, 'smoke', 'smoke.old', '', '', '', '', '', ?)
            """,
            (old_ts,),
        )
        response = admin.post(
            "/api/admin/logs/cleanup",
            json={"mode": "before", "before_days": 30, "password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "cleanup old logs")
        check(response.json()["deleted"] >= 1, "old log deleted")
        row = db.db.query_one("SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'smoke.old'")
        check(int(row["n"]) == 0, "old log gone")
        row = db.db.query_one(
            "SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'admin.logs_cleanup'"
        )
        check(int(row["n"]) >= 1, "cleanup recorded")

        response = admin.post(
            "/api/admin/logs/cleanup",
            json={"mode": "all", "password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "cleanup all logs")
        row = db.db.query_one("SELECT COUNT(*) AS n FROM audit_logs WHERE action != 'admin.logs_cleanup'")
        check(int(row["n"]) == 0, "all logs removed")

        print("\n[privacy: export and deletion]")
        response = victim.post(
            "/api/auth/register",
            json={
                "username": "privacy",
                "password": "PrivacyPass1!",
                "email": "",
                "code": "",
                "captcha_token": "",
            },
        )
        expect_status(response, 200, "register privacy user")
        privacy = response.json()
        privacy_id = int(privacy["user"]["id"])
        privacy_csrf = privacy["csrf"]
        code, _expires = mailer.issue_code("privacy@example.com", "bind")
        response = victim.post(
            "/api/me/email",
            json={"email": "privacy@example.com", "code": code, "password": "PrivacyPass1!"},
            headers={"X-CSRF-Token": privacy_csrf},
        )
        expect_status(response, 200, "bind privacy email")
        response = victim.post(
            "/api/me/export", headers={"X-CSRF-Token": privacy_csrf}
        )
        expect_status(response, 200, "export personal data")
        check(response.json()["size"] > 0, "export archive has content")
        row = db.db.query_one(
            "SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'user.data_export'"
        )
        check(int(row["n"]) >= 1, "export audited")

        config.cfg()["deletion"].update(
            {"enabled": True, "grace_days": 3, "allow_cancel": True, "purge_audit": True}
        )
        response = victim.post(
            "/api/me/delete",
            json={"password": "PrivacyPass1!", "confirm_text": "wrong", "locale": "en"},
            headers={"X-CSRF-Token": privacy_csrf},
        )
        check(
            response.status_code == 400
            and response.json()["error"]["code"] == "confirm_mismatch",
            "deletion requires exact confirmation text",
        )
        sentence = "I understand the risks and confirm that I want to delete my account."
        response = victim.post(
            "/api/me/delete",
            json={
                "password": "PrivacyPass1!",
                "confirm_text": sentence,
                "locale": "en",
            },
            headers={"X-CSRF-Token": privacy_csrf},
        )
        expect_status(response, 200, "request account deletion")
        check(response.json()["deleted"] is False, "deletion enters cooling-off")
        check(victim.get("/api/me").status_code == 401, "deletion signs the user out")
        response = victim.post(
            "/api/auth/login",
            json={"username": "privacy", "password": "PrivacyPass1!", "captcha_token": ""},
        )
        expect_status(response, 200, "login cancels deletion")
        check(response.json().get("deletion_cancelled") is True, "cancellation reported")
        row = db.db.query_one(
            "SELECT deletion_due_at FROM users WHERE id = ?", (privacy_id,)
        )
        check(int(row["deletion_due_at"]) == 0, "deletion cancelled in database")
        privacy_csrf = response.json()["csrf"]

        config.cfg()["deletion"]["allow_cancel"] = False
        response = victim.post(
            "/api/me/delete",
            json={
                "password": "PrivacyPass1!",
                "confirm_text": sentence,
                "locale": "en",
            },
            headers={"X-CSRF-Token": privacy_csrf},
        )
        expect_status(response, 200, "request deletion without cancellation")
        response = victim.post(
            "/api/auth/login",
            json={"username": "privacy", "password": "PrivacyPass1!", "captcha_token": ""},
        )
        check(
            response.status_code == 403
            and response.json()["error"]["code"] == "account_deleting",
            "cooling-off blocks login when cancellation is off",
        )
        config.cfg()["deletion"]["allow_cancel"] = True
        response = victim.post(
            "/api/auth/login",
            json={"username": "privacy", "password": "PrivacyPass1!", "captcha_token": ""},
        )
        expect_status(response, 200, "login cancels deletion again")
        privacy_csrf = response.json()["csrf"]

        config.cfg()["deletion"]["grace_days"] = 0
        response = victim.post(
            "/api/me/delete",
            json={
                "password": "PrivacyPass1!",
                "confirm_text": sentence,
                "locale": "en",
            },
            headers={"X-CSRF-Token": privacy_csrf},
        )
        expect_status(response, 200, "immediate deletion")
        check(response.json()["deleted"] is True, "immediate deletion reported")
        check(
            db.db.query_one("SELECT id FROM users WHERE id = ?", (privacy_id,)) is None,
            "account removed immediately",
        )
        row = db.db.query_one(
            "SELECT COUNT(*) AS n FROM audit_logs WHERE actor_id = ? AND actor_type = 'user'",
            (privacy_id,),
        )
        check(int(row["n"]) == 0, "audit logs purged with the account")
        config.cfg()["deletion"].update(
            {"enabled": True, "grace_days": 7, "allow_cancel": True, "purge_audit": True}
        )

        print("\n[overview metrics]")
        response = admin.post(
            "/api/auth/login",
            json={"username": "admin", "password": "admin", "captcha_token": ""},
        )
        expect_status(response, 200, "admin login before overview")
        admin_csrf = response.json()["csrf"]
        metrics.flush()
        response = admin.get("/api/admin/overview?range=today")
        expect_status(response, 200, "overview with range")
        overview = response.json()
        check(overview["range"]["key"] == "today", "range key echoed")
        check(overview["stats"]["requests"] > 0, "requests counted")
        check(overview["stats"]["oauth_requests"] > 0, "oauth requests counted")
        check(overview["stats"]["logins"] > 0, "logins counted")
        check("locations" in overview and "series" in overview, "overview extras present")
        response = admin.get("/api/admin/overview?range=bogus")
        check(response.json()["range"]["key"] == "24h", "unknown range falls back")
        response = admin.get(
            "/api/admin/overview?range=custom&from_ts=100&to_ts=200"
        )
        expect_status(response, 200, "custom range accepted")

        print("\n[geo expression]")
        check(
            geo_module._compose_expression(
                {"data": {"country": "China", "city": "Beijing"}},
                "data.country+data.city",
            )
            == "China · Beijing",
            "custom geo expression",
        )
        response = admin.get("/api/admin/geo/database")
        expect_status(response, 200, "geo database status")
        check(response.json()["available"] is True, "maxminddb available")
        response = admin.put(
            "/api/admin/settings/geo",
            json={
                "enabled": True,
                "mode": "custom",
                "endpoint": "https://example.com/ip",
                "expression": "data.location",
                "rate_per_second": 20,
                "timeout": 5,
                "cache_ttl": 86400,
            },
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "save custom geo settings")
        check(config.cfg()["geo"]["mode"] == "custom", "geo mode stored")
        admin.put(
            "/api/admin/settings/geo",
            json={"enabled": True, "mode": "dbip"},
            headers={"X-CSRF-Token": admin_csrf},
        )

        print("\n[update check settings]")
        check(update_module.is_newer("v0.1.26112202", "0.1.26112201"), "version comparison")
        check(not update_module.is_newer("v0.1.26112201", "0.1.26112201"), "same version not newer")
        response = admin.get("/api/admin/update")
        expect_status(response, 200, "update status")
        check(response.json()["current"] == VERSION, "current version reported")
        admin.put(
            "/api/admin/settings/update",
            json={"auto": False, "channel": "none"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        response = admin.post(
            "/api/admin/update/check", headers={"X-CSRF-Token": admin_csrf}
        )
        expect_status(response, 200, "check disabled returns no release")
        check(response.json()["available"] is False, "disabled channel has no update")
        admin.put(
            "/api/admin/settings/update",
            json={"auto": True, "channel": "stable"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        # The official GitHub API is not reachable everywhere; the checker must
        # fall through to the mirror without changing the parsed result.
        calls: list[str] = []

        class FakeResponse:
            status_code = 200

            def json(self):
                return [{"tag_name": "v1.0.1", "name": "1.0.1", "published_at": "2026-12-10T00:00:00Z"}]

        class FakeClient:
            def __init__(self, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def get(self, url, headers=None):
                calls.append(url)
                if url.startswith("https://api.github.com"):
                    raise RuntimeError("network unreachable")
                return FakeResponse()

        original_client = update_module.httpx.Client
        update_module.httpx.Client = FakeClient
        try:
            releases = update_module._fetch("gongzihanyoyo/LynkAuth")
        finally:
            update_module.httpx.Client = original_client
        check(releases and releases[0]["tag_name"] == "v1.0.1", "mirror fallback returns releases")
        check(
            calls[1:] and calls[1].startswith("https://gh-proxy.com/https://api.github.com"),
            "mirror rewrites the official API URL",
        )

        print("\n[full backup archive]")
        response = admin.post("/api/admin/backups", headers={"X-CSRF-Token": admin_csrf})
        expect_status(response, 200, "create full backup")
        full_name = response.json()["backup"]["name"]
        check(full_name.endswith(".zip"), "backup is a zip archive")
        full_path = Path(backup_module.backup_dir()) / full_name
        check(full_path.is_file(), "backup file written")
        with zipfile.ZipFile(full_path) as archive:
            names = set(archive.namelist())
            check("manifest.json" in names, "backup manifest")
            check("config.json" in names, "backup includes config")
            check("database.json" in names, "backup includes database")
            manifest = json.loads(archive.read("manifest.json"))
            check(manifest["format"] == "lynkauth-backup", "backup format marker")
        response = admin.get("/api/admin/backups")
        check(
            any(item["name"] == full_name for item in response.json()["backups"]),
            "backup listed",
        )
        response = admin.put(
            "/api/admin/settings/backup",
            json={
                "scope": {"config": False, "database": True, "data": False},
                "destination": "local",
                "auto": False,
                "schedules": [
                    {
                        "frequency": "daily",
                        "hour": 3,
                        "minute": 0,
                        "second": 0,
                    }
                ],
            },
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "save backup settings")
        response = admin.post("/api/admin/backups", headers={"X-CSRF-Token": admin_csrf})
        scoped_name = response.json()["backup"]["name"]
        with zipfile.ZipFile(Path(backup_module.backup_dir()) / scoped_name) as archive:
            scoped_names = set(archive.namelist())
            check("config.json" not in scoped_names, "scope excludes config")
            check("database.json" in scoped_names, "scope keeps database")

        # --- encrypted backup archives -------------------------------------
        backup_settings = dict(config.cfg()["backup"])
        backup_settings["password"] = "Smoke-Backup-1"
        response = admin.put(
            "/api/admin/settings/backup",
            json=backup_settings,
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "save backup password")
        response = admin.get("/api/admin/backups")
        check(
            response.json()["settings"]["password"] == ""
            and response.json()["settings"]["password_set"] is True,
            "backup password is masked",
        )
        response = admin.post(
            "/api/admin/settings/reveal",
            json={"password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "unlock backup settings")
        backup_unlock = response.json()["unlock_token"]
        response = admin.get(
            "/api/admin/backups", headers={"X-Unlock-Token": backup_unlock}
        )
        check(
            response.json()["settings"]["password"] == "Smoke-Backup-1",
            "backup password is visible when unlocked",
        )
        response = admin.post("/api/admin/backups", headers={"X-CSRF-Token": admin_csrf})
        encrypted_name = response.json()["backup"]["name"]
        encrypted_path = Path(backup_module.backup_dir()) / encrypted_name
        check(backup_module.archive_encrypted(encrypted_path), "backup archive is encrypted")
        opened = False
        try:
            with backup_module.open_archive(encrypted_path, "Smoke-Backup-1") as archive:
                manifest_raw = archive.read("manifest.json")
            opened = bool(manifest_raw)
        except Exception:
            opened = False
        check(opened, "encrypted archive opens with the password")
        response = admin.post(
            "/api/admin/backups/restore",
            json={
                "name": encrypted_name,
                "confirm": "RESTORE",
                "admin_password": "admin",
            },
            headers={"X-CSRF-Token": admin_csrf},
        )
        check(
            response.status_code == 400
            and response.json()["error"]["code"] == "backup_password_required",
            "encrypted restore asks for the backup password",
        )
        response = admin.post(
            "/api/admin/backups/restore",
            json={
                "name": encrypted_name,
                "confirm": "RESTORE",
                "password": "wrong-password",
                "admin_password": "admin",
            },
            headers={"X-CSRF-Token": admin_csrf},
        )
        check(response.status_code == 400, "restore rejects a wrong backup password")
        response = admin.request(
            "DELETE",
            "/api/admin/backups/" + encrypted_name,
            json={"password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "delete encrypted backup")
        backup_settings = dict(config.cfg()["backup"])
        backup_settings["password"] = ""
        response = admin.put(
            "/api/admin/settings/backup",
            json=backup_settings,
            headers={"X-CSRF-Token": admin_csrf, "X-Unlock-Token": backup_unlock},
        )
        expect_status(response, 200, "clear backup password when unlocked")
        check(config.cfg()["backup"]["password"] == "", "backup password cleared")

        # --- sensitive settings masking ------------------------------------
        config.cfg()["email"]["resend"]["api_key"] = "re_SECRET_VALUE"
        response = admin.get("/api/admin/settings")
        exposed = response.json()["sections"]["email"]["resend"]["api_key"]
        check(exposed == "", "settings hide API keys by default")
        check(
            response.json()["secrets"].get("email.resend.api_key") is True,
            "configured secret is reported",
        )
        response = admin.post(
            "/api/admin/settings/reveal",
            json={"password": "wrong"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        check(response.status_code == 400, "reveal rejects a wrong password")
        response = admin.post(
            "/api/admin/settings/reveal",
            json={"password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "reveal secrets")
        unlock_token = response.json().get("unlock_token", "")
        check(
            response.json()["sections"]["email"]["resend"]["api_key"] == "re_SECRET_VALUE",
            "reveal returns the stored secret",
        )
        upstream_id = next(
            (
                item["id"]
                for item in config.cfg().get("upstreams", [])
                if item.get("key") == "smokeprov"
            ),
            upstream_id,
        )
        response = admin.post(
            "/api/admin/upstreams/" + upstream_id + "/secret",
            headers={"X-CSRF-Token": admin_csrf},
        )
        check(
            response.status_code == 400
            and response.json()["error"]["code"] == "unlock_required",
            "upstream secret stays hidden without an unlock",
        )
        response = admin.post(
            "/api/admin/upstreams/" + upstream_id + "/secret",
            headers={"X-CSRF-Token": admin_csrf, "X-Unlock-Token": unlock_token},
        )
        expect_status(response, 200, "upstream secret reveal after unlock")
        check(
            response.json()["client_secret"] == "smoke-upstream-secret",
            "unlock returns the stored upstream secret",
        )
        row = db.db.query_one(
            "SELECT COUNT(*) AS n FROM audit_logs WHERE action = 'admin.secrets_reveal'"
        )
        check(int(row["n"]) >= 1, "secret reveal is audited")
        payload = json.loads(json.dumps(config.cfg()["email"]))
        payload["smtp"]["password"] = ""
        response = admin.put(
            "/api/admin/settings/email",
            json=payload,
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "save email settings with blank password")
        config.cfg()["email"]["smtp"]["password"] = "KEEP-ME"
        payload = json.loads(json.dumps(config.cfg()["email"]))
        payload["smtp"]["password"] = ""
        admin.put(
            "/api/admin/settings/email", json=payload, headers={"X-CSRF-Token": admin_csrf}
        )
        check(
            config.cfg()["email"]["smtp"]["password"] == "KEEP-ME",
            "blank secret keeps the stored value",
        )

        # --- write responses are masked (V-01/V-02) ------------------------
        root_key = str(config.cfg()["security"]["secret_key"])
        response = admin.put(
            "/api/admin/settings/security",
            json={"csp_extra": []},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "save security settings")
        check(
            response.json()["section"].get("secret_key", "") == "",
            "security write hides the root key",
        )
        check(
            bool(root_key) and root_key not in response.text,
            "root key is not echoed in the response body",
        )
        payload = json.loads(json.dumps(config.cfg()["email"]))
        response = admin.put(
            "/api/admin/settings/email",
            json=payload,
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "save email settings with a masked response")
        check(
            response.json()["section"]["smtp"]["password"] == "",
            "email write hides the saved password",
        )
        check("KEEP-ME" not in response.text, "stored password is not echoed")

        # --- captcha settings require the admin password --------------------
        captcha_payload = json.loads(json.dumps(config.cfg()["captcha"]))
        response = admin.put(
            "/api/admin/settings/captcha",
            json=captcha_payload,
            headers={"X-CSRF-Token": admin_csrf},
        )
        check(response.status_code == 400, "captcha settings require the admin password")
        captcha_payload["admin_password"] = "admin"
        response = admin.put(
            "/api/admin/settings/captcha",
            json=captcha_payload,
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "captcha settings saved with the password")

        # --- outbound guard -------------------------------------------------
        netguard.ensure_public("http://127.0.0.1:2501/")
        config.manager.update_section(
            "security", {**config.cfg()["security"], "allow_private_outbound": False}
        )
        blocked = False
        try:
            netguard.ensure_public("http://127.0.0.1:2501/")
        except netguard.BlockedDestination:
            blocked = True
        check(blocked, "private outbound destination is blocked when the switch is off")
        config.manager.update_section(
            "security", {**config.cfg()["security"], "allow_private_outbound": True}
        )

        # --- localized brand copy -------------------------------------------
        original_brand = json.loads(json.dumps(config.cfg()["brand"]))
        brand_cfg = json.loads(json.dumps(original_brand))
        brand_cfg["tagline"] = {"en": "", "zh-CN": "中文副标题"}
        brand_cfg["footer_links"] = [
            {
                "id": "link-en",
                "label": {"en": "English link", "zh-CN": "中文链接"},
                "type": "external",
                "doc": "",
                "url": "https://example.com",
                "new_tab": True,
            },
            {
                "id": "link-zh",
                "label": {"en": "", "zh-CN": "仅中文链接"},
                "type": "doc",
                "doc": "terms",
                "url": "",
                "new_tab": False,
            },
        ]
        config.manager.update_section("brand", brand_cfg)
        en_brand = user.get("/api/public/config?locale=en").json()["brand"]
        zh_brand = user.get("/api/public/config?locale=zh-CN").json()["brand"]
        check(en_brand["tagline"] == "", "english tagline does not fall back to chinese")
        check(
            [item["label"] for item in en_brand["footer_links"]] == ["English link"],
            "footer link with an empty english label is hidden",
        )
        check(zh_brand["tagline"] == "中文副标题", "chinese tagline is shown")
        check(len(zh_brand["footer_links"]) == 2, "chinese keeps both footer links")
        config.manager.update_section("brand", original_brand)

        # --- IP resolution probe --------------------------------------------
        response = admin.post(
            "/api/admin/network/ip-test", headers={"X-CSRF-Token": admin_csrf}
        )
        expect_status(response, 200, "ip test probe")
        probe = response.json()
        check("peer" in probe and "resolved" in probe, "ip test reports peer and resolved address")
        check("host" in probe.get("headers", {}), "ip test echoes request headers")
        check(probe.get("configured", {}).get("mode"), "ip test reports the configured mode")

        # --- new mail templates --------------------------------------------
        export_preview = mailer.template_preview("en", "export")
        check(
            "2.40 MB" in export_preview["text"] and "0.0 MB" not in export_preview["text"],
            "export template shows a readable attachment size",
        )
        security_preview = mailer.template_preview("en", "security")
        check("Password changed" in security_preview["subject"], "security template renders the action")

        # --- admin password storage ----------------------------------------
        admin_cfg = config.cfg()["admin"]
        check("password" not in admin_cfg, "no clear-text admin password in config")
        check(
            str(admin_cfg.get("password_hash") or "").startswith("pbkdf2_sha256$"),
            "admin password is hashed",
        )
        check(auth.verify_admin_password("admin"), "hashed admin password verifies")
        response = user.get("/api/public/config")
        check(
            isinstance(response.json()["brand"].get("login_features"), list),
            "login highlights are published",
        )
        response = user.get("/api/public/health")
        csp = response.headers.get("content-security-policy", "")
        check("default-src 'self'" in csp, "CSP header is present")
        check(
            "script-src 'self' 'wasm-unsafe-eval' blob: https://challenges.cloudflare.com"
            in csp,
            "CSP allows the Turnstile script",
        )
        check(
            "frame-src 'self' blob: https://challenges.cloudflare.com" in csp,
            "CSP allows the Turnstile frame",
        )
        check("img-src 'self' data: blob: https:" in csp, "CSP allows https announcement images")
        check("worker-src 'self' blob:" in csp, "CSP allows the Cap worker")
        check("'wasm-unsafe-eval'" in csp, "CSP allows the Cap WASM module")
        page = user.get("/login")
        page_csp = page.headers.get("content-security-policy", "")
        nonce = ""
        if "'nonce-" in page_csp:
            nonce = page_csp.split("'nonce-", 1)[1].split("'", 1)[0]
        check(bool(nonce), "CSP carries a nonce for the Cap bootstrap script")
        check(
            bool(nonce) and f'name="csp-nonce" content="{nonce}"' in page.text,
            "page HTML exposes the same CSP nonce",
        )
        check(
            user.get("/login").headers.get("content-security-policy", "") != page_csp,
            "CSP nonce rotates per response",
        )
        check(
            safe_next_url("/\t/evil.example", "https://id.example") is None,
            "tab-prefixed redirect is rejected",
        )
        response = victim.post(
            "/api/auth/register",
            json={
                "username": "xsscheck",
                "password": "XssCheck1!",
                "email": "",
                "code": "",
                "captcha_token": "",
            },
        )
        fresh_csrf = response.json().get("csrf", "") if response.status_code == 200 else ""
        response = victim.patch(
            "/api/me",
            json={"nickname": "<img src=x>"},
            headers={"X-CSRF-Token": fresh_csrf},
        )
        check(clean_display_name("<img src=x>", 64) is None, "markup nickname is sanitized")
        check(response.status_code == 400, "markup nickname is rejected")

        # --- MCP tokens ------------------------------------------------------
        response = admin.post(
            "/api/admin/mcp/tokens",
            json={
                "note": "smoke readonly",
                "access": "readonly",
                "expires_in_days": 1,
                "password": "admin",
            },
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "create mcp token")
        mcp_token = response.json()["token"]
        mcp_token_id = response.json()["entry"]["id"]
        check(mcp_token.startswith("lkm_"), "mcp token prefix")
        readonly_headers = {"Authorization": "Bearer " + mcp_token}
        response = admin.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 90, "method": "tools/list"},
            headers=readonly_headers,
        )
        names = [item["name"] for item in response.json()["result"]["tools"]]
        check("create_client" not in names, "mcp token enforces its own level")
        check(
            "update_upstream" not in names and "set_upstream_enabled" not in names,
            "limited token cannot change the authentication trust chain",
        )
        response = admin.put(
            "/api/admin/mcp/tokens/" + mcp_token_id,
            json={
                "note": "smoke limited",
                "access": "limited",
                "expires_in_days": 0,
                "password": "wrong",
            },
            headers={"X-CSRF-Token": admin_csrf},
        )
        check(response.status_code == 400, "mcp token update requires the admin password")
        response = admin.put(
            "/api/admin/mcp/tokens/" + mcp_token_id,
            json={
                "note": "smoke limited",
                "access": "limited",
                "expires_in_days": 0,
                "password": "admin",
            },
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "update mcp token")
        response = admin.request(
            "DELETE",
            "/api/admin/mcp/tokens/" + mcp_token_id,
            json={"password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "delete mcp token")
        response = admin.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 91, "method": "tools/list"},
            headers=readonly_headers,
        )
        check(response.status_code == 401, "deleted mcp token stops working")

        # --- geo database status/delete -------------------------------------
        response = admin.get("/api/admin/geo/database/status")
        expect_status(response, 200, "geo download status")
        response = admin.post(
            "/api/admin/geo/database/delete",
            json={"password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "delete geo database")

        # --- host enforcement ----------------------------------------------
        check(
            config.cfg()["server"]["enforce_host"] is False,
            "host enforcement is off on a fresh install",
        )
        response = user.get("/api/public/config", headers={"Host": "evil.example"})
        check(response.status_code == 200, "host mismatch allowed when enforcement is off")
        response = admin.put(
            "/api/admin/settings/server",
            json={"enforce_host": True},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "enable host enforcement")
        response = user.get("/api/public/config", headers={"Host": "evil.example"})
        check(response.status_code == 421, "host mismatch is rejected")
        response = user.get("/api/public/health", headers={"Host": "evil.example"})
        check(response.status_code == 200, "health endpoint is exempt from host check")
        response = admin.put(
            "/api/admin/settings/server",
            json={"enforce_host": False},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "disable host enforcement")

        # --- self-service applications -------------------------------------
        response = admin.put(
            "/api/admin/settings/applications",
            json={"enabled": True, "require_approval": True, "max_per_user": 5},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "enable self-service applications")
        response = victim.post(
            "/api/auth/register",
            json={
                "username": "appuser",
                "password": "AppUser1!",
                "email": "",
                "code": "",
                "captcha_token": "",
            },
        )
        expect_status(response, 200, "register self-service applicant")
        app_csrf = response.json()["csrf"]
        response = victim.get("/api/me/apps")
        expect_status(response, 200, "list my applications")
        check(response.json()["settings"]["enabled"] is True, "self-service flag is visible")
        response = victim.post(
            "/api/me/apps",
            json={
                "name": "Smoke App",
                "description": "self-service",
                "logo": "",
                "redirect_uris": ["https://app.example/cb"],
                "post_logout_redirect_uris": [],
                "scopes": ["openid", "profile"],
                "auth_method": "client_secret_post",
                "pkce_required": True,
                "enabled": True,
            },
            headers={"X-CSRF-Token": app_csrf},
        )
        expect_status(response, 200, "user creates an application")
        smoke_app = response.json()["app"]
        check(smoke_app["review_status"] == "pending", "self-service app starts pending")
        check(smoke_app["enabled"] is False, "pending app is disabled")
        check(response.json().get("secret"), "client secret is returned once")
        response = admin.get("/api/admin/clients?status=pending")
        check(
            any(item["id"] == smoke_app["id"] for item in response.json()["clients"]),
            "pending filter finds the application",
        )
        response = user.get(
            "/oauth/authorize",
            params={
                "client_id": smoke_app["client_id"],
                "redirect_uri": "https://app.example/cb",
                "response_type": "code",
                "scope": "openid",
            },
            follow_redirects=False,
        )
        check(
            response.status_code == 302 and "access_denied" in response.headers.get("location", ""),
            "pending application cannot authorize",
        )
        response = admin.post(
            f"/api/admin/clients/{smoke_app['id']}/review",
            json={"status": "approved", "note": "smoke"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "approve self-service application")
        response = admin.get("/api/admin/clients?status=enabled")
        check(
            any(item["id"] == smoke_app["id"] for item in response.json()["clients"]),
            "enabled filter finds the approved application",
        )

        # --- backup download needs a fresh password -------------------------
        response = admin.post(
            f"/api/admin/backups/{full_name}/download",
            json={},
            headers={"X-CSRF-Token": admin_csrf},
        )
        check(response.status_code == 400, "backup download requires the password")
        response = admin.post(
            f"/api/admin/backups/{full_name}/download",
            json={"password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "backup download with password")
        check(response.headers.get("content-type", "").startswith("application/zip"), "download is a zip")

        # --- unlocked settings: blank clears the secret ---------------------
        email_payload = json.loads(json.dumps(config.cfg()["email"]))
        email_payload["smtp"]["password"] = "CLEAR-ME"
        admin.put(
            "/api/admin/settings/email",
            json=email_payload,
            headers={"X-CSRF-Token": admin_csrf},
        )
        response = admin.post(
            "/api/admin/settings/reveal",
            json={"password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "reveal settings for clear test")
        unlock_token = response.json()["unlock_token"]
        email_payload = json.loads(json.dumps(config.cfg()["email"]))
        email_payload["smtp"]["password"] = ""
        response = admin.put(
            "/api/admin/settings/email",
            json=email_payload,
            headers={"X-CSRF-Token": admin_csrf, "X-Unlock-Token": unlock_token},
        )
        expect_status(response, 200, "save unlocked email settings")
        check(
            config.cfg()["email"]["smtp"]["password"] == "",
            "blank secret clears when unlocked",
        )

        # --- update version id comparison ----------------------------------
        check(
            update_module.release_version_id({"name": "LynkAuth v0.1.26112901"})
            == "26112901",
            "release version id uses the last title segment",
        )

        db.db.execute("UPDATE users SET nickname = 'Mutated' WHERE id = ?", (alice_id,))
        response = admin.post(
            "/api/admin/backups/restore",
            json={"name": full_name, "confirm": "RESTORE", "admin_password": "admin"},
            headers={"X-CSRF-Token": admin_csrf},
        )
        expect_status(response, 200, "restore full backup")
        row = db.db.query_one("SELECT nickname FROM users WHERE id = ?", (alice_id,))
        check(row["nickname"] != "Mutated", "restore reverts database content")
        check(admin.get("/api/admin/settings").status_code == 401, "restore revokes sessions")

        print("\n[frontend module imports]")
        node = shutil.which("node")
        if node:
            result = subprocess.run(
                [
                    node,
                    str(ROOT / "scripts" / "check_frontend_imports.mjs"),
                    str(ROOT / "frontend" / "js"),
                ],
                capture_output=True,
                text=True,
                timeout=120,
            )
            check(
                result.returncode == 0,
                "frontend helpers are imported",
                (result.stdout or "") + (result.stderr or ""),
            )
        else:
            print("  skip  node is not installed")

        print("\n[legacy schema migration]")
        legacy_path = TEMP / "legacy.db"
        conn = sqlite3.connect(legacy_path)
        conn.execute(
            "CREATE TABLE login_challenges (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "ticket_hash VARCHAR(64) NOT NULL UNIQUE, user_id BIGINT, remember INTEGER, "
            "next_url TEXT, ip VARCHAR(64), user_agent VARCHAR(255), attempts INTEGER, "
            "created_at BIGINT, expires_at BIGINT, consumed INTEGER)"
        )
        conn.commit()
        conn.close()
        temp_db = db.Database()
        temp_db.configure({"type": "sqlite", "sqlite_path": str(legacy_path)})
        temp_db.init_schema()
        check(
            "actor_type" in temp_db.table_columns("login_challenges"),
            "legacy challenge table gains actor_type",
        )
        temp_db.close_thread_connection()

    print(f"\n{checks - len(failures)}/{checks} checks passed")
    if failures:
        print("FAILURES:")
        for item in failures:
            print(" -", item)
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    try:
        exit_code = main()
    finally:
        shutil.rmtree(TEMP, ignore_errors=True)
    sys.exit(exit_code)
