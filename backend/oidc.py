"""OIDC/OAuth2 provider helpers (claims, tokens, discovery)."""

from __future__ import annotations

import base64
import hashlib
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from . import config, db, security
from .utils import absolute_url, b64url_encode, clean_display_name, now_ts

SUPPORTED_SCOPES = ["openid", "profile", "email", "offline_access"]
SUPPORTED_AUTH_METHODS = ["client_secret_basic", "client_secret_post", "none"]


def issuer() -> str:
    return str(config.cfg()["server"].get("issuer") or "").rstrip("/")


def discovery_document() -> dict[str, Any]:
    base = issuer()
    return {
        "issuer": base,
        "authorization_endpoint": base + "/oauth/authorize",
        "token_endpoint": base + "/oauth/token",
        "device_authorization_endpoint": base + "/oauth/device_authorization",
        "userinfo_endpoint": base + "/oauth/userinfo",
        "jwks_uri": base + "/oauth/jwks",
        "end_session_endpoint": base + "/oauth/logout",
        "revocation_endpoint": base + "/oauth/revoke",
        "introspection_endpoint": base + "/oauth/introspect",
        "scopes_supported": SUPPORTED_SCOPES,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": [
            "authorization_code",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code",
        ],
        "frontchannel_logout_supported": True,
        "frontchannel_logout_session_supported": False,
        "backchannel_logout_supported": True,
        "backchannel_logout_session_supported": False,
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": SUPPORTED_AUTH_METHODS,
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": [
            "sub",
            "iss",
            "aud",
            "exp",
            "iat",
            "auth_time",
            "nonce",
            "name",
            "preferred_username",
            "nickname",
            "picture",
            "email",
            "email_verified",
            "locale",
            "updated_at",
        ],
        "prompt_values_supported": ["none", "login", "consent", "select_account"],
        "claims_parameter_supported": False,
        "request_parameter_supported": False,
        "request_uri_parameter_supported": False,
        "authorization_response_iss_parameter_supported": True,
    }


def client_row(client_id: str) -> dict[str, Any] | None:
    return db.db.query_one("SELECT * FROM clients WHERE client_id = ?", (client_id,))


def client_scopes(client: dict[str, Any]) -> list[str]:
    return [item for item in str(client.get("scopes") or "").split() if item]


def normalize_scope(raw: str | None, client: dict[str, Any]) -> list[str]:
    allowed = client_scopes(client)
    requested = [item for item in str(raw or "").split() if item]
    if not requested:
        requested = ["openid"] if "openid" in allowed else allowed[:1]
    for scope in requested:
        if scope not in allowed:
            raise ValueError(scope)
    seen: list[str] = []
    for scope in requested:
        if scope not in seen:
            seen.append(scope)
    return seen


def user_claims(user: dict[str, Any], scope: str, base: str | None = None) -> dict[str, Any]:
    base = base or issuer()
    scopes = set(str(scope or "").split())
    claims: dict[str, Any] = {"sub": str(user["id"])}
    if "profile" in scopes:
        # Defensive: reject anything that would smuggle markup into relying
        # parties that render these claims without escaping.
        nickname = clean_display_name(user.get("nickname") or "", 64) or user.get("username") or ""
        claims.update(
            {
                "name": nickname,
                "preferred_username": user.get("username") or "",
                "nickname": nickname,
                "updated_at": int(user.get("updated_at") or 0),
            }
        )
        if user.get("avatar"):
            claims["picture"] = absolute_url(str(user["avatar"]), base)
        if user.get("locale"):
            claims["locale"] = user["locale"]
    if "email" in scopes and user.get("email"):
        claims["email"] = str(user["email"])
        claims["email_verified"] = bool(user.get("email_verified"))
    return claims


def _at_hash(access_token: str) -> str:
    digest = hashlib.sha256(access_token.encode("ascii")).digest()
    return b64url_encode(digest[: len(digest) // 2])


def make_id_token(
    user: dict[str, Any],
    client_id: str,
    scope: str,
    access_token: str,
    nonce: str = "",
    auth_time: int | None = None,
) -> str:
    cfg = config.cfg()["tokens"]
    now = now_ts()
    claims: dict[str, Any] = {
        "iss": issuer(),
        "sub": str(user["id"]),
        "aud": client_id,
        "exp": now + int(cfg.get("id_ttl") or 3600),
        "iat": now,
        "auth_time": int(auth_time or now),
        "at_hash": _at_hash(access_token),
    }
    if nonce:
        claims["nonce"] = nonce
    claims.update(user_claims(user, scope))
    claims["sub"] = str(user["id"])
    return security.sign_jwt(claims)


def issue_access_token(user_id: int, client_id: str, scope: str) -> tuple[str, int]:
    cfg = config.cfg()["tokens"]
    now = now_ts()
    ttl = int(cfg.get("access_ttl") or 3600)
    token = security.new_access_token()
    db.db.execute(
        """
        INSERT INTO access_tokens (token_hash, client_id, user_id, scope, created_at, expires_at, revoked)
        VALUES (?, ?, ?, ?, ?, ?, 0)
        """,
        (security.hash_token(token), client_id, user_id, scope, now, now + ttl),
    )
    return token, now + ttl


def issue_refresh_token(
    user_id: int,
    client_id: str,
    scope: str,
    auth_time: int,
    nonce: str,
    family_id: str = "",
) -> tuple[str, int]:
    cfg = config.cfg()["tokens"]
    now = now_ts()
    ttl = int(cfg.get("refresh_ttl") or 2592000)
    token = security.new_refresh_token()
    family = family_id or security.new_opaque_id()
    db.db.execute(
        """
        INSERT INTO refresh_tokens
            (token_hash, client_id, user_id, scope, auth_time, nonce, family_id,
             replaced_by, created_at, expires_at, revoked, revoked_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, '', ?, ?, 0, 0)
        """,
        (
            security.hash_token(token),
            client_id,
            user_id,
            scope,
            auth_time,
            nonce,
            family,
            now,
            now + ttl,
        ),
    )
    return token, now + ttl


def token_payload(
    user: dict[str, Any],
    client_id: str,
    scope: str,
    auth_time: int,
    nonce: str,
    include_refresh: bool,
    refresh_family: str = "",
) -> dict[str, Any]:
    access_token, access_expires = issue_access_token(int(user["id"]), client_id, scope)
    payload: dict[str, Any] = {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": max(0, access_expires - now_ts()),
        "scope": scope,
    }
    if include_refresh:
        refresh_token, _ = issue_refresh_token(
            int(user["id"]), client_id, scope, auth_time, nonce, family_id=refresh_family
        )
        payload["refresh_token"] = refresh_token
    if "openid" in scope.split():
        payload["id_token"] = make_id_token(
            user, client_id, scope, access_token, nonce=nonce, auth_time=auth_time
        )
    return payload


def access_token_user(token: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    if not token:
        return None
    row = db.db.query_one(
        """
        SELECT t.id AS token_id, t.scope, t.client_id, t.expires_at,
               u.id, u.username, u.nickname, u.email, u.email_verified, u.avatar,
               u.locale, u.status, u.created_at, u.updated_at
        FROM access_tokens t
        JOIN users u ON u.id = t.user_id
        WHERE t.token_hash = ? AND t.revoked = 0 AND t.expires_at > ?
        """,
        (security.hash_token(token), now_ts()),
    )
    if not row or row.get("status") != "active":
        return None
    token_info = {
        "id": int(row["token_id"]),
        "scope": row["scope"],
        "client_id": row["client_id"],
        "expires_at": int(row["expires_at"]),
    }
    user = {
        "id": int(row["id"]),
        "username": row["username"],
        "nickname": row["nickname"],
        "email": row["email"],
        "email_verified": row["email_verified"],
        "avatar": row["avatar"],
        "locale": row["locale"],
        "status": row["status"],
        "created_at": int(row["created_at"]),
        "updated_at": int(row["updated_at"]),
    }
    return token_info, user


def parse_basic_auth(header: str | None) -> tuple[str, str] | None:
    if not header:
        return None
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "basic" or not value:
        return None
    try:
        decoded = base64.b64decode(value, validate=True).decode("utf-8")
    except Exception:
        return None
    if ":" not in decoded:
        return None
    from urllib.parse import unquote_plus

    client_id, _, secret = decoded.partition(":")
    return unquote_plus(client_id), unquote_plus(secret)


def verify_client_secret(client: dict[str, Any], secret: str) -> bool:
    stored = str(client.get("secret_hash") or "")
    if not stored:
        return False
    return security.constant_time_compare(security.hash_token(secret), stored)


def append_query(uri: str, params: dict[str, Any]) -> str:
    parsed = urlparse(uri)
    existing = parse_qsl(parsed.query, keep_blank_values=True)
    pairs = existing + [(key, str(value)) for key, value in params.items() if value is not None]
    query = urlencode(pairs)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, query, parsed.fragment))


def redirect_error(redirect_uri: str, state: str | None, error: str, description: str = "", iss: str | None = None) -> str:
    params: dict[str, Any] = {"error": error}
    if description:
        params["error_description"] = description
    if state:
        params["state"] = state
    if iss:
        params["iss"] = iss
    return append_query(redirect_uri, params)


def valid_redirect_uri(client: dict[str, Any], candidate: str) -> bool:
    from .utils import loads

    allowed = loads(client.get("redirect_uris"), []) or []
    return candidate in allowed


def valid_post_logout_uri(client: dict[str, Any], candidate: str) -> bool:
    from .utils import loads

    allowed = loads(client.get("post_logout_redirect_uris"), []) or []
    return candidate in allowed
