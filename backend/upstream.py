"""Third-party (upstream) OAuth2/OIDC login providers."""

from __future__ import annotations

import base64
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse

import httpx

from . import config, db, netguard, oidc, security
from .utils import clean_display_name, is_valid_email, normalize_email, now_ts

USER_AGENT = "LynkAuth/0.1 (+https://github.com/gongzihanyoyo/LynkAuth)"


class UpstreamError(RuntimeError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(detail or code)


def _guard(url: str) -> None:
    """Block private destinations when the outbound guard is enabled."""
    try:
        netguard.ensure_public(url)
    except netguard.BlockedDestination as exc:
        raise UpstreamError("upstream_misconfigured", "destination is not allowed") from exc


REQUIRED_FIELDS = ("client_id", "authorization_url", "token_url", "userinfo_url", "scopes")


def is_ready(item: dict[str, Any] | None) -> bool:
    """True only when a channel is enabled and fully configured."""
    if not isinstance(item, dict) or not item.get("enabled"):
        return False
    return all(str(item.get(field) or "").strip() for field in REQUIRED_FIELDS)


def providers(include_disabled: bool = False) -> list[dict[str, Any]]:
    result = []
    for item in config.cfg().get("upstreams", []):
        if not isinstance(item, dict):
            continue
        if not include_disabled and not is_ready(item):
            continue
        result.append(item)
    return result


def get_provider(key: str, include_disabled: bool = True) -> dict[str, Any] | None:
    for item in config.cfg().get("upstreams", []):
        if isinstance(item, dict) and str(item.get("key")) == key:
            if include_disabled or item.get("enabled"):
                return item
    return None


def presets() -> dict[str, Any]:
    defaults = config.DEFAULT_CONFIG["upstreams"]
    return {
        "github": next(item for item in defaults if item["preset"] == "github"),
        "microsoft": next(item for item in defaults if item["preset"] == "microsoft"),
    }


def build_authorize_url(
    provider: dict[str, Any],
    state: str,
    redirect_uri: str,
    code_challenge: str = "",
) -> str:
    auth_url = str(provider.get("authorization_url") or "").strip()
    if not auth_url:
        raise UpstreamError("upstream_misconfigured", "authorization_url is empty")
    params: list[tuple[str, str]] = [
        ("response_type", "code"),
        ("client_id", str(provider.get("client_id") or "")),
        ("redirect_uri", redirect_uri),
        ("scope", str(provider.get("scopes") or "")),
        ("state", state),
    ]
    if code_challenge:
        params.append(("code_challenge", code_challenge))
        params.append(("code_challenge_method", "S256"))
    extra = str(provider.get("extra_authorize_params") or "").strip()
    if extra:
        for key, value in parse_qsl(extra, keep_blank_values=True):
            params.append((key, value))
    separator = "&" if "?" in auth_url else "?"
    return auth_url + separator + urlencode(params)


def new_pkce_pair() -> tuple[str, str]:
    verifier = security.new_opaque_id() + security.new_opaque_id()
    return verifier, security.pkce_challenge(verifier)


def _pick(data: Any, path: str) -> Any:
    for candidate in [part.strip() for part in str(path or "").split(",") if part.strip()]:
        current = data
        found = True
        for part in candidate.split("."):
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                found = False
                break
        if found and current not in (None, ""):
            return current
    return None


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "verified")
    return False


async def _token_request(
    provider: dict[str, Any], code: str, redirect_uri: str, code_verifier: str
) -> dict[str, Any]:
    token_url = str(provider.get("token_url") or "").strip()
    if not token_url:
        raise UpstreamError("upstream_misconfigured", "token_url is empty")
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": str(provider.get("client_id") or ""),
    }
    if code_verifier:
        data["code_verifier"] = code_verifier
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    secret = str(provider.get("client_secret") or "")
    if str(provider.get("auth_style") or "post") == "basic":
        raw = f"{provider.get('client_id', '')}:{secret}".encode("utf-8")
        headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
    else:
        data["client_secret"] = secret
    _guard(token_url)
    async with httpx.AsyncClient(
        timeout=20, follow_redirects=netguard.follow_redirects()
    ) as client:
        response = await client.post(token_url, data=data, headers=headers)
    if response.status_code >= 400:
        raise UpstreamError("upstream_exchange_failed", response.text[:300])
    try:
        payload = response.json()
    except ValueError:
        payload = dict(parse_qsl(response.text, keep_blank_values=True))
    if not isinstance(payload, dict) or not payload.get("access_token"):
        detail = ""
        if isinstance(payload, dict):
            detail = str(payload.get("error_description") or payload.get("error") or "")
        raise UpstreamError("upstream_exchange_failed", detail)
    return payload


async def _userinfo(provider: dict[str, Any], access_token: str) -> dict[str, Any]:
    url = str(provider.get("userinfo_url") or "").strip()
    if not url:
        raise UpstreamError("upstream_misconfigured", "userinfo_url is empty")
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    _guard(url)
    async with httpx.AsyncClient(
        timeout=20, follow_redirects=netguard.follow_redirects()
    ) as client:
        response = await client.get(url, headers=headers)
    if response.status_code >= 400:
        raise UpstreamError("upstream_exchange_failed", response.text[:300])
    try:
        payload = response.json()
    except ValueError as exc:
        raise UpstreamError("upstream_exchange_failed", "userinfo is not JSON") from exc
    if not isinstance(payload, dict):
        raise UpstreamError("upstream_exchange_failed", "unexpected userinfo payload")
    return payload


async def _email_from_endpoint(provider: dict[str, Any], access_token: str) -> tuple[str, bool]:
    url = str(provider.get("email_url") or "").strip()
    if not url:
        return "", False
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    try:
        _guard(url)
        async with httpx.AsyncClient(
            timeout=15, follow_redirects=netguard.follow_redirects()
        ) as client:
            response = await client.get(url, headers=headers)
        if response.status_code >= 400:
            return "", False
        payload = response.json()
    except Exception:
        return "", False
    if isinstance(payload, list):
        primary = None
        fallback = None
        for item in payload:
            if not isinstance(item, dict):
                continue
            email = normalize_email(str(item.get("email") or ""))
            if not email:
                continue
            verified = _truthy(item.get("verified")) or _truthy(item.get("email_verified"))
            if item.get("primary") and verified:
                primary = (email, True)
                break
            if verified and fallback is None:
                fallback = (email, True)
            elif fallback is None:
                fallback = (email, False)
        chosen = primary or fallback
        return chosen if chosen else ("", False)
    if isinstance(payload, dict):
        email = normalize_email(str(payload.get("email") or ""))
        verified = _truthy(payload.get("verified")) or _truthy(payload.get("email_verified"))
        return email, verified
    return "", False


async def fetch_identity(
    provider: dict[str, Any], code: str, redirect_uri: str, code_verifier: str = ""
) -> dict[str, Any]:
    token_payload = await _token_request(provider, code, redirect_uri, code_verifier)
    access_token = str(token_payload.get("access_token") or "")
    info = await _userinfo(provider, access_token)
    mapping = provider.get("mapping") or {}

    subject = _pick(info, mapping.get("id") or "id")
    if subject in (None, ""):
        raise UpstreamError("upstream_exchange_failed", "userinfo does not contain an id")
    subject = str(subject)[:255]

    username = str(_pick(info, mapping.get("username") or "username") or "").strip()
    name = clean_display_name(_pick(info, mapping.get("name") or "name") or "", 64) or ""
    email = normalize_email(str(_pick(info, mapping.get("email") or "email") or ""))
    email_verified = _truthy(_pick(info, mapping.get("email_verified") or ""))
    avatar = str(_pick(info, mapping.get("avatar") or "avatar") or "").strip()

    if not email:
        endpoint_email, endpoint_verified = await _email_from_endpoint(provider, access_token)
        if endpoint_email:
            email = endpoint_email
            email_verified = endpoint_verified
    if not email:
        candidate = normalize_email(str(info.get("email") or info.get("mail") or ""))
        if is_valid_email(candidate):
            email = candidate

    if email and not is_valid_email(email):
        email = ""
    if email and not email_verified and provider.get("trust_email"):
        email_verified = True

    return {
        "subject": subject,
        "username": username or name,
        "name": name or username,
        "email": email,
        "email_verified": bool(email and email_verified),
        "avatar": avatar[:512],
        "access_token": access_token,
    }


def username_from_identity(identity: dict[str, Any]) -> str:
    raw = str(identity.get("username") or identity.get("name") or "user").strip()
    base = re.sub(r"[^A-Za-z0-9_.-]", "", raw.replace(" ", "-"))[:32]
    if len(base) < 3:
        base = f"user-{security.new_opaque_id()[:6]}"
    policy = config.cfg()["username_policy"]
    if len(base) < int(policy["min_length"]):
        base = base + "-" + security.new_opaque_id()[:6]
    base = base[: int(policy["max_length"])]
    if base.lower() == "admin":
        base = "admin-user"
    candidate = base
    counter = 1
    while db.db.query_one("SELECT id FROM users WHERE username_lower = ?", (candidate.lower(),)):
        counter += 1
        candidate = f"{base}-{counter}"[: int(policy["max_length"])]
        if counter > 500:
            candidate = f"user-{security.new_opaque_id()[:8]}"
            break
    return candidate


def create_user_from_identity(identity: dict[str, Any], provider_key: str) -> dict[str, Any]:
    email = identity.get("email") or ""
    stored_email = ""
    verified = 0
    if email:
        existing = db.db.query_one("SELECT id FROM users WHERE email = ?", (email,))
        if not existing:
            stored_email = email
            verified = 1 if identity.get("email_verified") else 0
    now = now_ts()
    username = username_from_identity(identity)
    with db.db.transaction() as tx:
        user_id = tx.execute(
            """
            INSERT INTO users
                (username, username_lower, email, email_verified, password_hash, nickname,
                 avatar, locale, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, '', ?, ?, '', 'active', ?, ?)
            """,
            (
                username,
                username.lower(),
                stored_email or None,
                verified,
                clean_display_name(identity.get("name") or "", 64) or username,
                identity.get("avatar") or "",
                now,
                now,
            ),
        )
        tx.execute(
            """
            INSERT INTO identities
                (user_id, provider_key, subject, display_name, email, avatar, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                provider_key,
                identity["subject"],
                (identity.get("name") or identity.get("username") or "")[:255],
                email[:255],
                identity.get("avatar") or "",
                now,
            ),
        )
    return db.db.query_one("SELECT * FROM users WHERE id = ?", (user_id,)) or {}


def link_identity(user_id: int, provider_key: str, identity: dict[str, Any]) -> None:
    existing = db.db.query_one(
        "SELECT id, user_id FROM identities WHERE provider_key = ? AND subject = ?",
        (provider_key, identity["subject"]),
    )
    if existing:
        if int(existing["user_id"]) == int(user_id):
            return
        raise UpstreamError("already_bound")
    same_provider = db.db.query_one(
        "SELECT id FROM identities WHERE user_id = ? AND provider_key = ?",
        (user_id, provider_key),
    )
    if same_provider:
        raise UpstreamError("provider_already_bound")
    db.db.execute(
        """
        INSERT INTO identities
            (user_id, provider_key, subject, display_name, email, avatar, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            provider_key,
            identity["subject"],
            (identity.get("name") or identity.get("username") or "")[:255],
            (identity.get("email") or "")[:255],
            identity.get("avatar") or "",
            now_ts(),
        ),
    )


async def discover(issuer: str) -> dict[str, Any]:
    issuer = issuer.strip().rstrip("/")
    parsed = urlparse(issuer)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise UpstreamError("issuer_invalid")
    if issuer == oidc.issuer().rstrip("/"):
        # LynkAuth as its own upstream: read the metadata in-process. Fetching
        # it over the network would trip hairpin NAT or the private-address
        # guard for installations that sit behind a reverse proxy.
        own = oidc.discovery_document()
        return {
            "issuer": own.get("issuer") or issuer,
            "authorization_endpoint": own.get("authorization_endpoint"),
            "token_endpoint": own.get("token_endpoint"),
            "userinfo_endpoint": own.get("userinfo_endpoint"),
            "scopes_supported": own.get("scopes_supported") or [],
            "id_token_signing_alg_values_supported": own.get(
                "id_token_signing_alg_values_supported"
            )
            or [],
        }
    url = issuer + "/.well-known/openid-configuration"
    _guard(url)
    async with httpx.AsyncClient(
        timeout=15, follow_redirects=netguard.follow_redirects()
    ) as client:
        response = await client.get(url, headers={"Accept": "application/json", "User-Agent": USER_AGENT})
    if response.status_code >= 400:
        raise UpstreamError("upstream_exchange_failed", response.text[:200])
    payload = response.json()
    if not isinstance(payload, dict) or not payload.get("authorization_endpoint"):
        raise UpstreamError("upstream_exchange_failed", "invalid discovery document")
    return {
        "issuer": payload.get("issuer") or issuer,
        "authorization_endpoint": payload.get("authorization_endpoint"),
        "token_endpoint": payload.get("token_endpoint"),
        "userinfo_endpoint": payload.get("userinfo_endpoint"),
        "scopes_supported": payload.get("scopes_supported") or [],
        "id_token_signing_alg_values_supported": payload.get("id_token_signing_alg_values_supported")
        or [],
    }
