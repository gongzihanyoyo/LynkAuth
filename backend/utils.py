"""Small shared helpers: time, validation, request metadata, formatting."""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import urlparse

from . import config

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251})\.[A-Za-z]{2,24}$")
IMAGE_SIGNATURES = (
    (b"\x89PNG\r\n\x1a\n", "png", "image/png"),
    (b"\xff\xd8\xff", "jpg", "image/jpeg"),
    (b"GIF87a", "gif", "image/gif"),
    (b"GIF89a", "gif", "image/gif"),
)


def now_ts() -> int:
    return int(time.time())


def iso_utc(ts: int | None = None) -> str:
    return datetime.fromtimestamp(ts or now_ts(), tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def random_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def normalize_email(value: str | None) -> str:
    return (value or "").strip().lower()


def is_valid_email(value: str) -> bool:
    value = value.strip()
    if len(value) > 254 or value.count("@") != 1:
        return False
    return bool(EMAIL_RE.match(value))


def email_domain(value: str) -> str:
    return value.rsplit("@", 1)[-1].lower().strip(".")


def domain_allowed(value: str) -> tuple[bool, str]:
    """Apply the configured domain allow/deny list."""
    email_cfg = config.cfg()["email"]
    mode = email_cfg.get("domain_mode", "none")
    if mode == "none":
        return True, ""
    domains = [
        str(item).strip().lower().lstrip("@").strip(".")
        for item in email_cfg.get("domains", [])
        if str(item).strip()
    ]
    if not domains:
        if mode == "whitelist":
            return False, "email_domain_not_allowed"
        return True, ""
    domain = email_domain(value)

    def matches(candidate: str) -> bool:
        return domain == candidate or domain.endswith("." + candidate)

    hit = any(matches(item) for item in domains)
    if mode == "whitelist":
        return (hit, "" if hit else "email_domain_not_allowed")
    return (not hit, "email_domain_not_allowed" if hit else "")


def username_error(username: str, policy: dict[str, Any] | None = None) -> str | None:
    if policy is None:
        policy = config.cfg()["username_policy"]
    if not username:
        return "username_invalid"
    if len(username) < int(policy["min_length"]) or len(username) > int(policy["max_length"]):
        return "username_length"
    try:
        if not re.fullmatch(str(policy["pattern"]), username):
            return "username_invalid"
    except re.error:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", username):
            return "username_invalid"
    if username.lower() == "admin":
        return "username_reserved"
    return None


PASSWORD_CLASS_PATTERNS = (r"[A-Z]", r"[a-z]", r"[0-9]", r"[^A-Za-z0-9]")


def password_classes(password: str) -> int:
    """Count how many of the four character classes the password uses."""
    return sum(1 for pattern in PASSWORD_CLASS_PATTERNS if re.search(pattern, password))


def password_min_classes(policy: dict[str, Any] | None = None) -> int:
    if policy is None:
        policy = config.cfg()["password_policy"]
    try:
        return max(0, min(4, int(policy.get("min_classes", 3))))
    except (TypeError, ValueError):
        return 3


def password_error(password: str, policy: dict[str, Any] | None = None) -> str | None:
    if policy is None:
        policy = config.cfg()["password_policy"]
    if len(password) < int(policy["min_length"]):
        return "password_too_short"
    if len(password) > int(policy["max_length"]):
        return "password_too_long"
    required = password_min_classes(policy)
    if required and password_classes(password) < required:
        return "password_needs_classes"
    return None


def password_error_detail(
    password: str, policy: dict[str, Any] | None = None
) -> tuple[str | None, dict[str, Any]]:
    """Return the error code plus the template parameters it needs."""
    code = password_error(password, policy)
    if code == "password_needs_classes":
        return code, {"count": password_min_classes(policy)}
    return code, {}


def password_strength(password: str) -> int:
    score = 0
    if len(password) >= 8:
        score += 1
    if len(password) >= 12:
        score += 1
    if re.search(r"[a-z]", password) and re.search(r"[A-Z]", password):
        score += 1
    if re.search(r"[0-9]", password):
        score += 1
    if re.search(r"[^A-Za-z0-9]", password):
        score += 1
    return min(score, 4)


def parse_int(value: Any, default: int = 0, minimum: int | None = None, maximum: int | None = None) -> int:
    try:
        result = int(value)
    except (TypeError, ValueError):
        result = default
    if minimum is not None:
        result = max(minimum, result)
    if maximum is not None:
        result = min(maximum, result)
    return result


def to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return False


def truncate(value: str, length: int) -> str:
    value = value or ""
    return value if len(value) <= length else value[: length - 1] + "…"


def mask_secret(value: str, keep: int = 4) -> str:
    value = value or ""
    if len(value) <= keep:
        return "*" * len(value)
    return "*" * (len(value) - keep) + value[-keep:]


def detect_image(data: bytes) -> tuple[str, str] | None:
    for signature, ext, mime in IMAGE_SIGNATURES:
        if data.startswith(signature):
            return ext, mime
    if len(data) > 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp", "image/webp"
    return None


def client_ip(request) -> str:
    """Resolve the client IP according to ``server.ip`` configuration."""
    ip_cfg = config.cfg()["server"]["ip"]
    peer = request.client.host if request.client else ""
    if peer in ("testclient", "testserver"):
        peer = "127.0.0.1"

    mode = ip_cfg.get("mode", "auto")
    header_name = str(ip_cfg.get("header") or "X-Forwarded-For")

    use_header = mode == "header"
    if mode == "auto" and peer:
        for entry in ip_cfg.get("trusted_proxies", []) or []:
            try:
                network = ipaddress.ip_network(str(entry), strict=False)
            except ValueError:
                continue
            try:
                if ipaddress.ip_address(peer) in network:
                    use_header = True
                    break
            except ValueError:
                continue

    candidate = peer
    if use_header:
        raw = request.headers.get(header_name)
        if raw:
            parts = [part.strip() for part in raw.split(",") if part.strip()]
            if parts:
                index = int(ip_cfg.get("index", 0))
                try:
                    picked = parts[index]
                except IndexError:
                    picked = parts[0]
                candidate = picked

    candidate = candidate.strip()
    if candidate.startswith("["):
        candidate = candidate[1:].split("]", 1)[0]
    elif candidate.count(":") == 1 and "." in candidate:
        candidate = candidate.rsplit(":", 1)[0]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return peer or "0.0.0.0"


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def locale_from_request(request, supported: Iterable[str], default: str) -> str:
    supported_list = list(supported)
    explicit = request.query_params.get("locale")
    if explicit:
        match = _match_locale(explicit, supported_list)
        if match:
            return match

    header = request.headers.get("accept-language", "")
    parsed: list[tuple[float, str]] = []
    for chunk in header.split(","):
        bits = chunk.strip().split(";")
        if not bits or not bits[0]:
            continue
        quality = 1.0
        for bit in bits[1:]:
            bit = bit.strip()
            if bit.startswith("q="):
                try:
                    quality = float(bit[2:])
                except ValueError:
                    quality = 0.0
        parsed.append((quality, bits[0].strip()))
    for _, tag in sorted(parsed, key=lambda item: item[0], reverse=True):
        match = _match_locale(tag, supported_list)
        if match:
            return match
    return default if default in supported_list else supported_list[0]


def _match_locale(tag: str, supported: list[str]) -> str | None:
    lowered = tag.lower()
    for candidate in supported:
        if candidate.lower() == lowered:
            return candidate
    base = lowered.split("-")[0]
    for candidate in supported:
        if candidate.lower().split("-")[0] == base:
            return candidate
    return None


def pick_localized(
    value: Any, locale: str, default_locale: str = "en", strict: bool = False
) -> str:
    """Pick a localized string from a {locale: text} mapping.

    ``strict`` returns "" when the requested language has no text instead of
    falling back to another language — used for brand copy that should not show
    a different language in the UI (e.g. an English page showing a Chinese
    tagline because only that one was filled in).
    """
    if isinstance(value, str):
        return value
    if not isinstance(value, dict):
        return ""
    if strict:
        text = value.get(locale)
        if isinstance(text, str) and text.strip():
            return text
        base = str(locale).split("-")[0].lower()
        for key, raw in value.items():
            if (
                isinstance(raw, str)
                and raw.strip()
                and str(key).split("-")[0].lower() == base
            ):
                return raw
        return ""
    for key in (locale, default_locale, "en"):
        text = value.get(key)
        if isinstance(text, str) and text.strip():
            return text
    for text in value.values():
        if isinstance(text, str) and text.strip():
            return text
    return ""


def safe_next_url(value: str | None, issuer: str) -> str | None:
    """Only allow same-origin paths or absolute URLs under the configured issuer.

    String prefixes are not a security boundary: browsers strip tab/newline
    characters, so ``/<TAB>/evil.example`` becomes ``//evil.example``. Parse the
    URL instead and compare origins.
    """
    if not value:
        return None
    value = value.strip()
    if not value or re.search(r"[\x00-\x1f\x7f]", value):
        return None
    if value.startswith("//") or value.startswith("/\\"):
        return None
    try:
        parsed = urlparse(value)
    except ValueError:
        return None
    if not parsed.netloc:
        if not value.startswith("/"):
            return None
        target = parsed.path or "/"
        if not target.startswith("/") or target.startswith("//"):
            return None
        return target + (("?" + parsed.query) if parsed.query else "") + (
            ("#" + parsed.fragment) if parsed.fragment else ""
        )
    base = urlparse(issuer.rstrip("/"))
    if parsed.scheme not in ("http", "https"):
        return None
    if parsed.scheme != base.scheme or parsed.netloc.lower() != base.netloc.lower():
        return None
    return value


DISPLAY_FORBIDDEN = re.compile(r"[<>\x00-\x1f\x7f]")


def clean_display_name(value: Any, max_length: int = 64) -> str | None:
    """Return a display-safe string, or ``None`` when it must be rejected.

    Nicknames end up in ID tokens, userinfo and downstream applications, so
    angle brackets and control characters are refused at the source instead of
    hoping every relying party escapes them.
    """
    text = str(value if value is not None else "").strip()
    if len(text) > max_length or DISPLAY_FORBIDDEN.search(text):
        return None
    return text


def human_size(size: int) -> str:
    try:
        value = max(0, int(size))
    except (TypeError, ValueError):
        value = 0
    if value < 1024:
        return f"{value} B"
    if value < 1024 * 1024:
        return f"{value / 1024:.1f} KB"
    if value < 1024 * 1024 * 1024:
        return f"{value / (1024 * 1024):.2f} MB"
    return f"{value / (1024 * 1024 * 1024):.2f} GB"


def dumps(value: Any, limit: int | None = None) -> str:
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
    if limit and len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def loads(value: str | None, default: Any = None) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def list_of_str(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str):
        return [item.strip() for item in re.split(r"[\n,]", value) if item.strip()]
    return []


def absolute_url(path: str, issuer: str) -> str:
    if not path:
        return ""
    if path.startswith("http://") or path.startswith("https://"):
        return path
    if path.startswith("/"):
        return issuer.rstrip("/") + path
    return issuer.rstrip("/") + "/" + path


def human_date(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def split_path(value: str) -> list[str]:
    return [part for part in value.split(".") if part]
