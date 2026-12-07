"""Password hashing, token generation, PKCE and JWT signing."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets
import struct
import threading
import time
from typing import Any
from urllib.parse import quote, urlencode

import jwt as pyjwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config

PBKDF2_ITERATIONS = 300_000
PBKDF2_ALGORITHM = "pbkdf2_sha256"
PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")

_lock = threading.Lock()
_key_cache: dict[str, Any] = {}


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"{PBKDF2_ALGORITHM}${PBKDF2_ITERATIONS}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    if not stored:
        return False
    try:
        algorithm, iterations, salt, digest = stored.split("$", 3)
        if algorithm != PBKDF2_ALGORITHM:
            return False
        rounds = int(iterations)
        salt_bytes = _unb64(salt)
        expected = _unb64(digest)
    except (ValueError, TypeError):
        return False
    if rounds < 1000 or rounds > 5_000_000:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, rounds)
    return hmac.compare_digest(actual, expected)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# Verification of an unknown username still has to cost the same CPU time as a
# real one, otherwise the response latency alone enumerates accounts. This is a
# hash of a random value that nobody knows.
DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(24))


def _code_key() -> bytes:
    """Derive the HMAC key used for verification codes from the server secret."""
    raw = str(config.cfg()["security"].get("secret_key") or "")
    try:
        key = base64.b64decode(raw)
    except (ValueError, TypeError):
        key = b""
    if len(key) < 16:
        key = hashlib.sha256(raw.encode("utf-8")).digest()
    return hashlib.sha256(b"lynkauth-email-code-v1" + key).digest()


def hash_code(code: str, email: str, purpose: str) -> str:
    """Keyed hash of a verification code.

    A plain digest of a six-digit code can be reversed offline in milliseconds,
    so a database dump (or a leaked backup) would expose every unexpired code.
    HMAC with a key that never leaves the configuration file closes that hole.
    """
    material = f"{code}:{email.lower()}:{purpose}".encode("utf-8")
    return hmac.new(_code_key(), material, hashlib.sha256).hexdigest()


def hash_recovery_code(code: str) -> str:
    normalized = re.sub(r"[^A-Z0-9]", "", str(code or "").upper())
    return hmac.new(
        _code_key(), b"lynkauth-recovery-v1:" + normalized.encode("ascii", "ignore"), hashlib.sha256
    ).hexdigest()


def random_code(length: int = 6) -> str:
    length = max(4, min(10, int(length)))
    return "".join(secrets.choice("0123456789") for _ in range(length))


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def new_client_secret() -> str:
    return "lks_" + secrets.token_urlsafe(36)


def new_authorization_code() -> str:
    return secrets.token_urlsafe(32)


def new_access_token() -> str:
    return "lka_" + secrets.token_urlsafe(32)


def new_refresh_token() -> str:
    return "lkr_" + secrets.token_urlsafe(40)


def new_device_code() -> str:
    return "lkd_" + secrets.token_urlsafe(32)


def new_opaque_id() -> str:
    return secrets.token_urlsafe(18)


def constant_time_compare(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


# --------------------------------------------------------------------- PKCE
def pkce_challenge(verifier: str) -> str:
    return _b64(hashlib.sha256(verifier.encode("ascii")).digest())


def verify_pkce(verifier: str | None, challenge: str | None, method: str | None) -> bool:
    # An empty challenge is never "valid"; callers decide whether PKCE is
    # required, this function only answers "does it match".
    if not challenge or not verifier:
        return False
    if method != "S256":
        return False
    if not PKCE_VERIFIER_RE.match(verifier):
        return False
    return hmac.compare_digest(pkce_challenge(verifier), challenge)


# ----------------------------------------------------------------------- JWT
def _load_private_key():
    jwt_cfg = config.cfg()["jwt"]
    pem = jwt_cfg.get("private_key_pem", "")
    with _lock:
        cached = _key_cache.get("private_pem")
        if cached == pem and _key_cache.get("private_key") is not None:
            return _key_cache["private_key"]
        key = serialization.load_pem_private_key(pem.encode("ascii"), password=None)
        _key_cache["private_pem"] = pem
        _key_cache["private_key"] = key
        return key


def _load_public_key():
    jwt_cfg = config.cfg()["jwt"]
    pem = jwt_cfg.get("public_key_pem", "")
    with _lock:
        cached = _key_cache.get("public_pem")
        if cached == pem and _key_cache.get("public_key") is not None:
            return _key_cache["public_key"]
        key = serialization.load_pem_public_key(pem.encode("ascii"))
        _key_cache["public_pem"] = pem
        _key_cache["public_key"] = key
        return key


def sign_jwt(claims: dict[str, Any]) -> str:
    jwt_cfg = config.cfg()["jwt"]
    headers = {"kid": jwt_cfg["kid"], "typ": "JWT"}
    return pyjwt.encode(
        claims,
        _load_private_key(),
        algorithm="RS256",
        headers=headers,
    )


def decode_jwt(token: str, audience: str | None = None, issuer: str | None = None) -> dict[str, Any]:
    """Used by the test-suite and for id_token_hint parsing."""
    options = {"verify_aud": audience is not None, "verify_iss": issuer is not None}
    return pyjwt.decode(
        token,
        _load_public_key(),
        algorithms=["RS256"],
        audience=audience,
        issuer=issuer,
        options=options,
    )


def public_jwks() -> dict[str, Any]:
    jwt_cfg = config.cfg()["jwt"]
    jwk = json.loads(pyjwt.algorithms.RSAAlgorithm.to_jwk(_load_public_key()))
    jwk.update({"kid": jwt_cfg["kid"], "use": "sig", "alg": "RS256"})
    return {"keys": [jwk]}


def public_key_pem() -> str:
    return config.cfg()["jwt"]["public_key_pem"]


# --------------------------------------------------------------------- TOTP
TOTP_STEP = 30
TOTP_DIGITS = 6
TOTP_ALGORITHM = "SHA1"
_AES_CONTEXT = b"lynkauth-secret-v1"


def new_totp_secret() -> str:
    """20 random bytes encoded as RFC 4648 base32 without padding."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _totp_key(secret: str) -> bytes:
    normalized = re.sub(r"[^A-Z2-7]", "", (secret or "").upper())
    padding = "=" * (-len(normalized) % 8)
    return base64.b32decode(normalized + padding, casefold=True)


def totp_uri(secret: str, account: str, issuer: str) -> str:
    label = quote(str(issuer or "LynkAuth"), safe="") + ":" + quote(str(account or ""), safe="")
    query = urlencode(
        {
            "secret": secret,
            "issuer": str(issuer or "LynkAuth"),
            "algorithm": TOTP_ALGORITHM,
            "digits": TOTP_DIGITS,
            "period": TOTP_STEP,
        }
    )
    return f"otpauth://totp/{label}?{query}"


def totp_counter(timestamp: float | None = None) -> int:
    return int((time.time() if timestamp is None else timestamp) // TOTP_STEP)


def totp_code(secret: str, counter: int) -> str:
    digest = hmac.new(_totp_key(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10**TOTP_DIGITS)).zfill(TOTP_DIGITS)


def verify_totp(secret: str, code: str, window: int = 1, after: int = 0) -> int | None:
    """Return the matching counter, or ``None``. ``after`` rejects replayed codes."""
    supplied = re.sub(r"\s+", "", str(code or ""))
    if not re.fullmatch(r"\d{%d}" % TOTP_DIGITS, supplied):
        return None
    try:
        current = totp_counter()
        for offset in range(-window, window + 1):
            counter = current + offset
            if counter <= after:
                continue
            if hmac.compare_digest(totp_code(secret, counter), supplied):
                return counter
    except (ValueError, TypeError, binascii.Error):
        return None
    return None


# ------------------------------------------------------------ secret at rest
def _aead() -> AESGCM:
    raw = str(config.cfg()["security"].get("secret_key") or "")
    try:
        key = base64.b64decode(raw)
    except (ValueError, TypeError) as exc:
        raise RuntimeError("security.secret_key is invalid") from exc
    if len(key) < 32:
        raise RuntimeError("security.secret_key is too short")
    return AESGCM(key[:32])


def encrypt_secret(plain: str) -> str:
    nonce = secrets.token_bytes(12)
    ciphertext = _aead().encrypt(nonce, plain.encode("utf-8"), _AES_CONTEXT)
    return _b64(nonce + ciphertext)


def decrypt_secret(token: str) -> str:
    raw = _unb64(token)
    if len(raw) <= 12:
        raise ValueError("invalid ciphertext")
    return _aead().decrypt(raw[:12], raw[12:], _AES_CONTEXT).decode("utf-8")
