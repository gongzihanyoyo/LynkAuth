"""Passkeys (WebAuthn) enrolment, sign-in and management.

The ``webauthn`` package does the CBOR/COSE heavy lifting. It is imported
lazily so that a deployment without the dependency still starts: the feature
simply reports itself as unavailable and the UI hides it.
"""

from __future__ import annotations

import secrets
from typing import Any
from urllib.parse import urlparse

from . import config, db, security
from .errors import ApiError
from .utils import b64url_decode, b64url_encode, now_ts

CHALLENGE_TTL = 300
MAX_PASSKEYS_PER_USER = 10

try:  # pragma: no cover - depends on the optional dependency
    from webauthn import (
        generate_authentication_options,
        generate_registration_options,
        verify_authentication_response,
        verify_registration_response,
    )
    from webauthn.helpers import options_to_json_dict
    from webauthn.helpers.structs import (
        AuthenticatorSelectionCriteria,
        PublicKeyCredentialDescriptor,
        ResidentKeyRequirement,
        UserVerificationRequirement,
    )

    AVAILABLE = True
    IMPORT_ERROR = ""
except Exception as exc:  # pragma: no cover - only on a broken install
    AVAILABLE = False
    IMPORT_ERROR = str(exc)


def available() -> bool:
    return AVAILABLE


def enabled() -> bool:
    return AVAILABLE and bool(config.cfg().get("passkey", {}).get("enabled", True))


def skip_totp() -> bool:
    return bool(config.cfg().get("passkey", {}).get("skip_totp", False))


def _require_enabled() -> None:
    if not enabled():
        raise ApiError("passkey_disabled")


def rp_id() -> str:
    parsed = urlparse(str(config.cfg()["server"].get("issuer") or ""))
    return parsed.hostname or "localhost"


def expected_origin() -> str:
    parsed = urlparse(str(config.cfg()["server"].get("issuer") or ""))
    if not parsed.scheme or not parsed.netloc:
        return "http://localhost"
    return f"{parsed.scheme}://{parsed.netloc}"


def _require_password(
    user: dict[str, Any], password: str, verified: bool = False
) -> None:
    if verified:
        return
    stored = str(user.get("password_hash") or "")
    if not stored:
        # Passwordless accounts must establish a password through the e-mail
        # verified reset flow before adding or removing credentials.
        raise ApiError("password_required")
    if not password or not security.verify_password(password, stored):
        raise ApiError("current_password_invalid")


# ------------------------------------------------------------------ storage
def public_row(row: dict[str, Any]) -> dict[str, Any]:
    transports = [item for item in str(row.get("transports") or "").split(",") if item]
    return {
        "id": int(row["id"]),
        "label": row.get("label") or "",
        "created_at": int(row.get("created_at") or 0),
        "last_used_at": int(row.get("last_used_at") or 0),
        "backed_up": bool(row.get("backed_up")),
        "transports": transports,
    }


def list_for_user(user_id: int) -> list[dict[str, Any]]:
    rows = db.db.query_all(
        "SELECT * FROM passkeys WHERE user_id = ? ORDER BY id", (user_id,)
    )
    return [public_row(row) for row in rows]


def count_for_user(user_id: int) -> int:
    row = db.db.query_one("SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?", (user_id,))
    return int((row or {}).get("n") or 0)


def _new_challenge(kind: str, user_id: int | None) -> tuple[str, bytes]:
    rid = security.new_opaque_id()
    challenge = secrets.token_bytes(32)
    now = now_ts()
    db.db.execute("DELETE FROM passkey_challenges WHERE expires_at < ?", (now,))
    db.db.execute(
        """
        INSERT INTO passkey_challenges (rid, kind, user_id, challenge, created_at, expires_at, consumed)
        VALUES (?, ?, ?, ?, ?, ?, 0)
        """,
        (rid, kind, user_id, b64url_encode(challenge), now, now + CHALLENGE_TTL),
    )
    return rid, challenge


def _consume_challenge(rid: str, kind: str, user_id: int | None = None) -> bytes:
    row = db.db.query_one("SELECT * FROM passkey_challenges WHERE rid = ?", (rid or "",))
    if not row or int(row.get("consumed") or 0):
        raise ApiError("passkey_expired")
    if str(row.get("kind")) != kind:
        raise ApiError("passkey_expired")
    if int(row["expires_at"]) < now_ts():
        db.db.execute("UPDATE passkey_challenges SET consumed = 1 WHERE id = ?", (row["id"],))
        raise ApiError("passkey_expired")
    expected_user = row.get("user_id")
    if user_id is not None and expected_user is not None and int(expected_user) != int(user_id):
        raise ApiError("passkey_expired")
    updated = db.db.execute_rowcount(
        "UPDATE passkey_challenges SET consumed = 1 WHERE id = ? AND consumed = 0",
        (row["id"],),
    )
    if updated == 0:
        raise ApiError("passkey_expired")
    return b64url_decode(str(row["challenge"]))


def _credential_id(credential: Any) -> str:
    if not isinstance(credential, dict):
        raise ApiError("passkey_failed")
    raw = credential.get("rawId") or credential.get("id") or ""
    return str(raw)


def _transports(credential: Any) -> str:
    if not isinstance(credential, dict):
        return ""
    response = credential.get("response")
    values = []
    if isinstance(response, dict):
        values = response.get("transports") or []
    if not values:
        values = credential.get("transports") or []
    if not isinstance(values, list):
        return ""
    allowed = {"usb", "nfc", "ble", "internal", "hybrid", "smart-card", "cable"}
    cleaned = [str(item) for item in values if str(item) in allowed][:6]
    return ",".join(cleaned)


# ------------------------------------------------------------- registration
def begin_registration(
    user: dict[str, Any], password: str, label: str, password_verified: bool = False
) -> dict[str, Any]:
    _require_enabled()
    _require_password(user, password, password_verified)
    if count_for_user(int(user["id"])) >= MAX_PASSKEYS_PER_USER:
        raise ApiError("passkey_limit")
    existing = db.db.query_all(
        "SELECT credential_id FROM passkeys WHERE user_id = ?", (user["id"],)
    )
    exclude = []
    for row in existing:
        try:
            exclude.append(PublicKeyCredentialDescriptor(id=b64url_decode(row["credential_id"])))
        except Exception:
            continue
    rid, challenge = _new_challenge("register", int(user["id"]))
    options = generate_registration_options(
        rp_id=rp_id(),
        rp_name=str(config.cfg()["brand"].get("name") or "LynkAuth"),
        user_name=str(user.get("username") or ""),
        user_id=str(user["id"]).encode("utf-8"),
        user_display_name=str(user.get("nickname") or user.get("username") or ""),
        challenge=challenge,
        # Some authenticators refuse `residentKey: required` with NotAllowed
        # and never show a prompt; `preferred` still creates a discoverable
        # credential when the device supports it.
        exclude_credentials=exclude or None,
        timeout=180_000,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
    )
    return {"rid": rid, "options": options_to_json_dict(options), "label": label[:64]}


def finish_registration(
    user: dict[str, Any], rid: str, credential: Any, label: str
) -> dict[str, Any]:
    _require_enabled()
    challenge = _consume_challenge(rid, "register", int(user["id"]))
    try:
        verified = verify_registration_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=rp_id(),
            expected_origin=expected_origin(),
            require_user_verification=False,
        )
    except Exception as exc:
        print(f"[LynkAuth] passkey registration rejected: {exc}", flush=True)
        raise ApiError("passkey_failed") from exc

    credential_id = b64url_encode(verified.credential_id)
    owner = db.db.query_one(
        "SELECT user_id FROM passkeys WHERE credential_id = ?", (credential_id,)
    )
    if owner:
        raise ApiError(
            "passkey_claimed" if int(owner["user_id"]) != int(user["id"]) else "passkey_exists"
        )
    now = now_ts()
    db.db.execute(
        """
        INSERT INTO passkeys
            (user_id, credential_id, public_key, sign_count, transports, aaguid,
             label, backed_up, created_at, last_used_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
        """,
        (
            user["id"],
            credential_id,
            b64url_encode(verified.credential_public_key),
            int(verified.sign_count or 0),
            _transports(credential),
            str(verified.aaguid or "")[:64],
            (label or "").strip()[:64],
            1 if verified.credential_backed_up else 0,
            now,
        ),
    )
    row = db.db.query_one(
        "SELECT * FROM passkeys WHERE credential_id = ?", (credential_id,)
    )
    return public_row(row or {})


# ----------------------------------------------------------- authentication
def begin_authentication() -> dict[str, Any]:
    _require_enabled()
    rid, challenge = _new_challenge("login", None)
    options = generate_authentication_options(
        rp_id=rp_id(),
        challenge=challenge,
        timeout=180_000,
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    return {"rid": rid, "options": options_to_json_dict(options)}


def finish_authentication(rid: str, credential: Any) -> tuple[dict[str, Any], bool]:
    """Return ``(user, user_verified)`` after validating an assertion."""
    _require_enabled()
    credential_id = _credential_id(credential)
    if not credential_id:
        raise ApiError("passkey_failed")
    row = db.db.query_one("SELECT * FROM passkeys WHERE credential_id = ?", (credential_id,))
    if not row:
        raise ApiError("passkey_unknown")
    challenge = _consume_challenge(rid, "login", int(row["user_id"]))
    try:
        verified = verify_authentication_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=rp_id(),
            expected_origin=expected_origin(),
            credential_public_key=b64url_decode(str(row["public_key"])),
            credential_current_sign_count=int(row.get("sign_count") or 0),
            require_user_verification=False,
        )
    except Exception as exc:
        print(f"[LynkAuth] passkey assertion rejected: {exc}", flush=True)
        raise ApiError("passkey_failed") from exc

    stored = int(row.get("sign_count") or 0)
    if verified.new_sign_count and verified.new_sign_count <= stored:
        # A counter that does not advance hints at a cloned authenticator.
        raise ApiError("passkey_failed")

    now = now_ts()
    db.db.execute(
        "UPDATE passkeys SET sign_count = ?, last_used_at = ?, backed_up = ? WHERE id = ?",
        (
            int(verified.new_sign_count or stored),
            now,
            1 if verified.credential_backed_up else 0,
            row["id"],
        ),
    )
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (row["user_id"],))
    if not user:
        raise ApiError("passkey_unknown")
    if user.get("status") != "active":
        raise ApiError("account_disabled")
    return user, bool(verified.user_verified)


# ------------------------------------------------------------------ manage
def rename(user: dict[str, Any], passkey_id: int, label: str) -> dict[str, Any]:
    row = db.db.query_one(
        "SELECT * FROM passkeys WHERE id = ? AND user_id = ?", (passkey_id, user["id"])
    )
    if not row:
        raise ApiError("not_found")
    db.db.execute(
        "UPDATE passkeys SET label = ? WHERE id = ?", ((label or "").strip()[:64], passkey_id)
    )
    return public_row({**row, "label": (label or "").strip()[:64]})


def delete(
    user: dict[str, Any], passkey_id: int, password: str, password_verified: bool = False
) -> None:
    row = db.db.query_one(
        "SELECT * FROM passkeys WHERE id = ? AND user_id = ?", (passkey_id, user["id"])
    )
    if not row:
        raise ApiError("not_found")
    _require_password(user, password, password_verified)
    remaining = count_for_user(int(user["id"]))
    if (
        remaining <= 1
        and not user.get("password_hash")
        and not user.get("email_verified")
    ):
        raise ApiError("last_login_method")
    db.db.execute("DELETE FROM passkeys WHERE id = ?", (passkey_id,))
