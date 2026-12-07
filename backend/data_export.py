"""Build a portable archive with everything LynkAuth knows about one account."""

from __future__ import annotations

import io
import json
import time
import zipfile
from typing import Any

from . import db, media_store, recovery, twofactor
from .utils import loads

README = """LynkAuth personal data export
============================

This archive contains the data stored about your account:

- profile.json        account, linked identities, authorized applications,
                      passkeys, sessions and known devices
- audit-logs.json     the audit entries attributed to your account
- avatar.*            your uploaded avatar, when present

Secrets are never exported: password hashes, TOTP secrets, recovery codes,
session tokens and OAuth client secrets are intentionally omitted.

Generated at {generated} (UTC).
"""


def _iso(ts: int) -> str:
    if not ts:
        return ""
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(int(ts))) + " UTC"


def build_archive(user: dict[str, Any]) -> tuple[str, bytes]:
    user_id = int(user["id"])
    identities = db.db.query_all(
        "SELECT provider_key, subject, display_name, email, created_at "
        "FROM identities WHERE user_id = ? ORDER BY id",
        (user_id,),
    )
    authorizations = db.db.query_all(
        """
        SELECT a.client_id, a.scope, a.created_at, a.updated_at, c.name
        FROM authorizations a LEFT JOIN clients c ON c.client_id = a.client_id
        WHERE a.user_id = ? ORDER BY a.updated_at DESC
        """,
        (user_id,),
    )
    sessions = db.db.query_all(
        "SELECT ip, user_agent, created_at, last_seen, expires_at, revoked "
        "FROM sessions WHERE user_id = ? ORDER BY id",
        (user_id,),
    )
    devices = db.db.query_all(
        "SELECT ip, user_agent, label, trusted, first_seen, last_seen "
        "FROM login_devices WHERE user_id = ? ORDER BY last_seen DESC",
        (user_id,),
    )
    passkeys = db.db.query_all(
        "SELECT label, created_at, last_used_at, backed_up FROM passkeys WHERE user_id = ?",
        (user_id,),
    )
    logs = db.db.query_all(
        """
        SELECT action, target, ip, location, user_agent, detail, created_at
        FROM audit_logs WHERE actor_type = 'user' AND actor_id = ?
        ORDER BY id DESC LIMIT 50000
        """,
        (user_id,),
    )
    totp = twofactor.public_state(user_id)
    profile = {
        "exported_at": _iso(int(time.time())),
        "account": {
            "id": user_id,
            "username": user.get("username"),
            "nickname": user.get("nickname") or "",
            "email": user.get("email") or "",
            "email_verified": bool(user.get("email_verified")),
            "locale": user.get("locale") or "",
            "status": user.get("status") or "",
            "created_at": _iso(int(user.get("created_at") or 0)),
            "updated_at": _iso(int(user.get("updated_at") or 0)),
            "deletion_requested_at": _iso(int(user.get("deletion_requested_at") or 0)),
            "deletion_due_at": _iso(int(user.get("deletion_due_at") or 0)),
        },
        "two_factor": {
            "enabled": bool(totp.get("enabled")),
            "confirmed_at": _iso(int(totp.get("confirmed_at") or 0)),
            "recovery_codes_remaining": recovery.remaining("user", user_id),
        },
        "identities": [
            {
                "provider": row["provider_key"],
                "display_name": row.get("display_name") or "",
                "email": row.get("email") or "",
                "linked_at": _iso(int(row.get("created_at") or 0)),
            }
            for row in identities
        ],
        "authorized_applications": [
            {
                "client_id": row["client_id"],
                "name": row.get("name") or row["client_id"],
                "scopes": str(row.get("scope") or "").split(),
                "authorized_at": _iso(int(row.get("created_at") or 0)),
                "last_used_at": _iso(int(row.get("updated_at") or 0)),
            }
            for row in authorizations
        ],
        "passkeys": [
            {
                "label": row.get("label") or "",
                "created_at": _iso(int(row.get("created_at") or 0)),
                "last_used_at": _iso(int(row.get("last_used_at") or 0)),
                "synced": bool(row.get("backed_up")),
            }
            for row in passkeys
        ],
        "sessions": [
            {
                "ip": row.get("ip") or "",
                "user_agent": row.get("user_agent") or "",
                "signed_in_at": _iso(int(row.get("created_at") or 0)),
                "last_seen_at": _iso(int(row.get("last_seen") or 0)),
                "expires_at": _iso(int(row.get("expires_at") or 0)),
                "revoked": bool(row.get("revoked")),
            }
            for row in sessions
        ],
        "known_devices": [
            {
                "ip": row.get("ip") or "",
                "user_agent": row.get("user_agent") or "",
                "label": row.get("label") or "",
                "trusted": bool(row.get("trusted")),
                "first_seen": _iso(int(row.get("first_seen") or 0)),
                "last_seen": _iso(int(row.get("last_seen") or 0)),
            }
            for row in devices
        ],
    }
    audit = [
        {
            "action": row["action"],
            "target": row.get("target") or "",
            "ip": row.get("ip") or "",
            "location": row.get("location") or "",
            "user_agent": row.get("user_agent") or "",
            "detail": loads(row.get("detail"), {}),
            "time": _iso(int(row.get("created_at") or 0)),
        }
        for row in logs
    ]

    stamp = time.strftime("%Y%m%d-%H%M%S")
    filename = f"lynkauth-export-{user.get('username') or user_id}-{stamp}.zip"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(
            "profile.json", json.dumps(profile, ensure_ascii=False, indent=2)
        )
        archive.writestr(
            "audit-logs.json", json.dumps(audit, ensure_ascii=False, indent=2)
        )
        archive.writestr("README.txt", README.format(generated=_iso(int(time.time()))))
        try:
            stored = media_store.load("avatar", user_id)
        except Exception:
            stored = None
        if stored:
            mime, raw = stored
            extension = {
                "image/png": "png",
                "image/jpeg": "jpg",
                "image/webp": "webp",
                "image/gif": "gif",
            }.get(mime, "bin")
            archive.writestr(f"avatar.{extension}", raw)
    return filename, buffer.getvalue()
