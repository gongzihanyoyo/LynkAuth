"""Account deletion shared by the self-service flow, the admin API and the
background grace-period worker."""

from __future__ import annotations

import time
from typing import Any

from . import config, db, media_store

# Must match the strings in frontend/js/i18n/*.js exactly.
CONFIRM_SENTENCES = {
    "zh-CN": "我已了解账号注销相关规则与风险，确认申请注销账号。",
    "en": "I understand the risks and confirm that I want to delete my account.",
}


def confirm_sentence(locale: str) -> str:
    return CONFIRM_SENTENCES.get(locale) or CONFIRM_SENTENCES["en"]


def delete_user(user_id: int, purge_audit: bool | None = None) -> str:
    """Remove every trace of an account and return its username."""
    user = db.db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if not user:
        return ""
    username = str(user["username"])
    if purge_audit is None:
        purge_audit = bool(config.cfg()["deletion"].get("purge_audit", True))
    with db.db.transaction() as tx:
        for table in (
            "user_avatars",
            "user_totp",
            "passkeys",
            "passkey_challenges",
            "login_devices",
            "login_challenges",
            "identities",
            "sessions",
            "authorizations",
            "access_tokens",
            "refresh_tokens",
            "announcement_dismissals",
            "device_codes",
        ):
            tx.execute(f"DELETE FROM {table} WHERE user_id = ?", (user_id,))
        tx.execute(
            "DELETE FROM recovery_codes WHERE subject_type = 'user' AND subject_id = ?",
            (user_id,),
        )
        if purge_audit:
            tx.execute(
                "DELETE FROM audit_logs WHERE actor_type = 'user' AND actor_id = ?",
                (user_id,),
            )
        tx.execute("DELETE FROM users WHERE id = ?", (user_id,))
    try:
        media_store.delete("avatar", user_id)
    except Exception:
        pass
    return username


def process_due_deletions() -> int:
    """Delete accounts whose grace period elapsed. Returns the number removed."""
    if not config.cfg().get("deletion", {}).get("enabled", True):
        return 0
    now = int(time.time())
    rows = db.db.query_all(
        "SELECT id FROM users WHERE deletion_due_at > 0 AND deletion_due_at <= ?", (now,)
    )
    removed = 0
    for row in rows:
        try:
            if delete_user(int(row["id"])):
                removed += 1
        except Exception as exc:  # keep the worker alive
            print(f"[LynkAuth] scheduled account deletion failed: {exc}", flush=True)
    return removed
