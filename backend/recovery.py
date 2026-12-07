"""Single-use recovery codes for TOTP-enabled accounts.

Codes are shown once, stored as keyed hashes, and consumed atomically. Both
regular users and the built-in administrator use the same table; the
administrator is ``subject_type='admin'`` with ``subject_id=0``.
"""

from __future__ import annotations

import secrets
from typing import Any

from . import cache, db, security
from .errors import ApiError
from .utils import now_ts

FAIL_LIMIT = 20
LOCK_SECONDS = 900

COUNT = 10
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _normalize(code: str) -> str:
    return "".join(ch for ch in str(code or "").upper() if ch.isalnum())


def _format(raw: str) -> str:
    return raw[:5] + "-" + raw[5:]


def _new_code() -> str:
    return _format("".join(secrets.choice(ALPHABET) for _ in range(10)))


def clear(subject_type: str, subject_id: int = 0) -> None:
    db.db.execute(
        "DELETE FROM recovery_codes WHERE subject_type = ? AND subject_id = ?",
        (subject_type, subject_id),
    )


def generate(subject_type: str, subject_id: int = 0) -> list[str]:
    """Replace every existing code with ten new ones and return them once."""
    clear(subject_type, subject_id)
    now = now_ts()
    codes: list[str] = []
    for _ in range(COUNT):
        code = _new_code()
        while db.db.query_one(
            "SELECT id FROM recovery_codes WHERE code_hash = ?",
            (security.hash_recovery_code(code),),
        ):
            code = _new_code()
        codes.append(code)
        db.db.execute(
            """
            INSERT INTO recovery_codes
                (subject_type, subject_id, code_hash, used, created_at, used_at)
            VALUES (?, ?, ?, 0, ?, 0)
            """,
            (subject_type, subject_id, security.hash_recovery_code(code), now),
        )
    return codes


def remaining(subject_type: str, subject_id: int = 0) -> int:
    row = db.db.query_one(
        "SELECT COUNT(*) AS n FROM recovery_codes "
        "WHERE subject_type = ? AND subject_id = ? AND used = 0",
        (subject_type, subject_id),
    )
    return int((row or {}).get("n") or 0)


def state(subject_type: str, subject_id: int = 0) -> dict[str, Any]:
    return {"remaining": remaining(subject_type, subject_id), "total": COUNT}


def verify(subject_type: str, subject_id: int, code: str) -> bool:
    """Consume a matching code. Returns False when it is unknown or already used."""
    lock_key = f"recovery-lock:{subject_type}:{subject_id}"
    fail_key = f"recovery-fail:{subject_type}:{subject_id}"
    if cache.cache.get(lock_key):
        raise ApiError("recovery_locked")
    normalized = _normalize(code)
    if len(normalized) != 10:
        return False
    hashed = security.hash_recovery_code(normalized)
    row = db.db.query_one(
        "SELECT id FROM recovery_codes WHERE subject_type = ? AND subject_id = ? "
        "AND code_hash = ? AND used = 0",
        (subject_type, subject_id, hashed),
    )
    if not row:
        count = cache.cache.incr(fail_key, LOCK_SECONDS)
        if count >= FAIL_LIMIT:
            cache.cache.set(lock_key, "1", LOCK_SECONDS)
            cache.cache.delete(fail_key)
            raise ApiError("recovery_locked")
        return False
    updated = db.db.execute_rowcount(
        "UPDATE recovery_codes SET used = 1, used_at = ? WHERE id = ? AND used = 0",
        (now_ts(), row["id"]),
    )
    if updated:
        cache.cache.delete(fail_key)
        cache.cache.delete(lock_key)
    return updated > 0
