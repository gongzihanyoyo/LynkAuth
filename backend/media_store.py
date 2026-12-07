"""Image storage abstraction: database rows or files under ``data/images``.

The administrator chooses the backend with ``storage.image_mode``. Reads fall
back to the other backend so switching the setting never makes existing images
disappear; writes remove the stale copy from the other backend.
"""

from __future__ import annotations

import base64
import io
from pathlib import Path
from typing import Literal

from . import config, db
from .utils import now_ts

Group = Literal["avatar", "brand", "channel", "client"]

MIME_EXTENSIONS = {
    "image/png": "png",
    "image/jpeg": "jpg",
    "image/webp": "webp",
    "image/gif": "gif",
}
EXTENSION_MIME = {value: key for key, value in MIME_EXTENSIONS.items()}
DIRECTORIES = {
    "avatar": "avatars",
    "brand": "brands",
    "channel": "channels",
    "client": "clients",
}


def mode() -> str:
    value = str(config.cfg().get("storage", {}).get("image_mode") or "database")
    return value if value in ("database", "filesystem") else "database"


def _root() -> Path:
    return config.manager.data_dir() / "images"


def _key(group: Group, key: str | int) -> str:
    value = str(key)
    if group == "avatar":
        if not value.isdigit():
            raise ValueError("invalid avatar key")
        return value
    limit = 24 if group in ("channel", "client") else 64
    if not value or len(value) > limit:
        raise ValueError("invalid image key")
    if any(char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-" for char in value):
        raise ValueError("invalid image key")
    return value


def _file_path(group: Group, key: str, extension: str) -> Path:
    return _root() / DIRECTORIES[group] / f"{key}.{extension}"


def _existing_file(group: Group, key: str) -> Path | None:
    for extension in EXTENSION_MIME:
        path = _file_path(group, key, extension)
        if path.is_file():
            return path
    return None


def _delete_files(group: Group, key: str) -> None:
    for extension in EXTENSION_MIME:
        path = _file_path(group, key, extension)
        try:
            if path.is_file():
                path.unlink()
        except OSError:
            pass


def _db_kind(group: Group, key: str) -> str:
    if group in ("channel", "client"):
        return f"{group}:{key}"
    return key


def _db_get(group: Group, key: str) -> tuple[str, bytes] | None:
    if group == "avatar":
        row = db.db.query_one(
            "SELECT mime, data FROM user_avatars WHERE user_id = ?", (int(key),)
        )
    else:
        row = db.db.query_one(
            "SELECT mime, data FROM brand_assets WHERE kind = ?", (_db_kind(group, key),)
        )
    if not row:
        return None
    try:
        return str(row["mime"]), base64.b64decode(str(row["data"]))
    except Exception:
        return None


def _db_put(group: Group, key: str, mime: str, data: bytes) -> None:
    encoded = base64.b64encode(data).decode("ascii")
    now = now_ts()
    if group == "avatar":
        if db.db.dialect == "mysql":
            db.db.execute(
                """
                INSERT INTO user_avatars (user_id, mime, data, updated_at)
                VALUES (?, ?, ?, ?)
                ON DUPLICATE KEY UPDATE mime = VALUES(mime), data = VALUES(data), updated_at = VALUES(updated_at)
                """,
                (int(key), mime, encoded, now),
            )
        else:
            db.db.execute(
                """
                INSERT INTO user_avatars (user_id, mime, data, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    mime = excluded.mime, data = excluded.data, updated_at = excluded.updated_at
                """,
                (int(key), mime, encoded, now),
            )
        return
    kind = _db_kind(group, key)
    if db.db.dialect == "mysql":
        db.db.execute(
            """
            INSERT INTO brand_assets (kind, mime, data, updated_at)
            VALUES (?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE mime = VALUES(mime), data = VALUES(data), updated_at = VALUES(updated_at)
            """,
            (kind, mime, encoded, now),
        )
    else:
        db.db.execute(
            """
            INSERT INTO brand_assets (kind, mime, data, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(kind) DO UPDATE SET
                mime = excluded.mime, data = excluded.data, updated_at = excluded.updated_at
            """,
            (kind, mime, encoded, now),
        )


def _db_delete(group: Group, key: str) -> None:
    if group == "avatar":
        db.db.execute("DELETE FROM user_avatars WHERE user_id = ?", (int(key),))
    else:
        db.db.execute("DELETE FROM brand_assets WHERE kind = ?", (_db_kind(group, key),))


def sanitize_image(mime: str, data: bytes) -> tuple[str, bytes]:
    """Decode and re-encode an image, stripping metadata and extra payloads.

    Magic-byte checks alone accept polyglot files and decompression bombs. When
    Pillow is present (it is a declared dependency) the image is fully decoded,
    limited to 4096x4096, reduced to its first frame and re-encoded.
    """
    try:
        from PIL import Image
    except Exception as exc:  # pragma: no cover - dependency missing
        # Never pass unvalidated bytes through: a deployment without Pillow
        # loses image uploads, not the upload filter.
        raise ValueError("image validation is unavailable") from exc
    try:
        with Image.open(io.BytesIO(data)) as probe:
            probe.verify()
        with Image.open(io.BytesIO(data)) as image:
            image.seek(0)
            width, height = image.size
            if width <= 0 or height <= 0 or width * height > 4096 * 4096:
                raise ValueError("image dimensions are not allowed")
            output = io.BytesIO()
            if mime == "image/jpeg":
                image.convert("RGB").save(output, "JPEG", quality=92, optimize=True)
            elif mime == "image/png":
                frame = image.convert("RGBA") if image.mode in ("P", "LA", "RGBA") else image.convert("RGB")
                frame.save(output, "PNG", optimize=True)
            elif mime == "image/webp":
                image.convert("RGB").save(output, "WEBP", quality=92, method=4)
            elif mime == "image/gif":
                image.convert("RGB").save(output, "GIF", save_all=False)
            else:
                raise ValueError("unsupported image type")
        return mime, output.getvalue()
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("invalid image") from exc


def save(group: Group, key: str | int, mime: str, data: bytes) -> None:
    key_text = _key(group, key)
    extension = MIME_EXTENSIONS.get(mime)
    if not extension:
        raise ValueError("unsupported image type")
    mime, data = sanitize_image(mime, data)
    if mode() == "filesystem":
        directory = _file_path(group, key_text, extension).parent
        directory.mkdir(parents=True, exist_ok=True)
        _delete_files(group, key_text)
        _file_path(group, key_text, extension).write_bytes(data)
        _db_delete(group, key_text)
        return
    _db_put(group, key_text, mime, data)
    _delete_files(group, key_text)


def load(group: Group, key: str | int) -> tuple[str, bytes] | None:
    key_text = _key(group, key)
    if mode() == "filesystem":
        path = _existing_file(group, key_text)
        if path:
            mime = EXTENSION_MIME.get(path.suffix.lstrip(".").lower())
            if mime:
                try:
                    return mime, path.read_bytes()
                except OSError:
                    pass
        return _db_get(group, key_text)
    row = _db_get(group, key_text)
    if row:
        return row
    path = _existing_file(group, key_text)
    if path:
        mime = EXTENSION_MIME.get(path.suffix.lstrip(".").lower())
        if mime:
            try:
                return mime, path.read_bytes()
            except OSError:
                pass
    return None


def delete(group: Group, key: str | int) -> None:
    key_text = _key(group, key)
    _db_delete(group, key_text)
    _delete_files(group, key_text)

