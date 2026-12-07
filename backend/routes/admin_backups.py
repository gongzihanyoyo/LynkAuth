"""Full backup archive creation, listing, download and restore."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import shutil
import zipfile
from pathlib import Path
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

from .. import auth, backup, cache, config, db, security
from ..errors import ApiError
from ..utils import now_ts
from ..version import VERSION
from .admin_util import confirm_admin_password, record_admin

router = APIRouter(
    prefix="/api/admin",
    tags=["admin"],
    dependencies=[Depends(auth.require_admin)],
)

BACKUP_RE = re.compile(r"^lynkauth-backup-\d{8}-\d{6}(-\d+)?\.zip$")


class RestorePayload(BaseModel):
    name: str = ""
    confirm: str = ""
    password: str = ""
    admin_password: str = ""


class DeletePayload(BaseModel):
    password: str = ""


class DownloadPayload(BaseModel):
    password: str = ""


class InspectPayload(BaseModel):
    password: str = ""
    admin_password: str = ""


class BatchBackupPayload(BaseModel):
    names: list[str] = []
    password: str = ""


def _resolve(name: str) -> Path:
    if not BACKUP_RE.match(name or ""):
        raise ApiError("backup_not_found")
    path = (backup.backup_dir() / name).resolve()
    if path.parent != backup.backup_dir().resolve() or not path.is_file():
        raise ApiError("backup_not_found")
    return path


def _public_settings(unlocked: bool = False) -> dict[str, Any]:
    settings = copy.deepcopy(config.cfg()["backup"])
    password = str(settings.get("password") or "")
    settings["password_set"] = bool(password)
    if not unlocked:
        settings["password"] = ""
    webdav = settings.get("webdav")
    if isinstance(webdav, dict):
        settings["webdav_password_set"] = bool(webdav.get("password"))
        if not unlocked:
            webdav["password"] = ""
    s3 = settings.get("s3")
    if isinstance(s3, dict):
        settings["s3_secret_set"] = bool(s3.get("secret_key"))
        if not unlocked:
            s3["secret_key"] = ""
    return settings


@router.get("/backups")
def list_backups(request: Request) -> dict[str, Any]:
    session = auth.require_admin(request)
    unlocked = auth.unlock_token_valid(
        session.get("id", ""), request.headers.get("x-unlock-token")
    )
    files = sorted(
        backup.backup_dir().glob("lynkauth-backup-*.zip"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return {
        "backups": [backup.file_info(path) for path in files if BACKUP_RE.match(path.name)],
        "database": db.db.dialect,
        "settings": _public_settings(unlocked),
        "version": VERSION,
    }


@router.post("/backups")
def create_backup(request: Request, background: BackgroundTasks) -> dict[str, Any]:
    cfg = config.cfg()["backup"]
    try:
        info = backup.create_backup(
            cfg.get("scope", {}),
            origin="manual",
            password=str(cfg.get("password") or ""),
        )
    except ValueError as exc:
        raise ApiError("backup_scope_empty") from exc
    except RuntimeError as exc:
        raise ApiError("backup_failed", message=str(exc)[:300]) from exc
    destination, error = backup.upload(Path(backup.backup_dir() / info["name"]), cfg)
    info.update({"destination": destination, "upload_error": error})
    record_admin(
        request,
        background,
        "admin.backup_create",
        target=info["name"],
        detail={
            "scope": cfg.get("scope"),
            "destination": destination,
            "size": info["size"],
            "encrypted": bool(cfg.get("password")),
            "error": error,
        },
    )
    return {"ok": True, "backup": info}


@router.post("/backups/{name}/download")
def download_backup(
    name: str,
    payload: DownloadPayload,
    request: Request,
    background: BackgroundTasks,
) -> FileResponse:
    """Download a full archive only after a fresh password confirmation."""
    confirm_admin_password(request, payload.password)
    path = _resolve(name)
    record_admin(request, background, "admin.backup_download", target=name)
    return FileResponse(path, media_type="application/zip", filename=name)


def _config_summary(section: dict[str, Any]) -> dict[str, Any]:
    cfg = section or {}
    server = cfg.get("server") or {}
    database = cfg.get("database") or {}
    mysql = database.get("mysql") or {}
    email = cfg.get("email") or {}
    smtp = email.get("smtp") or {}
    session = cfg.get("session") or {}
    captcha = cfg.get("captcha") or {}
    applications = cfg.get("applications") or {}
    return {
        "server.issuer": server.get("issuer") or "",
        "server.enforce_host": bool(server.get("enforce_host", False)),
        "database.type": database.get("type") or "",
        "database.mysql.host": mysql.get("host") or "",
        "database.mysql.database": mysql.get("database") or "",
        "email.enabled": bool(email.get("enabled")),
        "email.mode": email.get("mode") or "",
        "email.from_address": email.get("from_address") or "",
        "email.smtp.host": smtp.get("host") or "",
        "session.ttl_hours": int(session.get("ttl_hours") or 0),
        "captcha.provider": captcha.get("provider") or "none",
        "applications.enabled": bool(applications.get("enabled")),
        "passkey.enabled": bool((cfg.get("passkey") or {}).get("enabled", True)),
        "mcp.enabled": bool((cfg.get("mcp") or {}).get("enabled")),
    }


@router.post("/backups/{name}/inspect")
def inspect_backup(
    name: str,
    payload: InspectPayload,
    request: Request,
    background: BackgroundTasks,
) -> dict[str, Any]:
    """Describe an archive and show key config differences before a restore."""
    confirm_admin_password(request, payload.admin_password)
    path = _resolve(name)
    if backup.archive_encrypted(path) and not payload.password:
        raise ApiError("backup_password_required")
    try:
        archive = backup.open_archive(path, payload.password)
    except Exception as exc:
        raise ApiError("restore_failed", message="The archive could not be opened.") from exc
    with archive:
        try:
            manifest = json.loads(archive.read("manifest.json"))
        except (KeyError, RuntimeError, ValueError, NotImplementedError, zipfile.BadZipFile) as exc:
            raise ApiError("restore_failed", message="The backup password is incorrect.") from exc
        if not isinstance(manifest, dict) or manifest.get("format") != backup.MANIFEST_FORMAT:
            raise ApiError("restore_failed", message="Not a LynkAuth backup archive")
        if not backup.verify_manifest(manifest, payload.password):
            raise ApiError("restore_failed", message="The backup manifest signature is invalid.")
        incoming: dict[str, Any] = {}
        if "config.json" in set(archive.namelist()):
            try:
                incoming = json.loads(archive.read("config.json"))
            except Exception:
                incoming = {}
        current = _config_summary(config.cfg())
        candidate = _config_summary(incoming if isinstance(incoming, dict) else {})
        diff = [
            {
                "key": key,
                "current": current.get(key),
                "incoming": candidate.get(key),
                "changed": current.get(key) != candidate.get(key),
            }
            for key in current
        ]
    record_admin(request, background, "admin.backup_inspect", target=name)
    return {
        "manifest": {
            "version": manifest.get("version") or "",
            "created_at": int(manifest.get("created_at") or 0),
            "scope": manifest.get("scope") or {},
            "counts": manifest.get("counts") or {},
            "database": manifest.get("database") or "",
            "encrypted": bool(manifest.get("encrypted")),
            "signed": bool(manifest.get("signature")),
        },
        "config_diff": diff,
    }


@router.post("/backups/batch-delete")
def batch_delete_backups(
    payload: BatchBackupPayload, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    confirm_admin_password(request, payload.password)
    names = [str(item or "") for item in payload.names[:100] if str(item or "").strip()]
    if not names:
        raise ApiError("validation_failed", params={"field": "names"})
    deleted: list[str] = []
    for name in names:
        path = _resolve(name)
        path.unlink()
        deleted.append(name)
    record_admin(
        request,
        background,
        "admin.backup_batch_delete",
        detail={"names": deleted},
    )
    return {"ok": True, "deleted": deleted}


@router.delete("/backups/{name}")
def delete_backup(
    name: str,
    request: Request,
    background: BackgroundTasks,
    payload: DeletePayload | None = None,
) -> dict[str, Any]:
    confirm_admin_password(request, payload.password if payload else "")
    path = _resolve(name)
    path.unlink()
    record_admin(request, background, "admin.backup_delete", target=name)
    return {"ok": True}


def _restore_database(payload: dict[str, Any]) -> dict[str, int]:
    tables = payload.get("tables")
    if not isinstance(tables, dict):
        raise ApiError("restore_failed", message="Backup has no table data")
    prepared: list[tuple[str, list[str], list[tuple]]] = []
    for table in db.TABLE_NAMES:
        rows = tables.get(table, [])
        if not isinstance(rows, list):
            raise ApiError("restore_failed", message=f"Invalid data for table {table}")
        columns = db.db.table_columns(table)
        present: set[str] = set()
        for raw in rows:
            if isinstance(raw, dict):
                present.update(raw.keys())
        backup_columns = [column for column in columns if column in present]
        normalized = [
            tuple(raw.get(column) for column in backup_columns)
            for raw in rows
            if isinstance(raw, dict)
        ]
        prepared.append((table, backup_columns, normalized))
    counts: dict[str, int] = {}
    with db.db.transaction() as tx:
        for table in db.TABLE_NAMES:
            tx.execute(f"DELETE FROM {table}")
        for table, columns, rows in prepared:
            counts[table] = len(rows)
            if not rows or not columns:
                continue
            placeholders = ", ".join(["?"] * len(columns))
            statement = f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({placeholders})"
            for start in range(0, len(rows), 200):
                tx.executemany(statement, rows[start : start + 200])
    return counts


def _restore_data(archive, root: Path, checksums: dict[str, str]) -> int:
    restored = 0
    for item in archive.infolist():
        if item.is_dir() or not item.filename.startswith("data/"):
            continue
        relative = item.filename[len("data/") :]
        if not relative or relative.startswith(("backups/", "logs/", "geoip/")):
            continue
        if relative in ("config.json",) or relative.endswith(
            (".db", "-wal", "-shm", "-journal")
        ):
            # Never let a backup overwrite the live SQLite file, its sidecars
            # or config.json: those are restored through validated code paths.
            continue
        target = (root / relative).resolve()
        if root not in target.parents and target != root:
            continue
        raw = archive.read(item)
        expected = checksums.get(item.filename)
        if not expected or hashlib.sha256(raw).hexdigest() != expected:
            raise ApiError(
                "restore_failed", message=f"Checksum mismatch for {item.filename}"
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        restored += 1
    return restored


def _snapshot() -> tuple[Path | None, Path | None]:
    """Copy the live database and config aside before a restore."""
    stamp = now_ts()
    directory = backup.backup_dir()
    directory.mkdir(parents=True, exist_ok=True)
    sqlite_copy: Path | None = None
    db_cfg = config.cfg()["database"]
    if db_cfg.get("type") == "sqlite":
        name = Path(str(db_cfg.get("sqlite_path") or "sqlite.db")).name or "sqlite.db"
        source = (config.manager.data_dir() / name).resolve()
        if source.is_file():
            sqlite_copy = directory / f"pre-restore-{stamp}.db"
            shutil.copy2(source, sqlite_copy)
    config_copy: Path | None = None
    if config.CONFIG_PATH.is_file():
        config_copy = directory / f"pre-restore-{stamp}.config.json"
        shutil.copy2(config.CONFIG_PATH, config_copy)
    return sqlite_copy, config_copy


def _merge_root_trust(raw: bytes) -> bytes:
    """Restore a backup config without letting it replace the trust anchors."""
    try:
        incoming = json.loads(raw)
    except ValueError as exc:
        raise ApiError("restore_failed", message="Backup config.json is invalid") from exc
    if not isinstance(incoming, dict):
        raise ApiError("restore_failed", message="Backup config.json is invalid")
    local = config.cfg()
    incoming["jwt"] = copy.deepcopy(local.get("jwt", {}))
    security_section = incoming.get("security")
    if not isinstance(security_section, dict):
        security_section = {}
    security_section["secret_key"] = str(local.get("security", {}).get("secret_key") or "")
    incoming["security"] = security_section
    admin_section = incoming.get("admin")
    if not isinstance(admin_section, dict):
        admin_section = {}
    admin_section["password_hash"] = str(local.get("admin", {}).get("password_hash") or "")
    admin_section["totp_secret"] = str(local.get("admin", {}).get("totp_secret") or "")
    admin_section["totp_enabled"] = bool(local.get("admin", {}).get("totp_enabled"))
    admin_section["totp_last_counter"] = int(local.get("admin", {}).get("totp_last_counter") or 0)
    admin_section["totp_confirmed_at"] = int(local.get("admin", {}).get("totp_confirmed_at") or 0)
    incoming["admin"] = admin_section
    return json.dumps(incoming, ensure_ascii=False, indent=2).encode("utf-8") + b"\n"


@router.post("/backups/restore")
def restore_backup(
    payload: RestorePayload, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    confirm_admin_password(request, payload.admin_password)
    if payload.confirm != "RESTORE":
        raise ApiError("validation_failed", params={"field": "confirm"})
    path = _resolve(payload.name)
    if backup.archive_encrypted(path) and not payload.password:
        raise ApiError("backup_password_required")
    try:
        archive = backup.open_archive(path, payload.password)
    except Exception as exc:
        raise ApiError("restore_failed", message=f"Backup file could not be opened: {exc}") from exc
    snapshot_db: Path | None = None
    snapshot_config: Path | None = None
    with archive:
        try:
            manifest = json.loads(archive.read("manifest.json"))
        except (KeyError, RuntimeError, ValueError, NotImplementedError, zipfile.BadZipFile) as exc:
            raise ApiError(
                "restore_failed",
                message="The archive could not be read; check the backup password.",
            ) from exc
        if not isinstance(manifest, dict) or manifest.get("format") != backup.MANIFEST_FORMAT:
            raise ApiError("restore_failed", message="Not a LynkAuth backup archive")
        if not backup.verify_manifest(manifest, payload.password):
            raise ApiError("restore_failed", message="The backup manifest signature is invalid.")
        names = set(archive.namelist())
        checksums = manifest.get("checksums") if isinstance(manifest.get("checksums"), dict) else {}
        if not checksums:
            raise ApiError("restore_failed", message="The archive has no integrity metadata.")

        def read_checked(name: str) -> bytes:
            try:
                data = archive.read(name)
            except (KeyError, RuntimeError, NotImplementedError) as exc:
                raise ApiError(
                    "restore_failed",
                    message=f"{name} could not be read; check the backup password.",
                ) from exc
            expected = checksums.get(name)
            if not expected:
                raise ApiError("restore_failed", message=f"{name} is not covered by the manifest")
            if hashlib.sha256(data).hexdigest() != expected:
                raise ApiError("restore_failed", message=f"Checksum mismatch for {name}")
            return data

        snapshot_db, snapshot_config = _snapshot()

        config_restored = False
        try:
            if "config.json" in names:
                raw = _merge_root_trust(read_checked("config.json"))
                backup_path = config.CONFIG_PATH.with_suffix(".json.pre-restore")
                if config.CONFIG_PATH.is_file():
                    shutil.copy2(config.CONFIG_PATH, backup_path)
                config.CONFIG_PATH.write_bytes(raw)
                config.reload()
                db.db.configure(config.cfg()["database"])
                db.db.init_schema()
                config_restored = True

            counts: dict[str, int] = {}
            if "database.json" in names:
                dump = json.loads(read_checked("database.json"))
                expected_rows = manifest.get("rows") if isinstance(manifest.get("rows"), dict) else {}
                actual_rows = {
                    table: len(items)
                    for table, items in (dump.get("tables") or {}).items()
                    if isinstance(items, list)
                }
                for table, expected in expected_rows.items():
                    if int(expected) != int(actual_rows.get(table, 0)):
                        raise ApiError(
                            "restore_failed",
                            message=f"Row count mismatch for table {table}",
                        )
                counts = _restore_database(dump)

            files = _restore_data(
                archive, config.manager.data_dir().resolve(), checksums
            )
        except Exception:
            # The database restore is transactional, but config.json is written
            # outside it. Put the original file back so a failed restore is a
            # no-op instead of a half-switched instance.
            if config_restored and snapshot_config and snapshot_config.is_file():
                try:
                    shutil.copy2(snapshot_config, config.CONFIG_PATH)
                    config.reload()
                except Exception:
                    pass
            raise

    db.db.execute("UPDATE sessions SET revoked = 1")
    cache.cache.clear()
    record_admin(
        request,
        background,
        "admin.backup_restore",
        target=path.name,
        detail={
            "tables": counts,
            "files": files,
            "config": config_restored,
            "snapshot": snapshot_db.name if snapshot_db else "",
        },
    )
    return {
        "ok": True,
        "relogin_required": True,
        "tables": counts,
        "files": files,
        "config_restored": config_restored,
        "snapshot": snapshot_db.name if snapshot_db else "",
    }
