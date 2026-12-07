"""Full backups: configuration, database and data directory, local or remote."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import zipfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import httpx

from . import config, db, netguard
from .utils import now_ts
from .version import VERSION

MANIFEST_FORMAT = "lynkauth-backup"
MANIFEST_VERSION = 3


def _zip_writer(path: Path, password: str):
    """Open a zip for writing, encrypted with AES-256 when a password is set."""
    if password:
        try:
            import pyzipper
        except Exception as exc:  # pragma: no cover - dependency missing
            raise RuntimeError("pyzipper is required for encrypted backups") from exc
        handle = pyzipper.AESZipFile(
            path, "w", compression=zipfile.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        )
        handle.setpassword(password.encode("utf-8"))
        return handle
    return zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, allowZip64=True)


def open_archive(path: Path, password: str = ""):
    """Open a backup zip for reading; supports plain and AES-encrypted files."""
    try:
        import pyzipper
    except Exception:
        pyzipper = None  # type: ignore
    if pyzipper is not None:
        handle = pyzipper.AESZipFile(path, "r")
        if password:
            handle.setpassword(password.encode("utf-8"))
        return handle
    return zipfile.ZipFile(path, "r")


def _signature_key(password: str) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), b"lynkauth-backup-manifest-v3", 120_000
    )


def manifest_signature(manifest: dict[str, Any], password: str) -> str:
    """HMAC over the integrity-relevant manifest fields.

    The checksums alone are not anchored: an attacker who can rewrite the zip
    can rewrite both the file and its checksum. When a backup password is set
    the same secret keys a signature over the manifest, so a forged archive is
    rejected before it touches the live database.
    """
    payload = {
        key: manifest.get(key)
        for key in (
            "format",
            "format_version",
            "created_at",
            "scope",
            "counts",
            "rows",
            "checksums",
            "database",
        )
    }
    encoded = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8")
    return hmac.new(_signature_key(password), encoded, hashlib.sha256).hexdigest()


def verify_manifest(manifest: dict[str, Any], password: str) -> bool:
    signature = str(manifest.get("signature") or "")
    encrypted = bool(manifest.get("encrypted"))
    if not signature:
        # Plain archives have no secret to key a signature with; their checksums
        # are still checked file by file. An encrypted archive without a
        # signature cannot be authenticated, so refuse it.
        return not encrypted
    if not password:
        return False
    return hmac.compare_digest(signature, manifest_signature(manifest, password))


def archive_encrypted(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path, "r") as archive:
            for info in archive.infolist():
                if info.flag_bits & 0x1:
                    return True
    except Exception:
        return False
    return False


def backup_dir() -> Path:
    directory = config.manager.data_dir() / "backups"
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _sqlite_file() -> Path | None:
    cfg = config.cfg()["database"]
    if cfg.get("type") != "sqlite":
        return None
    name = Path(str(cfg.get("sqlite_path") or "sqlite.db")).name or "sqlite.db"
    return (config.manager.data_dir() / name).resolve()


def _database_dump() -> dict[str, Any]:
    tables: dict[str, list[dict[str, Any]]] = {}
    for table in db.TABLE_NAMES:
        tables[table] = db.db.query_all(f"SELECT * FROM {table}")
    return {
        "database": db.db.dialect,
        "created_at": now_ts(),
        "tables": tables,
    }


def _data_files() -> list[tuple[Path, str]]:
    root = config.manager.data_dir()
    skip_roots = {"backups", "geoip", "logs"}
    sqlite_file = _sqlite_file()
    entries: list[tuple[Path, str]] = []
    if not root.is_dir():
        return entries
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        try:
            relative = path.relative_to(root)
        except ValueError:
            continue
        if relative.parts and relative.parts[0] in skip_roots:
            continue
        if path.name.endswith((".tmp", ".mmdb")):
            continue
        if sqlite_file and (
            path.resolve() == sqlite_file
            or path.name.startswith(sqlite_file.name + "-")
        ):
            # SQLite keeps -wal/-shm/-journal next to the database; copying
            # them into an archive would also make a live restore fail.
            continue
        entries.append((path, "data/" + relative.as_posix()))
    return entries


def create_backup(
    scope: dict[str, Any], origin: str = "manual", password: str = ""
) -> dict[str, Any]:
    scope = {
        "config": bool(scope.get("config")),
        "database": bool(scope.get("database")),
        "data": bool(scope.get("data")),
    }
    if not any(scope.values()):
        raise ValueError("empty backup scope")
    directory = backup_dir()
    stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
    name = f"lynkauth-backup-{stamp}.zip"
    path = directory / name
    counter = 1
    while path.exists():
        counter += 1
        name = f"lynkauth-backup-{stamp}-{counter}.zip"
        path = directory / name
    tmp = path.with_suffix(".tmp")
    counts = {"config": 0, "database": 0, "data": 0}
    checksums: dict[str, str] = {}
    rows: dict[str, int] = {}
    try:
        with _zip_writer(tmp, password) as archive:
            if scope["config"]:
                raw = config.CONFIG_PATH.read_bytes() if config.CONFIG_PATH.is_file() else b"{}"
                archive.writestr("config.json", raw)
                counts["config"] = 1
                checksums["config.json"] = hashlib.sha256(raw).hexdigest()
            if scope["database"]:
                dump = _database_dump()
                payload = json.dumps(dump, ensure_ascii=False, default=str).encode("utf-8")
                archive.writestr("database.json", payload)
                counts["database"] = len(dump["tables"])
                rows = {table: len(items) for table, items in dump["tables"].items()}
                checksums["database.json"] = hashlib.sha256(payload).hexdigest()
            if scope["data"]:
                for file_path, arcname in _data_files():
                    archive.write(file_path, arcname)
                    counts["data"] += 1
                    try:
                        checksums[arcname] = hashlib.sha256(
                            file_path.read_bytes()
                        ).hexdigest()
                    except OSError:
                        checksums.pop(arcname, None)
            manifest = {
                "format": MANIFEST_FORMAT,
                "format_version": MANIFEST_VERSION,
                "product": "LynkAuth",
                "version": VERSION,
                "created_at": now_ts(),
                "scope": scope,
                "counts": counts,
                "rows": rows,
                "checksums": checksums,
                "encrypted": bool(password),
                "database": db.db.dialect,
                "origin": origin,
            }
            if password:
                manifest["signature"] = manifest_signature(manifest, password)
            archive.writestr(
                "manifest.json",
                json.dumps(manifest, ensure_ascii=False, indent=2),
            )
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
    info = file_info(path)
    info["origin"] = origin
    return info


def file_info(path: Path) -> dict[str, Any]:
    stat = path.stat()
    return {"name": path.name, "size": stat.st_size, "created_at": int(stat.st_mtime)}


# ------------------------------------------------------------------ remote
def _path_join(*parts: str) -> str:
    return "/".join(str(part).strip("/") for part in parts if str(part or "").strip("/"))


def upload_webdav(path: Path, cfg: dict[str, Any]) -> str:
    base = str(cfg.get("url") or "").rstrip("/")
    if not base:
        raise RuntimeError("WebDAV URL is not configured")
    folder = _path_join(str(cfg.get("path") or "lynkauth"))
    url = f"{base}/{folder}/"
    auth = None
    if cfg.get("username"):
        auth = (str(cfg.get("username")), str(cfg.get("password") or ""))
    headers = {"Content-Type": "application/zip"}
    data = path.read_bytes()
    try:
        netguard.ensure_public(base)
    except netguard.BlockedDestination as exc:
        raise RuntimeError("WebDAV destination is not allowed") from exc
    with httpx.Client(
        timeout=120, follow_redirects=netguard.follow_redirects()
    ) as client:
        response = client.put(
            base + "/" + folder + "/" + quote(path.name), content=data, auth=auth, headers=headers
        )
        if response.status_code in (404, 409):
            for part in folder.split("/"):
                if not part:
                    continue
                client.request("MKCOL", f"{base}/{part}/", auth=auth)
                base = f"{base}/{part}"
            response = client.put(
                base + "/" + quote(path.name), content=data, auth=auth, headers=headers
            )
    if response.status_code >= 400:
        raise RuntimeError(f"WebDAV upload failed ({response.status_code})")
    return "webdav"


def _sign(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def upload_s3(path: Path, cfg: dict[str, Any]) -> str:
    bucket = str(cfg.get("bucket") or "")
    access = str(cfg.get("access_key") or "")
    secret = str(cfg.get("secret_key") or "")
    if not bucket or not access or not secret:
        raise RuntimeError("S3 credentials are incomplete")
    region = str(cfg.get("region") or "us-east-1")
    endpoint = str(cfg.get("endpoint") or f"https://s3.{region}.amazonaws.com").rstrip("/")
    try:
        netguard.ensure_public(endpoint)
    except netguard.BlockedDestination as exc:
        raise RuntimeError("S3 destination is not allowed") from exc
    key = _path_join(str(cfg.get("prefix") or "lynkauth"), path.name)
    parsed = urlparse(endpoint)
    host = parsed.netloc
    path_style = bool(cfg.get("path_style", True))
    if path_style:
        uri_path = f"/{bucket}/{key}"
        url = f"{parsed.scheme}://{host}{uri_path}"
    else:
        host = f"{bucket}.{host}"
        uri_path = f"/{key}"
        url = f"{parsed.scheme}://{host}{uri_path}"

    payload = path.read_bytes()
    payload_hash = hashlib.sha256(payload).hexdigest()
    amz_date = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    date_stamp = amz_date[:8]
    canonical_uri = "/".join(quote(part) for part in uri_path.split("/"))
    canonical_headers = (
        f"host:{host}\n"
        f"x-amz-content-sha256:{payload_hash}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_request = (
        f"PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    )
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = (
        "AWS4-HMAC-SHA256\n"
        + amz_date
        + "\n"
        + scope
        + "\n"
        + hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    )
    signing_key = _sign(
        _sign(_sign(_sign(("AWS4" + secret).encode("utf-8"), date_stamp), region), "s3"),
        "aws4_request",
    )
    signature = hmac.new(
        signing_key, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    authorization = (
        f"AWS4-HMAC-SHA256 Credential={access}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    with httpx.Client(timeout=180) as client:
        response = client.put(
            url,
            content=payload,
            headers={
                "Host": host,
                "x-amz-content-sha256": payload_hash,
                "x-amz-date": amz_date,
                "Authorization": authorization,
                "Content-Type": "application/zip",
            },
        )
    if response.status_code >= 400:
        raise RuntimeError(f"S3 upload failed ({response.status_code}): {response.text[:200]}")
    return "s3"


def upload(path: Path, cfg: dict[str, Any]) -> tuple[str, str]:
    """Upload to the configured destination. Returns (destination, error)."""
    destination = str(cfg.get("destination") or "local")
    if destination == "local":
        return "local", ""
    try:
        if destination == "webdav":
            upload_webdav(path, cfg.get("webdav") or {})
        elif destination == "s3":
            upload_s3(path, cfg.get("s3") or {})
        return destination, ""
    except Exception as exc:
        print(f"[LynkAuth] backup upload failed: {exc}", flush=True)
        return destination, str(exc)[:300]


# ---------------------------------------------------------------- schedules
def _scheduled_at(schedule: dict[str, Any], day: datetime) -> datetime | None:
    frequency = str(schedule.get("frequency") or "daily")
    if frequency == "weekly" and day.isoweekday() != int(schedule.get("weekday") or 1):
        return None
    if frequency == "monthly" and day.day != int(schedule.get("day") or 1):
        return None
    if frequency == "yearly":
        if day.month != int(schedule.get("month") or 1) or day.day != int(schedule.get("day") or 1):
            return None
    try:
        return day.replace(
            hour=int(schedule.get("hour") or 0),
            minute=int(schedule.get("minute") or 0),
            second=int(schedule.get("second") or 0),
            microsecond=0,
        )
    except ValueError:
        return None


def due_schedule(schedule: dict[str, Any], now: datetime) -> int | None:
    """Return the scheduled timestamp that is due, or None."""
    last_run = int(schedule.get("last_run") or 0)
    for delta in (0, -1):
        candidate = _scheduled_at(schedule, now + timedelta(days=delta))
        if candidate is None:
            continue
        stamp = int(candidate.timestamp())
        if last_run < stamp <= int(now.timestamp()) and int(now.timestamp()) - stamp <= 86400:
            return stamp
    return None


def run_due(origin: str = "auto") -> list[dict[str, Any]]:
    cfg = config.cfg()["backup"]
    if not cfg.get("auto"):
        return []
    if not any(bool(cfg.get("scope", {}).get(key)) for key in ("config", "database", "data")):
        return []
    schedules = list(cfg.get("schedules") or [])
    if not schedules:
        return []
    now = datetime.now().astimezone()
    results: list[dict[str, Any]] = []
    changed = False
    for schedule in schedules:
        stamp = due_schedule(schedule, now)
        if stamp is None:
            continue
        schedule["last_run"] = stamp
        changed = True
        try:
            info = create_backup(
                cfg.get("scope", {}), origin=origin, password=str(cfg.get("password") or "")
            )
            destination, error = upload(Path(backup_dir() / info["name"]), cfg)
            info.update({"destination": destination, "upload_error": error})
            results.append(info)
        except Exception as exc:
            print(f"[LynkAuth] automatic backup failed: {exc}", flush=True)
    if changed:
        try:
            config.manager.update_section("backup", cfg)
        except Exception as exc:
            print(f"[LynkAuth] could not store backup schedule state: {exc}", flush=True)
    return results
