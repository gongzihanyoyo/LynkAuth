"""IP geolocation: local DB-IP Lite by default, optional HTTP providers."""

from __future__ import annotations

import asyncio
import gzip
import os
import secrets
import shutil
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
from starlette.concurrency import run_in_threadpool

from . import cache, config, db
from .utils import is_public_ip

try:
    import maxminddb
except Exception:  # pragma: no cover - optional at runtime
    maxminddb = None  # type: ignore

DBIP_URL = "https://download.db-ip.com/free/dbip-city-lite-{year}-{month:02d}.mmdb.gz"
DBIP_ATTRIBUTION = "IP Geolocation by DB-IP"
DBIP_LINK = "https://db-ip.com"
CHUNK_SIZE = 256 * 1024

_rate_lock = asyncio.Lock()
_next_slot = 0.0
_reader_lock = threading.Lock()
_reader: Any = None
_reader_mtime = 0.0

_job_lock = threading.Lock()
_cancel_event = threading.Event()
_job: dict[str, Any] = {
    "token": "",
    "state": "idle",
    "downloaded": 0,
    "total": 0,
    "error": "",
    "started_at": 0,
    "finished_at": 0,
}
_task: asyncio.Task | None = None


# ------------------------------------------------------------------- storage
def database_path() -> Path:
    path = config.manager.data_dir() / "geoip" / "dbip-city-lite.mmdb"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _open_reader():
    global _reader, _reader_mtime
    if maxminddb is None:
        return None
    path = database_path()
    if not path.is_file():
        return None
    mtime = path.stat().st_mtime
    with _reader_lock:
        if _reader is not None and mtime == _reader_mtime:
            return _reader
        try:
            if _reader is not None:
                try:
                    _reader.close()
                except Exception:
                    pass
            _reader = maxminddb.open_database(str(path))
            _reader_mtime = mtime
        except Exception as exc:
            print(f"[LynkAuth] DB-IP database could not be opened: {exc}", flush=True)
            _reader = None
    return _reader


def close_reader() -> None:
    global _reader, _reader_mtime
    with _reader_lock:
        if _reader is not None:
            try:
                _reader.close()
            except Exception:
                pass
        _reader = None
        _reader_mtime = 0.0


def database_info() -> dict[str, Any]:
    path = database_path()
    info = {
        "exists": path.is_file(),
        "path": str(path),
        "size": path.stat().st_size if path.is_file() else 0,
        "updated_at": int(path.stat().st_mtime) if path.is_file() else 0,
        "build_epoch": 0,
        "available": maxminddb is not None,
        "attribution": DBIP_ATTRIBUTION,
        "link": DBIP_LINK,
        "job": job_state(),
    }
    if path.is_file() and maxminddb is not None:
        try:
            with maxminddb.open_database(str(path)) as reader:
                meta = reader.metadata()
                info["build_epoch"] = int(getattr(meta, "build_epoch", 0) or 0)
        except Exception:
            pass
    return info


# ------------------------------------------------------------------ download
def job_state() -> dict[str, Any]:
    with _job_lock:
        snapshot = dict(_job)
    snapshot.pop("token", None)
    total = int(snapshot.get("total") or 0)
    downloaded = int(snapshot.get("downloaded") or 0)
    snapshot["percent"] = (
        round(min(100.0, downloaded * 100.0 / total), 1) if total > 0 else 0.0
    )
    snapshot["cancel_requested"] = _cancel_event.is_set()
    return snapshot


def _update_job(token: str | None = None, **values: Any) -> None:
    with _job_lock:
        if token is not None and _job.get("token") != token:
            return
        _job.update(values)


def download_running() -> bool:
    with _job_lock:
        return _job.get("state") in ("downloading", "verifying")


async def start_download() -> dict[str, Any]:
    """Start a background download; returns the initial job state."""
    global _task
    if maxminddb is None:
        raise RuntimeError("maxminddb is not installed")
    if download_running() or (_task is not None and not _task.done()):
        raise RuntimeError("a download is already running")
    _cancel_event.clear()
    token = secrets.token_hex(8)
    with _job_lock:
        _job.update(
            {
                "token": token,
                "state": "downloading",
                "downloaded": 0,
                "total": 0,
                "error": "",
                "started_at": int(time.time()),
                "finished_at": 0,
            }
        )
    _task = asyncio.create_task(_download_worker(token))
    return job_state()


async def cancel_download() -> dict[str, Any]:
    """Request cancellation and return immediately.

    The worker may be blocked waiting for the remote server; making the HTTP
    request wait for it would leave the UI stuck on "cancelling". The event is
    checked after every chunk and immediately before the database is replaced,
    so a cancelled download never overwrites the current database.
    """
    _cancel_event.set()
    task = _task
    if task is not None and not task.done():
        task.cancel()
    if download_running():
        _update_job(state="cancelled", finished_at=int(time.time()))
    return job_state()


def delete_database() -> dict[str, Any]:
    """Remove the downloaded database and drop the open reader."""
    if download_running():
        raise RuntimeError("cancel the download first")
    close_reader()
    path = database_path()
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        raise RuntimeError(str(exc)) from exc
    _update_job(state="idle", downloaded=0, total=0, error="", finished_at=int(time.time()))
    cache.cache.clear()
    return database_info()


async def _download_worker(token: str) -> None:
    current = datetime.now(timezone.utc).replace(day=1)
    previous = (current - timedelta(days=1)).replace(day=1)
    candidates = [current, previous]
    last_error = ""
    tmp_gz = database_path().with_suffix(".mmdb.gz.part")
    tmp_db = database_path().with_suffix(".mmdb.part")
    try:
        async with httpx.AsyncClient(timeout=180, follow_redirects=True) as client:
            for stamp in candidates:
                url = DBIP_URL.format(year=stamp.year, month=stamp.month)
                _update_job(token, downloaded=0, total=0, state="downloading", error="")
                try:
                    async with client.stream("GET", url) as response:
                        if response.status_code != 200:
                            last_error = f"{url}: HTTP {response.status_code}"
                            continue
                        try:
                            total = int(response.headers.get("content-length") or 0)
                        except ValueError:
                            total = 0
                        _update_job(token, total=total)
                        with tmp_gz.open("wb") as handle:
                            async for chunk in response.aiter_bytes(CHUNK_SIZE):
                                if _cancel_event.is_set():
                                    raise asyncio.CancelledError
                                if not chunk:
                                    continue
                                handle.write(chunk)
                                with _job_lock:
                                    if _job.get("token") == token:
                                        _job["downloaded"] = int(_job.get("downloaded") or 0) + len(chunk)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    last_error = str(exc)
                    continue
                if _cancel_event.is_set():
                    raise asyncio.CancelledError
                _update_job(token, state="verifying")
                try:
                    with gzip.open(tmp_gz, "rb") as source, tmp_db.open("wb") as target:
                        shutil.copyfileobj(source, target, CHUNK_SIZE)
                except OSError as exc:
                    last_error = f"gzip: {exc}"
                    continue
                try:
                    with maxminddb.open_database(str(tmp_db)) as reader:
                        reader.metadata()
                except Exception as exc:
                    last_error = f"invalid database: {exc}"
                    continue
                if _cancel_event.is_set():
                    raise asyncio.CancelledError
                close_reader()
                os.replace(tmp_db, database_path())
                cache.cache.clear()
                _update_job(
                    token,
                    state="done",
                    finished_at=int(time.time()),
                    total=int(_job.get("downloaded") or 0),
                    downloaded=int(_job.get("downloaded") or 0),
                )
                return
        raise RuntimeError(last_error or "download failed")
    except asyncio.CancelledError:
        _update_job(token, state="cancelled", finished_at=int(time.time()))
    except Exception as exc:
        _update_job(token, state="error", error=str(exc)[:300], finished_at=int(time.time()))
    finally:
        for path in (tmp_gz, tmp_db):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass


async def download_database() -> dict[str, Any]:
    """Blocking convenience helper used by scripts and older callers."""
    if download_running():
        raise RuntimeError("a download is already running")
    await start_download()
    task = _task
    if task is not None:
        await task
    state = job_state()
    if state.get("state") != "done":
        raise RuntimeError(str(state.get("error") or "download failed"))
    return database_info()


# ---------------------------------------------------------------- providers
async def _throttle(rate_per_second: int) -> None:
    global _next_slot
    interval = 1.0 / max(1, min(50, rate_per_second))
    async with _rate_lock:
        now = time.monotonic()
        slot = max(now, _next_slot)
        _next_slot = slot + interval
        wait = slot - now
    if wait > 0:
        await asyncio.sleep(wait)


def _compose_xxapi(payload: dict[str, Any]) -> str:
    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    address = str(data.get("address") or "").strip()
    isp = str(data.get("isp") or "").strip()
    if isp in ("", "0", "None"):
        isp = ""
    text = f"{address} · {isp}" if address and isp else address or isp
    return text[:255]


def _resolve_path(payload: Any, path: str) -> str:
    current = payload
    for part in [segment for segment in str(path or "").split(".") if segment]:
        if isinstance(current, dict):
            current = current.get(part)
        else:
            return ""
    if current is None or isinstance(current, (dict, list)):
        return ""
    return str(current).strip()


def _compose_expression(payload: Any, expression: str) -> str:
    parts = []
    for item in str(expression or "").split("+"):
        value = _resolve_path(payload, item.strip())
        if value:
            parts.append(value)
    return " · ".join(parts)[:255]


def _lookup_dbip(ip: str) -> str:
    reader = _open_reader()
    if reader is None:
        return ""
    try:
        record = reader.get(ip)
    except Exception:
        return ""
    if not isinstance(record, dict):
        return ""
    city = record.get("city") if isinstance(record.get("city"), dict) else {}
    country = record.get("country") if isinstance(record.get("country"), dict) else {}
    city_name = str((city.get("names") or {}).get("en") or "")
    country_name = str((country.get("names") or {}).get("en") or "")
    if city_name and country_name:
        return f"{city_name} · {country_name}"[:255]
    return (city_name or country_name)[:255]


async def lookup(ip: str) -> str:
    """Resolve an IP to a short location string (cached)."""
    cfg = config.cfg().get("geo", {})
    if not cfg.get("enabled", True):
        return ""
    if not ip or ip == "0.0.0.0":
        return ""
    if not is_public_ip(ip):
        return "Local"

    mode = str(cfg.get("mode") or "dbip")
    cache_key = f"geo:{mode}:{ip}"
    cached = cache.cache.get(cache_key)
    if isinstance(cached, str):
        return cached

    location = ""
    try:
        if mode == "dbip":
            location = await run_in_threadpool(_lookup_dbip, ip)
        else:
            endpoint = str(cfg.get("endpoint") or "").strip()
            if endpoint:
                await _throttle(int(cfg.get("rate_per_second") or 50))
                timeout = float(cfg.get("timeout") or 5)
                # Custom endpoints must not be able to redirect the server
                # into the internal network; xxapi is a known public service.
                async with httpx.AsyncClient(
                    timeout=timeout, follow_redirects=(mode == "xxapi")
                ) as client:
                    response = await client.get(endpoint, params={"ip": ip})
                if response.status_code == 200:
                    payload = response.json()
                    if mode == "xxapi":
                        location = _compose_xxapi(payload) if isinstance(payload, dict) else ""
                    else:
                        location = _compose_expression(payload, str(cfg.get("expression") or ""))
    except Exception:
        location = ""

    ttl = int(cfg.get("cache_ttl") or 86400)
    cache.cache.set(cache_key, location, ttl if location else 600)
    return location


async def enrich(log_id: int, ip: str) -> None:
    location = await lookup(ip)
    if not location:
        return
    try:
        await run_in_threadpool(
            db.db.execute,
            "UPDATE audit_logs SET location = ? WHERE id = ?",
            (location[:255], log_id),
        )
    except Exception:
        pass


def schedule(background_tasks, log_id: int | None, ip: str) -> None:
    if log_id is None:
        return
    if not config.cfg().get("geo", {}).get("enabled", True):
        return
    if background_tasks is None:
        return
    background_tasks.add_task(enrich, log_id, ip)
