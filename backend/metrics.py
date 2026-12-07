"""In-process request counters, flushed into coarse five-minute buckets."""

from __future__ import annotations

import threading
import time
from typing import Any

from . import db
from .utils import now_ts

BUCKET_SECONDS = 300
_lock = threading.Lock()
_pending: dict[int, dict[str, int]] = {}


def _bucket(ts: int | None = None) -> int:
    value = int(ts if ts is not None else time.time())
    return value - (value % BUCKET_SECONDS)


def record(path: str, latency_ms: float) -> None:
    if not (path.startswith("/api/") or path.startswith("/oauth/")):
        return
    bucket = _bucket()
    oauth = 1 if path.startswith("/oauth/") or path.startswith("/api/oauth/") else 0
    latency = max(0, int(latency_ms * 1000))
    with _lock:
        item = _pending.setdefault(
            bucket, {"requests": 0, "oauth": 0, "latency_sum": 0, "latency_count": 0}
        )
        item["requests"] += 1
        item["oauth"] += oauth
        item["latency_sum"] += latency
        item["latency_count"] += 1


def flush() -> None:
    with _lock:
        if not _pending:
            return
        pending = dict(_pending)
        _pending.clear()
    for bucket, item in pending.items():
        try:
            if db.db.dialect == "mysql":
                db.db.execute(
                    """
                    INSERT INTO metrics_buckets
                        (bucket_ts, requests, oauth_requests, latency_sum, latency_count)
                    VALUES (?, ?, ?, ?, ?)
                    ON DUPLICATE KEY UPDATE
                        requests = requests + VALUES(requests),
                        oauth_requests = oauth_requests + VALUES(oauth_requests),
                        latency_sum = latency_sum + VALUES(latency_sum),
                        latency_count = latency_count + VALUES(latency_count)
                    """,
                    (
                        bucket,
                        item["requests"],
                        item["oauth"],
                        item["latency_sum"],
                        item["latency_count"],
                    ),
                )
            else:
                db.db.execute(
                    """
                    INSERT INTO metrics_buckets
                        (bucket_ts, requests, oauth_requests, latency_sum, latency_count)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(bucket_ts) DO UPDATE SET
                        requests = requests + excluded.requests,
                        oauth_requests = oauth_requests + excluded.oauth_requests,
                        latency_sum = latency_sum + excluded.latency_sum,
                        latency_count = latency_count + excluded.latency_count
                    """,
                    (
                        bucket,
                        item["requests"],
                        item["oauth"],
                        item["latency_sum"],
                        item["latency_count"],
                    ),
                )
        except Exception as exc:
            print(f"[LynkAuth] metrics flush failed: {exc}", flush=True)


def summary(start: int, end: int) -> dict[str, Any]:
    start_bucket = _bucket(start)
    rows = db.db.query_all(
        "SELECT * FROM metrics_buckets WHERE bucket_ts >= ? AND bucket_ts <= ? ORDER BY bucket_ts",
        (start_bucket, int(end)),
    )
    requests = sum(int(row.get("requests") or 0) for row in rows)
    oauth = sum(int(row.get("oauth_requests") or 0) for row in rows)
    latency_sum = sum(int(row.get("latency_sum") or 0) for row in rows)
    latency_count = sum(int(row.get("latency_count") or 0) for row in rows)
    series = [
        {
            "ts": int(row["bucket_ts"]),
            "requests": int(row.get("requests") or 0),
            "oauth": int(row.get("oauth_requests") or 0),
            "latency_ms": round(
                (int(row.get("latency_sum") or 0) / int(row.get("latency_count") or 1)) / 1000, 1
            ),
        }
        for row in rows
    ]
    return {
        "requests": requests,
        "oauth_requests": oauth,
        "latency_ms": round((latency_sum / latency_count) / 1000, 1) if latency_count else 0,
        "series": series,
    }


def cleanup(days: int = 180) -> None:
    try:
        db.db.execute(
            "DELETE FROM metrics_buckets WHERE bucket_ts < ?", (now_ts() - days * 86400,)
        )
    except Exception:
        pass
