"""Cache and rate-limit counters with an optional Redis backend.

Redis is never required. When it is enabled but unreachable, LynkAuth logs a
warning once and transparently falls back to an in-process cache. That fallback
is per-process, which is why the default deployment uses a single worker.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Any

from . import config

try:
    import redis as redis_lib
except Exception:  # pragma: no cover - redis is a hard requirement in requirements.txt
    redis_lib = None


class Cache:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._memory: dict[str, tuple[float, str]] = {}
        self._client = None
        self._prefix = "lynkauth:"
        self._state = "disabled"
        self._last_error = ""
        self.configure(config.cfg()["redis"])

    def configure(self, redis_cfg: dict[str, Any]) -> None:
        with self._lock:
            self._client = None
            self._prefix = str(redis_cfg.get("prefix") or "lynkauth:")
            self._last_error = ""
            if not redis_cfg.get("enabled"):
                self._state = "disabled"
                return
            if redis_lib is None:
                self._state = "unavailable"
                self._last_error = "redis package is not installed"
                return
            try:
                client = redis_lib.Redis(
                    host=str(redis_cfg.get("host") or "127.0.0.1"),
                    port=int(redis_cfg.get("port") or 6379),
                    password=str(redis_cfg.get("password") or None),
                    db=int(redis_cfg.get("db") or 0),
                    decode_responses=True,
                    socket_timeout=float(redis_cfg.get("timeout") or 3),
                    socket_connect_timeout=float(redis_cfg.get("timeout") or 3),
                )
                client.ping()
                self._client = client
                self._state = "connected"
            except Exception as exc:
                self._state = "unavailable"
                self._last_error = str(exc)[:200]
                self._client = None

    @property
    def state(self) -> str:
        return self._state

    @property
    def last_error(self) -> str:
        return self._last_error

    def _key(self, key: str) -> str:
        return f"{self._prefix}{key}"

    # -------------------------------------------------------------- primitives
    def get(self, key: str) -> Any:
        full = self._key(key)
        if self._client is not None:
            try:
                raw = self._client.get(full)
                return json.loads(raw) if raw is not None else None
            except Exception:
                pass
        with self._lock:
            item = self._memory.get(full)
            if not item:
                return None
            expires, raw = item
            if expires and expires < time.time():
                self._memory.pop(full, None)
                return None
            try:
                return json.loads(raw)
            except ValueError:
                return None

    def set(self, key: str, value: Any, ttl: int = 300) -> None:
        full = self._key(key)
        raw = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
        if self._client is not None:
            try:
                if ttl > 0:
                    self._client.setex(full, int(ttl), raw)
                else:
                    self._client.set(full, raw)
                return
            except Exception:
                pass
        with self._lock:
            self._memory[full] = (time.time() + ttl if ttl > 0 else 0, raw)
            if len(self._memory) > 20000:
                self._purge_memory()
                self._trim_memory(18000)

    def delete(self, key: str) -> None:
        full = self._key(key)
        if self._client is not None:
            try:
                self._client.delete(full)
            except Exception:
                pass
        with self._lock:
            self._memory.pop(full, None)

    def incr(self, key: str, ttl: int) -> int:
        full = self._key(key)
        if self._client is not None:
            try:
                pipe = self._client.pipeline()
                pipe.incr(full)
                pipe.ttl(full)
                count, remaining = pipe.execute()
                if remaining is None or int(remaining) < 0:
                    self._client.expire(full, int(ttl))
                return int(count)
            except Exception:
                pass
        now = time.time()
        with self._lock:
            item = self._memory.get(full)
            if item and (item[0] == 0 or item[0] > now):
                try:
                    count = int(json.loads(item[1])) + 1
                except (ValueError, TypeError):
                    count = 1
                self._memory[full] = (item[0], json.dumps(count))
                return count
            self._memory[full] = (now + ttl, "1")
            if len(self._memory) > 20000:
                self._purge_memory()
                self._trim_memory(18000)
            return 1

    def _purge_memory(self) -> None:
        now = time.time()
        expired = [key for key, (expires, _) in self._memory.items() if expires and expires < now]
        for key in expired:
            self._memory.pop(key, None)

    def _trim_memory(self, maximum: int) -> None:
        """Hard cap for the in-memory fallback (no LRU, but bounded).

        Without Redis, attacker-controlled rate-limit keys would otherwise grow
        the process until it is restarted. Expiring the entries with the
        earliest deadline is enough to keep memory bounded.
        """
        excess = len(self._memory) - maximum
        if excess <= 0:
            return
        ordered = sorted(self._memory.items(), key=lambda item: item[1][0] or 0)
        for key, _value in ordered[:excess]:
            self._memory.pop(key, None)

    def ping(self) -> bool:
        if self._client is None:
            return False
        try:
            return bool(self._client.ping())
        except Exception:
            return False

    def clear(self) -> None:
        with self._lock:
            self._memory.clear()
        if self._client is None:
            return
        try:
            batch = []
            for key in self._client.scan_iter(match=self._prefix + "*", count=500):
                batch.append(key)
                if len(batch) >= 500:
                    self._client.delete(*batch)
                    batch = []
            if batch:
                self._client.delete(*batch)
        except Exception:
            pass


cache = Cache()
