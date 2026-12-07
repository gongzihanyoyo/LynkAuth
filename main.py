"""LynkAuth entry point: ``python main.py``."""

from __future__ import annotations

import os
import sys

import uvicorn

from backend import config
from backend.app import app


def _env_int(name: str) -> int | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        print(f"[LynkAuth] ignoring invalid {name}={raw!r}", flush=True)
        return None


def main() -> int:
    cfg = config.cfg()
    # Environment overrides keep the container able to listen on 0.0.0.0 while
    # config.json still describes the public issuer and the CLI defaults.
    host = os.environ.get("LYNKAUTH_HOST", "").strip() or str(
        cfg["server"].get("host") or "127.0.0.1"
    )
    port = _env_int("LYNKAUTH_PORT") or int(cfg["server"].get("port") or 2501)
    uvicorn.run(
        app,
        host=host,
        port=port,
        log_level="info",
        access_log=True,
        backlog=2048,
        timeout_keep_alive=30,
        workers=1,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
