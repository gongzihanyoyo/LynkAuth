"""Administrator endpoints for the release update notifier."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, Request

from .. import auth, config, update_check
from ..errors import ApiError
from ..version import PROJECT_URL, VERSION
from .admin_util import record_admin

router = APIRouter(
    prefix="/api/admin",
    tags=["admin"],
    dependencies=[Depends(auth.require_admin)],
)


@router.get("/update")
def update_state() -> dict[str, Any]:
    return {
        "current": VERSION,
        "project": PROJECT_URL,
        "settings": config.cfg()["update"],
        "result": update_check.cached(),
    }


@router.post("/update/check")
def check_update(request: Request, background: BackgroundTasks) -> dict[str, Any]:
    try:
        result = update_check.check_now()
    except update_check.UpdateError as exc:
        record_admin(
            request,
            background,
            "admin.update_check",
            detail={"error": exc.code},
        )
        raise ApiError("update_check_failed", message=exc.message) from exc
    record_admin(
        request,
        background,
        "admin.update_check",
        detail={"latest": (result.get("latest") or {}).get("version", "")},
    )
    return result
