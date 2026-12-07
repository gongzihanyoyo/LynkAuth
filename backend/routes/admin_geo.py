"""Administrator endpoints for the local DB-IP Lite database."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, Request
from pydantic import BaseModel

from .. import auth, geo
from ..errors import ApiError
from .admin_util import confirm_admin_password, record_admin

router = APIRouter(
    prefix="/api/admin",
    tags=["admin"],
    dependencies=[Depends(auth.require_admin)],
)


class DeleteDatabasePayload(BaseModel):
    password: str = ""


@router.get("/geo/database")
def geo_database() -> dict[str, Any]:
    return geo.database_info()


@router.get("/geo/database/status")
def geo_database_status() -> dict[str, Any]:
    return geo.job_state()


@router.post("/geo/database")
async def download_geo_database(
    request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    """Start a background download; poll ``/geo/database/status`` for progress."""
    try:
        state = await geo.start_download()
    except Exception as exc:
        raise ApiError("geo_download_failed", message=str(exc)[:300]) from exc
    record_admin(request, background, "admin.geo_database", target="dbip-city-lite")
    return state


@router.post("/geo/database/cancel")
async def cancel_geo_database(
    request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    record_admin(request, background, "admin.geo_database_cancel")
    return await geo.cancel_download()


@router.post("/geo/database/delete")
def delete_geo_database(
    payload: DeleteDatabasePayload, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    confirm_admin_password(request, payload.password)
    try:
        info = geo.delete_database()
    except Exception as exc:
        raise ApiError("geo_download_failed", message=str(exc)[:300]) from exc
    record_admin(request, background, "admin.geo_database_delete", target="dbip-city-lite")
    return info
