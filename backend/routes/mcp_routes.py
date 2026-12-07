"""Streamable HTTP transport for the MCP server (administrator only)."""

from __future__ import annotations

import json
import secrets
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel

from .. import audit, auth, config, geo, mcp_server, security
from ..errors import ApiError
from ..utils import client_ip, now_ts
from .admin_util import confirm_admin_password, record_admin

router = APIRouter(tags=["mcp"])
admin_router = APIRouter(
    prefix="/api/admin",
    tags=["admin"],
    dependencies=[Depends(auth.require_admin)],
)


class McpTokenPayload(BaseModel):
    note: str = ""
    access: str = "limited"
    expires_in_days: int = 0
    password: str = ""


class McpTokenUpdate(BaseModel):
    note: str = ""
    access: str = "readonly"
    expires_in_days: int = 0
    password: str = ""


class McpTokenDelete(BaseModel):
    password: str = ""


def _token_public(entry: dict[str, Any]) -> dict[str, Any]:
    expires_at = int(entry.get("expires_at") or 0)
    return {
        "id": entry.get("id") or "",
        "note": entry.get("note") or "",
        "access": entry.get("access") or "readonly",
        "hint": entry.get("hint") or "",
        "created_at": int(entry.get("created_at") or 0),
        "expires_at": expires_at,
        "last_used_at": int(entry.get("last_used_at") or 0),
        "expired": bool(expires_at and expires_at <= now_ts()),
    }


def _tokens() -> list[dict[str, Any]]:
    raw = config.cfg().get("mcp", {}).get("tokens")
    return [item for item in raw if isinstance(item, dict)] if isinstance(raw, list) else []


def _save(tokens: list[dict[str, Any]]) -> None:
    section = dict(config.cfg().get("mcp", {}))
    section["tokens"] = tokens
    config.manager.update_section("mcp", section)


def _clean_access(value: str) -> str:
    return value if value in ("readonly", "limited", "full") else "readonly"


def _access_rank(value: str) -> int:
    return {"readonly": 0, "limited": 1, "full": 2}.get(value, 0)


@admin_router.get("/mcp/tokens")
def list_mcp_tokens() -> dict[str, Any]:
    return {"tokens": [_token_public(entry) for entry in _tokens()]}


@admin_router.post("/mcp/tokens")
def create_mcp_token(
    payload: McpTokenPayload, request: Request, background: BackgroundTasks
) -> dict[str, Any]:
    confirm_admin_password(request, payload.password)
    tokens = _tokens()
    if len(tokens) >= 50:
        raise ApiError("validation_failed", params={"field": "tokens"})
    days = max(0, min(3650, int(payload.expires_in_days or 0)))
    now = now_ts()
    secret = "lkm_" + secrets.token_urlsafe(36)
    entry = {
        "id": secrets.token_hex(6),
        "note": str(payload.note or "").strip()[:120],
        "access": _clean_access(payload.access),
        "token_hash": security.hash_token(secret),
        "hint": secret[-4:],
        "created_at": now,
        "expires_at": now + days * 86400 if days else 0,
        "last_used_at": 0,
    }
    tokens.append(entry)
    _save(tokens)
    record_admin(
        request,
        background,
        "admin.mcp_token_create",
        target=entry["note"] or entry["id"],
        detail={"access": entry["access"], "expires_at": entry["expires_at"]},
    )
    return {"token": secret, "entry": _token_public(entry)}


@admin_router.put("/mcp/tokens/{token_id}")
def update_mcp_token(
    token_id: str,
    payload: McpTokenUpdate,
    request: Request,
    background: BackgroundTasks,
) -> dict[str, Any]:
    confirm_admin_password(request, payload.password)
    tokens = _tokens()
    found = next((item for item in tokens if item.get("id") == token_id), None)
    if not found:
        raise ApiError("not_found")
    previous_access = str(found.get("access") or "readonly")
    days = max(0, min(3650, int(payload.expires_in_days or 0)))
    found["note"] = str(payload.note or "").strip()[:120]
    found["access"] = _clean_access(payload.access)
    found["expires_at"] = now_ts() + days * 86400 if days else 0
    _save(tokens)
    record_admin(
        request,
        background,
        "admin.mcp_token_update",
        target=token_id,
        detail={
            "access": found["access"],
            "previous_access": previous_access,
            "escalated": _access_rank(found["access"]) > _access_rank(previous_access),
        },
    )
    return {"entry": _token_public(found)}


@admin_router.delete("/mcp/tokens/{token_id}")
def delete_mcp_token(
    token_id: str,
    request: Request,
    background: BackgroundTasks,
    payload: McpTokenDelete | None = None,
) -> dict[str, Any]:
    confirm_admin_password(request, payload.password if payload else "")
    tokens = _tokens()
    remaining = [item for item in tokens if item.get("id") != token_id]
    if len(remaining) == len(tokens):
        raise ApiError("not_found")
    _save(remaining)
    record_admin(request, background, "admin.mcp_token_delete", target=token_id)
    return {"ok": True}

MAX_MCP_BODY = 1024 * 1024


def _unauthorized() -> JSONResponse:
    return JSONResponse(
        {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32001, "message": "Unauthorized"},
        },
        status_code=401,
        headers={"WWW-Authenticate": 'Bearer realm="LynkAuth MCP"'},
    )


@router.post("/mcp")
async def mcp_post(request: Request, background: BackgroundTasks) -> Response:
    entry = mcp_server.authorized(request.headers.get("authorization"))
    if not entry:
        return _unauthorized()
    actor = {
        "type": "admin",
        "id": None,
        "name": "mcp:" + (str(entry.get("note") or "")[:40] or str(entry.get("id") or "")[:8]),
    }

    body = await request.body()
    if len(body) > MAX_MCP_BODY:
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Request body too large"},
            },
            status_code=413,
        )
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            },
            status_code=400,
        )

    batch = isinstance(payload, list)
    messages = payload if batch else [payload]
    responses: list[dict[str, Any]] = []
    for message in messages:
        if isinstance(message, dict):
            method = str(message.get("method") or "")
            if method == "tools/call":
                params = message.get("params") if isinstance(message.get("params"), dict) else {}
                requested = str(params.get("name") or "")
                name = mcp_server.resolve_tool_name(requested) or requested
                log_id, log_ip = audit.record(
                    request,
                    "mcp.tool_call",
                    target=name,
                    detail={"ip": client_ip(request)},
                    actor=actor,
                )
                geo.schedule(background, log_id, log_ip)
            elif method == "initialize":
                audit.record(
                    request,
                    "mcp.initialize",
                    actor=actor,
                )
        reply = mcp_server.handle(message, entry)
        if reply is not None:
            responses.append(reply)

    if not responses:
        return Response(status_code=202)

    accept = request.headers.get("accept", "")
    wants_sse = "text/event-stream" in accept and "application/json" not in accept
    payload = responses if batch else responses[0]
    if wants_sse:
        # Single-event stream, as allowed by the Streamable HTTP transport.
        body = json.dumps(payload, ensure_ascii=False)

        async def stream():
            yield "event: message\ndata: " + body + "\n\n"

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )
    return JSONResponse(payload)


@router.get("/mcp")
def mcp_stream() -> Response:
    """This server does not push server-initiated messages."""
    return Response(
        status_code=405,
        headers={"Allow": "POST, DELETE"},
    )


@router.delete("/mcp")
def mcp_close() -> Response:
    """Sessions are stateless; termination is a no-op."""
    return Response(status_code=204)

