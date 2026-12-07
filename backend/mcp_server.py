"""MCP server (Model Context Protocol) over Streamable HTTP.

Only administrators use this endpoint. Authentication uses one of the bearer
tokens stored (hashed) under ``mcp.tokens`` in ``config.json``. Each token has
its own access level, note and optional expiry; the endpoint is disabled unless
``mcp.enabled`` is true.

The server is intentionally stateless: every JSON-RPC request is handled on its
own, which keeps it compatible with simple HTTP clients and reverse proxies.
"""

from __future__ import annotations

import contextvars
import copy
import json
from typing import Any

from . import cache, config, db, media_store, security, upstream
from .errors import ApiError
from .utils import now_ts
from .version import VERSION

PROTOCOL_VERSION = "2025-06-18"
SERVER_NAME = "lynkauth"
STARTED_AT = now_ts()

PUBLIC_TOOL_NAMES = (
    "system_status",
    "list_audit_logs",
    "get_settings",
    "update_settings",
    "list_upstreams",
    "create_upstream",
    "update_upstream",
    "set_upstream_enabled",
    "delete_upstream",
    "list_clients",
    "create_client",
    "update_client",
    "delete_client",
    "list_users",
)

READ_TOOLS = {
    "system_status",
    "list_audit_logs",
    "get_settings",
    "list_upstreams",
    "list_clients",
    "list_users",
}
WRITE_TOOLS = set(PUBLIC_TOOL_NAMES) - READ_TOOLS
ACCESS_LEVELS = ("readonly", "limited", "full")

# Read-only tokens are for dashboards and health checks, not for exporting the
# user directory or the audit trail.
READONLY_TOOLS = {"system_status", "get_settings"}
READONLY_SECTIONS = {"brand", "i18n", "terms", "update", "applications", "registration"}

# Limited tokens can read operational configuration (secrets are masked) but
# must not touch the trust anchors or the knobs that weaken authentication.
LIMITED_READ_BLOCKED_SECTIONS = {"database", "server", "mcp", "security", "redis"}
LIMITED_WRITE_BLOCKED_SECTIONS = {
    "database",
    "server",
    "mcp",
    "security",
    "redis",
    "backup",
    "geo",
    "captcha",
    "rate_limit",
    "email",
    "session",
    "audit",
    "username_policy",
    "password_policy",
    "avatar",
    "password_reset",
    "passkey",
    "storage",
    "deletion",
    "export",
    "tokens",
    "registration",
}
# Limited tokens must not be able to move the authentication trust chain:
# rewriting an upstream (or a client's redirect URIs) lets the caller hijack
# any account that signs in through that provider, and the URLs double as an
# SSRF primitive. Reading and low-risk settings stay available.
LIMITED_BLOCKED_TOOLS = {
    "create_client",
    "update_client",
    "delete_client",
    "create_upstream",
    "update_upstream",
    "delete_upstream",
    "set_upstream_enabled",
}
TOOL_PREFIX = "lynkauth_"
_ACCESS: contextvars.ContextVar[str] = contextvars.ContextVar(
    "lynkauth_mcp_access", default="readonly"
)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "system_status",
        "description": "Return version, database, cache, email and usage counters.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "list_audit_logs",
        "description": "Read recent audit log entries, newest first.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                "action": {"type": "string", "description": "Filter by action prefix, e.g. auth."},
                "actor": {"type": "string", "description": "Filter by actor name."},
                "target": {"type": "string", "description": "Filter by target substring."},
                "since": {"type": "integer", "description": "Unix timestamp lower bound."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "get_settings",
        "description": "Read one configuration section, or every readable section when omitted. Secrets are masked.",
        "inputSchema": {
            "type": "object",
            "properties": {"section": {"type": "string"}},
            "additionalProperties": False,
        },
    },
    {
        "name": "update_settings",
        "description": "Update one configuration section. Secrets must be supplied in full; masked values are rejected. Read-only tokens are rejected, limited tokens cannot change database/server/mcp, and only full tokens may switch the database.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "section": {"type": "string"},
                "values": {"type": "object"},
            },
            "required": ["section", "values"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_upstreams",
        "description": "List configured upstream (third-party) sign-in channels.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "create_upstream",
        "description": "Create an upstream OAuth2/OIDC channel. Client secrets are stored as provided.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "key": {"type": "string"},
                "name": {"type": "string"},
                "preset": {"type": "string", "enum": ["github", "microsoft", "custom"]},
                "icon": {"type": "string"},
                "enabled": {"type": "boolean"},
                "client_id": {"type": "string"},
                "client_secret": {"type": "string"},
                "authorization_url": {"type": "string"},
                "token_url": {"type": "string"},
                "userinfo_url": {"type": "string"},
                "email_url": {"type": "string"},
                "scopes": {"type": "string"},
                "auth_style": {"type": "string", "enum": ["post", "basic"]},
                "pkce": {"type": "boolean"},
                "auto_register": {"type": "boolean"},
                "trust_email": {"type": "boolean"},
                "extra_authorize_params": {"type": "string"},
                "mapping": {"type": "object"},
            },
            "required": ["key", "name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "update_upstream",
        "description": "Update an upstream channel by id. Omitted fields keep their previous value.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string"},
                "values": {"type": "object"},
            },
            "required": ["id", "values"],
            "additionalProperties": False,
        },
    },
    {
        "name": "set_upstream_enabled",
        "description": "Enable or disable an upstream channel. Enabling requires a complete configuration.",
        "inputSchema": {
            "type": "object",
            "properties": {"id": {"type": "string"}, "enabled": {"type": "boolean"}},
            "required": ["id", "enabled"],
            "additionalProperties": False,
        },
    },
    {
        "name": "delete_upstream",
        "description": "Delete an upstream channel and its uploaded icon.",
        "inputSchema": {
            "type": "object",
            "properties": {"id": {"type": "string"}},
            "required": ["id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_clients",
        "description": "List downstream OAuth clients. Secrets are never returned.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "create_client",
        "description": "Create a downstream OAuth client. The client secret is returned once.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "description": {"type": "string"},
                "logo": {"type": "string"},
                "redirect_uris": {"type": "array", "items": {"type": "string"}},
                "post_logout_redirect_uris": {"type": "array", "items": {"type": "string"}},
                "scopes": {"type": "array", "items": {"type": "string"}},
                "auth_method": {
                    "type": "string",
                    "enum": ["client_secret_post", "client_secret_basic", "none"],
                },
                "pkce_required": {"type": "boolean"},
                "enabled": {"type": "boolean"},
            },
            "required": ["name", "redirect_uris", "scopes"],
            "additionalProperties": False,
        },
    },
    {
        "name": "update_client",
        "description": "Update a downstream OAuth client by numeric row id.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "values": {"type": "object"},
            },
            "required": ["id", "values"],
            "additionalProperties": False,
        },
    },
    {
        "name": "delete_client",
        "description": "Delete a downstream OAuth client and revoke its tokens.",
        "inputSchema": {
            "type": "object",
            "properties": {"id": {"type": "integer"}},
            "required": ["id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_users",
        "description": "Read-only user listing with a search query and pagination.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "page": {"type": "integer", "minimum": 1, "default": 1},
                "per_page": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            },
            "additionalProperties": False,
        },
    },
]

SECRET_PATHS = (
    ("email", "smtp", "password"),
    ("email", "resend", "api_key"),
    ("captcha", "cap", "secret_key"),
    ("captcha", "turnstile", "secret_key"),
    ("backup", "password"),
    ("backup", "webdav", "password"),
    ("backup", "s3", "secret_key"),
    ("database", "mysql", "password"),
    ("redis", "password"),
    ("security", "secret_key"),
)


def tool_error(message: str) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": message}],
        "isError": True,
    }


def tool_result(payload: Any) -> dict[str, Any]:
    text = json.dumps(payload, ensure_ascii=False, indent=2, default=str)
    return {"content": [{"type": "text", "text": text}], "isError": False}


def access_level(token: dict[str, Any] | None = None) -> str:
    if token is None:
        return _ACCESS.get()
    value = str(token.get("access") or "limited")
    return value if value in ACCESS_LEVELS else "limited"


def tool_prefix_enabled() -> bool:
    return bool(config.cfg().get("mcp", {}).get("tool_prefix"))


def public_tool_name(name: str) -> str:
    return TOOL_PREFIX + name if tool_prefix_enabled() else name


def visible_tools(level: str = "readonly") -> list[dict[str, Any]]:
    result = []
    for tool in TOOLS:
        if level == "readonly" and tool["name"] not in READONLY_TOOLS:
            continue
        if level == "limited" and tool["name"] in LIMITED_BLOCKED_TOOLS:
            continue
        item = dict(tool)
        item["name"] = public_tool_name(tool["name"])
        result.append(item)
    return result


def resolve_tool_name(name: str) -> str | None:
    text = str(name or "")
    if tool_prefix_enabled():
        if not text.startswith(TOOL_PREFIX):
            return None
        text = text[len(TOOL_PREFIX) :]
    return text if text in HANDLERS else None


def check_tool_allowed(name: str, arguments: dict[str, Any], level: str = "readonly") -> None:
    if level == "readonly" and name not in READONLY_TOOLS:
        raise ApiError(
            "mcp_read_only",
            message="This MCP token only has read-only access.",
        )
    if level == "limited" and name in LIMITED_BLOCKED_TOOLS:
        raise ApiError(
            "mcp_restricted",
            message="This tool is not available to limited tokens.",
        )
    if name == "get_settings":
        section = str(arguments.get("section") or "")
        if level == "readonly":
            allowed = READONLY_SECTIONS
        elif level == "full":
            allowed = admin_settings_sections()
        else:
            allowed = admin_settings_sections() - LIMITED_READ_BLOCKED_SECTIONS
        if section and section not in allowed:
            raise ApiError(
                "mcp_restricted",
                message="This token cannot read the " + section + " section.",
            )
    if name == "update_settings" and level == "limited":
        section = str(arguments.get("section") or "")
        if section in LIMITED_WRITE_BLOCKED_SECTIONS:
            raise ApiError(
                "mcp_restricted",
                message=(
                    "The limited access level cannot change the "
                    + section
                    + " section."
                ),
            )


def admin_settings_sections() -> set[str]:
    from .routes import admin_settings

    return set(admin_settings.READABLE_SECTIONS)


def _mask_settings(sections: dict[str, Any]) -> dict[str, Any]:
    data = copy.deepcopy(sections)
    for path in SECRET_PATHS:
        node: Any = data
        for key in path[:-1]:
            node = node.get(key) if isinstance(node, dict) else None
            if node is None:
                break
        if isinstance(node, dict) and node.get(path[-1]):
            node[path[-1]] = "***"
    if isinstance(data.get("mcp"), dict):
        data["mcp"]["tokens"] = []
    return data


def _sections() -> dict[str, Any]:
    from .routes import admin_settings

    cfg = config.cfg()
    return {key: copy.deepcopy(cfg[key]) for key in admin_settings.READABLE_SECTIONS if key in cfg}


# --------------------------------------------------------------------- tools
def _system_status() -> dict[str, Any]:
    cfg = config.cfg()

    def count(sql: str, params: tuple = ()) -> int:
        row = db.db.query_one(sql, params)
        return int((row or {}).get("n") or 0)

    upstreams = [item for item in cfg.get("upstreams", []) if isinstance(item, dict)]
    return {
        "version": VERSION,
        "uptime_seconds": max(0, now_ts() - STARTED_AT),
        "issuer": cfg["server"]["issuer"],
        "database": {
            "dialect": db.db.dialect,
            "users": count("SELECT COUNT(*) AS n FROM users"),
            "clients": count("SELECT COUNT(*) AS n FROM clients"),
            "active_sessions": count(
                "SELECT COUNT(*) AS n FROM sessions WHERE revoked = 0 AND expires_at > ?",
                (now_ts(),),
            ),
        },
        "redis": {"state": cache.cache.state, "last_error": cache.cache.last_error},
        "email": {
            "enabled": bool(cfg["email"].get("enabled")),
            "mode": cfg["email"].get("mode"),
            "login_code": bool(cfg["email"].get("login_code", True)),
            "login_alert": bool(cfg["email"].get("login_alert")),
        },
        "registration": {"enabled": bool(cfg["registration"].get("enabled"))},
        "password_reset": {"enabled": bool(cfg.get("password_reset", {}).get("enabled"))},
        "mcp": {"enabled": bool(cfg.get("mcp", {}).get("enabled"))},
        "upstreams": {
            "total": len(upstreams),
            "ready": len([item for item in upstreams if upstream.is_ready(item)]),
        },
        "image_mode": cfg.get("storage", {}).get("image_mode", "database"),
    }


def _list_audit_logs(args: dict[str, Any]) -> dict[str, Any]:
    limit = max(1, min(200, int(args.get("limit") or 50)))
    clauses: list[str] = []
    params: list[Any] = []
    if args.get("action"):
        clauses.append("action LIKE ?")
        params.append(str(args["action"]).strip() + "%")
    if args.get("actor"):
        clauses.append("actor_name LIKE ?")
        params.append("%" + str(args["actor"]).strip() + "%")
    if args.get("target"):
        clauses.append("target LIKE ?")
        params.append("%" + str(args["target"]).strip() + "%")
    if args.get("since"):
        clauses.append("created_at >= ?")
        params.append(int(args["since"]))
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = db.db.query_all(
        f"SELECT id, actor_type, actor_name, action, target, ip, location, created_at"
        f" FROM audit_logs{where} ORDER BY id DESC LIMIT ?",
        tuple(params + [limit]),
    )
    return {"logs": [dict(row) for row in rows], "count": len(rows)}


def _get_settings(args: dict[str, Any]) -> dict[str, Any]:
    from .routes import admin_settings

    level = access_level()
    section = str(args.get("section") or "").strip()
    allowed = (
        READONLY_SECTIONS
        if level == "readonly"
        else set(admin_settings.READABLE_SECTIONS) - LIMITED_READ_BLOCKED_SECTIONS
    )
    if level == "full":
        allowed = set(admin_settings.READABLE_SECTIONS)
    if section and section not in allowed:
        raise ApiError(
            "mcp_restricted",
            message="This token cannot read the " + (section or "requested") + " section.",
        )
    sections = _sections()
    if section:
        return {"section": section, "values": _mask_settings({section: sections[section]})[section]}
    selected = {key: value for key, value in sections.items() if key in allowed}
    return {"sections": _mask_settings(selected)}


def _update_settings(args: dict[str, Any]) -> dict[str, Any]:
    from .routes import admin_settings

    section = str(args.get("section") or "").strip()
    values = args.get("values")
    if section not in admin_settings.EDITABLE_SECTIONS:
        raise ApiError("validation_failed", params={"field": "section"})
    if not isinstance(values, dict):
        raise ApiError("validation_failed", params={"field": "values"})

    if section == "database":
        if access_level() != "full":
            raise ApiError(
                "mcp_restricted",
                message="Switching the database requires the full access level.",
            )
        sanitized = admin_settings._sanitize_section(section, values)  # noqa: SLF001
        ok, message = admin_settings._probe_database(sanitized)  # noqa: SLF001
        if not ok:
            raise ApiError("database_error", message=message or "database connection failed")
        config.manager.update_section(section, sanitized)
        db.db.configure(config.cfg()["database"])
        db.db.init_schema()
        return {
            "ok": True,
            "section": section,
            "relogin_required": True,
            "values": sanitized,
        }

    sanitized = admin_settings._sanitize_section(section, values)  # noqa: SLF001
    old = config.cfg()[section]
    if isinstance(sanitized, dict):
        for key, value in old.items():
            sanitized.setdefault(key, copy.deepcopy(value))
    config.manager.update_section(section, sanitized)
    restart_required = False
    if section == "redis":
        cache.cache.configure(config.cfg()["redis"])
    if section == "server":
        restart_required = (
            old.get("host") != sanitized.get("host")
            or int(old.get("port") or 0) != int(sanitized.get("port") or 0)
        )
    return {
        "ok": True,
        "section": section,
        "restart_required": restart_required,
        "values": _mask_settings({section: sanitized})[section],
    }


def _public_upstream(item: dict[str, Any]) -> dict[str, Any]:
    data = dict(item)
    if data.get("client_secret"):
        data["client_secret"] = "***"
    return data


def _list_upstreams() -> dict[str, Any]:
    items = [item for item in config.cfg().get("upstreams", []) if isinstance(item, dict)]
    return {"upstreams": [_public_upstream(item) for item in items]}


def _create_upstream(args: dict[str, Any]) -> dict[str, Any]:
    from .routes.admin_content import UpstreamPayload, _validate_upstream

    payload = UpstreamPayload(**args)
    item = _validate_upstream(payload)
    items = [entry for entry in config.cfg().get("upstreams", []) if isinstance(entry, dict)]
    if any(entry.get("key") == item["key"] for entry in items):
        raise ApiError("validation_failed", params={"field": "key", "reason": "duplicate"})
    items.append(item)
    config.manager.update_section("upstreams", items)
    return {"upstream": _public_upstream(item)}


def _update_upstream(args: dict[str, Any]) -> dict[str, Any]:
    from .routes.admin_content import UpstreamPayload, _validate_upstream

    upstream_id = str(args.get("id") or "")
    values = args.get("values")
    if not isinstance(values, dict):
        raise ApiError("validation_failed", params={"field": "values"})
    items = [entry for entry in config.cfg().get("upstreams", []) if isinstance(entry, dict)]
    existing = next((entry for entry in items if entry.get("id") == upstream_id), None)
    if not existing:
        raise ApiError("not_found")
    merged = {**existing, **values}
    payload = UpstreamPayload(**{key: merged.get(key) for key in UpstreamPayload.model_fields})
    updated = _validate_upstream(payload, existing)
    items = [updated if entry.get("id") == upstream_id else entry for entry in items]
    config.manager.update_section("upstreams", items)
    return {"upstream": _public_upstream(updated)}


def _set_upstream_enabled(args: dict[str, Any]) -> dict[str, Any]:
    upstream_id = str(args.get("id") or "")
    enabled = bool(args.get("enabled"))
    items = [entry for entry in config.cfg().get("upstreams", []) if isinstance(entry, dict)]
    existing = next((entry for entry in items if entry.get("id") == upstream_id), None)
    if not existing:
        raise ApiError("not_found")
    if enabled and not upstream.is_ready({**existing, "enabled": True}):
        raise ApiError("upstream_incomplete")
    updated = {**existing, "enabled": enabled, "updated_at": now_ts()}
    items = [updated if entry.get("id") == upstream_id else entry for entry in items]
    config.manager.update_section("upstreams", items)
    return {"upstream": _public_upstream(updated)}


def _delete_upstream(args: dict[str, Any]) -> dict[str, Any]:
    upstream_id = str(args.get("id") or "")
    items = [entry for entry in config.cfg().get("upstreams", []) if isinstance(entry, dict)]
    existing = next((entry for entry in items if entry.get("id") == upstream_id), None)
    if not existing:
        raise ApiError("not_found")
    config.manager.update_section(
        "upstreams", [entry for entry in items if entry.get("id") != upstream_id]
    )
    icon = str(existing.get("icon") or "")
    if icon.startswith("/channel-icon/"):
        try:
            media_store.delete("channel", icon.rsplit("/", 1)[-1])
        except Exception:
            pass
    return {"ok": True, "deleted": upstream_id}


def _list_clients() -> dict[str, Any]:
    from .routes.admin_util import client_public

    rows = db.db.query_all("SELECT * FROM clients ORDER BY id DESC")
    return {"clients": [client_public(row) for row in rows]}


def _create_client(args: dict[str, Any]) -> dict[str, Any]:
    import secrets

    from .routes.admin_clients import ClientPayload, _validate
    from .routes.admin_util import client_public
    from .utils import dumps

    payload = ClientPayload(**args)
    data = _validate(payload)
    client_id = "lk_" + secrets.token_hex(12)
    while db.db.query_one("SELECT id FROM clients WHERE client_id = ?", (client_id,)):
        client_id = "lk_" + secrets.token_hex(12)
    secret = security.new_client_secret()
    now = now_ts()
    row_id = db.db.execute(
        """
        INSERT INTO clients
            (client_id, secret_hash, name, description, logo, redirect_uris,
             post_logout_redirect_uris, scopes, auth_method, pkce_required, enabled,
             created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            client_id,
            security.hash_token(secret),
            data["name"],
            data["description"],
            data["logo"],
            dumps(data["redirect_uris"]),
            dumps(data["post_logout_redirect_uris"]),
            " ".join(data["scopes"]),
            data["auth_method"],
            1 if data["pkce_required"] else 0,
            1 if data["enabled"] else 0,
            now,
            now,
        ),
    )
    row = db.db.query_one("SELECT * FROM clients WHERE id = ?", (row_id,))
    return {"client": client_public(row or {}), "secret": secret}


def _update_client(args: dict[str, Any]) -> dict[str, Any]:
    from .routes.admin_clients import ClientPayload, _validate
    from .routes.admin_util import client_public
    from .utils import dumps, loads

    row_id = int(args.get("id") or 0)
    values = args.get("values")
    if not isinstance(values, dict):
        raise ApiError("validation_failed", params={"field": "values"})
    row = db.db.query_one("SELECT * FROM clients WHERE id = ?", (row_id,))
    if not row:
        raise ApiError("not_found")
    merged = {
        "name": row.get("name") or "",
        "description": row.get("description") or "",
        "logo": row.get("logo") or "",
        "redirect_uris": loads(row.get("redirect_uris") or "[]", []),
        "post_logout_redirect_uris": loads(row.get("post_logout_redirect_uris") or "[]", []),
        "scopes": str(row.get("scopes") or "").split(),
        "auth_method": row.get("auth_method") or "client_secret_post",
        "pkce_required": bool(row.get("pkce_required")),
        "enabled": bool(row.get("enabled")),
    }
    merged.update(values)
    payload = ClientPayload(**merged)
    data = _validate(payload, row_id)
    secret = ""
    secret_hash = row.get("secret_hash") or ""
    if data["auth_method"] != "none" and not secret_hash:
        secret = security.new_client_secret()
        secret_hash = security.hash_token(secret)
    db.db.execute(
        """
        UPDATE clients
        SET name = ?, description = ?, logo = ?, redirect_uris = ?,
            post_logout_redirect_uris = ?, scopes = ?, auth_method = ?,
            pkce_required = ?, enabled = ?, secret_hash = ?, updated_at = ?
        WHERE id = ?
        """,
        (
            data["name"],
            data["description"],
            data["logo"],
            dumps(data["redirect_uris"]),
            dumps(data["post_logout_redirect_uris"]),
            " ".join(data["scopes"]),
            data["auth_method"],
            1 if data["pkce_required"] else 0,
            1 if data["enabled"] else 0,
            secret_hash,
            now_ts(),
            row_id,
        ),
    )
    if not data["enabled"]:
        db.db.execute(
            "UPDATE access_tokens SET revoked = 1 WHERE client_id = ?", (row["client_id"],)
        )
        db.db.execute(
            "UPDATE refresh_tokens SET revoked = 1 WHERE client_id = ?", (row["client_id"],)
        )
    fresh = db.db.query_one("SELECT * FROM clients WHERE id = ?", (row_id,))
    result: dict[str, Any] = {"client": client_public(fresh or row)}
    if secret:
        result["secret"] = secret
    return result


def _delete_client(args: dict[str, Any]) -> dict[str, Any]:
    row_id = int(args.get("id") or 0)
    row = db.db.query_one("SELECT * FROM clients WHERE id = ?", (row_id,))
    if not row:
        raise ApiError("not_found")
    with db.db.transaction() as tx:
        tx.execute("DELETE FROM access_tokens WHERE client_id = ?", (row["client_id"],))
        tx.execute("DELETE FROM refresh_tokens WHERE client_id = ?", (row["client_id"],))
        tx.execute("DELETE FROM auth_codes WHERE client_id = ?", (row["client_id"],))
        tx.execute("DELETE FROM authorizations WHERE client_id = ?", (row["client_id"],))
        tx.execute("DELETE FROM clients WHERE id = ?", (row_id,))
    return {"ok": True, "deleted": row_id}


def _list_users(args: dict[str, Any]) -> dict[str, Any]:
    from .routes.admin_users import _user_row

    query = str(args.get("query") or "").strip()
    page = max(1, int(args.get("page") or 1))
    per_page = max(1, min(100, int(args.get("per_page") or 20)))
    where = ""
    params: list[Any] = []
    if query:
        where = " WHERE username LIKE ? OR email LIKE ? OR nickname LIKE ?"
        like = "%" + query + "%"
        params = [like, like, like]
    total_row = db.db.query_one(f"SELECT COUNT(*) AS n FROM users{where}", tuple(params))
    rows = db.db.query_all(
        f"SELECT * FROM users{where} ORDER BY id DESC LIMIT ? OFFSET ?",
        tuple(params + [per_page, (page - 1) * per_page]),
    )
    return {
        "users": [_user_row(row) for row in rows],
        "total": int((total_row or {}).get("n") or 0),
        "page": page,
        "per_page": per_page,
    }


HANDLERS = {
    "system_status": lambda args: _system_status(),
    "list_audit_logs": _list_audit_logs,
    "get_settings": _get_settings,
    "update_settings": _update_settings,
    "list_upstreams": lambda args: _list_upstreams(),
    "create_upstream": _create_upstream,
    "update_upstream": _update_upstream,
    "set_upstream_enabled": _set_upstream_enabled,
    "delete_upstream": _delete_upstream,
    "list_clients": lambda args: _list_clients(),
    "create_client": _create_client,
    "update_client": _update_client,
    "delete_client": _delete_client,
    "list_users": _list_users,
}


def _token_entries() -> list[dict[str, Any]]:
    raw = config.cfg().get("mcp", {}).get("tokens")
    return [item for item in raw if isinstance(item, dict)] if isinstance(raw, list) else []


def authorized(header: str | None) -> dict[str, Any] | None:
    """Return the matching token entry, or ``None``."""
    cfg = config.cfg().get("mcp", {})
    if not cfg.get("enabled") or not header:
        return None
    prefix = "Bearer "
    if not header.startswith(prefix):
        return None
    supplied = header[len(prefix) :].strip()
    if not supplied:
        return None
    digest = security.hash_token(supplied)
    now = now_ts()
    for entry in _token_entries():
        stored = str(entry.get("token_hash") or "")
        if len(stored) != 64:
            continue
        if not security.constant_time_compare(digest, stored):
            continue
        expires_at = int(entry.get("expires_at") or 0)
        if expires_at and expires_at <= now:
            return None
        if now - int(entry.get("last_used_at") or 0) > 300:
            _touch(entry.get("id") or "", now)
        return entry
    return None


def _touch(token_id: str, now: int) -> None:
    """Persist last-used time at most every five minutes."""
    try:
        section = copy.deepcopy(config.cfg().get("mcp", {}))
        for entry in section.get("tokens", []):
            if isinstance(entry, dict) and entry.get("id") == token_id:
                entry["last_used_at"] = now
                break
        else:
            return
        config.manager.update_section("mcp", section)
    except Exception:
        pass


def handle(
    payload: dict[str, Any], token: dict[str, Any] | None = None
) -> dict[str, Any] | None:
    """Handle one JSON-RPC message. Returns ``None`` for notifications."""
    level = access_level(token)
    _ACCESS.set(level)
    if not isinstance(payload, dict):
        return _error(None, -32600, "Invalid Request")
    request_id = payload.get("id")
    method = payload.get("method")
    is_notification = "id" not in payload

    if method == "initialize":
        return _result(
            request_id,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": VERSION},
                "instructions": (
                    "LynkAuth administration tools. Bearer token required. "
                    "Access level: " + level + "."
                ),
            },
        )
    if is_notification:
        return None
    if method == "ping":
        return _result(request_id, {})
    if method == "tools/list":
        return _result(request_id, {"tools": visible_tools(level)})
    if method == "tools/call":
        params = payload.get("params") if isinstance(payload.get("params"), dict) else {}
        requested = str(params.get("name") or "")
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        name = resolve_tool_name(requested)
        handler = HANDLERS.get(name) if name else None
        if not handler:
            return _result(request_id, tool_error(f"Unknown tool: {requested}"))
        try:
            check_tool_allowed(name, args, level)
            return _result(request_id, tool_result(handler(args)))
        except ApiError as exc:
            return _result(request_id, tool_error(f"{exc.code}: {exc.message}"))
        except Exception as exc:  # pragma: no cover - defensive
            print(
                f"[LynkAuth] MCP tool {name} failed: {type(exc).__name__}: {exc}",
                flush=True,
            )
            return _result(
                request_id,
                tool_error("The tool failed. Details are in the server log."),
            )
    return _error(request_id, -32601, f"Method not found: {method}")


def _result(request_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}
