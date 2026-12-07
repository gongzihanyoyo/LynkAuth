"""Database layer supporting SQLite (default) and MySQL.

The schema is created automatically on first start and upgraded idempotently
with ``CREATE TABLE IF NOT EXISTS`` / ``CREATE INDEX`` statements. Only
parameterised SQL is used throughout the application.
"""

from __future__ import annotations

import contextlib
import re
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterator

import pymysql
from pymysql.cursors import DictCursor

from . import config

MYSQL_DB_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")


class DatabaseError(RuntimeError):
    pass


def _resolve_sqlite_path(raw: str) -> Path:
    """Resolve the SQLite file inside the configured data directory.

    The path is deliberately not user-selectable: only the file name is taken
    from configuration, so an administrator cannot point the database at an
    arbitrary directory (or at a location nginx might serve).
    """
    name = Path(str(raw or "sqlite.db")).name
    if not name or name in (".", ".."):
        name = "sqlite.db"
    if not name.endswith(".db"):
        name += ".db"
    root = config.manager.data_dir()
    root.mkdir(parents=True, exist_ok=True)
    return root / name


class _Tx:
    def __init__(self, conn: sqlite3.Connection | pymysql.connections.Connection, mysql: bool):
        self.conn = conn
        self.mysql = mysql

    def _sql(self, sql: str) -> str:
        return sql.replace("?", "%s") if self.mysql else sql

    def query_all(self, sql: str, params: tuple | list = ()) -> list[dict[str, Any]]:
        cur = self.conn.cursor()
        try:
            cur.execute(self._sql(sql), params)
            rows = cur.fetchall()
            return [dict(row) for row in rows] if rows else []
        finally:
            cur.close()

    def query_one(self, sql: str, params: tuple | list = ()) -> dict[str, Any] | None:
        cur = self.conn.cursor()
        try:
            cur.execute(self._sql(sql), params)
            row = cur.fetchone()
            return dict(row) if row else None
        finally:
            cur.close()

    def execute(self, sql: str, params: tuple | list = ()) -> int:
        cur = self.conn.cursor()
        try:
            cur.execute(self._sql(sql), params)
            return int(cur.lastrowid or 0)
        finally:
            cur.close()

    def execute_rowcount(self, sql: str, params: tuple | list = ()) -> int:
        cur = self.conn.cursor()
        try:
            cur.execute(self._sql(sql), params)
            return int(cur.rowcount or 0)
        finally:
            cur.close()

    def executemany(self, sql: str, rows: list[tuple]) -> None:
        if not rows:
            return
        cur = self.conn.cursor()
        try:
            cur.executemany(self._sql(sql), rows)
        finally:
            cur.close()


TABLE_DEFS: dict[str, str] = {
    "users": """
        id {PK},
        username VARCHAR(64) NOT NULL,
        username_lower VARCHAR(64) NOT NULL UNIQUE,
        email VARCHAR(255) NULL UNIQUE,
        email_verified {BOOL},
        password_hash VARCHAR(255) NOT NULL DEFAULT '',
        nickname VARCHAR(64) NOT NULL DEFAULT '',
        avatar VARCHAR(512) NOT NULL DEFAULT '',
        locale VARCHAR(16) NOT NULL DEFAULT '',
        status VARCHAR(16) NOT NULL DEFAULT 'active',
        deletion_requested_at BIGINT NOT NULL DEFAULT 0,
        deletion_due_at BIGINT NOT NULL DEFAULT 0,
        created_at {TS},
        updated_at {TS}
    """,
    "user_avatars": """
        user_id {UID},
        mime VARCHAR(64) NOT NULL,
        data {LONGTEXT} NOT NULL,
        updated_at {TS}
    """,
    "brand_assets": """
        kind VARCHAR(32) PRIMARY KEY,
        mime VARCHAR(64) NOT NULL,
        data {LONGTEXT} NOT NULL,
        updated_at {TS}
    """,
    "identities": """
        id {PK},
        user_id BIGINT NOT NULL,
        provider_key VARCHAR(64) NOT NULL,
        subject VARCHAR(255) NOT NULL,
        display_name VARCHAR(255) NOT NULL DEFAULT '',
        email VARCHAR(255) NOT NULL DEFAULT '',
        avatar VARCHAR(512) NOT NULL DEFAULT '',
        created_at {TS},
        UNIQUE (provider_key, subject)
    """,
    "sessions": """
        id {PK},
        token_hash VARCHAR(64) NOT NULL UNIQUE,
        actor_type VARCHAR(16) NOT NULL,
        user_id BIGINT NULL,
        csrf VARCHAR(64) NOT NULL,
        ip VARCHAR(64) NOT NULL DEFAULT '',
        user_agent VARCHAR(255) NOT NULL DEFAULT '',
        created_at {TS},
        auth_time BIGINT NOT NULL DEFAULT 0,
        expires_at BIGINT NOT NULL,
        last_seen BIGINT NOT NULL,
        revoked {BOOL}
    """,
    "clients": """
        id {PK},
        client_id VARCHAR(64) NOT NULL UNIQUE,
        secret_hash VARCHAR(64) NOT NULL DEFAULT '',
        name VARCHAR(128) NOT NULL,
        description VARCHAR(500) NOT NULL DEFAULT '',
        logo VARCHAR(512) NOT NULL DEFAULT '',
        redirect_uris {TEXT} NOT NULL,
        post_logout_redirect_uris {TEXT} NOT NULL,
        frontchannel_logout_uri VARCHAR(1000) NOT NULL DEFAULT '',
        backchannel_logout_uri VARCHAR(1000) NOT NULL DEFAULT '',
        scopes VARCHAR(255) NOT NULL,
        auth_method VARCHAR(32) NOT NULL DEFAULT 'client_secret_post',
        pkce_required {BOOL},
        enabled {BOOL},
        owner_user_id BIGINT NOT NULL DEFAULT 0,
        review_status VARCHAR(16) NOT NULL DEFAULT 'approved',
        review_note VARCHAR(500) NOT NULL DEFAULT '',
        reviewed_at BIGINT NOT NULL DEFAULT 0,
        certification VARCHAR(40) NOT NULL DEFAULT '',
        created_at {TS},
        updated_at {TS}
    """,
    "auth_requests": """
        rid VARCHAR(64) PRIMARY KEY,
        client_id VARCHAR(64) NOT NULL,
        redirect_uri {TEXT} NOT NULL,
        scope VARCHAR(500) NOT NULL,
        state VARCHAR(500) NOT NULL DEFAULT '',
        nonce VARCHAR(500) NOT NULL DEFAULT '',
        code_challenge VARCHAR(255) NOT NULL DEFAULT '',
        code_challenge_method VARCHAR(16) NOT NULL DEFAULT '',
        user_id BIGINT NOT NULL,
        prompt VARCHAR(32) NOT NULL DEFAULT '',
        created_at {TS},
        expires_at BIGINT NOT NULL
    """,
    "auth_codes": """
        id {PK},
        code_hash VARCHAR(64) NOT NULL UNIQUE,
        client_id VARCHAR(64) NOT NULL,
        user_id BIGINT NOT NULL,
        redirect_uri {TEXT} NOT NULL,
        scope VARCHAR(500) NOT NULL,
        nonce VARCHAR(500) NOT NULL DEFAULT '',
        code_challenge VARCHAR(255) NOT NULL DEFAULT '',
        code_challenge_method VARCHAR(16) NOT NULL DEFAULT '',
        auth_time BIGINT NOT NULL,
        created_at {TS},
        expires_at BIGINT NOT NULL,
        used {BOOL}
    """,
    "access_tokens": """
        id {PK},
        token_hash VARCHAR(64) NOT NULL UNIQUE,
        client_id VARCHAR(64) NOT NULL,
        user_id BIGINT NOT NULL,
        scope VARCHAR(500) NOT NULL,
        created_at {TS},
        expires_at BIGINT NOT NULL,
        revoked {BOOL}
    """,
    "refresh_tokens": """
        id {PK},
        token_hash VARCHAR(64) NOT NULL UNIQUE,
        client_id VARCHAR(64) NOT NULL,
        user_id BIGINT NOT NULL,
        scope VARCHAR(500) NOT NULL,
        auth_time BIGINT NOT NULL,
        nonce VARCHAR(500) NOT NULL DEFAULT '',
        family_id VARCHAR(64) NOT NULL DEFAULT '',
        replaced_by VARCHAR(64) NOT NULL DEFAULT '',
        created_at {TS},
        expires_at BIGINT NOT NULL,
        revoked {BOOL},
        revoked_at BIGINT NOT NULL DEFAULT 0
    """,
    "authorizations": """
        id {PK},
        user_id BIGINT NOT NULL,
        client_id VARCHAR(64) NOT NULL,
        scope VARCHAR(500) NOT NULL,
        created_at {TS},
        updated_at {TS},
        UNIQUE (user_id, client_id)
    """,
    "email_codes": """
        id {PK},
        email VARCHAR(255) NOT NULL,
        purpose VARCHAR(32) NOT NULL,
        code_hash VARCHAR(64) NOT NULL,
        user_id BIGINT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        created_at {TS},
        expires_at BIGINT NOT NULL,
        consumed {BOOL}
    """,
    "upstream_states": """
        id VARCHAR(64) PRIMARY KEY,
        provider_key VARCHAR(64) NOT NULL,
        mode VARCHAR(16) NOT NULL,
        next_url {TEXT} NOT NULL,
        code_verifier {TEXT} NOT NULL,
        link_user_id BIGINT NULL,
        created_at {TS},
        expires_at BIGINT NOT NULL
    """,
    "audit_logs": """
        id {PK},
        actor_type VARCHAR(16) NOT NULL,
        actor_id BIGINT NULL,
        actor_name VARCHAR(128) NOT NULL DEFAULT '',
        action VARCHAR(64) NOT NULL,
        target VARCHAR(255) NOT NULL DEFAULT '',
        ip VARCHAR(64) NOT NULL DEFAULT '',
        location VARCHAR(255) NOT NULL DEFAULT '',
        user_agent VARCHAR(255) NOT NULL DEFAULT '',
        detail {LONGTEXT} NOT NULL,
        created_at {TS}
    """,
    "announcement_dismissals": """
        id {PK},
        user_id BIGINT NOT NULL,
        announcement_id VARCHAR(64) NOT NULL,
        created_at {TS},
        UNIQUE (user_id, announcement_id)
    """,
    "meta": """
        meta_key VARCHAR(64) PRIMARY KEY,
        meta_value {LONGTEXT} NOT NULL
    """,
    "user_totp": """
        user_id {UID},
        secret {TEXT} NOT NULL,
        enabled {BOOL},
        last_counter BIGINT NOT NULL DEFAULT 0,
        created_at {TS},
        confirmed_at {TS}
    """,
    "login_challenges": """
        id {PK},
        ticket_hash VARCHAR(64) NOT NULL UNIQUE,
        actor_type VARCHAR(16) NOT NULL DEFAULT 'user',
        user_id BIGINT NULL,
        remember {BOOL},
        next_url {TEXT} NOT NULL,
        ip VARCHAR(64) NOT NULL DEFAULT '',
        user_agent VARCHAR(255) NOT NULL DEFAULT '',
        attempts INTEGER NOT NULL DEFAULT 0,
        created_at {TS},
        expires_at BIGINT NOT NULL,
        consumed {BOOL}
    """,
    "password_resets": """
        id {PK},
        ticket_hash VARCHAR(64) NOT NULL UNIQUE,
        user_id BIGINT NOT NULL,
        verified {BOOL},
        attempts INTEGER NOT NULL DEFAULT 0,
        created_at {TS},
        expires_at BIGINT NOT NULL,
        consumed {BOOL}
    """,
    "login_devices": """
        id {PK},
        user_id BIGINT NOT NULL,
        fingerprint VARCHAR(64) NOT NULL,
        ip VARCHAR(64) NOT NULL DEFAULT '',
        user_agent VARCHAR(255) NOT NULL DEFAULT '',
        label VARCHAR(64) NOT NULL DEFAULT '',
        trusted {BOOL},
        trust_token_hash VARCHAR(64) NOT NULL DEFAULT '',
        first_seen {TS},
        last_seen {TS},
        UNIQUE (user_id, fingerprint)
    """,
    "passkeys": """
        id {PK},
        user_id BIGINT NOT NULL,
        credential_id VARCHAR(512) NOT NULL UNIQUE,
        public_key {LONGTEXT} NOT NULL,
        sign_count BIGINT NOT NULL DEFAULT 0,
        transports VARCHAR(128) NOT NULL DEFAULT '',
        aaguid VARCHAR(64) NOT NULL DEFAULT '',
        label VARCHAR(64) NOT NULL DEFAULT '',
        backed_up {BOOL},
        created_at {TS},
        last_used_at {TS}
    """,
    "passkey_challenges": """
        id {PK},
        rid VARCHAR(64) NOT NULL UNIQUE,
        kind VARCHAR(16) NOT NULL,
        user_id BIGINT NULL,
        challenge VARCHAR(128) NOT NULL,
        created_at {TS},
        expires_at BIGINT NOT NULL,
        consumed {BOOL}
    """,
    "device_codes": """
        id {PK},
        device_code_hash VARCHAR(64) NOT NULL UNIQUE,
        user_code VARCHAR(16) NOT NULL UNIQUE,
        client_id VARCHAR(64) NOT NULL,
        scope VARCHAR(500) NOT NULL,
        status VARCHAR(16) NOT NULL DEFAULT 'pending',
        user_id BIGINT NULL,
        interval_seconds INTEGER NOT NULL DEFAULT 5,
        last_polled BIGINT NOT NULL DEFAULT 0,
        auth_time BIGINT NOT NULL DEFAULT 0,
        created_at {TS},
        expires_at BIGINT NOT NULL
    """,
    "recovery_codes": """
        id {PK},
        subject_type VARCHAR(16) NOT NULL,
        subject_id BIGINT NOT NULL DEFAULT 0,
        code_hash VARCHAR(64) NOT NULL,
        used {BOOL},
        created_at {TS},
        used_at BIGINT NOT NULL DEFAULT 0,
        UNIQUE (subject_type, subject_id, code_hash)
    """,
    "metrics_buckets": """
        bucket_ts BIGINT PRIMARY KEY,
        requests INTEGER NOT NULL DEFAULT 0,
        oauth_requests INTEGER NOT NULL DEFAULT 0,
        latency_sum BIGINT NOT NULL DEFAULT 0,
        latency_count INTEGER NOT NULL DEFAULT 0
    """,
}

INDEX_DEFS = [
    ("idx_identities_user", "identities", "user_id"),
    ("idx_sessions_user", "sessions", "user_id"),
    ("idx_sessions_expires", "sessions", "expires_at"),
    ("idx_auth_codes_expires", "auth_codes", "expires_at"),
    ("idx_access_tokens_user", "access_tokens", "user_id"),
    ("idx_refresh_tokens_user", "refresh_tokens", "user_id"),
    ("idx_email_codes_lookup", "email_codes", "email, purpose"),
    ("idx_authorizations_user", "authorizations", "user_id"),
    ("idx_audit_created", "audit_logs", "created_at"),
    ("idx_audit_actor", "audit_logs", "actor_id"),
    ("idx_audit_action", "audit_logs", "action"),
    ("idx_dismissals_user", "announcement_dismissals", "user_id"),
    ("idx_login_challenges_user", "login_challenges", "user_id"),
    ("idx_login_challenges_expires", "login_challenges", "expires_at"),
    ("idx_login_devices_user", "login_devices", "user_id"),
    ("idx_password_resets_user", "password_resets", "user_id"),
    ("idx_password_resets_expires", "password_resets", "expires_at"),
    ("idx_passkeys_user", "passkeys", "user_id"),
    ("idx_passkey_challenges_expires", "passkey_challenges", "expires_at"),
    ("idx_refresh_tokens_family", "refresh_tokens", "family_id"),
    ("idx_device_codes_expires", "device_codes", "expires_at"),
    ("idx_recovery_subject", "recovery_codes", "subject_type, subject_id"),
    ("idx_users_deletion", "users", "deletion_due_at"),
    ("idx_clients_owner", "clients", "owner_user_id"),
    ("idx_clients_review", "clients", "review_status"),
]

# Columns added after the first public release. ``CREATE TABLE IF NOT EXISTS``
# never alters an existing table, so these are applied with ``ALTER TABLE`` on
# startup when the database predates them.
COLUMN_UPGRADES: dict[str, list[tuple[str, str]]] = {
    "refresh_tokens": [
        ("family_id", "VARCHAR(64) NOT NULL DEFAULT ''"),
        ("replaced_by", "VARCHAR(64) NOT NULL DEFAULT ''"),
        ("revoked_at", "BIGINT NOT NULL DEFAULT 0"),
    ],
    "login_devices": [
        ("label", "VARCHAR(64) NOT NULL DEFAULT ''"),
        ("trusted", "INTEGER NOT NULL DEFAULT 0"),
        ("trust_token_hash", "VARCHAR(64) NOT NULL DEFAULT ''"),
    ],
    "sessions": [
        ("auth_time", "BIGINT NOT NULL DEFAULT 0"),
    ],
    "clients": [
        ("frontchannel_logout_uri", "VARCHAR(1000) NOT NULL DEFAULT ''"),
        ("backchannel_logout_uri", "VARCHAR(1000) NOT NULL DEFAULT ''"),
        ("owner_user_id", "BIGINT NOT NULL DEFAULT 0"),
        ("review_status", "VARCHAR(16) NOT NULL DEFAULT 'approved'"),
        ("review_note", "VARCHAR(500) NOT NULL DEFAULT ''"),
        ("reviewed_at", "BIGINT NOT NULL DEFAULT 0"),
        ("certification", "VARCHAR(40) NOT NULL DEFAULT ''"),
    ],
    "users": [
        ("deletion_requested_at", "BIGINT NOT NULL DEFAULT 0"),
        ("deletion_due_at", "BIGINT NOT NULL DEFAULT 0"),
    ],
    # Columns added before the migration mechanism existed. Old databases in
    # the wild can be missing them, which made TOTP logins fail with a database
    # error because the challenge INSERT referenced an unknown column.
    "login_challenges": [
        ("actor_type", "VARCHAR(16) NOT NULL DEFAULT 'user'"),
        ("remember", "INTEGER NOT NULL DEFAULT 0"),
        ("next_url", "TEXT NULL"),
        ("ip", "VARCHAR(64) NOT NULL DEFAULT ''"),
        ("user_agent", "VARCHAR(255) NOT NULL DEFAULT ''"),
        ("attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("created_at", "BIGINT NOT NULL DEFAULT 0"),
        ("expires_at", "BIGINT NOT NULL DEFAULT 0"),
        ("consumed", "INTEGER NOT NULL DEFAULT 0"),
    ],
    "user_totp": [
        ("enabled", "INTEGER NOT NULL DEFAULT 0"),
        ("last_counter", "BIGINT NOT NULL DEFAULT 0"),
        ("created_at", "BIGINT NOT NULL DEFAULT 0"),
        ("confirmed_at", "BIGINT NOT NULL DEFAULT 0"),
    ],
}

TABLE_NAMES = list(TABLE_DEFS.keys())


class Database:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._generation = 0
        self._local = threading.local()
        self._cfg: dict[str, Any] = {}
        self.configure(config.cfg()["database"])

    # ---------------------------------------------------------------- config
    def configure(self, db_cfg: dict[str, Any]) -> None:
        with self._lock:
            self._cfg = {
                "type": db_cfg.get("type", "sqlite"),
                "sqlite_path": db_cfg.get("sqlite_path", "sqlite.db"),
                "mysql": dict(db_cfg.get("mysql") or {}),
            }
            self._generation += 1
        self.close_thread_connection()

    @property
    def dialect(self) -> str:
        return self._cfg.get("type", "sqlite")

    def close_thread_connection(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        self._local.conn = None

    # ------------------------------------------------------------ connections
    def _connect_sqlite(self) -> sqlite3.Connection:
        path = _resolve_sqlite_path(self._cfg.get("sqlite_path") or "sqlite.db")
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(path),
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        try:
            cur.execute("PRAGMA busy_timeout=30000")
            try:
                cur.execute("PRAGMA journal_mode=WAL")
            except sqlite3.OperationalError:
                cur.execute("PRAGMA journal_mode=DELETE")
            cur.execute("PRAGMA synchronous=NORMAL")
        finally:
            cur.close()
        return conn

    def _connect_mysql(self, database: str | None = None):
        mysql_cfg = self._cfg.get("mysql") or {}
        return pymysql.connect(
            host=str(mysql_cfg.get("host") or "127.0.0.1"),
            port=int(mysql_cfg.get("port") or 3306),
            user=str(mysql_cfg.get("user") or ""),
            password=str(mysql_cfg.get("password") or ""),
            database=database,
            charset=str(mysql_cfg.get("charset") or "utf8mb4"),
            cursorclass=DictCursor,
            autocommit=True,
            connect_timeout=5,
            read_timeout=30,
            write_timeout=30,
        )

    def _conn(self):
        conn = getattr(self._local, "conn", None)
        generation = getattr(self._local, "generation", -1)
        if conn is not None and generation == self._generation:
            return conn
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        if self.dialect == "mysql":
            conn = self._connect_mysql(database=self._cfg["mysql"].get("database") or None)
        else:
            conn = self._connect_sqlite()
        self._local.conn = conn
        self._local.generation = self._generation
        return conn

    # --------------------------------------------------------------- queries
    def query_all(self, sql: str, params: tuple | list = ()) -> list[dict[str, Any]]:
        conn = self._conn()
        mysql = self.dialect == "mysql"
        cur = conn.cursor()
        try:
            cur.execute(sql.replace("?", "%s") if mysql else sql, params)
            rows = cur.fetchall()
            return [dict(row) for row in rows] if rows else []
        finally:
            cur.close()

    def query_one(self, sql: str, params: tuple | list = ()) -> dict[str, Any] | None:
        rows = self.query_all(sql, params)
        return rows[0] if rows else None

    def execute(self, sql: str, params: tuple | list = ()) -> int:
        conn = self._conn()
        mysql = self.dialect == "mysql"
        cur = conn.cursor()
        try:
            cur.execute(sql.replace("?", "%s") if mysql else sql, params)
            return int(cur.lastrowid or 0)
        finally:
            cur.close()

    def execute_rowcount(self, sql: str, params: tuple | list = ()) -> int:
        conn = self._conn()
        mysql = self.dialect == "mysql"
        cur = conn.cursor()
        try:
            cur.execute(sql.replace("?", "%s") if mysql else sql, params)
            return int(cur.rowcount or 0)
        finally:
            cur.close()

    def executemany(self, sql: str, rows: list[tuple]) -> None:
        if not rows:
            return
        conn = self._conn()
        mysql = self.dialect == "mysql"
        cur = conn.cursor()
        try:
            cur.executemany(sql.replace("?", "%s") if mysql else sql, rows)
        finally:
            cur.close()

    def table_columns(self, table: str) -> list[str]:
        if table not in TABLE_DEFS:
            raise ValueError(f"unknown table: {table}")
        if self.dialect == "mysql":
            rows = self.query_all(
                """
                SELECT COLUMN_NAME AS name
                FROM information_schema.columns
                WHERE table_schema = DATABASE() AND table_name = ?
                ORDER BY ORDINAL_POSITION
                """,
                (table,),
            )
            return [row["name"] for row in rows]
        rows = self.query_all(f"PRAGMA table_info({table})")
        return [row["name"] for row in rows]

    @contextlib.contextmanager
    def transaction(self) -> Iterator[_Tx]:
        conn = self._conn()
        mysql = self.dialect == "mysql"
        if mysql:
            conn.begin()
        else:
            conn.execute("BEGIN IMMEDIATE")
        try:
            yield _Tx(conn, mysql)
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        else:
            if mysql:
                conn.commit()
            else:
                conn.execute("COMMIT")

    # ----------------------------------------------------------------- schema
    def _table_sql(self, table: str, mysql: bool) -> str:
        body = TABLE_DEFS[table]
        replacements = {
            "{PK}": "BIGINT PRIMARY KEY AUTO_INCREMENT" if mysql else "INTEGER PRIMARY KEY AUTOINCREMENT",
            "{UID}": "BIGINT PRIMARY KEY" if mysql else "INTEGER PRIMARY KEY",
            "{BOOL}": "TINYINT NOT NULL DEFAULT 0" if mysql else "INTEGER NOT NULL DEFAULT 0",
            "{TS}": "BIGINT NOT NULL",
            "{TEXT}": "TEXT",
            "{LONGTEXT}": "LONGTEXT",
        }
        for token, value in replacements.items():
            body = body.replace(token, value)
        suffix = (
            " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
            if mysql
            else ""
        )
        return f"CREATE TABLE IF NOT EXISTS {table} ({body}){suffix}"

    def _ensure_columns(self) -> None:
        """Add columns that were introduced after an existing database was created."""
        for table, columns in COLUMN_UPGRADES.items():
            try:
                existing = set(self.table_columns(table))
            except Exception:
                continue
            for column, ddl in columns:
                if column in existing:
                    continue
                try:
                    self.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
                except Exception as exc:
                    print(
                        f"[LynkAuth] could not add column {table}.{column}: {exc}",
                        flush=True,
                    )

    def init_schema(self) -> None:
        mysql = self.dialect == "mysql"
        if mysql:
            self._ensure_mysql_database()
        conn = self._conn()
        cur = conn.cursor()
        try:
            for table in TABLE_DEFS:
                cur.execute(self._table_sql(table, mysql))
        finally:
            cur.close()
        self._ensure_columns()
        for name, table, columns in INDEX_DEFS:
            if mysql:
                try:
                    cur = conn.cursor()
                    cur.execute(f"CREATE INDEX {name} ON {table} ({columns})")
                    cur.close()
                except Exception:
                    pass
            else:
                self.execute(f"CREATE INDEX IF NOT EXISTS {name} ON {table} ({columns})")
        self.execute(
            "INSERT INTO meta (meta_key, meta_value) VALUES ('schema_version', '1') "
            "ON DUPLICATE KEY UPDATE meta_value = '1'"
            if mysql
            else "INSERT INTO meta (meta_key, meta_value) VALUES ('schema_version', '1') "
            "ON CONFLICT(meta_key) DO UPDATE SET meta_value = '1'"
        )

    def _ensure_mysql_database(self) -> None:
        name = str(self._cfg["mysql"].get("database") or "")
        if not MYSQL_DB_RE.match(name):
            raise DatabaseError("Invalid MySQL database name")
        conn = self._connect_mysql(database=None)
        try:
            cur = conn.cursor()
            cur.execute(
                f"CREATE DATABASE IF NOT EXISTS `{name}` "
                "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
            )
            cur.close()
        finally:
            conn.close()

    # ------------------------------------------------------------------ probe
    def probe(self, db_cfg: dict[str, Any]) -> tuple[bool, str]:
        """Validate a candidate configuration without switching the live one."""
        kind = db_cfg.get("type", "sqlite")
        try:
            if kind == "mysql":
                mysql_cfg = dict(db_cfg.get("mysql") or {})
                name = str(mysql_cfg.get("database") or "")
                if not MYSQL_DB_RE.match(name):
                    return False, "Invalid MySQL database name"
                conn = pymysql.connect(
                    host=str(mysql_cfg.get("host") or "127.0.0.1"),
                    port=int(mysql_cfg.get("port") or 3306),
                    user=str(mysql_cfg.get("user") or ""),
                    password=str(mysql_cfg.get("password") or ""),
                    charset=str(mysql_cfg.get("charset") or "utf8mb4"),
                    cursorclass=DictCursor,
                    autocommit=True,
                    connect_timeout=5,
                )
                try:
                    cur = conn.cursor()
                    cur.execute(
                        f"CREATE DATABASE IF NOT EXISTS `{name}` "
                        "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
                    )
                    cur.execute(f"USE `{name}`")
                    cur.execute("SELECT 1")
                    cur.close()
                finally:
                    conn.close()
            else:
                import secrets as _secrets

                path = _resolve_sqlite_path(f".probe-{_secrets.token_hex(6)}.db")
                try:
                    conn = sqlite3.connect(str(path), timeout=5)
                    try:
                        conn.execute("SELECT 1")
                    finally:
                        conn.close()
                finally:
                    try:
                        path.unlink(missing_ok=True)
                    except OSError:
                        pass
            return True, ""
        except Exception as exc:  # pragma: no cover - depends on external service
            return False, str(exc)[:300]

    # --------------------------------------------------------------- lifecycle
    def ping(self) -> bool:
        try:
            self.query_one("SELECT 1 AS ok")
            return True
        except Exception:
            return False


db = Database()
