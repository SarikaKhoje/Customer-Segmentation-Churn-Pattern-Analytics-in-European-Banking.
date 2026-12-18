"""Persistent SQLite database schema, connections, and safe legacy migrations."""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from security.crypto import (
    ENCRYPTION_KEY_ENV_VAR,
    decrypt_bytes,
    get_secret,
    is_encrypted_payload,
    parse_aes256_key,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "app.db"
DB_PATH_ENV_VAR = "CHURN_DB_PATH"
DEFAULT_LEGACY_USERS_FILE = PROJECT_ROOT / "data" / "auth" / "users.json"
LEGACY_USERS_FILE_ENV_VAR = "CHURN_USERS_FILE"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    legacy_username TEXT UNIQUE,
    full_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'User' CHECK(role = 'User'),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0, 1)),
    migrated_from_role TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    expires_at REAL NOT NULL,
    created_at REAL NOT NULL,
    revoked_at REAL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
    token_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at REAL NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reset_tokens_user_id ON password_reset_tokens(user_id);

CREATE TABLE IF NOT EXISTS datasets (
    dataset_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    original_filename TEXT NOT NULL,
    stored_relpath TEXT NOT NULL,
    file_format TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    row_count INTEGER NOT NULL DEFAULT 0,
    column_count INTEGER NOT NULL DEFAULT 0,
    years_json TEXT NOT NULL DEFAULT '[]',
    validation_status TEXT NOT NULL CHECK(validation_status IN ('valid', 'invalid')),
    validation_errors_json TEXT NOT NULL DEFAULT '[]',
    dataset_status TEXT NOT NULL CHECK(dataset_status IN ('active', 'inactive', 'rejected')),
    is_active INTEGER NOT NULL DEFAULT 0 CHECK(is_active IN (0, 1)),
    uploaded_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_one_active_dataset_per_user
    ON datasets(user_id) WHERE is_active = 1;
CREATE INDEX IF NOT EXISTS idx_datasets_user_uploaded
    ON datasets(user_id, uploaded_at DESC);

CREATE TABLE IF NOT EXISTS user_conversations (
    conversation_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    dataset_id TEXT REFERENCES datasets(dataset_id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_conv_user_updated
    ON user_conversations(user_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS user_messages (
    message_id INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id TEXT NOT NULL REFERENCES user_conversations(conversation_id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK(role IN ('user', 'assistant')),
    content TEXT NOT NULL,
    is_error INTEGER NOT NULL DEFAULT 0 CHECK(is_error IN (0, 1)),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_msg_conv
    ON user_messages(conversation_id, message_id ASC);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK(outcome IN ('success', 'failure')),
    details_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_user_ts
    ON audit_events(user_id, timestamp DESC);

CREATE TABLE IF NOT EXISTS migrations (
    migration_name TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);
"""


def resolve_db_path(db_path: str | Path | None = None) -> Path:
    """Resolve the SQLite database file path from explicit arg, env var, or default."""
    if db_path is not None:
        return Path(db_path).expanduser().resolve()
    env_path = os.environ.get(DB_PATH_ENV_VAR, "").strip()
    if env_path:
        return Path(env_path).expanduser().resolve()
    return DEFAULT_DB_PATH


def _connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=15.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


@contextmanager
def db_connection(
    db_path: str | Path | None = None,
    *,
    write_transaction: bool = False,
) -> Iterator[sqlite3.Connection]:
    """Yield an initialized SQLite connection with optional BEGIN IMMEDIATE transaction."""
    path = resolve_db_path(db_path)
    ensure_database_initialized(path)
    conn = _connect(path)
    try:
        if write_transaction:
            conn.execute("BEGIN IMMEDIATE;")
        yield conn
        if write_transaction and conn.in_transaction:
            conn.execute("COMMIT;")
    except Exception:
        if write_transaction and conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise
    finally:
        conn.close()


def _resolve_legacy_users_path() -> Path:
    env_path = os.environ.get(LEGACY_USERS_FILE_ENV_VAR, "").strip()
    if env_path:
        return Path(env_path).expanduser().resolve()
    return DEFAULT_LEGACY_USERS_FILE


def _migrate_legacy_users_if_needed(conn: sqlite3.Connection) -> None:
    """Safely migrate legacy users.json records into SQLite with common 'User' role."""
    legacy_path = _resolve_legacy_users_path()
    if not legacy_path.exists():
        return

    migration_key = f"legacy_users_json::{legacy_path.name}"
    done = conn.execute(
        "SELECT 1 FROM migrations WHERE migration_name = ?",
        (migration_key,),
    ).fetchone()
    if done is not None:
        return

    try:
        raw_bytes = legacy_path.read_bytes()
        if is_encrypted_payload(raw_bytes):
            key_str = get_secret(ENCRYPTION_KEY_ENV_VAR)
            if not key_str:
                return
            decrypted = decrypt_bytes(
                raw_bytes,
                key=parse_aes256_key(key_str),
                associated_data=b"users.json",
            )
            raw_text = decrypted.decode("utf-8")
        else:
            raw_text = raw_bytes.decode("utf-8")
        parsed = json.loads(raw_text)
        users_map = parsed.get("users", {}) if isinstance(parsed, dict) else {}
    except Exception:
        return

    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute("BEGIN IMMEDIATE;")
    try:
        for raw_key, record in users_map.items():
            if not isinstance(record, dict):
                continue
            password_hash = str(record.get("password_hash") or "").strip()
            if not password_hash:
                continue
            username = str(record.get("username") or raw_key).strip().lower()
            if not username:
                continue
            legacy_email = str(record.get("email") or "").strip().lower()
            email = legacy_email or (username if "@" in username else f"{username}@migrated.local")
            full_name = str(record.get("display_name") or username).strip() or username
            is_active = 1 if bool(record.get("is_active", True)) else 0
            created_at = str(record.get("created_at") or now_iso)
            migrated_from_role = str(record.get("role") or "")

            existing = conn.execute(
                "SELECT 1 FROM users WHERE email = ? OR legacy_username = ?",
                (email, username),
            ).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO users (
                        user_id, email, legacy_username, full_name, password_hash,
                        role, is_active, migrated_from_role, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 'User', ?, ?, ?, ?)
                    """,
                    (
                        uuid.uuid4().hex,
                        email,
                        username,
                        full_name,
                        password_hash,
                        is_active,
                        migrated_from_role,
                        created_at,
                        now_iso,
                    ),
                )

        conn.execute(
            "INSERT OR IGNORE INTO migrations (migration_name, applied_at) VALUES (?, ?)",
            (migration_key, now_iso),
        )
        conn.execute("COMMIT;")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise


def ensure_database_initialized(db_path: str | Path | None = None) -> Path:
    """Create database tables, constraints, and apply idempotent migrations."""
    path = resolve_db_path(db_path)
    conn = _connect(path)
    try:
        conn.executescript(SCHEMA_SQL)
        _migrate_legacy_users_if_needed(conn)
    finally:
        conn.close()
    return path
