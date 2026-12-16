"""Argon2id user authentication, file-backed user store, and tamper-resistant sessions."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHash, VerificationError, VerifyMismatchError
from argon2.low_level import Type

from security.authz import ALLOWED_ROLES, ROLE_ADMIN, ROLE_ANALYST, ROLE_MANAGER
from security.crypto import (
    ENCRYPTION_KEY_ENV_VAR,
    decrypt_bytes,
    encrypt_bytes,
    get_secret,
    is_encrypted_payload,
    parse_aes256_key,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_USERS_FILE = PROJECT_ROOT / "data" / "auth" / "users.json"
USERS_FILE_ENV_VAR = "CHURN_USERS_FILE"
SESSION_SECRET_ENV_VAR = "CHURN_SESSION_SECRET"
SESSION_TTL_ENV_VAR = "CHURN_SESSION_TTL_SECONDS"
DEFAULT_SESSION_TTL_SECONDS = 1800  # 30 minutes

_ARGON2_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# Ephemeral fallback secret for local single-process runs when CHURN_SESSION_SECRET is unset.
_PROCESS_SESSION_SECRET = secrets.token_bytes(32)


@dataclass(frozen=True)
class AuthenticatedSession:
    """Server-verified active session returned after token and expiry validation."""

    session_id: str
    username: str
    role: str
    display_name: str
    expires_at: float
    token: str


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    return _ARGON2_HASHER.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a password against a stored Argon2id hash using constant-time verification."""
    if not password_hash or not password:
        return False
    try:
        return bool(_ARGON2_HASHER.verify(password_hash, password))
    except (VerifyMismatchError, VerificationError, InvalidHash, Argon2Error):
        return False


def resolve_users_file(users_file: str | Path | None = None) -> Path:
    """Resolve the JSON user store path from argument, env var, or default."""
    if users_file is not None:
        return Path(users_file).expanduser().resolve()
    env_path = os.environ.get(USERS_FILE_ENV_VAR, "").strip()
    if env_path:
        return Path(env_path).expanduser().resolve()
    return DEFAULT_USERS_FILE


def load_users(users_file: str | Path | None = None) -> dict[str, dict[str, Any]]:
    """Load user records keyed by lowercase username, decrypting if stored with AES-256-GCM."""
    path = resolve_users_file(users_file)
    if not path.exists():
        return {}
    raw_bytes = path.read_bytes()
    if is_encrypted_payload(raw_bytes):
        key_str = get_secret(ENCRYPTION_KEY_ENV_VAR)
        if not key_str:
            raise RuntimeError(
                f"User store '{path.name}' is encrypted, but '{ENCRYPTION_KEY_ENV_VAR}' is not set."
            )
        decrypted = decrypt_bytes(
            raw_bytes,
            key=parse_aes256_key(key_str),
            associated_data=b"users.json",
        )
        raw_text = decrypted.decode("utf-8")
    else:
        raw_text = raw_bytes.decode("utf-8")
    raw = json.loads(raw_text)
    users = raw.get("users", {}) if isinstance(raw, dict) else {}
    return {str(k).strip().lower(): v for k, v in users.items() if isinstance(v, dict)}


def is_auth_configured(users_file: str | Path | None = None) -> bool:
    """Return True if at least one active user account exists in the user store."""
    users = load_users(users_file)
    return any(bool(record.get("is_active", True)) for record in users.values())


def save_users(users: dict[str, dict[str, Any]], users_file: str | Path | None = None) -> Path:
    """Persist hashed user records (encrypted with AES-256-GCM when CHURN_DATA_ENCRYPTION_KEY is set)."""
    path = resolve_users_file(users_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload_bytes = json.dumps({"version": 1, "users": users}, indent=2).encode("utf-8")
    key_str = get_secret(ENCRYPTION_KEY_ENV_VAR)
    if key_str:
        blob = encrypt_bytes(
            payload_bytes,
            key=parse_aes256_key(key_str),
            associated_data=b"users.json",
        )
        path.write_bytes(blob)
    else:
        path.write_bytes(payload_bytes)
    return path


def create_user(
    username: str,
    password: str,
    role: str,
    display_name: str | None = None,
    users_file: str | Path | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Create or update a user account with an Argon2id-hashed password."""
    clean_user = username.strip().lower()
    if not clean_user or not clean_user.replace("_", "").replace(".", "").isalnum():
        raise ValueError("Username must be non-empty alphanumeric (letters, digits, '.', '_').")
    if role not in ALLOWED_ROLES:
        raise ValueError(f"Role must be one of {ALLOWED_ROLES}.")

    users = load_users(users_file)
    if clean_user in users and not overwrite:
        raise ValueError(f"User '{clean_user}' already exists.")

    record = {
        "username": clean_user,
        "display_name": (display_name or clean_user).strip(),
        "role": role,
        "password_hash": hash_password(password),
        "is_active": True,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    users[clean_user] = record
    save_users(users, users_file=users_file)
    return {k: v for k, v in record.items() if k != "password_hash"}


def bootstrap_users_from_env(users_file: str | Path | None = None) -> list[str]:
    """Optionally initialize accounts from CHURN_*_PASSWORD environment variables."""
    env_specs = [
        ("admin", ROLE_ADMIN, "System Administrator", "CHURN_ADMIN_PASSWORD"),
        ("manager", ROLE_MANAGER, "Bank Manager", "CHURN_MANAGER_PASSWORD"),
        ("analyst", ROLE_ANALYST, "Churn Analyst", "CHURN_ANALYST_PASSWORD"),
    ]
    created: list[str] = []
    existing = load_users(users_file)
    for username, role, display_name, env_var in env_specs:
        secret = os.environ.get(env_var, "").strip()
        if secret and username not in existing:
            create_user(
                username=username,
                password=secret,
                role=role,
                display_name=display_name,
                users_file=users_file,
                overwrite=False,
            )
            created.append(username)
    return created


def _get_session_secret() -> bytes:
    env_secret = os.environ.get(SESSION_SECRET_ENV_VAR, "").strip()
    if env_secret:
        return env_secret.encode("utf-8")
    return _PROCESS_SESSION_SECRET


def _get_session_ttl_seconds() -> int:
    raw = os.environ.get(SESSION_TTL_ENV_VAR, "").strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return DEFAULT_SESSION_TTL_SECONDS


class SessionManager:
    """Server-side session registry issuing HMAC-signed, expiring session tokens."""

    def __init__(self, ttl_seconds: int | None = None) -> None:
        self._ttl_seconds = ttl_seconds
        self._sessions: dict[str, AuthenticatedSession] = {}

    def _effective_ttl(self) -> int:
        return self._ttl_seconds if self._ttl_seconds is not None else _get_session_ttl_seconds()

    @staticmethod
    def _sign(session_id: str, username: str, role: str, expires_at: float) -> str:
        payload = f"{session_id}|{username}|{role}|{int(expires_at)}"
        sig = hmac.new(_get_session_secret(), payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{session_id}.{sig}"

    def authenticate(
        self,
        username: str,
        password: str,
        users_file: str | Path | None = None,
    ) -> AuthenticatedSession | None:
        """Verify credentials and issue a server-registered, HMAC-signed session."""
        clean_user = (username or "").strip().lower()
        users = load_users(users_file)
        record = users.get(clean_user)
        if not record or not record.get("is_active", True):
            # Perform dummy hash verification to reduce username-enumeration timing differences.
            verify_password("", password or "")
            return None

        if not verify_password(record.get("password_hash", ""), password):
            return None

        session_id = secrets.token_urlsafe(24)
        expires_at = time.time() + self._effective_ttl()
        role = str(record["role"])
        display_name = str(record.get("display_name", clean_user))
        token = self._sign(session_id, clean_user, role, expires_at)

        session = AuthenticatedSession(
            session_id=session_id,
            username=clean_user,
            role=role,
            display_name=display_name,
            expires_at=expires_at,
            token=token,
        )
        self._sessions[session_id] = session
        return session

    def validate_token(self, token: str | None) -> AuthenticatedSession | None:
        """Validate token signature, server-side presence, and expiration timestamp."""
        if not token or "." not in token:
            return None
        session_id, provided_sig = token.split(".", 1)
        stored = self._sessions.get(session_id)
        if stored is None:
            return None

        if time.time() >= stored.expires_at:
            self._sessions.pop(session_id, None)
            return None

        expected_token = self._sign(
            stored.session_id, stored.username, stored.role, stored.expires_at
        )
        expected_sig = expected_token.split(".", 1)[1]
        if not hmac.compare_digest(provided_sig, expected_sig):
            return None

        return stored

    def logout(self, token: str | None) -> bool:
        """Invalidate an active session server-side."""
        if not token or "." not in token:
            return False
        session_id = token.split(".", 1)[0]
        return self._sessions.pop(session_id, None) is not None

    def list_active_sessions(self) -> list[dict[str, Any]]:
        """Return non-secret summaries of currently active, unexpired sessions."""
        now = time.time()
        expired_ids = [sid for sid, sess in self._sessions.items() if now >= sess.expires_at]
        for sid in expired_ids:
            self._sessions.pop(sid, None)
        return [
            {
                "username": sess.username,
                "role": sess.role,
                "display_name": sess.display_name,
                "expires_in_seconds": max(0, int(sess.expires_at - now)),
            }
            for sess in self._sessions.values()
        ]


DEFAULT_SESSION_MANAGER = SessionManager()


def _cli() -> None:
    parser = argparse.ArgumentParser(description="Manage local user accounts (Argon2id).")
    sub = parser.add_subparsers(dest="command", required=True)

    create_cmd = sub.add_parser("create-user", help="Create or update a local user account.")
    create_cmd.add_argument("--username", required=True)
    create_cmd.add_argument("--password", required=True)
    create_cmd.add_argument("--role", required=True, choices=list(ALLOWED_ROLES))
    create_cmd.add_argument("--display-name", default=None)
    create_cmd.add_argument("--overwrite", action="store_true")

    sub.add_parser("bootstrap-env", help="Create accounts from CHURN_*_PASSWORD env vars.")

    args = parser.parse_args()
    if args.command == "create-user":
        info = create_user(
            username=args.username,
            password=args.password,
            role=args.role,
            display_name=args.display_name,
            overwrite=args.overwrite,
        )
        print(f"Saved user '{info['username']}' with role '{info['role']}'.")
    elif args.command == "bootstrap-env":
        created = bootstrap_users_from_env()
        print("Bootstrapped users:", created or "none (no env passwords set or users already exist)")


if __name__ == "__main__":
    _cli()
