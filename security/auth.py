"""Argon2id multi-user authentication, email registration, SMTP password reset, and DB sessions."""

from __future__ import annotations

import argparse
from collections import deque
import hashlib
import hmac
import os
import re
import secrets
import smtplib
import ssl
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHash, VerificationError, VerifyMismatchError
from argon2.low_level import Type

from security.authz import ROLE_USER
from security.crypto import get_secret
from security.database import db_connection, ensure_database_initialized, resolve_db_path

SESSION_SECRET_ENV_VAR = "CHURN_SESSION_SECRET"
SESSION_TTL_ENV_VAR = "CHURN_SESSION_TTL_SECONDS"
RESET_TOKEN_TTL_ENV_VAR = "CHURN_RESET_TOKEN_TTL_SECONDS"
DEFAULT_SESSION_TTL_SECONDS = 1800  # 30 minutes
DEFAULT_RESET_TOKEN_TTL_SECONDS = 900  # 15 minutes
DEFAULT_RESET_RATE_LIMIT_MAX = 5
DEFAULT_RESET_RATE_LIMIT_WINDOW_SECONDS = 900

_ARGON2_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# Ephemeral fallback secret for single-process local runs when CHURN_SESSION_SECRET is unset.
_PROCESS_SESSION_SECRET = secrets.token_bytes(32)
_DUMMY_HASH = _ARGON2_HASHER.hash("Dummy!TimingGuard2026#")
_RESET_RATE_LOCK = threading.Lock()
_RESET_ATTEMPTS_BY_KEY: dict[str, deque[float]] = {}

_EMAIL_REGEX = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
GENERIC_RESET_MESSAGE = (
    "If an account with that email address exists, password reset instructions have been sent."
)
RATE_LIMIT_RESET_MESSAGE = (
    "Too many password reset requests. Please wait a few minutes before trying again."
)


@dataclass(frozen=True)
class AuthenticatedSession:
    """Server-verified active user session."""

    session_id: str
    user_id: str
    email: str
    full_name: str
    role: str
    expires_at: float
    token: str

    @property
    def username(self) -> str:
        """Backward-compatible identifier alias returning unique user_id."""
        return self.user_id

    @property
    def display_name(self) -> str:
        """Return user's full display name."""
        return self.full_name


def normalize_email(email: str | None) -> str:
    """Return stripped lowercase email address."""
    return (email or "").strip().lower()


def validate_email_address(email: str | None) -> str:
    """Validate email address format and return normalized lowercase string."""
    cleaned = normalize_email(email)
    if not cleaned or len(cleaned) > 254 or not _EMAIL_REGEX.fullmatch(cleaned):
        raise ValueError("Please enter a valid email address.")
    return cleaned


def validate_full_name(full_name: str | None) -> str:
    """Validate user full name and return cleaned text."""
    cleaned = " ".join((full_name or "").strip().split())
    if len(cleaned) < 2 or len(cleaned) > 100:
        raise ValueError("Full name must be between 2 and 100 characters.")
    if any(ord(ch) < 32 for ch in cleaned):
        raise ValueError("Full name contains invalid characters.")
    return cleaned


def validate_password_strength(password: str | None) -> None:
    """Enforce strong password complexity rules."""
    if not password or len(password) < 8 or len(password) > 128:
        raise ValueError("Password must be between 8 and 128 characters long.")
    if not any(ch.isupper() for ch in password):
        raise ValueError("Password must include at least one uppercase letter.")
    if not any(ch.islower() for ch in password):
        raise ValueError("Password must include at least one lowercase letter.")
    if not any(ch.isdigit() for ch in password):
        raise ValueError("Password must include at least one number.")
    if not any(not ch.isalnum() and not ch.isspace() for ch in password):
        raise ValueError("Password must include at least one special character (e.g., !@#$%).")


def hash_password(password: str) -> str:
    """Validate password strength and hash using Argon2id."""
    validate_password_strength(password)
    return _ARGON2_HASHER.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a password against an Argon2id hash in constant time."""
    if not password_hash or not password:
        return False
    try:
        return bool(_ARGON2_HASHER.verify(password_hash, password))
    except (VerifyMismatchError, VerificationError, InvalidHash, Argon2Error):
        return False


def _hash_reset_token(raw_token: str) -> str:
    """Hash password reset token with SHA-256 before persistence."""
    return hashlib.sha256((raw_token or "").encode("utf-8")).hexdigest()


def is_auth_configured(db_path: str | Path | None = None) -> bool:
    """Return True if at least one active User account exists in the database."""
    with db_connection(db_path) as conn:
        row = conn.execute("SELECT 1 FROM users WHERE is_active = 1 LIMIT 1").fetchone()
    return row is not None


def create_user_account(
    *,
    full_name: str,
    email: str,
    password: str,
    confirm_password: str,
    db_path: str | Path | None = None,
    legacy_username: str | None = None,
) -> dict[str, Any]:
    """Register a new user account with normalized email, strong Argon2id hash, and 'User' role."""
    clean_name = validate_full_name(full_name)
    clean_email = validate_email_address(email)
    if password != confirm_password:
        raise ValueError("Password and Confirm Password do not match.")
    pw_hash = hash_password(password)
    clean_legacy = legacy_username.strip().lower() if legacy_username else None

    now_iso = datetime.now(timezone.utc).isoformat()
    user_id = uuid.uuid4().hex

    with db_connection(db_path, write_transaction=True) as conn:
        dup = conn.execute(
            "SELECT 1 FROM users WHERE email = ?",
            (clean_email,),
        ).fetchone()
        if dup is not None:
            raise ValueError("An account with this email address already exists.")
        conn.execute(
            """
            INSERT INTO users (
                user_id, email, legacy_username, full_name, password_hash,
                role, is_active, migrated_from_role, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 'User', 1, NULL, ?, ?)
            """,
            (user_id, clean_email, clean_legacy, clean_name, pw_hash, now_iso, now_iso),
        )

    return {
        "user_id": user_id,
        "email": clean_email,
        "full_name": clean_name,
        "role": ROLE_USER,
        "created_at": now_iso,
    }


def get_user_by_id(
    user_id: str,
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Return non-secret public profile fields for a single user ID."""
    with db_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT user_id, email, full_name, role, is_active, created_at, updated_at
            FROM users WHERE user_id = ?
            """,
            (user_id,),
        ).fetchone()
    return dict(row) if row is not None else None


def bootstrap_users_from_env(db_path: str | Path | None = None) -> list[str]:
    """Ensure DB/migrations initialize and optionally seed accounts from env passwords."""
    ensure_database_initialized(resolve_db_path(db_path))
    env_specs = [
        ("CHURN_DEFAULT_USER_EMAIL", "CHURN_DEFAULT_USER_PASSWORD", "Demo User"),
        ("CHURN_MANAGER_EMAIL", "CHURN_MANAGER_PASSWORD", "Banking Analyst"),
        ("CHURN_ADMIN_EMAIL", "CHURN_ADMIN_PASSWORD", "Platform User"),
    ]
    created: list[str] = []
    for idx, (email_var, pw_var, default_name) in enumerate(env_specs):
        secret_pw = os.environ.get(pw_var, "").strip()
        if not secret_pw:
            continue
        email = normalize_email(os.environ.get(email_var, "")) or f"user{idx + 1}@example.local"
        try:
            create_user_account(
                full_name=default_name,
                email=email,
                password=secret_pw,
                confirm_password=secret_pw,
                db_path=db_path,
            )
            created.append(email)
        except ValueError:
            continue
    return created


def _get_session_secret() -> bytes:
    env_secret = get_secret(SESSION_SECRET_ENV_VAR)
    if env_secret:
        return env_secret.encode("utf-8")
    try:
        key_file = resolve_db_path().parent / ".session_hmac.key"
        if key_file.exists():
            raw_hex = key_file.read_text(encoding="utf-8").strip()
            if len(raw_hex) >= 32:
                return raw_hex.encode("utf-8")
        key_file.parent.mkdir(parents=True, exist_ok=True)
        generated_hex = secrets.token_hex(32)
        key_file.write_text(generated_hex, encoding="utf-8")
        try:
            os.chmod(key_file, 0o600)
        except OSError:
            pass
        return generated_hex.encode("utf-8")
    except Exception:
        return _PROCESS_SESSION_SECRET


def _get_session_ttl_seconds() -> int:
    raw = os.environ.get(SESSION_TTL_ENV_VAR, "").strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return DEFAULT_SESSION_TTL_SECONDS


def _get_reset_token_ttl_seconds() -> int:
    raw = os.environ.get(RESET_TOKEN_TTL_ENV_VAR, "").strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return DEFAULT_RESET_TOKEN_TTL_SECONDS


def _first_secret(*names: str, default: str = "") -> str:
    """Return the first non-empty secret/env variable among candidate names."""
    for name in names:
        val = get_secret(name)
        if val:
            return val
    return default


def _normalize_reset_base_url(app_base_url: str | None = None) -> str:
    """Resolve app base URL and upgrade non-localhost http:// links to https://."""
    raw = (
        (app_base_url or "").strip()
        or _first_secret("CHURN_APP_BASE_URL", "APP_BASE_URL")
        or "http://localhost:8501"
    )
    parsed = urlparse(raw)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "http" and host not in {"localhost", "127.0.0.1", "::1"}:
        return raw.replace("http://", "https://", 1)
    return raw


def _is_reset_rate_limited(rate_key: str) -> bool:
    """Enforce per-email sliding-window throttling on password reset requests."""
    raw_max = _first_secret("CHURN_RESET_RATE_LIMIT_MAX")
    raw_win = _first_secret("CHURN_RESET_RATE_LIMIT_WINDOW_SECONDS")
    max_attempts = int(raw_max) if raw_max.isdigit() and int(raw_max) > 0 else DEFAULT_RESET_RATE_LIMIT_MAX
    window_sec = (
        int(raw_win)
        if raw_win.isdigit() and int(raw_win) > 0
        else DEFAULT_RESET_RATE_LIMIT_WINDOW_SECONDS
    )
    now = time.monotonic()
    cutoff = now - window_sec
    with _RESET_RATE_LOCK:
        bucket = _RESET_ATTEMPTS_BY_KEY.setdefault(rate_key, deque())
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= max_attempts:
            return True
        bucket.append(now)
    return False


def clear_reset_rate_limits() -> None:
    """Clear in-memory password reset rate-limit buckets (used by tests)."""
    with _RESET_RATE_LOCK:
        _RESET_ATTEMPTS_BY_KEY.clear()


def is_smtp_configured() -> bool:
    """Return True if SMTP host and sender address are configured via env vars or secrets."""
    host = _first_secret("CHURN_SMTP_HOST", "SMTP_HOST")
    sender = _first_secret(
        "CHURN_SMTP_FROM",
        "SMTP_FROM_EMAIL",
        "SMTP_FROM",
        "CHURN_SMTP_USERNAME",
        "SMTP_USERNAME",
    )
    return bool(host and sender)


def send_password_reset_email(
    recipient_email: str,
    reset_token: str,
    *,
    app_base_url: str | None = None,
) -> None:
    """Send password reset instructions using server-side SMTP settings."""
    host = _first_secret("CHURN_SMTP_HOST", "SMTP_HOST")
    port_raw = _first_secret("CHURN_SMTP_PORT", "SMTP_PORT", default="587")
    port = int(port_raw) if port_raw.isdigit() else 587
    username = _first_secret("CHURN_SMTP_USERNAME", "SMTP_USERNAME")
    password = _first_secret("CHURN_SMTP_PASSWORD", "SMTP_PASSWORD")
    if password and "gmail.com" in host.lower():
        compact_pw = password.replace(" ", "")
        if len(compact_pw) == 16 and compact_pw.isalnum():
            password = compact_pw
    sender = _first_secret("CHURN_SMTP_FROM", "SMTP_FROM_EMAIL", "SMTP_FROM") or username
    use_tls_raw = _first_secret("CHURN_SMTP_USE_TLS", "SMTP_USE_TLS", default="true").lower()
    use_tls = use_tls_raw not in {"0", "false", "no"}
    app_url = _normalize_reset_base_url(app_base_url)

    if not host or not sender:
        raise RuntimeError("SMTP password reset delivery is not configured on this server.")
    if (username or "gmail.com" in host.lower()) and not password:
        raise RuntimeError("SMTP authentication password is not configured on this server.")

    ttl_minutes = max(1, _get_reset_token_ttl_seconds() // 60)
    reset_link = f"{app_url.rstrip('/')}/?reset_token={reset_token}"

    msg = EmailMessage()
    msg["Subject"] = "European Banking Churn Analytics — Password Reset"
    msg["From"] = sender
    msg["To"] = recipient_email
    msg.set_content(
        "Hello,\n\n"
        "A password reset was requested for your European Banking Churn Analytics account.\n\n"
        f"Reset Link: {reset_link}\n\n"
        f"This link expires in {ttl_minutes} minute(s) and can only be used once.\n"
        "If you did not request this reset, you can safely ignore this email.\n"
    )

    tls_context = ssl.create_default_context()
    if port == 465:
        with smtplib.SMTP_SSL(host, port, context=tls_context, timeout=15) as server:
            if username and password:
                server.login(username, password)
            server.send_message(msg)
        return

    with smtplib.SMTP(host, port, timeout=15) as server:
        server.ehlo()
        if use_tls:
            server.starttls(context=tls_context)
            server.ehlo()
        if username and password:
            server.login(username, password)
        server.send_message(msg)


def request_password_reset(
    email: str,
    *,
    db_path: str | Path | None = None,
    email_sender: Callable[[str, str], None] | None = None,
    app_base_url: str | None = None,
) -> dict[str, Any]:
    """Create a single-use, time-limited, SHA-256-hashed reset token without user enumeration.

    Always returns a generic response regardless of whether ``email`` is registered,
    throttles excessive reset attempts, and never returns raw reset tokens to callers or logs.
    """
    try:
        clean_email = validate_email_address(email)
    except ValueError:
        return {
            "accepted": True,
            "rate_limited": False,
            "email_dispatched": False,
            "delivery_error": None,
            "message": GENERIC_RESET_MESSAGE,
        }

    rate_key = hashlib.sha256(clean_email.encode("utf-8")).hexdigest()
    if _is_reset_rate_limited(rate_key):
        return {
            "accepted": False,
            "rate_limited": True,
            "email_dispatched": False,
            "delivery_error": None,
            "message": RATE_LIMIT_RESET_MESSAGE,
        }

    raw_token = secrets.token_urlsafe(32)
    token_hash = _hash_reset_token(raw_token)
    now_ts = time.time()
    expires_at = now_ts + _get_reset_token_ttl_seconds()
    now_iso = datetime.now(timezone.utc).isoformat()

    matched_email: str | None = None
    with db_connection(db_path, write_transaction=True) as conn:
        user_row = conn.execute(
            "SELECT user_id, email, is_active FROM users WHERE email = ?",
            (clean_email,),
        ).fetchone()
        if user_row is not None and int(user_row["is_active"]) == 1:
            matched_email = str(user_row["email"])
            conn.execute(
                "UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
                (now_iso, user_row["user_id"]),
            )
            conn.execute(
                """
                INSERT INTO password_reset_tokens (
                    token_id, user_id, token_hash, expires_at, used_at, created_at
                ) VALUES (?, ?, ?, ?, NULL, ?)
                """,
                (uuid.uuid4().hex, user_row["user_id"], token_hash, expires_at, now_iso),
            )

    dispatched = False
    delivery_error: str | None = None
    if matched_email is not None:
        try:
            if email_sender is not None:
                email_sender(matched_email, raw_token)
            else:
                send_password_reset_email(matched_email, raw_token, app_base_url=app_base_url)
            dispatched = True
        except Exception as exc:
            err_text = str(exc)
            smtp_pw = _first_secret("CHURN_SMTP_PASSWORD", "SMTP_PASSWORD")
            if smtp_pw:
                for secret_variant in {smtp_pw, smtp_pw.replace(" ", "")}:
                    if secret_variant:
                        err_text = err_text.replace(secret_variant, "[REDACTED]")
            err_text = err_text.replace(raw_token, "[REDACTED]")
            delivery_error = err_text or exc.__class__.__name__

    return {
        "accepted": True,
        "rate_limited": False,
        "email_dispatched": dispatched,
        "delivery_error": delivery_error,
        "message": GENERIC_RESET_MESSAGE,
    }


def validate_password_reset_token(
    raw_token: str | None,
    *,
    db_path: str | Path | None = None,
) -> bool:
    """Return True iff raw_token maps to an active, unexpired, unused reset token."""
    cleaned_token = (raw_token or "").strip()
    if not cleaned_token:
        return False
    token_hash = _hash_reset_token(cleaned_token)
    now_ts = time.time()
    with db_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT t.expires_at, t.used_at, u.is_active
            FROM password_reset_tokens t
            JOIN users u ON u.user_id = t.user_id
            WHERE t.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()
    if row is None or row["used_at"] is not None or int(row["is_active"]) != 1:
        return False
    return float(row["expires_at"]) > now_ts


def reset_password_with_token(
    *,
    raw_token: str,
    new_password: str,
    confirm_password: str,
    db_path: str | Path | None = None,
) -> str:
    """Validate single-use reset token, update Argon2id password, and revoke active sessions.

    Returns the ``user_id`` whose password was updated.
    """
    cleaned_token = (raw_token or "").strip()
    if not cleaned_token:
        raise ValueError("Invalid, already-used, or expired password reset token.")
    if new_password != confirm_password:
        raise ValueError("New Password and Confirm Password do not match.")
    new_hash = hash_password(new_password)
    token_hash = _hash_reset_token(cleaned_token)
    now_ts = time.time()
    now_iso = datetime.now(timezone.utc).isoformat()
    generic_token_err = (
        "Invalid, already-used, or expired password reset token. Please request a new reset link."
    )

    with db_connection(db_path, write_transaction=True) as conn:
        tok_row = conn.execute(
            """
            SELECT token_id, user_id, expires_at, used_at
            FROM password_reset_tokens
            WHERE token_hash = ?
            """,
            (token_hash,),
        ).fetchone()
        if tok_row is None or tok_row["used_at"] is not None:
            raise ValueError(generic_token_err)
        if float(tok_row["expires_at"]) <= now_ts:
            conn.execute(
                "UPDATE password_reset_tokens SET used_at = ? WHERE token_id = ?",
                (now_iso, tok_row["token_id"]),
            )
            raise ValueError(generic_token_err)

        user_id = str(tok_row["user_id"])
        conn.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE user_id = ?",
            (new_hash, now_iso, user_id),
        )
        conn.execute(
            "UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
            (now_iso, user_id),
        )
        conn.execute(
            "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            (now_ts, user_id),
        )
    return user_id


class SessionManager:
    """Database-backed HMAC-SHA256 session manager with rotation, expiry, and revocation."""

    def __init__(self, ttl_seconds: int | None = None, db_path: str | Path | None = None) -> None:
        self._ttl_seconds = ttl_seconds
        self._default_db_path = db_path

    def _effective_ttl(self) -> int:
        return self._ttl_seconds if self._ttl_seconds is not None else _get_session_ttl_seconds()

    @staticmethod
    def _sign(session_id: str, user_id: str, role: str, expires_at: float) -> str:
        payload = f"{session_id}|{user_id}|{role}|{int(expires_at)}"
        sig = hmac.new(_get_session_secret(), payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{session_id}.{sig}"

    def authenticate(
        self,
        email: str,
        password: str,
        *,
        db_path: str | Path | None = None,
    ) -> AuthenticatedSession | None:
        """Verify credentials and issue a fresh anti-fixation session bound to 'User' role."""
        target_db = db_path if db_path is not None else self._default_db_path
        ident = normalize_email(email)
        if not ident or not password:
            verify_password(_DUMMY_HASH, password or "wrong")
            return None

        with db_connection(target_db) as conn:
            row = conn.execute(
                """
                SELECT user_id, email, full_name, password_hash, is_active
                FROM users
                WHERE email = ? OR legacy_username = ?
                """,
                (ident, ident),
            ).fetchone()

        if row is None or int(row["is_active"]) != 1:
            verify_password(_DUMMY_HASH, password)
            return None

        if not verify_password(str(row["password_hash"]), password):
            return None

        # Always generate a brand-new cryptographically random session_id to block session fixation.
        session_id = secrets.token_urlsafe(32)
        now_ts = time.time()
        expires_at = now_ts + self._effective_ttl()
        user_id = str(row["user_id"])
        user_email = str(row["email"])
        full_name = str(row["full_name"])

        with db_connection(target_db, write_transaction=True) as conn:
            conn.execute(
                """
                INSERT INTO sessions (session_id, user_id, expires_at, created_at, revoked_at)
                VALUES (?, ?, ?, ?, NULL)
                """,
                (session_id, user_id, expires_at, now_ts),
            )

        token = self._sign(session_id, user_id, ROLE_USER, expires_at)
        return AuthenticatedSession(
            session_id=session_id,
            user_id=user_id,
            email=user_email,
            full_name=full_name,
            role=ROLE_USER,
            expires_at=expires_at,
            token=token,
        )

    def validate_token(
        self,
        token: str | None,
        *,
        db_path: str | Path | None = None,
    ) -> AuthenticatedSession | None:
        """Validate token HMAC signature, server DB session status, user status, and expiry."""
        if not token or "." not in token:
            return None
        session_id, provided_sig = token.split(".", 1)
        target_db = db_path if db_path is not None else self._default_db_path
        now_ts = time.time()

        with db_connection(target_db) as conn:
            row = conn.execute(
                """
                SELECT s.session_id, s.user_id, s.expires_at, s.revoked_at,
                       u.email, u.full_name, u.is_active
                FROM sessions s
                JOIN users u ON u.user_id = s.user_id
                WHERE s.session_id = ?
                """,
                (session_id,),
            ).fetchone()

        if row is None or row["revoked_at"] is not None or int(row["is_active"]) != 1:
            return None

        expires_at = float(row["expires_at"])
        if now_ts >= expires_at:
            with db_connection(target_db, write_transaction=True) as conn:
                conn.execute(
                    "UPDATE sessions SET revoked_at = ? WHERE session_id = ? AND revoked_at IS NULL",
                    (now_ts, session_id),
                )
            return None

        user_id = str(row["user_id"])
        expected_token = self._sign(session_id, user_id, ROLE_USER, expires_at)
        expected_sig = expected_token.split(".", 1)[1]
        if not hmac.compare_digest(provided_sig, expected_sig):
            return None

        return AuthenticatedSession(
            session_id=session_id,
            user_id=user_id,
            email=str(row["email"]),
            full_name=str(row["full_name"]),
            role=ROLE_USER,
            expires_at=expires_at,
            token=token,
        )

    def logout(self, token: str | None, *, db_path: str | Path | None = None) -> bool:
        """Revoke the session server-side."""
        if not token or "." not in token:
            return False
        session_id = token.split(".", 1)[0]
        target_db = db_path if db_path is not None else self._default_db_path
        now_ts = time.time()
        with db_connection(target_db, write_transaction=True) as conn:
            cur = conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE session_id = ? AND revoked_at IS NULL",
                (now_ts, session_id),
            )
        return cur.rowcount > 0

    def revoke_user_sessions(self, user_id: str, *, db_path: str | Path | None = None) -> int:
        """Revoke all active sessions belonging to one user."""
        target_db = db_path if db_path is not None else self._default_db_path
        now_ts = time.time()
        with db_connection(target_db, write_transaction=True) as conn:
            cur = conn.execute(
                "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                (now_ts, user_id),
            )
        return cur.rowcount

    def list_own_sessions(
        self,
        user_id: str,
        *,
        db_path: str | Path | None = None,
    ) -> list[dict[str, Any]]:
        """Return strictly non-secret active session summaries for the caller's user_id only."""
        target_db = db_path if db_path is not None else self._default_db_path
        now_ts = time.time()
        with db_connection(target_db) as conn:
            rows = conn.execute(
                """
                SELECT s.session_id, s.created_at, s.expires_at, u.full_name, u.role
                FROM sessions s
                JOIN users u ON u.user_id = s.user_id
                WHERE s.user_id = ? AND s.revoked_at IS NULL AND s.expires_at > ?
                ORDER BY s.created_at DESC
                """,
                (user_id, now_ts),
            ).fetchall()
        return [
            {
                "session_prefix": str(r["session_id"])[:8] + "...",
                "full_name": str(r["full_name"]),
                "role": str(r["role"]),
                "expires_in_seconds": max(0, int(float(r["expires_at"]) - now_ts)),
            }
            for r in rows
        ]


DEFAULT_SESSION_MANAGER = SessionManager()


def _cli() -> None:
    parser = argparse.ArgumentParser(description="Manage local user accounts (Argon2id + SQLite).")
    sub = parser.add_subparsers(dest="command", required=True)

    create_cmd = sub.add_parser("create-user", help="Create a new user account with 'User' role.")
    create_cmd.add_argument("--email", required=True)
    create_cmd.add_argument("--full-name", required=True)
    create_cmd.add_argument("--password", required=True)

    sub.add_parser("bootstrap-env", help="Initialize database & seed accounts from env vars.")

    args = parser.parse_args()
    if args.command == "create-user":
        info = create_user_account(
            full_name=args.full_name,
            email=args.email,
            password=args.password,
            confirm_password=args.password,
        )
        print(f"Created user '{info['email']}' (user_id={info['user_id']}, role='{info['role']}').")
    elif args.command == "bootstrap-env":
        created = bootstrap_users_from_env()
        print("Bootstrapped users:", created or "none (database migrated; no env users added)")


if __name__ == "__main__":
    _cli()
