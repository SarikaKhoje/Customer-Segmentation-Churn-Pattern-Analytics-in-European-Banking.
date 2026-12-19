"""Tests for single 'User' role auth, registration, login, forgot/reset password, and migration."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import pytest

from ai_assistant.agent import BankingChurnAIAssistant
from mcp_server import tools as mcp_tools
from security.auth import (
    GENERIC_RESET_MESSAGE,
    SessionManager,
    bootstrap_users_from_env,
    create_user_account,
    hash_password,
    is_auth_configured,
    request_password_reset,
    reset_password_with_token,
    verify_password,
)
from security.authz import (
    ALLOWED_ROLES,
    ROLE_USER,
    AuthorizationError,
    authorize_action,
    authorize_mcp_tool,
    authorize_page,
    authorize_resource_ownership,
    can_access_page,
    normalize_effective_role,
)
from security.database import db_connection, ensure_database_initialized


def test_registration_validation_duplicate_email_and_user_role() -> None:
    assert ALLOWED_ROLES == (ROLE_USER,)
    hashed = hash_password("StrongBank!2026")
    assert hashed.startswith("$argon2id$")
    assert verify_password(hashed, "StrongBank!2026") is True
    assert verify_password(hashed, "WrongPass!2026") is False

    created = create_user_account(
        full_name="Alice Martin",
        email="Alice.Martin@Bank.EU",
        password="StrongUser!2026",
        confirm_password="StrongUser!2026",
    )
    assert created["email"] == "alice.martin@bank.eu"
    assert created["role"] == ROLE_USER
    assert is_auth_configured() is True

    # Duplicate email (case-insensitive) must be rejected.
    with pytest.raises(ValueError, match="already exists"):
        create_user_account(
            full_name="Alice Duplicate",
            email="ALICE.MARTIN@bank.eu",
            password="StrongUser!2026",
            confirm_password="StrongUser!2026",
        )

    # Weak passwords, mismatched confirmation, and invalid emails rejected.
    with pytest.raises(ValueError, match="valid email"):
        create_user_account(
            full_name="Bad Email",
            email="not-an-email",
            password="StrongUser!2026",
            confirm_password="StrongUser!2026",
        )
    with pytest.raises(ValueError, match="do not match"):
        create_user_account(
            full_name="Bob Mismatch",
            email="bob@bank.eu",
            password="StrongUser!2026",
            confirm_password="Different!2026",
        )
    with pytest.raises(ValueError, match="uppercase"):
        create_user_account(
            full_name="Bob Weak",
            email="bob@bank.eu",
            password="weakpass1!",
            confirm_password="weakpass1!",
        )


def test_login_logout_expiry_and_session_fixation_protection() -> None:
    create_user_account(
        full_name="Alice Martin",
        email="alice@bank.eu",
        password="StrongUser!2026",
        confirm_password="StrongUser!2026",
    )
    mgr = SessionManager(ttl_seconds=10)
    assert mgr.authenticate("alice@bank.eu", "WrongPass!2026") is None
    assert mgr.authenticate("unknown@bank.eu", "StrongUser!2026") is None

    sess1 = mgr.authenticate("alice@bank.eu", "StrongUser!2026")
    sess2 = mgr.authenticate("alice@bank.eu", "StrongUser!2026")
    assert sess1 is not None and sess2 is not None
    assert sess1.session_id != sess2.session_id  # Fresh session ID issued every login
    assert sess1.role == ROLE_USER
    assert mgr.validate_token(sess1.token) is not None

    # Forged / tampered token rejected.
    assert mgr.validate_token(sess1.token[:-4] + "ZZZZ") is None
    assert mgr.validate_token("forged_id.forged_sig") is None

    # Logout revokes only targeted session.
    assert mgr.logout(sess1.token) is True
    assert mgr.validate_token(sess1.token) is None
    assert mgr.validate_token(sess2.token) is not None

    # Expiry revokes session.
    short_mgr = SessionManager(ttl_seconds=1)
    short_sess = short_mgr.authenticate("alice@bank.eu", "StrongUser!2026")
    assert short_sess is not None
    time.sleep(1.15)
    assert short_mgr.validate_token(short_sess.token) is None


def test_forgot_and_reset_password_single_use_expiry_and_session_invalidation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user = create_user_account(
        full_name="Reset User",
        email="reset@bank.eu",
        password="OldStrong!2026",
        confirm_password="OldStrong!2026",
    )
    mgr = SessionManager(ttl_seconds=60)
    active_sess = mgr.authenticate("reset@bank.eu", "OldStrong!2026")
    assert active_sess is not None

    dispatched: list[tuple[str, str]] = []

    def _mock_sender(recipient: str, raw_token: str) -> None:
        dispatched.append((recipient, raw_token))

    # Unregistered email returns identical generic message and sends nothing.
    unknown_res = request_password_reset("nobody@bank.eu", email_sender=_mock_sender)
    assert unknown_res["message"] == GENERIC_RESET_MESSAGE
    assert dispatched == []

    # Registered email stores ONLY SHA-256 hash of token.
    known_res = request_password_reset("reset@bank.eu", email_sender=_mock_sender)
    assert known_res["message"] == GENERIC_RESET_MESSAGE
    assert len(dispatched) == 1
    raw_token = dispatched[0][1]
    expected_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    with db_connection() as conn:
        row = conn.execute(
            "SELECT token_hash, used_at FROM password_reset_tokens WHERE user_id = ?",
            (user["user_id"],),
        ).fetchone()
    assert row is not None
    assert row["token_hash"] == expected_hash
    assert raw_token not in row["token_hash"]
    assert row["used_at"] is None

    # Wrong token fails.
    with pytest.raises(ValueError, match="Invalid"):
        reset_password_with_token(
            raw_token="invalid-token-value",
            new_password="NewStrong!2026",
            confirm_password="NewStrong!2026",
        )

    # Valid reset updates password, invalidates active sessions, and consumes token (single-use).
    updated_uid = reset_password_with_token(
        raw_token=raw_token,
        new_password="NewStrong!2026",
        confirm_password="NewStrong!2026",
    )
    assert updated_uid == user["user_id"]
    assert mgr.validate_token(active_sess.token) is None
    assert mgr.authenticate("reset@bank.eu", "OldStrong!2026") is None
    assert mgr.authenticate("reset@bank.eu", "NewStrong!2026") is not None

    # Reusing the same token must fail.
    with pytest.raises(ValueError, match="already-used"):
        reset_password_with_token(
            raw_token=raw_token,
            new_password="Another!2026",
            confirm_password="Another!2026",
        )

    # Expired token must fail.
    monkeypatch.setenv("CHURN_RESET_TOKEN_TTL_SECONDS", "1")
    dispatched.clear()
    request_password_reset("reset@bank.eu", email_sender=_mock_sender)
    exp_token = dispatched[0][1]
    time.sleep(1.15)
    with pytest.raises(ValueError, match="expired"):
        reset_password_with_token(
            raw_token=exp_token,
            new_password="ExpiredTest!2026",
            confirm_password="ExpiredTest!2026",
        )


def test_legacy_users_json_migration_preserves_users_as_common_user_role(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    legacy_file = tmp_path / "legacy_users_custom.json"
    pw_hash = hash_password("LegacyPass!2026")
    legacy_payload = {
        "version": 1,
        "users": {
            "admin": {
                "username": "admin",
                "display_name": "Legacy Admin",
                "role": "Admin",
                "password_hash": pw_hash,
                "is_active": True,
                "created_at": "2025-01-01T00:00:00+00:00",
            },
            "analyst": {
                "username": "analyst",
                "display_name": "Legacy Analyst",
                "role": "Analyst",
                "password_hash": pw_hash,
                "is_active": True,
                "created_at": "2025-01-01T00:00:00+00:00",
            },
        },
    }
    legacy_file.write_text(json.dumps(legacy_payload), encoding="utf-8")
    monkeypatch.setenv("CHURN_USERS_FILE", str(legacy_file))

    ensure_database_initialized()
    assert normalize_effective_role("Admin") is None
    assert normalize_effective_role(ROLE_USER) == ROLE_USER

    mgr = SessionManager()
    migrated_admin = mgr.authenticate("admin", "LegacyPass!2026")
    migrated_analyst = mgr.authenticate("analyst", "LegacyPass!2026")
    assert migrated_admin is not None and migrated_admin.role == ROLE_USER
    assert migrated_analyst is not None and migrated_analyst.role == ROLE_USER
    assert legacy_file.exists()  # Original file preserved safely.


def test_authorization_enforces_user_role_ownership_and_rejects_legacy_roles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert can_access_page(ROLE_USER, "Overview") is True
    assert can_access_page(ROLE_USER, "AI Churn Analyst") is True
    assert can_access_page(ROLE_USER, "Security & Audit") is False
    assert can_access_page("Admin", "Overview") is False
    assert can_access_page("Bank Manager", "Overview") is False

    authorize_page(ROLE_USER, "Customer Explorer")
    authorize_action(ROLE_USER, "upload_dataset")
    authorize_mcp_tool(ROLE_USER, "get_business_insights")

    with pytest.raises(AuthorizationError):
        authorize_action("Admin", "upload_dataset")
    with pytest.raises(AuthorizationError):
        authorize_resource_ownership("user_a", "user_b", resource_label="dataset")

    monkeypatch.setenv(mcp_tools.MCP_ENFORCE_AUTH_ENV_VAR, "true")
    anon_denied = mcp_tools.get_overall_churn()
    assert anon_denied["status"] == "error"
    assert "Access denied" in anon_denied["error"]

    # AI Assistant blocks invalid/legacy role before any LLM or MCP call.
    assistant = BankingChurnAIAssistant(
        provider="gemini",
        api_key="AIzaDummyKey1234",
        caller_role="Admin",
    )
    resp = assistant.ask("Which country has the highest churn?")
    assert resp.error is not None
    assert "Authentication required" in resp.error
    bootstrap_users_from_env()
