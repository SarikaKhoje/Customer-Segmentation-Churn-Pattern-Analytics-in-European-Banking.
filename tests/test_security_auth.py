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


def test_reset_rate_limit_standard_smtp_env_https_and_ui_reset_redirect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from streamlit.testing.v1 import AppTest
    from security.auth import (
        RATE_LIMIT_RESET_MESSAGE,
        _normalize_reset_base_url,
        clear_reset_rate_limits,
        is_smtp_configured,
    )

    monkeypatch.setenv("SMTP_HOST", "smtp.example.eu")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "noreply@bank.eu")
    assert is_smtp_configured() is True
    assert _normalize_reset_base_url("http://bank-analytics.streamlit.app") == (
        "https://bank-analytics.streamlit.app"
    )
    assert _normalize_reset_base_url("http://localhost:8501") == "http://localhost:8501"

    create_user_account(
        full_name="Rate Limit User",
        email="ratelimit@bank.eu",
        password="OldStrong!2026",
        confirm_password="OldStrong!2026",
    )
    sent_tokens: list[str] = []
    monkeypatch.setenv("CHURN_RESET_RATE_LIMIT_MAX", "2")
    clear_reset_rate_limits()

    r1 = request_password_reset(
        "ratelimit@bank.eu",
        email_sender=lambda _to, tok: sent_tokens.append(tok),
    )
    r2 = request_password_reset(
        "ratelimit@bank.eu",
        email_sender=lambda _to, tok: sent_tokens.append(tok),
    )
    r3 = request_password_reset(
        "ratelimit@bank.eu",
        email_sender=lambda _to, tok: sent_tokens.append(tok),
    )
    assert r1["accepted"] is True and r2["accepted"] is True
    assert r3["rate_limited"] is True
    assert r3["message"] == RATE_LIMIT_RESET_MESSAGE
    assert len(sent_tokens) == 2

    # Opening ?reset_token=... renders Reset Password form and redirects to Log In on success.
    at_reset = AppTest.from_file("app.py", default_timeout=25)
    at_reset.query_params["reset_token"] = sent_tokens[-1]
    at_reset.run()
    assert not at_reset.exception
    at_reset.text_input(key="reset_new_password").set_value("BrandNew!2026")
    at_reset.text_input(key="reset_confirm_password").set_value("BrandNew!2026")
    at_reset.button[0].click().run()
    assert not at_reset.exception
    # Redirects back to Login (not auto-logged-in!) with clear confirmation.
    assert len(at_reset.sidebar.radio) == 0
    assert "reset_token" not in at_reset.query_params
    assert any("Your password has been reset successfully" in s.value for s in at_reset.success)

    # New password works for Login.
    at_reset.text_input(key="login_email").set_value("ratelimit@bank.eu")
    at_reset.text_input(key="login_password").set_value("BrandNew!2026")
    at_reset.button[0].click().run()
    assert len(at_reset.sidebar.radio) == 1


def test_smtp_reads_secrets_toml_uses_starttls_and_redacts_gmail_app_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import smtplib
    import ssl
    import streamlit as st
    from security.auth import is_smtp_configured, send_password_reset_email
    from security.crypto import get_secret

    for env_key in (
        "CHURN_SMTP_HOST",
        "SMTP_HOST",
        "CHURN_SMTP_PORT",
        "SMTP_PORT",
        "CHURN_SMTP_USERNAME",
        "SMTP_USERNAME",
        "CHURN_SMTP_PASSWORD",
        "SMTP_PASSWORD",
        "CHURN_SMTP_FROM",
        "SMTP_FROM_EMAIL",
        "SMTP_FROM",
        "CHURN_SMTP_USE_TLS",
        "SMTP_USE_TLS",
        "CHURN_APP_BASE_URL",
        "APP_BASE_URL",
    ):
        monkeypatch.delenv(env_key, raising=False)

    secrets_file = tmp_path / "secrets.toml"
    secrets_file.write_text(
        'CHURN_APP_BASE_URL = "https://banking-churn.streamlit.app"\n'
        "\n[smtp]\n"
        'SMTP_HOST = "smtp.gmail.com"\n'
        "SMTP_PORT = 587\n"
        'SMTP_USERNAME = "sender@gmail.com"\n'
        'SMTP_PASSWORD = "abcd efgh ijkl mnop"\n'
        'SMTP_FROM_EMAIL = "sender@gmail.com"\n'
        "SMTP_USE_TLS = true\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(st.secrets, "_file_paths", [str(secrets_file)])
    monkeypatch.setattr(st.secrets, "_secrets", None)

    assert get_secret("SMTP_HOST") == "smtp.gmail.com"
    assert get_secret("CHURN_APP_BASE_URL") == "https://banking-churn.streamlit.app"
    assert is_smtp_configured() is True

    captured: dict[str, object] = {}

    class _MockSMTP:
        def __init__(self, host: str, port: int, timeout: int = 15) -> None:
            captured["host"] = host
            captured["port"] = port
            captured["timeout"] = timeout
            captured["ehlo_count"] = 0

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def ehlo(self):
            captured["ehlo_count"] = int(captured.get("ehlo_count", 0)) + 1

        def starttls(self, *, context=None):
            captured["starttls_context"] = context

        def login(self, user: str, pw: str):
            captured["login"] = (user, pw)

        def send_message(self, msg):
            captured["msg"] = msg

    monkeypatch.setattr(smtplib, "SMTP", _MockSMTP)
    send_password_reset_email("recipient@bank.eu", "RAW_RESET_TOKEN_XYZ")

    assert captured["host"] == "smtp.gmail.com"
    assert captured["port"] == 587
    assert captured["ehlo_count"] == 2
    assert isinstance(captured["starttls_context"], ssl.SSLContext)
    # 16-char Gmail App Password has spaces stripped cleanly before AUTH LOGIN.
    assert captured["login"] == ("sender@gmail.com", "abcdefghijklmnop")
    sent_msg = captured["msg"]
    assert sent_msg["From"] == "sender@gmail.com"
    assert sent_msg["To"] == "recipient@bank.eu"
    body = sent_msg.get_content()
    assert "https://banking-churn.streamlit.app/?reset_token=RAW_RESET_TOKEN_XYZ" in body

    # Verify failed SMTP login redacts App Password & raw reset token in delivery_error.
    class _FailingSMTP(_MockSMTP):
        def login(self, user: str, pw: str):
            raise RuntimeError(f"AUTH failed for pw={pw} token=SECRET")

    monkeypatch.setattr(smtplib, "SMTP", _FailingSMTP)
    create_user_account(
        full_name="SMTP Fail User",
        email="smtpfail@bank.eu",
        password="StrongSmtp!2026",
        confirm_password="StrongSmtp!2026",
    )
    res = request_password_reset("smtpfail@bank.eu")
    assert res["email_dispatched"] is False
    assert res["delivery_error"] is not None
    assert "abcdefghijklmnop" not in res["delivery_error"]
    assert "abcd efgh ijkl mnop" not in res["delivery_error"]


def test_complete_forgot_reset_ui_security_flow(monkeypatch: pytest.MonkeyPatch) -> None:
    from streamlit.testing.v1 import AppTest
    from security.auth import clear_reset_rate_limits, validate_password_reset_token

    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SMTP_FROM_EMAIL", "noreply@bank.eu")
    monkeypatch.setenv("SMTP_USERNAME", "noreply@bank.eu")
    monkeypatch.setenv("SMTP_PASSWORD", "abcd efgh ijkl mnop")
    clear_reset_rate_limits()

    user = create_user_account(
        full_name="Flow Tester",
        email="flow_reset@bank.eu",
        password="OldPassword!2026",
        confirm_password="OldPassword!2026",
    )

    sent_links_tokens: list[str] = []

    def _capture_email(to_addr: str, raw_tok: str) -> None:
        sent_links_tokens.append(raw_tok)

    monkeypatch.setattr(
        "security.auth.send_password_reset_email",
        lambda to, tok, **_: _capture_email(to, tok),
    )

    # 1. Forgot Password sends reset email and never shows raw token in UI.
    at_forgot = AppTest.from_file("app.py", default_timeout=25).run()
    at_forgot.button(key="goto_forgot_pw_btn").click().run()
    at_forgot.text_input(key="forgot_email").set_value("flow_reset@bank.eu")
    at_forgot.button[0].click().run()
    assert not at_forgot.exception
    assert len(sent_links_tokens) == 1
    raw_token = sent_links_tokens[0]
    assert validate_password_reset_token(raw_token) is True
    ui_text = "\n".join(
        [s.value for s in at_forgot.success]
        + [m.value for m in at_forgot.markdown]
        + [t.value for t in at_forgot.text_input]
    )
    assert raw_token not in ui_text
    assert any("instructions have been sent" in s.value for s in at_forgot.success)

    # 2. Opening valid reset link shows New/Confirm Password fields (and never shows raw token in UI).
    at_reset = AppTest.from_file("app.py", default_timeout=25)
    at_reset.query_params["reset_token"] = raw_token
    at_reset.run()
    assert not at_reset.exception
    assert "reset_token_input" not in [t.key for t in at_reset.text_input]
    assert all(raw_token not in str(t.value) for t in at_reset.text_input)

    # 3. Password mismatch is rejected cleanly.
    at_reset.text_input(key="reset_new_password").set_value("NewStrong!2026")
    at_reset.text_input(key="reset_confirm_password").set_value("Mismatch!2026")
    at_reset.button[0].click().run()
    assert any("do not match" in e.value for e in at_reset.error)

    # 4. Matching strong password resets password, clears URL token, and redirects to Login.
    at_reset.text_input(key="reset_new_password").set_value("NewStrong!2026")
    at_reset.text_input(key="reset_confirm_password").set_value("NewStrong!2026")
    at_reset.button[0].click().run()
    assert not at_reset.exception
    assert len(at_reset.sidebar.radio) == 0
    assert "reset_token" not in at_reset.query_params
    assert "_pending_reset_token" not in at_reset.session_state
    assert any("Your password has been reset successfully" in s.value for s in at_reset.success)

    # 5. Old password fails; new password logs in cleanly.
    mgr = SessionManager()
    assert mgr.authenticate(user["email"], "OldPassword!2026") is None
    at_reset.text_input(key="login_email").set_value("flow_reset@bank.eu")
    at_reset.text_input(key="login_password").set_value("OldPassword!2026")
    at_reset.button[0].click().run()
    assert any("Invalid email or password" in e.value for e in at_reset.error)

    at_reset.text_input(key="login_email").set_value("flow_reset@bank.eu")
    at_reset.text_input(key="login_password").set_value("NewStrong!2026")
    at_reset.button[0].click().run()
    assert len(at_reset.sidebar.radio) == 1

    # 6. Reusing used reset link fails before showing password inputs.
    assert validate_password_reset_token(raw_token) is False
    at_reuse = AppTest.from_file("app.py", default_timeout=25)
    at_reuse.query_params["reset_token"] = raw_token
    at_reuse.run()
    assert "reset_new_password" not in [t.key for t in at_reuse.text_input]
    assert any("invalid or has expired" in e.value.lower() for e in at_reuse.error)

    # 7. Expired reset link fails before showing password inputs.
    monkeypatch.setenv("CHURN_RESET_TOKEN_TTL_SECONDS", "1")
    sent_links_tokens.clear()
    request_password_reset("flow_reset@bank.eu")
    exp_tok = sent_links_tokens[0]
    time.sleep(1.15)
    assert validate_password_reset_token(exp_tok) is False
    at_exp = AppTest.from_file("app.py", default_timeout=25)
    at_exp.query_params["reset_token"] = exp_tok
    at_exp.run()
    assert "reset_new_password" not in [t.key for t in at_exp.text_input]
    assert any("invalid or has expired" in e.value.lower() for e in at_exp.error)
