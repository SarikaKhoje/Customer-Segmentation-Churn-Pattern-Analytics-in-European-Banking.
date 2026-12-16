"""Phase 1 security tests for Argon2id authentication, sessions, and centralized RBAC."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from ai_assistant.agent import BankingChurnAIAssistant
from mcp_server import tools as mcp_tools
from security.auth import (
    SessionManager,
    bootstrap_users_from_env,
    create_user,
    hash_password,
    load_users,
    verify_password,
)
from security.authz import (
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_MANAGER,
    AuthorizationError,
    authorize_action,
    authorize_mcp_tool,
    authorize_page,
    can_access_page,
    can_perform_action,
)


def test_argon2id_password_hashing_and_no_plaintext_storage(tmp_path: Path) -> None:
    users_file = tmp_path / "users.json"
    hashed = hash_password("StrongBankPass!99")
    assert hashed.startswith("$argon2id$")
    assert verify_password(hashed, "StrongBankPass!99") is True
    assert verify_password(hashed, "WrongPassword") is False

    create_user(
        username="manager1",
        password="ManagerPass!2026",
        role=ROLE_MANAGER,
        users_file=users_file,
    )
    raw_text = users_file.read_text(encoding="utf-8")
    assert "ManagerPass!2026" not in raw_text
    stored = load_users(users_file)
    assert stored["manager1"]["password_hash"].startswith("$argon2id$")


def test_login_logout_expiration_and_token_tampering(tmp_path: Path) -> None:
    users_file = tmp_path / "users.json"
    create_user("admin1", "AdminPass!2026", ROLE_ADMIN, users_file=users_file)

    mgr = SessionManager(ttl_seconds=2)
    assert mgr.authenticate("admin1", "WrongPass", users_file=users_file) is None
    assert mgr.authenticate("unknown", "AdminPass!2026", users_file=users_file) is None

    session = mgr.authenticate("admin1", "AdminPass!2026", users_file=users_file)
    assert session is not None
    assert session.role == ROLE_ADMIN
    assert mgr.validate_token(session.token) is not None

    # Tampered signature or session ID must be rejected.
    tampered = session.token[:-4] + "ZZZZ"
    assert mgr.validate_token(tampered) is None
    assert mgr.validate_token("forged_id.forged_sig") is None

    # Logout must invalidate the session immediately.
    assert mgr.logout(session.token) is True
    assert mgr.validate_token(session.token) is None

    # Expired session must be rejected.
    short_mgr = SessionManager(ttl_seconds=1)
    short_sess = short_mgr.authenticate("admin1", "AdminPass!2026", users_file=users_file)
    assert short_sess is not None
    time.sleep(1.15)
    assert short_mgr.validate_token(short_sess.token) is None


def test_bootstrap_users_from_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    users_file = tmp_path / "users.json"
    monkeypatch.setenv("CHURN_USERS_FILE", str(users_file))
    monkeypatch.setenv("CHURN_ADMIN_PASSWORD", "BootAdmin!123")
    monkeypatch.setenv("CHURN_MANAGER_PASSWORD", "BootMgr!123")
    monkeypatch.setenv("CHURN_ANALYST_PASSWORD", "BootAnalyst!123")

    created = bootstrap_users_from_env()
    assert set(created) == {"admin", "manager", "analyst"}
    users = load_users()
    assert users["admin"]["role"] == ROLE_ADMIN
    assert users["manager"]["role"] == ROLE_MANAGER
    assert users["analyst"]["role"] == ROLE_ANALYST


def test_rbac_role_permissions_and_mcp_tool_protection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Admin permissions
    assert can_access_page(ROLE_ADMIN, "AI Churn Analyst (MCP)") is True
    assert can_perform_action(ROLE_ADMIN, "manage_ai_provider") is True
    authorize_mcp_tool(ROLE_ADMIN, "get_business_insights")

    # Bank Manager permissions (can use AI & upload, cannot manage provider settings)
    assert can_access_page(ROLE_MANAGER, "AI Churn Analyst (MCP)") is True
    assert can_perform_action(ROLE_MANAGER, "upload_dataset") is True
    assert can_perform_action(ROLE_MANAGER, "manage_ai_provider") is False
    with pytest.raises(AuthorizationError):
        authorize_action(ROLE_MANAGER, "manage_ai_provider")

    # Analyst permissions (core analytics only; restricted from explorer, AI, upload, insights tool)
    assert can_access_page(ROLE_ANALYST, "Overview") is True
    assert can_access_page(ROLE_ANALYST, "Customer Explorer") is False
    assert can_access_page(ROLE_ANALYST, "AI Churn Analyst (MCP)") is False
    with pytest.raises(AuthorizationError):
        authorize_page(ROLE_ANALYST, "Customer Explorer")
    with pytest.raises(AuthorizationError):
        authorize_mcp_tool(ROLE_ANALYST, "get_business_insights")

    # MCP server tool rejects unauthorized Analyst call
    denied = mcp_tools.get_business_insights(caller_role=ROLE_ANALYST)
    assert denied["status"] == "error"
    assert "Access denied" in denied["error"]

    # Enforced MCP auth rejects anonymous calls without caller_role
    monkeypatch.setenv(mcp_tools.MCP_ENFORCE_AUTH_ENV_VAR, "true")
    anon_denied = mcp_tools.get_overall_churn()
    assert anon_denied["status"] == "error"
    assert "Unrecognized or missing role" in anon_denied["error"]

    # AI Assistant blocks Analyst before any LLM call
    assistant = BankingChurnAIAssistant(
        provider="gemini",
        api_key="AIzaDummyKey1234",
        caller_role=ROLE_ANALYST,
    )
    resp = assistant.ask("Which country has the highest churn?")
    assert resp.error is not None
    assert "Access denied" in resp.error
