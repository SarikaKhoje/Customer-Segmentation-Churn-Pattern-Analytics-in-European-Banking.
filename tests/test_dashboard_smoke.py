"""Automated Streamlit AppTest smoke checks across authentication, RBAC, and all 8 pages."""

from __future__ import annotations

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from dashboard.security_audit import render_security_audit_page
from security.auth import DEFAULT_SESSION_MANAGER, create_user
from security.authz import ROLE_ADMIN, ROLE_ANALYST, ROLE_MANAGER, AuthorizationError

ALL_PAGES = (
    "Overview",
    "Geographic Analysis",
    "Demographic Analysis",
    "Customer Segmentation",
    "Engagement Analysis",
    "Financial Analysis",
    "Customer Explorer",
    "AI Churn Analyst (MCP)",
)


@pytest.fixture(autouse=True)
def isolated_auth_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provision a temporary Argon2id user store and clean server sessions per test."""
    users_file = tmp_path / "users.json"
    monkeypatch.setenv("CHURN_USERS_FILE", str(users_file))
    monkeypatch.delenv("CHURN_ADMIN_PASSWORD", raising=False)
    monkeypatch.delenv("CHURN_MANAGER_PASSWORD", raising=False)
    monkeypatch.delenv("CHURN_ANALYST_PASSWORD", raising=False)
    create_user("admin", "AdminPass!2026", ROLE_ADMIN, "Test Admin", users_file=users_file)
    create_user("manager", "ManagerPass!2026", ROLE_MANAGER, "Test Manager", users_file=users_file)
    create_user("analyst", "AnalystPass!2026", ROLE_ANALYST, "Test Analyst", users_file=users_file)
    DEFAULT_SESSION_MANAGER._sessions.clear()
    yield
    DEFAULT_SESSION_MANAGER._sessions.clear()


def _login_as(username: str, password: str) -> AppTest:
    at = AppTest.from_file("app.py", default_timeout=25).run()
    assert not at.exception
    at.text_input(key="login_username").set_value(username)
    at.text_input(key="login_password").set_value(password)
    at.button[0].click().run()
    assert not at.exception
    return at


def test_unauthenticated_and_forged_session_state_blocked() -> None:
    at = AppTest.from_file("app.py", default_timeout=25).run()
    assert not at.exception
    assert len(at.sidebar.radio) == 0

    # Attempting to forge session state without a valid HMAC-signed server session fails.
    at.session_state["role"] = ROLE_ADMIN
    at.session_state["authenticated"] = True
    at.session_state["auth_token"] = "fake_session_id.fake_signature"
    at.run()
    assert len(at.sidebar.radio) == 0
    assert any("expired or is invalid" in w.value for w in at.warning)


def test_all_admin_pages_render_including_security_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_key = "AIzaAdminMonitoringSecret9999"
    monkeypatch.setenv("AI_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", secret_key)

    at = _login_as("admin", "AdminPass!2026")
    for page_name in (*ALL_PAGES, "Security & Audit"):
        at.sidebar.radio[1].set_value(page_name).run()
        assert not at.exception, f"Exception on page {page_name}: {at.exception}"

    # Verify all 5 required status indicators on Security & Audit page without secret leakage.
    # Prior to a live probe, AI provider must honestly report "Ready (Unverified)" rather than "Connected".
    metrics = {m.label: m.value for m in at.metric}
    assert metrics["Authentication"] == "Connected"
    assert metrics["Authorization"] == "Active"
    assert metrics["MCP"] == "Connected"
    assert metrics["AI provider"] == "Ready (Unverified)"
    assert metrics["Dataset"] == "Validated"
    assert not any("No secrets files found" in w.value for w in at.warning)
    assert secret_key not in "\n".join(el.value for el in at.info)

    monkeypatch.setattr(
        "dashboard.security_audit.check_ai_provider_connection",
        lambda **_kwargs: {
            "connected": True,
            "provider": "gemini",
            "model": "gemini-3.5-flash-lite",
            "status_label": "Connected",
            "error": None,
        },
    )
    refresh_btn = next(b for b in at.button if b.key == "refresh_security_checks_btn")
    refresh_btn.click().run()
    refreshed_metrics = {m.label: m.value for m in at.metric}
    assert refreshed_metrics["AI provider"] == "Connected"

    # Logout must invalidate session and return to login screen.
    at.sidebar.button(key="logout_btn").click().run()
    assert len(at.sidebar.radio) == 0


def test_security_audit_page_blocked_for_non_admin_roles() -> None:
    import pandas as pd

    with pytest.raises(AuthorizationError):
        render_security_audit_page(pd.DataFrame(), user_role=ROLE_MANAGER)
    with pytest.raises(AuthorizationError):
        render_security_audit_page(pd.DataFrame(), user_role=ROLE_ANALYST)


def test_bank_manager_access_without_admin_provider_overrides() -> None:
    at = _login_as("manager", "ManagerPass!2026")
    assert set(at.sidebar.radio[1].options) == set(ALL_PAGES)

    at.sidebar.radio[1].set_value("AI Churn Analyst (MCP)").run()
    assert not at.exception
    input_keys = {inp.key for inp in at.text_input}
    assert "ai_api_key_override" not in input_keys
    assert "ai_base_url_override" not in input_keys


def test_analyst_restricted_to_core_analytics_only() -> None:
    at = _login_as("analyst", "AnalystPass!2026")
    # Analyst has no dataset upload radio; sidebar.radio[0] is Navigation.
    nav_options = set(at.sidebar.radio[0].options)
    assert "Overview" in nav_options
    assert "Financial Analysis" in nav_options
    assert "Customer Explorer" not in nav_options
    assert "AI Churn Analyst (MCP)" not in nav_options


def test_ai_analyst_direct_mcp_quick_query_button() -> None:
    at = _login_as("manager", "ManagerPass!2026")
    at.sidebar.radio[1].set_value("AI Churn Analyst (MCP)").run()
    assert not at.exception

    query_btn = next(btn for btn in at.button if btn.key == "run_preset_mcp_btn")
    query_btn.click().run()
    assert not at.exception
    rendered_md = "\n".join(el.value for el in at.markdown)
    assert "Germany" in rendered_md
    assert "32.44%" in rendered_md


def test_ai_analyst_never_leaks_server_api_key_to_frontend(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_key = "AIzaFrontendLeakGuardTestKey8888"
    monkeypatch.setenv("AI_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", secret_key)

    at = _login_as("admin", "AdminPass!2026")
    at.sidebar.radio[1].set_value("AI Churn Analyst (MCP)").run()
    assert not at.exception

    assert any("API key configured on server" in s.value for s in at.success)
    for inp in at.text_input:
        assert inp.value == ""
        assert secret_key not in inp.value

    all_rendered = "\n".join(
        [el.value for el in at.markdown]
        + [el.value for el in at.caption]
        + [el.value for el in at.success]
        + [el.value for el in at.info]
        + [el.value for el in at.error]
    )
    assert secret_key not in all_rendered
    assert secret_key not in repr(at.session_state)


def test_ai_analyst_missing_server_key_shows_guidance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("AI_API_KEY", raising=False)
    monkeypatch.setenv("AI_PROVIDER", "gemini")

    at_admin = _login_as("admin", "AdminPass!2026")
    at_admin.sidebar.radio[1].set_value("AI Churn Analyst (MCP)").run()
    assert not at_admin.exception
    assert not any("API key configured on server" in s.value for s in at_admin.success)
    admin_infos = "\n".join(info.value for info in at_admin.info)
    assert "No server key configured" in admin_infos
    assert "Provider Settings (Optional)" in admin_infos

    at_mgr = _login_as("manager", "ManagerPass!2026")
    at_mgr.sidebar.radio[1].set_value("AI Churn Analyst (MCP)").run()
    assert not at_mgr.exception
    mgr_infos = "\n".join(info.value for info in at_mgr.info)
    assert "Contact an Administrator" in mgr_infos
    assert "Provider Settings (Optional)" not in mgr_infos


def test_ai_analyst_invalid_model_override_blocked_in_ui(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaTestKeyForValidationCheck")

    at = _login_as("admin", "AdminPass!2026")
    at.sidebar.radio[1].set_value("AI Churn Analyst (MCP)").run()

    model_input = next(inp for inp in at.text_input if inp.key == "ai_model_override")
    model_input.set_value("invalid model name").run()
    assert any("Invalid model ID" in err.value for err in at.error)


def test_ai_analyst_displays_mcp_gemini_status_and_attribution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AI_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaStatusBarTestKey1234")

    at = _login_as("admin", "AdminPass!2026")
    at.sidebar.radio[1].set_value("AI Churn Analyst (MCP)").run()
    assert not at.exception

    metric_labels = {m.label: m.value for m in at.metric}
    assert metric_labels["MCP Connection Status"] == "Connected (10 tools)"
    assert metric_labels["Gemini / AI Provider Status"] == "Ready (Server Key)"
    assert metric_labels["Active Dataset"] == "bank_customers.csv"

    query_btn = next(btn for btn in at.button if btn.key == "run_preset_mcp_btn")
    query_btn.click().run()
    captions = "\n".join(c.value for c in at.caption)
    assert "Data-Source Attribution:" in captions
    assert "bank_customers.csv" in captions
    assert "analyze_geography" in captions
