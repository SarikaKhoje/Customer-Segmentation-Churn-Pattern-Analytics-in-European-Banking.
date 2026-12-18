"""Automated Streamlit AppTest checks across auth screens, user workspace, and all 9 pages."""

from __future__ import annotations

import pytest
from streamlit.testing.v1 import AppTest

from security.auth import DEFAULT_SESSION_MANAGER, create_user_account
from security.authz import ROLE_USER
from security.dataset_store import import_sample_dataset_for_user

ALL_COMMON_PAGES = (
    "Overview",
    "Geographic Analysis",
    "Demographic Analysis",
    "Customer Segmentation",
    "Engagement Analysis",
    "Financial Analysis",
    "Customer Explorer",
    "AI Churn Analyst",
    "Security & Audit",
)


@pytest.fixture(autouse=True)
def seed_default_user() -> dict:
    """Create a standard User account per test in isolated SQLite DB."""
    return create_user_account(
        full_name="Bank User One",
        email="user1@bank.eu",
        password="StrongUser!2026",
        confirm_password="StrongUser!2026",
    )


def _login_as(email: str, password: str) -> AppTest:
    at = AppTest.from_file("app.py", default_timeout=25).run()
    assert not at.exception
    at.text_input(key="login_email").set_value(email)
    at.text_input(key="login_password").set_value(password)
    at.button[0].click().run()
    assert not at.exception
    return at


def test_unauthenticated_and_forged_session_state_blocked() -> None:
    at = AppTest.from_file("app.py", default_timeout=25).run()
    assert not at.exception
    # Only Auth Access selector exists on login screen, no dashboard sidebar navigation.
    assert set(at.radio[0].options) == {"Login", "Create Account", "Forgot Password", "Reset Password"}
    assert len(at.sidebar.radio) == 0

    at.session_state["role"] = "Admin"
    at.session_state["authenticated"] = True
    at.session_state["auth_token"] = "fake_session_id.fake_signature"
    at.run()
    assert len(at.sidebar.radio) == 0
    assert any("expired or is invalid" in w.value for w in at.warning)


def test_create_account_and_empty_dataset_onboarding_ui() -> None:
    at = AppTest.from_file("app.py", default_timeout=25).run()
    at.radio[0].set_value("Create Account").run()
    assert not at.exception

    at.text_input(key="reg_full_name").set_value("New Evaluator")
    at.text_input(key="reg_email").set_value("evaluator@bank.eu")
    at.text_input(key="reg_password").set_value("StrongEval!2026")
    at.text_input(key="reg_confirm_password").set_value("StrongEval!2026")
    at.button[0].click().run()
    assert any("Account created successfully" in s.value for s in at.success)

    # New user starts with clean empty dataset state (does NOT silently load global CSV).
    at_logged = _login_as("evaluator@bank.eu", "StrongEval!2026")
    assert any("do not have an active dataset yet" in i.value for i in at_logged.info)

    # Explicit import sample CTA populates the user's private workspace cleanly.
    next(b for b in at_logged.button if b.key == "import_sample_ws_btn").click().run()
    assert not at_logged.exception
    assert set(at_logged.sidebar.radio[0].options) == set(ALL_COMMON_PAGES)


def test_all_nine_pages_render_for_user_without_api_key_controls_or_secret_leaks(
    seed_default_user: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_key = "AIzaFrontendLeakGuardTestKey8888"
    monkeypatch.setenv("AI_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", secret_key)

    import_sample_dataset_for_user(user_id=seed_default_user["user_id"])

    at = _login_as("user1@bank.eu", "StrongUser!2026")
    assert set(at.sidebar.radio[0].options) == set(ALL_COMMON_PAGES)

    for page_name in ALL_COMMON_PAGES:
        at.sidebar.radio[0].set_value(page_name).run()
        assert not at.exception, f"Exception on page {page_name}: {at.exception}"
        # Zero API key or Admin provider input controls may appear anywhere in the dashboard.
        input_keys = {inp.key for inp in at.text_input}
        assert "ai_api_key_override" not in input_keys
        assert "admin_api_key_input" not in input_keys
        assert "ai_base_url_override" not in input_keys

    # Verify Security & Audit renders user-scoped metrics cleanly.
    metrics = {m.label: m.value for m in at.metric}
    assert metrics["Authentication"] == "Connected"
    assert metrics["Access Isolation"] == "User-Scoped"
    assert metrics["MCP Analytics"] == "Connected"
    assert metrics["AI Service"] == "Configured"

    all_rendered = "\n".join(
        [el.value for el in at.markdown]
        + [el.value for el in at.caption]
        + [el.value for el in at.success]
        + [el.value for el in at.info]
        + [el.value for el in at.error]
    )
    assert secret_key not in all_rendered
    assert secret_key not in repr(at.session_state)

    # Logout must clear token and return to login screen.
    at.sidebar.button(key="logout_btn").click().run()
    assert len(at.sidebar.radio) == 0
    assert DEFAULT_SESSION_MANAGER.list_own_sessions(seed_default_user["user_id"]) == []
    assert ROLE_USER == "User"
