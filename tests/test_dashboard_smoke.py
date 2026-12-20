"""Automated Streamlit AppTest checks across auth screens, user workspace, and all 8 pages."""

from __future__ import annotations

import pytest
from streamlit.testing.v1 import AppTest

from dashboard.sidebar import _compute_user_initials, format_nav_label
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
    # Segmented auth toggle only ('Sign Up' / 'Log In'), no Google OAuth button, no dashboard sidebar.
    assert set(at.radio[0].options) == {"Sign Up", "Log In"}
    assert len(at.sidebar.radio) == 0
    auth_markup = "\n".join(el.value for el in at.markdown)
    assert "Welcome back" in auth_markup
    assert "Log in to access your banking analytics dashboard." in auth_markup
    assert "Continue with Google" not in auth_markup
    assert at.text_input(key="login_password").proto.type == 1  # Password input (native eye toggle)

    # Invalid login attempt renders clear error without authenticating.
    at.text_input(key="login_email").set_value("user1@bank.eu")
    at.text_input(key="login_password").set_value("WrongPassword!99")
    at.button[0].click().run()
    assert len(at.sidebar.radio) == 0
    assert any("Invalid email or password." in e.value for e in at.error)

    # Forgot Password flow switches cleanly and shows clear unconfigured SMTP warning (no fake success).
    at.button(key="goto_forgot_pw_btn").click().run()
    forgot_markup = "\n".join(el.value for el in at.markdown)
    assert "Forgot password" in forgot_markup
    at.text_input(key="forgot_email").set_value("user1@bank.eu")
    at.button[0].click().run()
    assert any("smtp email delivery is not configured" in w.value.lower() for w in at.warning)
    at.button(key="forgot_back_login_btn").click().run()
    assert set(at.radio[0].options) == {"Sign Up", "Log In"}

    at.session_state["role"] = "Admin"
    at.session_state["authenticated"] = True
    at.session_state["auth_token"] = "fake_session_id.fake_signature"
    at.run()
    assert len(at.sidebar.radio) == 0
    assert any("expired or is invalid" in w.value for w in at.warning)


def test_create_account_and_empty_dataset_onboarding_ui(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from dashboard import persistence

    at = AppTest.from_file("app.py", default_timeout=25).run()
    at.radio[0].set_value("Sign Up").run()
    assert not at.exception
    signup_markup = "\n".join(el.value for el in at.markdown)
    assert "Create your account" in signup_markup
    assert "Start analyzing customer churn and discovering banking insights." in signup_markup
    assert at.text_input(key="reg_password").proto.type == 1
    assert at.text_input(key="reg_confirm_password").proto.type == 1

    at.text_input(key="reg_full_name").set_value("New Evaluator")
    at.text_input(key="reg_email").set_value("evaluator@bank.eu")
    at.text_input(key="reg_password").set_value("StrongEval!2026")
    at.text_input(key="reg_confirm_password").set_value("StrongEval!2026")
    at.button[0].click().run()

    # Auto-login immediately opens Overview dashboard without requiring a second manual login.
    assert not at.exception
    assert len(at.sidebar.radio) == 1
    assert at.sidebar.radio[0].value == "Overview"
    assert any("Account created successfully" in s.value for s in at.success)
    assert any("do not have an active dataset yet" in i.value for i in at.info)

    # Refresh after registration preserves authenticated session on Overview.
    token = str(at.session_state["auth_token"])
    monkeypatch.setattr(persistence, "read_browser_session_cookie", lambda: token)
    at_refreshed = AppTest.from_file("app.py", default_timeout=25)
    at_refreshed.query_params["page"] = "Overview"
    at_refreshed.run()
    assert len(at_refreshed.sidebar.radio) == 1
    assert at_refreshed.sidebar.radio[0].value == "Overview"

    # Explicit import sample CTA populates the user's private workspace cleanly.
    next(b for b in at_refreshed.button if b.key == "import_sample_ws_btn").click().run()
    assert not at_refreshed.exception
    assert set(at_refreshed.sidebar.radio[0].options) == set(ALL_COMMON_PAGES)


def test_all_eight_pages_render_for_user_without_api_key_controls_or_secret_leaks(
    seed_default_user: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_key = "AIzaFrontendLeakGuardTestKey8888"
    monkeypatch.setenv("AI_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", secret_key)

    import_sample_dataset_for_user(user_id=seed_default_user["user_id"])

    at = _login_as("user1@bank.eu", "StrongUser!2026")
    assert set(at.sidebar.radio[0].options) == set(ALL_COMMON_PAGES)
    assert "Security & Audit" not in at.sidebar.radio[0].options

    for page_name in ALL_COMMON_PAGES:
        at.sidebar.radio[0].set_value(page_name).run()
        assert not at.exception, f"Exception on page {page_name}: {at.exception}"
        # Zero API key or Admin provider input controls may appear anywhere in the dashboard.
        input_keys = {inp.key for inp in at.text_input}
        assert "ai_api_key_override" not in input_keys
        assert "admin_api_key_input" not in input_keys
        assert "ai_base_url_override" not in input_keys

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


def test_fintech_sidebar_renders_brand_user_profile_and_dataset_cards(
    seed_default_user: dict,
) -> None:
    assert _compute_user_initials("Bank User One", "user1@bank.eu") == "BO"
    assert _compute_user_initials("", "analyst@bank.eu") == "AN"
    for page_name in ALL_COMMON_PAGES:
        assert page_name in format_nav_label(page_name)

    # Without an active dataset, sidebar renders brand header, dynamic profile card, and empty card.
    at_empty = _login_as("user1@bank.eu", "StrongUser!2026")
    sidebar_html = "\n".join(el.value for el in at_empty.sidebar.markdown)
    assert "BANKING ANALYTICS" in sidebar_html
    assert "Customer Intelligence Platform" in sidebar_html
    assert ">BO<" in sidebar_html
    assert "Bank User One" in sidebar_html
    assert "user1@bank.eu" in sidebar_html
    assert "User" in sidebar_html
    assert "Active · ~" in sidebar_html
    assert "No active dataset" in sidebar_html
    assert set(at_empty.sidebar.radio[0].options) == set(ALL_COMMON_PAGES)

    # With an active dataset imported, sidebar displays the active FinTech dataset card.
    import_sample_dataset_for_user(user_id=seed_default_user["user_id"])
    at_active = _login_as("user1@bank.eu", "StrongUser!2026")
    active_sidebar_html = "\n".join(el.value for el in at_active.sidebar.markdown)
    assert "bank_customers.csv" in active_sidebar_html
    assert "Active Dataset" in active_sidebar_html
    assert "10,000" in active_sidebar_html


def test_streamlit_cloud_branding_and_toolbar_hidden_cleanly(seed_default_user: dict) -> None:
    from pathlib import Path
    import toml
    from dashboard.theme import STREAMLIT_CHROME_HIDE_CSS

    parsed_cfg = toml.loads(Path(".streamlit/config.toml").read_text(encoding="utf-8"))
    assert parsed_cfg["client"]["toolbarMode"] == "minimal"
    assert parsed_cfg["client"]["showErrorDetails"] is False
    assert '[data-testid="stElementToolbar"]' not in STREAMLIT_CHROME_HIDE_CSS
    assert '[data-testid="collapsedControl"]' not in STREAMLIT_CHROME_HIDE_CSS

    # Auth screen hides Fork/GitHub/Deploy/menu/footer chrome.
    at_auth = AppTest.from_file("app.py", default_timeout=25).run()
    auth_css = "\n".join(el.value for el in at_auth.markdown)
    for selector in (
        '[data-testid="stToolbarActions"]',
        '[data-testid="stDeployButton"]',
        '[data-testid="stMainMenu"]',
        "#MainMenu",
        '[data-testid="stDecoration"]',
        '[class*="viewerBadge"]',
        '[data-testid="manage-app-button"]',
    ):
        assert selector in auth_css

    # Authenticated dashboard hides Community Cloud/toolbar branding while preserving custom controls.
    import_sample_dataset_for_user(user_id=seed_default_user["user_id"])
    at_dash = _login_as("user1@bank.eu", "StrongUser!2026")
    dash_css = "\n".join(el.value for el in at_dash.markdown)
    for selector in (
        '[data-testid="stToolbarActions"]',
        '[data-testid="stDeployButton"]',
        '[data-testid="stMainMenu"]',
        "#MainMenu",
        '[data-testid="stDecoration"]',
        '[class*="viewerBadge"]',
        '[data-testid="manage-app-button"]',
    ):
        assert selector in dash_css
