"""Tests for browser refresh (F5) preservation of page navigation, session auth, dataset, and filters."""

from __future__ import annotations

import time

import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

from dashboard import persistence
from security.auth import DEFAULT_SESSION_MANAGER, create_user_account
from security.database import db_connection
from security.dataset_store import import_sample_dataset_for_user, save_and_activate_dataset

ALL_DASHBOARD_PAGES: tuple[str, ...] = (
    "Overview",
    "Geographic Analysis",
    "Demographic Analysis",
    "Customer Segmentation",
    "Engagement Analysis",
    "Financial Analysis",
    "Customer Explorer",
    "AI Churn Analyst",
)


def _qp_str(at: AppTest, key: str) -> str:
    val = at.query_params[key] if key in at.query_params else ""
    if isinstance(val, list):
        return str(val[0]) if val else ""
    return str(val)


def _simulate_browser_refresh(
    monkeypatch: pytest.MonkeyPatch,
    *,
    cookie_token: str | None,
    query_params: dict[str, object],
) -> AppTest:
    """Create a brand-new AppTest runtime (empty session_state) keeping only cookie + query_params."""
    monkeypatch.setattr(persistence, "read_browser_session_cookie", lambda: cookie_token)
    at_refreshed = AppTest.from_file("app.py", default_timeout=25)
    for k, v in query_params.items():
        at_refreshed.query_params[k] = v[0] if isinstance(v, list) and v else v
    at_refreshed.run()
    assert not at_refreshed.exception
    return at_refreshed


def _extract_auth_token_from_login(email: str, password: str) -> tuple[AppTest, str]:
    at = AppTest.from_file("app.py", default_timeout=25).run()
    at.text_input(key="login_email").set_value(email)
    at.text_input(key="login_password").set_value(password)
    at.button[0].click().run()
    assert not at.exception
    token = str(at.session_state["auth_token"])
    # Ensure secrets/tokens/user_ids are never placed into URL query parameters.
    qp_str = str(dict(at.query_params))
    assert token not in qp_str
    assert password not in qp_str
    return at, token


@pytest.mark.parametrize("target_page", ALL_DASHBOARD_PAGES)
def test_browser_refresh_preserves_every_dashboard_page_and_auth(
    monkeypatch: pytest.MonkeyPatch,
    target_page: str,
) -> None:
    user = create_user_account(
        full_name="Refresh Evaluator",
        email=f"refresh_{target_page.lower().replace(' ', '_')}@bank.eu",
        password="StrongRefresh!2026",
        confirm_password="StrongRefresh!2026",
    )
    import_sample_dataset_for_user(user_id=user["user_id"])

    at, token = _extract_auth_token_from_login(
        f"refresh_{target_page.lower().replace(' ', '_')}@bank.eu",
        "StrongRefresh!2026",
    )
    at.sidebar.radio[0].set_value(target_page).run()
    assert not at.exception
    assert _qp_str(at, "page") == target_page

    # Simulate F5 refresh: new AppTest (wiped session_state) with cookie + URL ?page=.
    refreshed = _simulate_browser_refresh(
        monkeypatch,
        cookie_token=token,
        query_params=dict(at.query_params),
    )
    assert len(refreshed.sidebar.radio) == 1
    assert refreshed.sidebar.radio[0].value == target_page
    assert _qp_str(refreshed, "page") == target_page
    assert refreshed.session_state["auth_token"] == token
    # Ensure user_id and auth token never leak into URL query params.
    assert user["user_id"] not in str(dict(refreshed.query_params))
    assert token not in str(dict(refreshed.query_params))


def test_browser_back_forward_and_filter_state_preserved_on_refresh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user = create_user_account(
        full_name="Back Forward User",
        email="nav_sync@bank.eu",
        password="StrongNav!2026",
        confirm_password="StrongNav!2026",
    )
    import_sample_dataset_for_user(user_id=user["user_id"])

    at, token = _extract_auth_token_from_login("nav_sync@bank.eu", "StrongNav!2026")
    # Navigate to Customer Segmentation and customize dimension.
    at.sidebar.radio[0].set_value("Customer Segmentation").run()
    at.selectbox(key="seg_dim_select").set_value("Credit Score").run()
    assert _qp_str(at, "page") == "Customer Segmentation"
    assert _qp_str(at, "seg_dim") == "Credit Score"

    # Refresh preserves both Customer Segmentation page and selected dimension.
    ref_seg = _simulate_browser_refresh(
        monkeypatch,
        cookie_token=token,
        query_params=dict(at.query_params),
    )
    assert ref_seg.sidebar.radio[0].value == "Customer Segmentation"
    assert ref_seg.selectbox(key="seg_dim_select").value == "Credit Score"

    # Simulate Browser Back to Overview via URL ?page= change.
    ref_seg.query_params["page"] = "Overview"
    ref_seg.run()
    assert ref_seg.sidebar.radio[0].value == "Overview"

    # Financial Analysis checkbox persistence across refresh.
    ref_seg.sidebar.radio[0].set_value("Financial Analysis").run()
    ref_seg.checkbox(key="fin_exclude_zero").set_value(False).run()
    assert _qp_str(ref_seg, "fin_ez") == "0"
    ref_fin = _simulate_browser_refresh(
        monkeypatch,
        cookie_token=token,
        query_params=dict(ref_seg.query_params),
    )
    assert ref_fin.sidebar.radio[0].value == "Financial Analysis"
    assert ref_fin.checkbox(key="fin_exclude_zero").value is False

    # Customer Explorer multiselect persistence across refresh.
    ref_fin.sidebar.radio[0].set_value("Customer Explorer").run()
    ref_fin.multiselect(key="exp_geo_ms").set_value(["Germany"]).run()
    assert _qp_str(ref_fin, "exp_geo") == "Germany"
    ref_exp = _simulate_browser_refresh(
        monkeypatch,
        cookie_token=token,
        query_params=dict(ref_fin.query_params),
    )
    assert ref_exp.sidebar.radio[0].value == "Customer Explorer"
    assert ref_exp.multiselect(key="exp_geo_ms").value == ["Germany"]


def test_refresh_after_dataset_upload_preserves_new_active_dataset_and_page(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user = create_user_account(
        full_name="Upload Refresh User",
        email="upload_ref@bank.eu",
        password="StrongUpload!2026",
        confirm_password="StrongUpload!2026",
    )
    custom_df = pd.DataFrame(
        [
            {
                "Year": 2025,
                "CustomerId": 550011,
                "Surname": "IsolatedName",
                "CreditScore": 690,
                "Geography": "Spain",
                "Gender": "Female",
                "Age": 42,
                "Tenure": 4,
                "Balance": 95000.0,
                "NumOfProducts": 1,
                "HasCrCard": 1,
                "IsActiveMember": 0,
                "EstimatedSalary": 72000.0,
                "Exited": 1,
            }
        ]
    )
    save_and_activate_dataset(
        user_id=user["user_id"],
        file_bytes=custom_df.to_csv(index=False).encode("utf-8"),
        original_filename="my_uploaded_bank.csv",
    )

    at, token = _extract_auth_token_from_login("upload_ref@bank.eu", "StrongUpload!2026")
    at.sidebar.radio[0].set_value("Geographic Analysis").run()

    refreshed = _simulate_browser_refresh(
        monkeypatch,
        cookie_token=token,
        query_params=dict(at.query_params),
    )
    assert refreshed.sidebar.radio[0].value == "Geographic Analysis"
    sidebar_html = "\n".join(el.value for el in refreshed.sidebar.markdown)
    assert "my_uploaded_bank.csv" in sidebar_html
    assert "bank_customers.csv" not in sidebar_html


def test_refresh_after_logout_and_after_session_expiration_redirect_to_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user = create_user_account(
        full_name="Expiry Refresh User",
        email="expiry_ref@bank.eu",
        password="StrongExpiry!2026",
        confirm_password="StrongExpiry!2026",
    )
    import_sample_dataset_for_user(user_id=user["user_id"])

    at, token = _extract_auth_token_from_login("expiry_ref@bank.eu", "StrongExpiry!2026")
    at.sidebar.radio[0].set_value("Engagement Analysis").run()
    assert _qp_str(at, "page") == "Engagement Analysis"

    # 1. Logout revokes session server-side and clears dashboard query params.
    at.sidebar.button(key="logout_btn").click().run()
    assert len(at.sidebar.radio) == 0
    assert "page" not in at.query_params

    # Even if browser somehow replays the revoked cookie after logout, refresh stays on Login.
    after_logout_refresh = _simulate_browser_refresh(
        monkeypatch,
        cookie_token=token,
        query_params={"page": "Engagement Analysis", "user_id": "forged_uid"},
    )
    assert len(after_logout_refresh.sidebar.radio) == 0
    assert set(after_logout_refresh.radio[0].options) == {"Sign Up", "Log In"}

    # 2. Fresh login followed by server-side session expiration -> refresh redirects to Login.
    at2, token2 = _extract_auth_token_from_login("expiry_ref@bank.eu", "StrongExpiry!2026")
    at2.sidebar.radio[0].set_value("Financial Analysis").run()
    sess = DEFAULT_SESSION_MANAGER.validate_token(token2)
    assert sess is not None
    with db_connection(write_transaction=True) as conn:
        conn.execute(
            "UPDATE sessions SET expires_at = ? WHERE session_id = ?",
            (time.time() - 60.0, sess.session_id),
        )

    after_expiry_refresh = _simulate_browser_refresh(
        monkeypatch,
        cookie_token=token2,
        query_params=dict(at2.query_params),
    )
    assert len(after_expiry_refresh.sidebar.radio) == 0
    assert any("expired or is invalid" in w.value for w in after_expiry_refresh.warning)
