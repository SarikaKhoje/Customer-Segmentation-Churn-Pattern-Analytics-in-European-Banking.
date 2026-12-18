"""Multi-user Streamlit platform for European Banking Customer Churn Analytics."""

from __future__ import annotations

import hashlib
from pathlib import Path
import time

import streamlit as st

from dashboard.chatbot import render_chatbot_page, render_chatbot_sidebar_history
from dashboard.customer_explorer import render_customer_explorer_page
from dashboard.demographics import render_demographics_page
from dashboard.engagement import render_engagement_page
from dashboard.financial import render_financial_page
from dashboard.geography import render_geography_page
from dashboard.overview import render_overview_page
from dashboard.security_audit import render_security_audit_page
from dashboard.segmentation import render_segmentation_page
from dashboard.theme import inject_custom_css
from security.audit import log_audit_event, new_correlation_id
from security.auth import (
    DEFAULT_SESSION_MANAGER,
    AuthenticatedSession,
    bootstrap_users_from_env,
    create_user_account,
    is_smtp_configured,
    normalize_email,
    request_password_reset,
    reset_password_with_token,
)
from security.authz import (
    ROLE_USER,
    AuthorizationError,
    authorize_page,
    get_allowed_pages,
)
from security.dataset_store import (
    DatasetRecord,
    import_sample_dataset_for_user,
    list_user_datasets,
    load_active_dataset_for_user,
    restore_dataset_for_user,
    save_and_activate_dataset,
)
from security.upload_guard import UploadSecurityError
from src.data_loader import DataLoadError

st.set_page_config(
    page_title="European Banking Churn Analytics",
    page_icon="🏦",
    layout="wide",
    initial_sidebar_state="expanded",
)

DASHBOARD_PAGES = {
    "Overview": render_overview_page,
    "Geographic Analysis": render_geography_page,
    "Demographic Analysis": render_demographics_page,
    "Customer Segmentation": render_segmentation_page,
    "Engagement Analysis": render_engagement_page,
    "Financial Analysis": render_financial_page,
    "Customer Explorer": render_customer_explorer_page,
    "AI Churn Analyst": render_chatbot_page,
    "Security & Audit": render_security_audit_page,
}

_TRANSIENT_SESSION_KEYS: tuple[str, ...] = (
    "auth_token",
    "session_correlation_id",
    "sec_mcp_status",
    "last_processed_upload_sig",
    "upload_flash_success",
    "upload_rejection_errors",
    "upload_rejection_name",
    "chatbot_active_id",
    "chatbot_suggested_open",
    "chatbot_confirm_clear",
    "chatbot_pending_prompt",
    "chatbot_is_processing",
    "chatbot_input",
)


def _clear_transient_session_state() -> None:
    """Purge auth tokens, cached probes, and per-session UI state safely."""
    for key in _TRANSIENT_SESSION_KEYS:
        st.session_state.pop(key, None)


def _anonymized_email_actor(email: str) -> str:
    """Return non-reversible hash identifier for unauthenticated audit log entries."""
    cleaned = normalize_email(email)
    if not cleaned:
        return "anonymous"
    return "email_" + hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:10]


def _render_validation_errors(source_name: str, errors: list[str]) -> None:
    """Display structured validation errors without replacing the active dataset."""
    st.error(
        f"Dataset validation failed for **{source_name}**. "
        "Your previous active dataset remains unchanged."
    )
    for err in errors:
        st.markdown(f"- {err}")
    st.info(
        "Required columns: Year, CustomerId, Surname, CreditScore, Geography, Gender, "
        "Age, Tenure, Balance, NumOfProducts, HasCrCard, IsActiveMember, EstimatedSalary, Exited."
    )


def _render_auth_screens() -> None:
    """Render Login, Create Account, Forgot Password, and Reset Password screens."""
    st.title("European Banking Churn Analytics")
    st.caption("Multi-User Decision-Support Platform — Private Per-User Datasets & AI Analytics")

    query_token = str(st.query_params.get("reset_token") or "").strip()
    auth_views = ["Login", "Create Account", "Forgot Password", "Reset Password"]
    default_idx = 3 if query_token else 0

    selected_view = st.radio(
        "Account Access",
        options=auth_views,
        index=default_idx,
        horizontal=True,
        key="auth_view_selector",
    )

    if selected_view == "Login":
        with st.form("login_form", clear_on_submit=False):
            email = st.text_input("Email Address", key="login_email")
            password = st.text_input("Password", type="password", key="login_password")
            submitted = st.form_submit_button("Sign In", type="primary")

        if submitted:
            corr_id = new_correlation_id()
            session = DEFAULT_SESSION_MANAGER.authenticate(email=email, password=password)
            if session is None:
                log_audit_event(
                    user_id=_anonymized_email_actor(email),
                    role="anonymous",
                    action="auth.login_failed",
                    resource="auth_session",
                    outcome="failure",
                    correlation_id=corr_id,
                )
                st.error("Invalid email or password.")
            else:
                _clear_transient_session_state()
                log_audit_event(
                    user_id=session.user_id,
                    role=session.role,
                    action="auth.login",
                    resource="auth_session",
                    outcome="success",
                    correlation_id=corr_id,
                )
                st.session_state["auth_token"] = session.token
                st.session_state["session_correlation_id"] = corr_id
                st.session_state.pop("login_password", None)
                st.rerun()

    elif selected_view == "Create Account":
        with st.form("register_form", clear_on_submit=False):
            full_name = st.text_input("Full Name", key="reg_full_name")
            reg_email = st.text_input("Email Address", key="reg_email")
            reg_password = st.text_input(
                "Password",
                type="password",
                help="Minimum 8 chars with uppercase, lowercase, digit, and special character.",
                key="reg_password",
            )
            reg_confirm = st.text_input("Confirm Password", type="password", key="reg_confirm_password")
            reg_submitted = st.form_submit_button("Create Account", type="primary")

        if reg_submitted:
            corr_id = new_correlation_id()
            try:
                created = create_user_account(
                    full_name=full_name,
                    email=reg_email,
                    password=reg_password,
                    confirm_password=reg_confirm,
                )
                log_audit_event(
                    user_id=created["user_id"],
                    role=ROLE_USER,
                    action="auth.register",
                    resource="user_account",
                    outcome="success",
                    correlation_id=corr_id,
                )
                for k in ("reg_password", "reg_confirm_password"):
                    st.session_state.pop(k, None)
                st.success("Account created successfully! Switch to **Login** above to sign in.")
            except ValueError as exc:
                log_audit_event(
                    user_id=_anonymized_email_actor(reg_email),
                    role="anonymous",
                    action="auth.register",
                    resource="user_account",
                    outcome="failure",
                    correlation_id=corr_id,
                    details={"reason": str(exc)},
                )
                st.error(str(exc))

    elif selected_view == "Forgot Password":
        with st.form("forgot_password_form", clear_on_submit=False):
            forgot_email = st.text_input("Registered Email Address", key="forgot_email")
            forgot_submitted = st.form_submit_button("Send Reset Instructions", type="primary")

        if forgot_submitted:
            corr_id = new_correlation_id()
            res = request_password_reset(forgot_email)
            log_audit_event(
                user_id=_anonymized_email_actor(forgot_email),
                role="anonymous",
                action="auth.password_reset_request",
                resource="password_reset",
                outcome="success",
                correlation_id=corr_id,
            )
            st.info(res["message"])
            if not is_smtp_configured():
                st.warning(
                    "SMTP email delivery is not configured in server `.env`. "
                    "Configure `CHURN_SMTP_HOST` and `CHURN_SMTP_FROM` to dispatch reset links."
                )

    else:
        with st.form("reset_password_form", clear_on_submit=False):
            reset_token_val = st.text_input(
                "Reset Token",
                value=query_token,
                key="reset_token_input",
            )
            new_pw = st.text_input("New Password", type="password", key="reset_new_password")
            confirm_pw = st.text_input("Confirm New Password", type="password", key="reset_confirm_password")
            reset_submitted = st.form_submit_button("Reset Password", type="primary")

        if reset_submitted:
            corr_id = new_correlation_id()
            try:
                updated_uid = reset_password_with_token(
                    raw_token=reset_token_val,
                    new_password=new_pw,
                    confirm_password=confirm_pw,
                )
                log_audit_event(
                    user_id=updated_uid,
                    role=ROLE_USER,
                    action="auth.password_reset",
                    resource="password_reset",
                    outcome="success",
                    correlation_id=corr_id,
                )
                st.query_params.clear()
                for k in ("reset_token_input", "reset_new_password", "reset_confirm_password"):
                    st.session_state.pop(k, None)
                st.success(
                    "Password updated successfully and active sessions invalidated. "
                    "Select **Login** to sign in with your new password."
                )
            except ValueError as exc:
                log_audit_event(
                    user_id="anonymous",
                    role="anonymous",
                    action="auth.password_reset",
                    resource="password_reset",
                    outcome="failure",
                    correlation_id=corr_id,
                    details={"reason": str(exc)},
                )
                st.error(str(exc))


def _perform_logout(active_session: AuthenticatedSession | None = None) -> None:
    """Revoke server-side session in SQLite, audit logout, and clear session state."""
    if active_session is not None:
        log_audit_event(
            user_id=active_session.user_id,
            role=active_session.role,
            action="auth.logout",
            resource="auth_session",
            outcome="success",
            correlation_id=st.session_state.get("session_correlation_id"),
        )
    DEFAULT_SESSION_MANAGER.logout(st.session_state.get("auth_token"))
    _clear_transient_session_state()


def _render_empty_dataset_state(active_session: AuthenticatedSession) -> None:
    """Show clean onboarding workspace when the user has not uploaded a dataset yet."""
    st.title("European Banking Churn Analytics")
    st.info(
        f"Welcome, **{active_session.full_name}**. You do not have an active dataset yet. "
        "Upload a CSV or Excel (`.xlsx`, `.xls`) file in the sidebar to begin analyzing your data."
    )
    st.markdown(
        "**Required Columns:** `Year`, `CustomerId`, `Surname`, `CreditScore`, `Geography`, "
        "`Gender`, `Age`, `Tenure`, `Balance`, `NumOfProducts`, `HasCrCard`, "
        "`IsActiveMember`, `EstimatedSalary`, `Exited`."
    )
    if st.button(
        "Load Baseline Sample Dataset into My Workspace",
        type="primary",
        key="import_sample_ws_btn",
    ):
        _, rec, val = import_sample_dataset_for_user(user_id=active_session.user_id)
        if val.is_valid and rec is not None:
            log_audit_event(
                user_id=active_session.user_id,
                role=ROLE_USER,
                action="dataset.upload",
                resource=rec.original_filename,
                outcome="success",
                correlation_id=st.session_state.get("session_correlation_id"),
                details={"dataset_id": rec.dataset_id, "rows": rec.row_count, "sample_import": True},
            )
            st.session_state["upload_flash_success"] = (
                f"Imported '{rec.original_filename}' ({rec.row_count:,} rows) into your workspace."
            )
            st.rerun()


def main() -> None:
    """Entry point for the multi-user European Banking Churn Analytics platform."""
    inject_custom_css()
    bootstrap_users_from_env()

    active_session: AuthenticatedSession | None = DEFAULT_SESSION_MANAGER.validate_token(
        st.session_state.get("auth_token")
    )
    if active_session is None:
        had_auth_token = "auth_token" in st.session_state
        if any(key in st.session_state for key in _TRANSIENT_SESSION_KEYS):
            _clear_transient_session_state()
        if had_auth_token:
            st.warning("Your session has expired or is invalid. Please sign in again.")
        _render_auth_screens()
        st.stop()

    st.sidebar.title("European Banking Analytics")
    st.sidebar.caption("Customer Segmentation & Churn Pattern Decision Support")

    ttl_minutes = max(1, int((active_session.expires_at - time.time()) // 60))
    st.sidebar.info(
        f"Signed in: **{active_session.full_name}**\n\n"
        f"{active_session.email}\n\n"
        f"Role: `{active_session.role}` | Session TTL: ~{ttl_minutes} min"
    )
    if st.sidebar.button("Logout", key="logout_btn"):
        _perform_logout(active_session)
        st.rerun()

    # 1. Persistent User-Isolated Dataset Upload & History
    st.sidebar.subheader("1. Your Datasets")
    uploaded_file = st.sidebar.file_uploader(
        "Upload New Dataset (CSV / Excel)",
        type=["csv", "xlsx", "xls"],
        help="Supported formats: CSV, XLSX, XLS. Stored encrypted and isolated to your account.",
        key="user_dataset_uploader",
    )
    if uploaded_file is not None:
        file_bytes = uploaded_file.getvalue()
        content_hash = hashlib.sha256(file_bytes).hexdigest()
        upload_sig = f"{active_session.user_id}::{uploaded_file.name}::{content_hash}"
        if st.session_state.get("last_processed_upload_sig") != upload_sig:
            st.session_state["last_processed_upload_sig"] = upload_sig
            try:
                _, new_rec, validation = save_and_activate_dataset(
                    user_id=active_session.user_id,
                    file_bytes=file_bytes,
                    original_filename=uploaded_file.name,
                )
                if validation.is_valid and new_rec is not None:
                    st.session_state.pop("sec_mcp_status", None)
                    st.session_state.pop("chatbot_active_id", None)
                    st.session_state.pop("upload_rejection_errors", None)
                    st.session_state.pop("upload_rejection_name", None)
                    log_audit_event(
                        user_id=active_session.user_id,
                        role=ROLE_USER,
                        action="dataset.upload",
                        resource=new_rec.original_filename,
                        outcome="success",
                        correlation_id=st.session_state.get("session_correlation_id"),
                        details={
                            "dataset_id": new_rec.dataset_id,
                            "rows": new_rec.row_count,
                            "columns": new_rec.column_count,
                        },
                    )
                    st.session_state["upload_flash_success"] = (
                        f"Activated **{new_rec.original_filename}** "
                        f"({new_rec.row_count:,} rows x {new_rec.column_count} cols)."
                    )
                    st.rerun()
                else:
                    log_audit_event(
                        user_id=active_session.user_id,
                        role=ROLE_USER,
                        action="dataset.upload",
                        resource=Path(uploaded_file.name).name,
                        outcome="failure",
                        correlation_id=st.session_state.get("session_correlation_id"),
                        details={"error_count": len(validation.errors)},
                    )
                    st.session_state["upload_rejection_name"] = Path(uploaded_file.name).name
                    st.session_state["upload_rejection_errors"] = list(validation.errors)
            except (DataLoadError, UploadSecurityError) as exc:
                log_audit_event(
                    user_id=active_session.user_id,
                    role=ROLE_USER,
                    action="dataset.upload",
                    resource=Path(uploaded_file.name).name,
                    outcome="failure",
                    correlation_id=st.session_state.get("session_correlation_id"),
                    details={"reason": str(exc)},
                )
                st.session_state["upload_rejection_name"] = Path(uploaded_file.name).name
                st.session_state["upload_rejection_errors"] = [str(exc)]

    active_bundle = load_active_dataset_for_user(active_session.user_id)
    processed_df = active_bundle[0] if active_bundle is not None else None
    active_record: DatasetRecord | None = active_bundle[1] if active_bundle is not None else None
    active_validation = active_bundle[2] if active_bundle is not None else None

    if active_record is not None and active_validation is not None:
        years_text = (
            ", ".join(str(yr) for yr in active_record.years) if active_record.years else "Unspecified"
        )
        st.sidebar.success(
            f"Active: **{active_record.original_filename}** ({active_record.file_format})\n\n"
            f"{active_record.row_count:,} rows | {active_record.column_count} cols | Year: {years_text}"
        )
        if active_validation.warnings:
            for warn in active_validation.warnings:
                st.sidebar.warning(warn)
    else:
        st.sidebar.warning("No active dataset uploaded yet.")

    user_history = list_user_datasets(active_session.user_id)
    if user_history:
        with st.sidebar.expander(f"Upload History ({len(user_history)})", expanded=False):
            for rec in user_history:
                badge = "Active" if rec.is_active else rec.dataset_status.title()
                st.markdown(
                    f"**{rec.original_filename}** (`{badge}`)\n\n"
                    f"{rec.row_count:,} rows | {rec.validation_status} | `{rec.uploaded_at[:19]}`"
                )
                if not rec.is_active and rec.validation_status == "valid":
                    if st.button("Restore", key=f"restore_ds_{rec.dataset_id}"):
                        _, restored_rec, _ = restore_dataset_for_user(
                            user_id=active_session.user_id,
                            dataset_id=rec.dataset_id,
                        )
                        st.session_state.pop("sec_mcp_status", None)
                        st.session_state.pop("chatbot_active_id", None)
                        log_audit_event(
                            user_id=active_session.user_id,
                            role=ROLE_USER,
                            action="dataset.restore",
                            resource=restored_rec.original_filename,
                            outcome="success",
                            correlation_id=st.session_state.get("session_correlation_id"),
                            details={"dataset_id": restored_rec.dataset_id},
                        )
                        st.session_state["upload_flash_success"] = (
                            f"Restored **{restored_rec.original_filename}** as your active dataset."
                        )
                        st.rerun()
                st.divider()

    st.sidebar.subheader("2. Navigation")
    allowed_pages = get_allowed_pages(active_session.role, list(DASHBOARD_PAGES.keys()))
    selected_page = st.sidebar.radio("Analytics View", options=allowed_pages, index=0)

    try:
        authorize_page(active_session.role, selected_page)
    except AuthorizationError as exc:
        log_audit_event(
            user_id=active_session.user_id,
            role=active_session.role,
            action="authz.denied",
            resource=f"page:{selected_page}",
            outcome="failure",
            correlation_id=st.session_state.get("session_correlation_id"),
        )
        st.error(str(exc))
        st.stop()

    flash_success = st.session_state.pop("upload_flash_success", None)
    if flash_success:
        st.success(flash_success)
    if st.session_state.get("upload_rejection_errors"):
        _render_validation_errors(
            st.session_state.pop("upload_rejection_name", "uploaded dataset"),
            st.session_state.pop("upload_rejection_errors"),
        )

    if selected_page == "Security & Audit":
        render_security_audit_page(
            processed_df,
            user_id=active_session.user_id,
            session_id=active_session.session_id,
            active_record=active_record,
            correlation_id=st.session_state.get("session_correlation_id"),
        )
    elif processed_df is None or active_record is None:
        _render_empty_dataset_state(active_session)
    elif selected_page == "AI Churn Analyst":
        render_chatbot_page(
            processed_df,
            user_id=active_session.user_id,
            session_id=active_session.session_id,
            dataset_id=active_record.dataset_id,
            dataset_label=active_record.original_filename,
            correlation_id=st.session_state.get("session_correlation_id"),
        )
        render_chatbot_sidebar_history(
            user_id=active_session.user_id,
            dataset_id=active_record.dataset_id,
        )
    elif selected_page == "Customer Explorer":
        render_customer_explorer_page(
            processed_df,
            user_id=active_session.user_id,
            user_role=active_session.role,
            correlation_id=st.session_state.get("session_correlation_id"),
        )
    else:
        DASHBOARD_PAGES[selected_page](processed_df)


if __name__ == "__main__":
    main()
