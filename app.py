"""Multi-user Streamlit platform for European Banking Customer Churn Analytics."""

from __future__ import annotations

import hashlib
from pathlib import Path
import time

import streamlit as st

from dashboard.auth_ui import render_auth_screens
from dashboard.chatbot import render_chatbot_page, render_chatbot_sidebar_history
from dashboard.customer_explorer import render_customer_explorer_page
from dashboard.demographics import render_demographics_page
from dashboard.engagement import render_engagement_page
from dashboard.financial import render_financial_page
from dashboard.geography import render_geography_page
from dashboard.overview import render_overview_page
from dashboard.persistence import (
    clear_dashboard_query_params,
    clear_filter_and_chat_query_params,
    emit_browser_cookie_script,
    init_navigation_state,
    invoke_browser_cookie_bridge,
    is_cookie_bridge_ready,
    is_live_browser_session,
    read_browser_cookie_via_bridge,
    read_browser_session_cookie,
    render_session_restore_placeholder,
    resolve_navigation_page,
)
from dashboard.segmentation import render_segmentation_page
from dashboard.sidebar import (
    inject_sidebar_css,
    render_active_dataset_card,
    render_brand_header,
    render_sidebar_section_label,
    render_user_profile_card,
)
from dashboard.theme import inject_custom_css
from security.audit import log_audit_event
from security.auth import (
    DEFAULT_SESSION_MANAGER,
    AuthenticatedSession,
    bootstrap_users_from_env,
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
}

_TRANSIENT_SESSION_KEYS: tuple[str, ...] = (
    "auth_token",
    "session_correlation_id",
    "current_page",
    "nav_page_radio",
    "_last_qp_page",
    "_nav_widget_changed",
    "_sync_auth_cookie",
    "_bridge_cookie_synced",
    "last_processed_upload_sig",
    "auth_flash_welcome",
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
    token_to_revoke = st.session_state.get("auth_token") or read_browser_session_cookie()
    DEFAULT_SESSION_MANAGER.logout(token_to_revoke)
    _clear_transient_session_state()
    st.session_state["_just_logged_out"] = True
    st.session_state["_clear_auth_cookie"] = True


def _render_empty_dataset_state(
    active_session: AuthenticatedSession,
    *,
    selected_page: str = "Overview",
) -> None:
    """Show clean onboarding workspace when the user has not uploaded a dataset yet."""
    st.title("European Banking Churn Analytics")
    st.header(selected_page)
    st.info(
        f"Welcome, **{active_session.full_name}**. You do not have an active dataset yet. "
        f"Upload a CSV or Excel (`.xlsx`, `.xls`) file in the sidebar to view **{selected_page}**."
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
    bootstrap_users_from_env()

    has_reset_token_qp = bool(str(st.query_params.get("reset_token") or "").strip())
    if has_reset_token_qp:
        render_auth_screens(on_login_clear=_clear_transient_session_state)
        st.stop()

    cookie_token = read_browser_session_cookie()
    session_token = st.session_state.get("auth_token")
    bridge_token: str | None = None
    if (
        not session_token
        and not cookie_token
        and not st.session_state.get("_clear_auth_cookie")
        and not st.session_state.get("_just_logged_out")
    ):
        bridge_token = read_browser_cookie_via_bridge()

    candidate_token = session_token or cookie_token or bridge_token
    active_session: AuthenticatedSession | None = DEFAULT_SESSION_MANAGER.validate_token(
        candidate_token
    )
    if active_session is None:
        had_auth_token = "auth_token" in st.session_state
        had_stale_auth = had_auth_token or (cookie_token is not None) or (bridge_token is not None)
        just_logged_out = bool(st.session_state.pop("_just_logged_out", False))
        has_reset_token = bool(str(st.query_params.get("reset_token") or "").strip())
        if (
            not had_stale_auth
            and not just_logged_out
            and not st.session_state.get("_clear_auth_cookie")
            and not has_reset_token
            and is_live_browser_session()
            and not is_cookie_bridge_ready()
        ):
            render_session_restore_placeholder()
            st.stop()
        if any(key in st.session_state for key in _TRANSIENT_SESSION_KEYS):
            _clear_transient_session_state()
        if had_stale_auth or just_logged_out:
            st.session_state["_clear_auth_cookie"] = True
            if just_logged_out:
                clear_dashboard_query_params()
            else:
                clear_filter_and_chat_query_params()
            if not just_logged_out:
                st.warning("Your session has expired or is invalid. Please sign in again.")
        render_auth_screens(on_login_clear=_clear_transient_session_state)
        st.stop()

    st.session_state["auth_token"] = active_session.token
    st.session_state.setdefault("session_correlation_id", active_session.session_id[:12])
    sync_needed = bool(st.session_state.pop("_sync_auth_cookie", False)) or (
        cookie_token != active_session.token
        and st.session_state.get("_bridge_cookie_synced") != active_session.token
    )
    inject_custom_css()
    inject_sidebar_css()
    if sync_needed:
        remaining_ttl = max(60, int(active_session.expires_at - time.time()))
        emit_browser_cookie_script(active_session.token, remaining_ttl)
        invoke_browser_cookie_bridge(
            "write",
            token=active_session.token,
            max_age_seconds=remaining_ttl,
            key="ebca_cookie_bridge_write",
        )
        st.session_state["_bridge_cookie_synced"] = active_session.token

    with st.sidebar:
        render_brand_header()
        if render_user_profile_card(active_session):
            _perform_logout(active_session)
            st.rerun()

    allowed_pages = get_allowed_pages(active_session.role, list(DASHBOARD_PAGES.keys()))
    init_navigation_state(allowed_pages)

    # 1. Persistent User-Isolated Dataset Upload & History
    with st.sidebar:
        render_sidebar_section_label("Dataset Workspace")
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

    with st.sidebar:
        render_active_dataset_card(active_record)
    if active_record is not None and active_validation is not None and active_validation.warnings:
        for warn in active_validation.warnings:
            st.sidebar.warning(warn)

    user_history = list_user_datasets(active_session.user_id)
    if user_history:
        with st.sidebar.expander(f"Upload History ({len(user_history)})", expanded=False):
            for rec in user_history:
                badge = "Active" if rec.is_active else rec.dataset_status.title()
                st.markdown(
                    f"**{rec.original_filename}** (`{badge}`)\n\n"
                    f"{rec.row_count:,} rows · {rec.validation_status} · `{rec.uploaded_at[:19]}`"
                )
                if not rec.is_active and rec.validation_status == "valid":
                    if st.button("Restore", key=f"restore_ds_{rec.dataset_id}"):
                        _, restored_rec, _ = restore_dataset_for_user(
                            user_id=active_session.user_id,
                            dataset_id=rec.dataset_id,
                        )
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

    with st.sidebar:
        render_sidebar_section_label("Analytics Navigation")
    selected_page = resolve_navigation_page(allowed_pages)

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

    welcome_flash = st.session_state.pop("auth_flash_welcome", None)
    if welcome_flash:
        st.success(welcome_flash)
    flash_success = st.session_state.pop("upload_flash_success", None)
    if flash_success:
        st.success(flash_success)
    if st.session_state.get("upload_rejection_errors"):
        _render_validation_errors(
            st.session_state.pop("upload_rejection_name", "uploaded dataset"),
            st.session_state.pop("upload_rejection_errors"),
        )

    if processed_df is None or active_record is None:
        _render_empty_dataset_state(active_session, selected_page=selected_page)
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
