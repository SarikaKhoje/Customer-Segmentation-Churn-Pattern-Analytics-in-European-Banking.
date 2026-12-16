"""Main Streamlit application for European Banking Customer Churn Analytics."""

from __future__ import annotations

import atexit
import hashlib
import io
import time
from pathlib import Path

import pandas as pd
import streamlit as st

from dashboard.ai_analyst import render_ai_analyst_page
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
    is_auth_configured,
)
from security.authz import (
    AuthorizationError,
    authorize_page,
    can_perform_action,
    get_allowed_pages,
)
from security.crypto import write_encrypted_file
from security.upload_guard import (
    UploadSecurityError,
    build_session_upload_prefix,
    validate_upload_bytes,
    verify_upload_ownership,
)
from src.data_loader import DEFAULT_DATASET_PATH, PROJECT_ROOT, DataLoadError, load_dataset
from src.preprocessing import preprocess_customers
from src.validation import ValidationResult, validate_dataset

st.set_page_config(
    page_title="European Banking Churn Analytics",
    page_icon="🏦",
    layout="wide",
    initial_sidebar_state="expanded",
)

STAGED_UPLOAD_DIR = PROJECT_ROOT / "data" / "processed"
_REGISTERED_STAGED_FILES: set[Path] = set()

PAGES = {
    "Overview": render_overview_page,
    "Geographic Analysis": render_geography_page,
    "Demographic Analysis": render_demographics_page,
    "Customer Segmentation": render_segmentation_page,
    "Engagement Analysis": render_engagement_page,
    "Financial Analysis": render_financial_page,
    "Customer Explorer": render_customer_explorer_page,
    "AI Churn Analyst (MCP)": render_ai_analyst_page,
    "Security & Audit": render_security_audit_page,
}


@st.cache_data(show_spinner=False)
def _load_and_prepare_sample(dataset_path_str: str) -> tuple[pd.DataFrame | None, dict, ValidationResult]:
    """Load, validate, and preprocess the default sample dataset."""
    raw_df, metadata = load_dataset(dataset_path_str)
    validation = validate_dataset(raw_df)
    if not validation.is_valid:
        return None, metadata, validation
    processed_df = preprocess_customers(raw_df)
    return processed_df, metadata, validation


@st.cache_data(show_spinner=False)
def _load_and_prepare_upload(
    file_bytes: bytes,
    file_name: str,
    _content_hash: str,
) -> tuple[pd.DataFrame | None, dict, ValidationResult]:
    """Load, validate, and preprocess an uploaded CSV/Excel dataset keyed by content hash."""
    buffer = io.BytesIO(file_bytes)
    raw_df, metadata = load_dataset(buffer, file_name=file_name)
    validation = validate_dataset(raw_df)
    if not validation.is_valid:
        return None, metadata, validation
    processed_df = preprocess_customers(raw_df)
    return processed_df, metadata, validation


def _cleanup_staged_uploads(
    keep_path: Path | None = None,
    session_id: str | None = None,
) -> None:
    """Remove obsolete staged upload files for the caller's session without touching others."""
    if not STAGED_UPLOAD_DIR.exists():
        return
    if session_id is not None:
        prefix = build_session_upload_prefix(session_id)
        for candidate in STAGED_UPLOAD_DIR.glob(f"{prefix}*"):
            if keep_path is not None and candidate == keep_path:
                continue
            candidate.unlink(missing_ok=True)
            _REGISTERED_STAGED_FILES.discard(candidate)
    else:
        for candidate in list(_REGISTERED_STAGED_FILES):
            if keep_path is not None and candidate == keep_path:
                continue
            candidate.unlink(missing_ok=True)
            _REGISTERED_STAGED_FILES.discard(candidate)


def _stage_validated_upload(
    file_bytes: bytes,
    file_name: str,
    content_hash: str,
    session_id: str,
) -> Path:
    """Encrypt validated upload with AES-256-GCM scoped to the active user session."""
    STAGED_UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    ext = Path(file_name).suffix.lower() or ".csv"
    prefix = build_session_upload_prefix(session_id)
    staged_path = STAGED_UPLOAD_DIR / f"{prefix}{content_hash[:12]}{ext}.enc"
    _cleanup_staged_uploads(keep_path=staged_path, session_id=session_id)
    if not staged_path.exists():
        write_encrypted_file(
            staged_path,
            file_bytes,
            associated_data=ext.encode("utf-8"),
        )
    _REGISTERED_STAGED_FILES.add(staged_path)
    return staged_path


atexit.register(_cleanup_staged_uploads)


def _render_validation_errors(source_name: str, validation: ValidationResult) -> None:
    """Display structured validation errors and stop analytical rendering."""
    st.error(f"Dataset validation failed for **{source_name}**.")
    st.markdown("Please resolve the following issues before viewing analytics:")
    for err in validation.errors:
        st.markdown(f"- {err}")
    st.info(
        "Required columns: Year, CustomerId, Surname, CreditScore, Geography, Gender, "
        "Age, Tenure, Balance, NumOfProducts, HasCrCard, IsActiveMember, EstimatedSalary, Exited."
    )


def _render_login_page() -> None:
    """Render secure Argon2id authentication screen when no valid session exists."""
    st.title("European Banking Churn Analytics")
    st.caption("Role-Based Decision-Support Portal — Sign in to continue")

    if not is_auth_configured():
        st.warning("Authentication: Not configured")
        st.markdown(
            "No local user accounts exist yet. Create an initial Admin account in your terminal "
            "or set bootstrap passwords (`CHURN_ADMIN_PASSWORD`, `CHURN_MANAGER_PASSWORD`, "
            "`CHURN_ANALYST_PASSWORD`) in `.env`:"
        )
        st.code(
            "python -m security.auth create-user --username admin --role Admin "
            "--password <StrongPassword>",
            language="powershell",
        )
        return

    with st.form("login_form", clear_on_submit=False):
        username = st.text_input("Username", key="login_username")
        password = st.text_input("Password", type="password", key="login_password")
        submitted = st.form_submit_button("Sign In", type="primary")

    if submitted:
        corr_id = new_correlation_id()
        session = DEFAULT_SESSION_MANAGER.authenticate(username=username, password=password)
        if session is None:
            log_audit_event(
                user_id=username or "anonymous",
                role="anonymous",
                action="auth.login_failed",
                resource="auth_session",
                outcome="failure",
                correlation_id=corr_id,
            )
            st.error("Invalid username or password.")
        else:
            log_audit_event(
                user_id=session.username,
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


def _perform_logout(active_session: AuthenticatedSession | None = None) -> None:
    """Invalidate server-side session token, audit logout, and clear transient UI state."""
    if active_session is not None:
        log_audit_event(
            user_id=active_session.username,
            role=active_session.role,
            action="auth.logout",
            resource="auth_session",
            outcome="success",
            correlation_id=st.session_state.get("session_correlation_id"),
        )
        _cleanup_staged_uploads(keep_path=None, session_id=active_session.session_id)
    else:
        _cleanup_staged_uploads(keep_path=None)
    DEFAULT_SESSION_MANAGER.logout(st.session_state.get("auth_token"))
    for key in (
        "auth_token",
        "session_correlation_id",
        "last_audited_dataset_key",
        "last_admin_provider_cfg",
        "ai_chat_history",
        "ai_live_check",
        "mcp_status_cache",
        "ai_dataset_label",
    ):
        st.session_state.pop(key, None)


def main() -> None:
    """Entry point for the Streamlit banking churn analytics dashboard."""
    inject_custom_css()
    bootstrap_users_from_env()

    active_session: AuthenticatedSession | None = DEFAULT_SESSION_MANAGER.validate_token(
        st.session_state.get("auth_token")
    )
    if active_session is None:
        if "auth_token" in st.session_state:
            st.session_state.pop("auth_token", None)
            st.warning("Your session has expired or is invalid. Please sign in again.")
        _render_login_page()
        st.stop()

    st.sidebar.title("European Banking Analytics")
    st.sidebar.caption("Customer Segmentation & Churn Pattern Decision Support")

    ttl_minutes = max(1, int((active_session.expires_at - time.time()) // 60))
    st.sidebar.info(
        f"Signed in: **{active_session.display_name}**\n\n"
        f"Role: `{active_session.role}` | Session TTL: ~{ttl_minutes} min"
    )
    if st.sidebar.button("Logout", key="logout_btn"):
        _perform_logout(active_session)
        st.rerun()

    st.sidebar.subheader("1. Data Source")
    can_upload = can_perform_action(active_session.role, "upload_dataset")
    if can_upload:
        data_source = st.sidebar.radio(
            "Select dataset input",
            options=["Sample Dataset", "Upload CSV / Excel"],
            index=0,
        )
    else:
        data_source = "Sample Dataset"
        st.sidebar.caption("Analyst role uses the approved baseline dataset.")

    processed_df: pd.DataFrame | None = None
    metadata: dict = {}
    validation: ValidationResult | None = None
    active_dataset_path: Path = DEFAULT_DATASET_PATH

    if data_source == "Sample Dataset":
        prev_ds = st.session_state.get("last_audited_dataset_key")
        if prev_ds and prev_ds != "sample" and prev_ds.startswith("upload::"):
            log_audit_event(
                user_id=active_session.username,
                role=active_session.role,
                action="dataset.replace",
                resource="bank_customers.csv",
                outcome="success",
                correlation_id=st.session_state.get("session_correlation_id"),
                details={"switched_from_upload": True},
            )
        st.session_state["last_audited_dataset_key"] = "sample"
        _cleanup_staged_uploads(keep_path=None, session_id=active_session.session_id)
        try:
            with st.spinner("Loading and validating sample dataset..."):
                processed_df, metadata, validation = _load_and_prepare_sample(
                    str(DEFAULT_DATASET_PATH)
                )
        except DataLoadError as exc:
            st.error(f"Unable to load sample dataset: {exc}")
            st.stop()
    else:
        uploaded_file = st.sidebar.file_uploader(
            "Upload customer dataset",
            type=["csv", "xlsx", "xls"],
            help="Supported formats: CSV, XLSX, XLS. Must match the banking customer schema.",
        )
        if uploaded_file is None:
            st.title("European Banking Churn Analytics")
            st.info(
                "Upload a CSV or Excel (`.xlsx`, `.xls`) customer dataset in the sidebar, "
                "or switch back to **Sample Dataset** to explore the baseline portfolio."
            )
            st.stop()

        file_bytes = uploaded_file.getvalue()
        content_hash = hashlib.sha256(file_bytes).hexdigest()
        upload_audit_key = f"upload::{uploaded_file.name}::{content_hash[:12]}"
        try:
            safe_file_name = validate_upload_bytes(file_bytes, uploaded_file.name)
            with st.spinner(f"Validating '{safe_file_name}'..."):
                processed_df, metadata, validation = _load_and_prepare_upload(
                    file_bytes, safe_file_name, content_hash
                )
                if validation.is_valid:
                    active_dataset_path = _stage_validated_upload(
                        file_bytes,
                        safe_file_name,
                        content_hash,
                        session_id=active_session.session_id,
                    )
                    prev_key = st.session_state.get("last_audited_dataset_key")
                    if prev_key != upload_audit_key:
                        action_name = (
                            "dataset.replace"
                            if prev_key and prev_key != "sample"
                            else "dataset.upload"
                        )
                        log_audit_event(
                            user_id=active_session.username,
                            role=active_session.role,
                            action=action_name,
                            resource=safe_file_name,
                            outcome="success",
                            correlation_id=st.session_state.get("session_correlation_id"),
                            details={
                                "rows": validation.summary["rows"],
                                "columns": validation.summary["columns"],
                                "file_hash_prefix": content_hash[:12],
                            },
                        )
                        st.session_state["last_audited_dataset_key"] = upload_audit_key
                elif st.session_state.get("last_audited_dataset_key") != f"bad::{upload_audit_key}":
                    log_audit_event(
                        user_id=active_session.username,
                        role=active_session.role,
                        action="dataset.upload",
                        resource=safe_file_name,
                        outcome="failure",
                        correlation_id=st.session_state.get("session_correlation_id"),
                        details={"error_count": len(validation.errors)},
                    )
                    st.session_state["last_audited_dataset_key"] = f"bad::{upload_audit_key}"
        except (DataLoadError, UploadSecurityError) as exc:
            log_audit_event(
                user_id=active_session.username,
                role=active_session.role,
                action="dataset.upload",
                resource=Path(uploaded_file.name).name,
                outcome="failure",
                correlation_id=st.session_state.get("session_correlation_id"),
                details={"reason": str(exc)},
            )
            st.error(f"Upload rejected for '{Path(uploaded_file.name).name}': {exc}")
            st.stop()

    if validation is None or not validation.is_valid or processed_df is None:
        source_label = metadata.get("source_name", "selected dataset")
        if validation is not None:
            _render_validation_errors(source_label, validation)
        st.stop()

    years_list = validation.summary.get("years") or []
    years_text = ", ".join(str(yr) for yr in years_list) if years_list else "Unspecified"
    st.sidebar.success(
        f"Validated: **{metadata['source_name']}** ({metadata['file_format']})\n\n"
        f"Source Mode: {data_source}\n\n"
        f"{validation.summary['rows']:,} rows | {validation.summary['columns']} cols | Year: {years_text}"
    )
    if validation.warnings:
        for warn in validation.warnings:
            st.sidebar.warning(warn)

    st.sidebar.caption(
        "Security: Auth Connected | RBAC Active | Dataset Validated"
    )

    st.sidebar.subheader("2. Navigation")
    allowed_pages = get_allowed_pages(active_session.role, list(PAGES.keys()))
    selected_page = st.sidebar.radio("Analytics View", options=allowed_pages, index=0)

    try:
        authorize_page(active_session.role, selected_page)
    except AuthorizationError as exc:
        log_audit_event(
            user_id=active_session.username,
            role=active_session.role,
            action="authz.denied",
            resource=f"page:{selected_page}",
            outcome="failure",
            correlation_id=st.session_state.get("session_correlation_id"),
        )
        st.error(str(exc))
        st.stop()

    if selected_page == "AI Churn Analyst (MCP)":
        if (
            data_source != "Sample Dataset"
            and not verify_upload_ownership(active_dataset_path, active_session.session_id)
        ):
            st.error("Access denied: active upload does not belong to your session.")
            st.stop()
        dataset_meta = {
            "source_name": metadata["source_name"],
            "file_format": metadata["file_format"],
            "rows": validation.summary["rows"],
            "columns": validation.summary["columns"],
            "years": years_list,
            "input_mode": data_source,
        }
        render_ai_analyst_page(
            processed_df,
            active_dataset_path=active_dataset_path,
            dataset_label=metadata["source_name"],
            dataset_metadata=dataset_meta,
            user_role=active_session.role,
            user_id=active_session.username,
            correlation_id=st.session_state.get("session_correlation_id"),
        )
    elif selected_page == "Customer Explorer":
        render_customer_explorer_page(
            processed_df,
            user_id=active_session.username,
            user_role=active_session.role,
            correlation_id=st.session_state.get("session_correlation_id"),
        )
    elif selected_page == "Security & Audit":
        dataset_meta = {
            "source_name": metadata["source_name"],
            "file_format": metadata["file_format"],
            "rows": validation.summary["rows"],
            "columns": validation.summary["columns"],
            "years": years_list,
            "input_mode": data_source,
        }
        render_security_audit_page(
            processed_df,
            user_role=active_session.role,
            active_dataset_path=active_dataset_path,
            dataset_metadata=dataset_meta,
            validation_passed=validation.is_valid,
            user_id=active_session.username,
            correlation_id=st.session_state.get("session_correlation_id"),
        )
    else:
        PAGES[selected_page](processed_df)


if __name__ == "__main__":
    main()
