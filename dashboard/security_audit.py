"""User-scoped Security, Dataset History & Audit Monitoring page."""

from __future__ import annotations

from collections import Counter

import pandas as pd
import streamlit as st

from ai_assistant.agent import (
    get_default_provider,
    get_server_provider_summary,
    is_external_ai_enabled,
)
from ai_assistant.mcp_bridge import check_mcp_connection
from security.audit import get_retention_days, read_audit_events
from security.auth import DEFAULT_SESSION_MANAGER
from security.authz import ROLE_USER, authorize_action, authorize_page
from security.dataset_store import DatasetRecord, list_user_datasets
from security.upload_guard import get_max_upload_bytes


def render_security_audit_page(
    _df: pd.DataFrame | None = None,
    *,
    user_id: str,
    session_id: str,
    active_record: DatasetRecord | None = None,
    correlation_id: str | None = None,
) -> None:
    """Render strictly user-scoped session status, dataset history, and own audit events."""
    authorize_page(ROLE_USER, "Security & Audit")
    authorize_action(ROLE_USER, "view_own_security_audit")

    st.header("Security & Audit")
    st.caption(
        "Your personal session status, encrypted dataset security posture, upload history, and "
        "account activity log. Server credentials and other users' data are never displayed."
    )

    col_refresh, _ = st.columns([1.2, 3.8])
    with col_refresh:
        refresh_clicked = st.button("Refresh Connection Check", key="refresh_security_checks_btn")

    server_provider = get_default_provider()
    provider_summary = get_server_provider_summary(server_provider)
    external_ai_on = is_external_ai_enabled()

    if not external_ai_on:
        ai_status = "Disabled"
        ai_detail = "External AI disabled; Direct MCP active"
    elif provider_summary["has_server_key"]:
        ai_status = "Configured"
        ai_detail = f"{server_provider} | {provider_summary['model']} (Server Env)"
    else:
        ai_status = "Not Configured"
        ai_detail = f"Set {provider_summary['env_key_name']} in .env"

    dataset_id = active_record.dataset_id if active_record else None
    cache_key = f"sec_mcp::{user_id}::{dataset_id or 'none'}"
    cached_mcp = st.session_state.get("sec_mcp_status")
    if refresh_clicked or not isinstance(cached_mcp, dict) or cached_mcp.get("key") != cache_key:
        mcp_res = check_mcp_connection(
            caller_role=ROLE_USER,
            caller_id=user_id,
            session_id=session_id,
            dataset_id=dataset_id,
            correlation_id=correlation_id,
        )
        st.session_state["sec_mcp_status"] = {"key": cache_key, "res": mcp_res}
    else:
        mcp_res = cached_mcp["res"]

    if mcp_res.get("connected"):
        mcp_status = "Connected"
    elif not dataset_id:
        mcp_status = "No Active Dataset"
    else:
        mcp_status = "Disconnected"
    dataset_label = active_record.original_filename if active_record else "None Uploaded"
    dataset_status = "Validated & Encrypted" if active_record else "No Active Dataset"

    i1, i2, i3, i4 = st.columns(4)
    i1.metric("Authentication", "Connected", delta="Argon2id + DB Session", delta_color="off")
    i2.metric("Access Isolation", "User-Scoped", delta="Own datasets & logs only", delta_color="off")
    i3.metric(
        "MCP Analytics",
        mcp_status,
        delta=f"{mcp_res.get('tool_count', 0)} read-only tools",
        delta_color="off",
    )
    i4.metric("AI Service", ai_status, delta=ai_detail, delta_color="off")

    st.subheader("Active Dataset & Encryption Posture")
    max_mb = round(get_max_upload_bytes() / (1024 * 1024), 1)
    g1, g2 = st.columns(2)
    with g1:
        st.info(
            f"**Active Dataset:** `{dataset_label}`\n\n"
            f"**Validation & Isolation:** `{dataset_status}` | **User Scope:** `{user_id[:10]}...`"
        )
    with g2:
        st.info(
            f"**Storage Protection:** `AES-256-GCM Encrypted (.enc)` | **Max Upload:** `{max_mb} MB`\n\n"
            f"**Audit Log Retention:** `{get_retention_days()} days` (Hash-Chained)"
        )

    st.subheader("Your Active Sessions")
    own_sessions = DEFAULT_SESSION_MANAGER.list_own_sessions(user_id)
    if own_sessions:
        st.dataframe(pd.DataFrame(own_sessions), use_container_width=True, hide_index=True)
    else:
        st.caption("No active sessions recorded.")

    st.subheader("Your Dataset Upload History")
    uploads = list_user_datasets(user_id)
    if uploads:
        upload_rows = [
            {
                "Filename": rec.original_filename,
                "Format": rec.file_format,
                "Records": rec.row_count,
                "Validation": rec.validation_status,
                "Status": rec.dataset_status,
                "Uploaded (UTC)": rec.uploaded_at,
            }
            for rec in uploads
        ]
        st.dataframe(pd.DataFrame(upload_rows), use_container_width=True, hide_index=True)
    else:
        st.info("You have not uploaded any datasets yet.")

    st.subheader("Your Security & Activity Events")
    events = read_audit_events(caller_user_id=user_id, caller_role=ROLE_USER, limit=200)
    total_events = len(events)
    login_success = sum(1 for e in events if e.get("action") == "auth.login")
    upload_events = sum(1 for e in events if e.get("action") in {"dataset.upload", "dataset.restore"})
    ai_events = sum(1 for e in events if e.get("action") == "ai.question")

    a1, a2, a3, a4 = st.columns(4)
    a1.metric("Your Recorded Events", f"{total_events:,}")
    a2.metric("Logins", f"{login_success:,}")
    a3.metric("Dataset Uploads / Restores", f"{upload_events:,}")
    a4.metric("AI / MCP Queries", f"{ai_events:,}")

    if not events:
        st.info("No activity events recorded for your account yet.")
        return

    summary_counts = Counter((e.get("action", ""), e.get("outcome", "")) for e in events)
    summary_df = pd.DataFrame(
        [
            {"Action": act, "Outcome": out, "Count": cnt}
            for (act, out), cnt in sorted(summary_counts.items())
        ]
    )

    tab_events, tab_summary = st.tabs(["Your Recent Events", "Activity Summary"])
    with tab_summary:
        st.dataframe(summary_df, use_container_width=True, hide_index=True)

    with tab_events:
        f1, f2 = st.columns(2)
        with f1:
            action_opts = ["All"] + sorted({str(e.get("action", "")) for e in events})
            sel_action = st.selectbox("Filter by Action", options=action_opts, key="audit_action_filter")
        with f2:
            outcome_opts = ["All", "success", "failure"]
            sel_outcome = st.selectbox("Filter by Outcome", options=outcome_opts, key="audit_outcome_filter")

        filtered_events = [
            {
                "Timestamp (UTC)": e.get("timestamp", ""),
                "Action": e.get("action", ""),
                "Resource": e.get("resource", ""),
                "Outcome": e.get("outcome", ""),
                "Correlation ID": e.get("correlation_id", ""),
                "Details": str(e.get("details", {})),
            }
            for e in events
            if (sel_action == "All" or e.get("action") == sel_action)
            and (sel_outcome == "All" or e.get("outcome") == sel_outcome)
        ]
        st.dataframe(pd.DataFrame(filtered_events[:100]), use_container_width=True, hide_index=True)
