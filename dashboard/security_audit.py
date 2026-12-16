"""Admin-only Security & Audit Monitoring dashboard page."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from ai_assistant.agent import (
    check_ai_provider_connection,
    get_default_provider,
    get_server_provider_summary,
    is_external_ai_enabled,
    validate_provider_configuration,
)
from ai_assistant.mcp_bridge import check_mcp_connection
from security.audit import (
    get_retention_days,
    prune_expired_logs,
    read_audit_events,
    verify_audit_log_integrity,
)
from security.auth import DEFAULT_SESSION_MANAGER, is_auth_configured
from security.authz import (
    ROLE_ADMIN,
    authorize_action,
    authorize_page,
)
from security.upload_guard import get_max_upload_bytes


def render_security_audit_page(
    _df: pd.DataFrame,
    user_role: str = ROLE_ADMIN,
    active_dataset_path: str | Path | None = None,
    dataset_metadata: dict[str, Any] | None = None,
    validation_passed: bool = True,
    user_id: str = "system",
    correlation_id: str | None = None,
) -> None:
    """Render Admin-only live security indicators, active sessions, and audit logs."""
    authorize_page(user_role, "Security & Audit")
    authorize_action(user_role, "view_security_audit")

    st.header("Security & Audit Monitoring")
    st.caption(
        "Admin-only operational visibility across authentication, RBAC, MCP, AI governance, "
        "dataset validation, and tamper-evident audit logs. No secrets or PII are displayed."
    )

    meta = dataset_metadata or {}
    dataset_name = meta.get("source_name", "bank_customers.csv")
    input_mode = meta.get("input_mode", "Sample Dataset")
    is_encrypted_stage = str(active_dataset_path or "").lower().endswith(".enc")

    # 1. Live Connection & Security Status Indicators
    st.subheader("System Security Status")
    col_refresh, _ = st.columns([1.2, 3.8])
    with col_refresh:
        refresh_clicked = st.button("Refresh Live Security Checks", key="refresh_security_checks_btn")

    auth_status = "Connected" if is_auth_configured() else "Not configured"
    authz_status = "Active"
    dataset_status = "Validated" if validation_passed else "Invalid"

    cache_key = f"sec_mcp::{dataset_name}::{active_dataset_path or 'default'}::{user_id}"
    cached_mcp = st.session_state.get("sec_mcp_status")
    if refresh_clicked or not isinstance(cached_mcp, dict) or cached_mcp.get("key") != cache_key:
        mcp_res = check_mcp_connection(
            dataset_path=active_dataset_path,
            caller_role=user_role,
            caller_id=user_id,
            correlation_id=correlation_id,
        )
        st.session_state["sec_mcp_status"] = {"key": cache_key, "res": mcp_res}
    else:
        mcp_res = cached_mcp["res"]
    mcp_status = "Connected" if mcp_res.get("connected") else "Disconnected"

    server_provider = get_default_provider()
    provider_summary = get_server_provider_summary(server_provider)
    active_model = provider_summary["model"]
    external_ai_on = is_external_ai_enabled()
    cfg_errors = validate_provider_configuration(
        provider=server_provider,
        model=active_model,
        base_url=provider_summary["base_url"],
    )

    if not external_ai_on:
        ai_status = "Disabled"
        ai_detail = "External AI disabled; MCP Direct active"
    elif cfg_errors or not provider_summary["has_server_key"]:
        ai_status = "Error"
        ai_detail = "Config error" if cfg_errors else "Missing server API key"
    else:
        expected_live_key = f"{server_provider}::{active_model}::{provider_summary['base_url']}"
        cached_live = st.session_state.get("ai_live_check")
        live_res = (
            cached_live.get("result")
            if isinstance(cached_live, dict) and cached_live.get("key") == expected_live_key
            else None
        )
        if refresh_clicked:
            live_res = check_ai_provider_connection(
                provider=server_provider,
                external_ai_enabled=external_ai_on,
            )
            st.session_state["ai_live_check"] = {
                "key": expected_live_key,
                "result": live_res,
            }
        if isinstance(live_res, dict) and live_res.get("connected"):
            ai_status = "Connected"
            ai_detail = f"{server_provider} | {active_model}"
        elif isinstance(live_res, dict) and not live_res.get("connected"):
            ai_status = "Error"
            ai_detail = live_res.get("status_label", "Endpoint check failed")
        else:
            ai_status = "Ready (Unverified)"
            ai_detail = f"{server_provider} | Click Refresh to probe"

    i1, i2, i3, i4, i5 = st.columns(5)
    i1.metric("Authentication", auth_status, delta="Argon2id + HMAC", delta_color="off")
    i2.metric("Authorization", authz_status, delta="RBAC (3 roles)", delta_color="off")
    i3.metric(
        "MCP",
        mcp_status,
        delta=f"{mcp_res.get('tool_count', 0)} tools | {mcp_res.get('transport', 'stdio')}",
        delta_color="off",
    )
    i4.metric("AI provider", ai_status, delta=ai_detail, delta_color="off")
    i5.metric("Dataset", dataset_status, delta=dataset_name, delta_color="off")

    # 2. Governance & Dataset Security Posture
    st.subheader("Governance & Dataset Security Posture")
    g1, g2, g3 = st.columns(3)
    with g1:
        st.info(
            f"**Active Approved Model:** `{active_model}`\n\n"
            f"**Approved Provider:** `{provider_summary['provider_label']}`"
        )
    with g2:
        max_mb = round(get_max_upload_bytes() / (1024 * 1024), 1)
        storage_mode = (
            "AES-256-GCM Encrypted (.enc)" if is_encrypted_stage else "Baseline CSV (Read-Only)"
        )
        st.info(
            f"**Dataset Security:** `{dataset_status}` ({input_mode})\n\n"
            f"**Staging Protection:** `{storage_mode}` | Max Upload: `{max_mb} MB`"
        )
    with g3:
        integrity = verify_audit_log_integrity()
        integrity_label = "Verified" if integrity["valid"] else "Tampering Detected"
        st.info(
            f"**Audit Chain Integrity:** `{integrity_label}`\n\n"
            f"**Retention Policy:** `{get_retention_days()} days` "
            f"({integrity['entries_checked']} entries)"
        )

    # 3. Active User Sessions
    st.subheader("Active User Sessions")
    active_sessions = DEFAULT_SESSION_MANAGER.list_active_sessions()
    if active_sessions:
        st.dataframe(pd.DataFrame(active_sessions), use_container_width=True, hide_index=True)
    else:
        st.caption("No active sessions found in the current server process.")

    # 4. Login Activity, Failed Auth & Audit Summaries
    st.subheader("Audit Activity & Recent Security Events")
    events = read_audit_events(caller_role=user_role, limit=300)

    total_events = len(events)
    login_success = sum(1 for e in events if e.get("action") == "auth.login")
    login_failed = sum(1 for e in events if e.get("action") == "auth.login_failed")
    authz_denied = sum(1 for e in events if e.get("action") == "authz.denied")

    a1, a2, a3, a4 = st.columns(4)
    a1.metric("Recorded Audit Events", f"{total_events:,}")
    a2.metric("Successful Logins", f"{login_success:,}")
    a3.metric("Failed Auth Attempts", f"{login_failed:,}")
    a4.metric("Authorization Denials", f"{authz_denied:,}")

    if not events:
        st.info("No audit events recorded yet.")
        return

    summary_counts = Counter((e.get("action", ""), e.get("outcome", "")) for e in events)
    summary_df = pd.DataFrame(
        [
            {"Action": act, "Outcome": out, "Count": cnt}
            for (act, out), cnt in sorted(summary_counts.items())
        ]
    )

    tab_events, tab_summary = st.tabs(["Recent Security Events", "Audit Event Summary"])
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
                "User": e.get("user_id", ""),
                "Role": e.get("role", ""),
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

    if st.button("Prune Expired Audit Logs", key="prune_audit_logs_btn"):
        prune_res = prune_expired_logs(caller_role=user_role)
        st.success(
            f"Retention enforcement complete: {prune_res['kept']} kept, "
            f"{prune_res['removed']} expired entries removed."
        )
