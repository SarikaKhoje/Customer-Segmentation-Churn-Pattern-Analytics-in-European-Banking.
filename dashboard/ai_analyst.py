"""Page 8: MCP-Backed AI Churn Analyst view."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from ai_assistant.agent import (
    PRESET_QUESTIONS,
    PROVIDER_CONFIGS,
    BankingChurnAIAssistant,
    check_ai_provider_connection,
    get_default_provider,
    get_server_provider_summary,
    is_external_ai_enabled,
    resolve_provider_settings,
    run_preset_mcp_query,
    validate_provider_configuration,
)
from ai_assistant.mcp_bridge import check_mcp_connection
from security.audit import log_audit_event, new_correlation_id, summarize_prompt_metadata
from security.authz import (
    ROLE_ADMIN,
    authorize_action,
    can_perform_action,
)


def _render_tool_trace(tool_calls: list[dict]) -> None:
    """Render auditable MCP tool call traces for an assistant response."""
    if not tool_calls:
        return
    with st.expander(f"MCP Tool Trace ({len(tool_calls)} tool call(s) used)", expanded=False):
        for idx, call in enumerate(tool_calls, start=1):
            st.markdown(f"**{idx}. `{call['tool_name']}`** — arguments: `{call['arguments']}`")
            st.json(call["result"])


def _render_attribution_footer(
    dataset_label: str,
    dataset_rows: int,
    tool_calls: list[dict],
    provider_label: str,
    model_name: str,
) -> None:
    """Render concise data-source and MCP tool attribution beneath an AI response."""
    tool_names = ", ".join(dict.fromkeys(call["tool_name"] for call in tool_calls)) or "None"
    st.caption(
        f"Data-Source Attribution: `{dataset_label}` ({dataset_rows:,} rows) | "
        f"MCP Tools: `{tool_names}` | Engine: `{provider_label} / {model_name}` | "
        "Privacy: Aggregated analytics only (zero PII transmitted)"
    )


def _get_cached_mcp_status(
    dataset_path: str | Path | None,
    dataset_label: str,
    caller_role: str | None = None,
    caller_id: str | None = None,
    correlation_id: str | None = None,
    force_refresh: bool = False,
) -> dict[str, Any]:
    """Probe MCP stdio status once per dataset/role (or on manual refresh)."""
    cache_key = (
        f"{dataset_label}::{dataset_path or 'default'}::"
        f"{caller_role or 'anon'}::{caller_id or 'mcp_client'}"
    )
    cached = st.session_state.get("mcp_status_cache")
    if (
        not force_refresh
        and isinstance(cached, dict)
        and cached.get("cache_key") == cache_key
    ):
        return cached["status"]

    status = check_mcp_connection(
        dataset_path=dataset_path,
        caller_role=caller_role,
        caller_id=caller_id,
        correlation_id=correlation_id,
    )
    st.session_state["mcp_status_cache"] = {"cache_key": cache_key, "status": status}
    return status


def render_ai_analyst_page(
    df: pd.DataFrame,
    active_dataset_path: str | Path | None = None,
    dataset_label: str = "bank_customers.csv",
    dataset_metadata: dict[str, Any] | None = None,
    user_role: str = ROLE_ADMIN,
    user_id: str = "system",
    correlation_id: str | None = None,
) -> None:
    """Render interactive MCP-grounded AI Q&A, live connection status, and data attribution."""
    authorize_action(user_role, "use_ai_assistant")
    st.header("AI Churn Analyst (MCP-Grounded)")
    st.caption(
        "Every answer is grounded in live read-only MCP analytics tools over stdio; "
        "zero customer surnames or IDs are sent to external AI models."
    )

    if st.session_state.get("ai_dataset_label") != dataset_label:
        st.session_state["ai_dataset_label"] = dataset_label
        st.session_state["ai_chat_history"] = []

    if "ai_chat_history" not in st.session_state:
        st.session_state["ai_chat_history"] = []

    meta = dataset_metadata or {}
    row_count = int(meta.get("rows", len(df)))
    col_count = int(meta.get("columns", df.shape[1] if not df.empty else 0))
    file_format = meta.get("file_format", Path(dataset_label).suffix.lstrip(".").upper() or "CSV")
    input_mode = meta.get("input_mode", "Sample Dataset")
    years_list = meta.get("years") or []
    years_text = ", ".join(str(yr) for yr in years_list) if years_list else "Unspecified"

    server_provider = get_default_provider()
    provider_options = list(PROVIDER_CONFIGS.keys())
    default_provider_idx = provider_options.index(server_provider)
    can_manage_provider = can_perform_action(user_role, "manage_ai_provider")

    selected_provider = server_provider
    model_override = ""
    base_url_override = ""
    api_key_override = ""
    external_ai_enabled = is_external_ai_enabled()

    if can_manage_provider:
        with st.expander("Provider Settings (Optional)", expanded=False):
            st.caption(
                "Admin only: leave optional overrides blank to use the approved server-side configuration."
            )
            external_ai_enabled = st.checkbox(
                "Enable External AI Assistant",
                value=external_ai_enabled,
                help=(
                    "Disable to block external LLM requests while keeping "
                    "Direct MCP Quick-Queries active."
                ),
                key="ai_external_enabled_toggle",
            )
            selected_provider = st.selectbox(
                "AI Provider",
                options=provider_options,
                index=default_provider_idx,
                format_func=lambda k: PROVIDER_CONFIGS[k]["label"],
                key="ai_provider_override",
            )
            provider_summary = get_server_provider_summary(selected_provider)

            model_override = st.text_input(
                "Model ID (Optional Override)",
                value="",
                placeholder=f"Server default: {provider_summary['model']}",
                key="ai_model_override",
            )
            base_url_override = st.text_input(
                "Base URL (Optional Override)",
                value="",
                placeholder=(
                    provider_summary["base_url"]
                    or "Required for OpenAI-Compatible endpoint (https://...)"
                ),
                key="ai_base_url_override",
            )
            api_key_override = st.text_input(
                "API Key (Optional Override)",
                value="",
                type="password",
                placeholder="Leave blank to use server-side key",
                help="Optional session-only override; server .env keys are never prefilled here.",
                key="ai_api_key_override",
            )

    provider_summary = get_server_provider_summary(selected_provider)
    _, effective_model, effective_base_url = resolve_provider_settings(
        provider=selected_provider,
        model=model_override,
        base_url=base_url_override,
    )
    config_errors = validate_provider_configuration(
        provider=selected_provider,
        model=effective_model,
        base_url=effective_base_url,
    )
    has_effective_key = provider_summary["has_server_key"] or bool(api_key_override.strip())

    if can_manage_provider:
        cfg_snapshot = {
            "external_ai_enabled": external_ai_enabled,
            "provider": selected_provider,
            "model": effective_model,
            "base_url_overridden": bool(base_url_override.strip()),
            "api_key_override_set": bool(api_key_override.strip()),
        }
        prev_cfg = st.session_state.get("last_admin_provider_cfg")
        if prev_cfg is None:
            st.session_state["last_admin_provider_cfg"] = cfg_snapshot
        elif prev_cfg != cfg_snapshot:
            log_audit_event(
                user_id=user_id,
                role=user_role,
                action="admin.provider_config_change",
                resource="ai_provider_settings",
                outcome="failure" if config_errors else "success",
                correlation_id=correlation_id or new_correlation_id(),
                details=cfg_snapshot,
            )
            st.session_state["last_admin_provider_cfg"] = cfg_snapshot

    # 3-Column Internship Demo Status & Attribution Panel
    status_col1, status_col2, status_col3 = st.columns(3)

    with status_col1:
        refresh_mcp = st.button("Refresh MCP Status", key="refresh_mcp_status_btn")
        mcp_status = _get_cached_mcp_status(
            active_dataset_path,
            dataset_label,
            caller_role=user_role,
            caller_id=user_id,
            correlation_id=correlation_id,
            force_refresh=refresh_mcp,
        )
        if mcp_status.get("connected"):
            st.metric(
                "MCP Connection Status",
                f"Connected ({mcp_status['tool_count']} tools)",
                delta=f"Transport: {mcp_status['transport']} | Ready",
                delta_color="off",
            )
        else:
            st.metric("MCP Connection Status", "Disconnected")
            st.error(f"MCP error: {mcp_status.get('error')}")

    with status_col2:
        test_ai_btn = st.button("Test AI Connection", key="test_ai_connection_btn")
        live_ai_key = f"{selected_provider}::{effective_model}::{effective_base_url}"
        if test_ai_btn:
            st.session_state["ai_live_check"] = {
                "key": live_ai_key,
                "result": check_ai_provider_connection(
                    provider=selected_provider,
                    api_key=api_key_override or None,
                    model=model_override or None,
                    base_url=base_url_override or None,
                    external_ai_enabled=external_ai_enabled,
                ),
            }

        cached_ai = st.session_state.get("ai_live_check")
        live_res = (
            cached_ai["result"]
            if isinstance(cached_ai, dict) and cached_ai.get("key") == live_ai_key
            else None
        )

        if not external_ai_enabled:
            ai_state_value = "Disabled"
            ai_state_delta = "Direct MCP Quick-Queries active"
        elif config_errors:
            ai_state_value = "Invalid Config"
            ai_state_delta = f"Model: {effective_model}"
        elif live_res is not None and live_res.get("connected"):
            ai_state_value = "Connected (Verified)"
            ai_state_delta = f"{selected_provider} | {effective_model}"
        elif live_res is not None and not live_res.get("connected"):
            ai_state_value = live_res.get("status_label", "Connection Error")
            ai_state_delta = f"{selected_provider} | {effective_model}"
        elif provider_summary["has_server_key"]:
            ai_state_value = "Ready (Server Key)"
            ai_state_delta = f"{selected_provider} | {effective_model}"
        elif api_key_override.strip():
            ai_state_value = "Ready (Session Key)"
            ai_state_delta = f"{selected_provider} | {effective_model}"
        else:
            ai_state_value = "Not Configured"
            ai_state_delta = f"{selected_provider} | {effective_model}"

        st.metric("Gemini / AI Provider Status", ai_state_value, delta=ai_state_delta, delta_color="off")
        if live_res is not None and not live_res.get("connected") and live_res.get("error"):
            st.error(live_res["error"])

    with status_col3:
        st.markdown("**Data-Source Attribution**")
        st.metric(
            "Active Dataset",
            dataset_label,
            delta=f"{row_count:,} rows x {col_count} cols | {file_format}",
            delta_color="off",
        )
        st.caption(f"Mode: {input_mode} | Year(s): {years_text} | Zero PII shared")

    if not external_ai_enabled:
        st.warning(
            "External AI is disabled by administrator policy. "
            "Use the **Direct MCP Quick-Queries** section below for local analytics without an external LLM."
        )
    elif provider_summary["has_server_key"]:
        st.success("API key configured on server")
    elif api_key_override.strip():
        st.info("Using session API key override (not saved to disk).")
    elif can_manage_provider:
        st.info(
            f"No server key configured for `{provider_summary['env_key_name']}`. "
            "Add it to `.env`, supply an override in **Provider Settings (Optional)**, "
            "or use **Direct MCP Quick-Queries** below."
        )
    else:
        st.info(
            "No server key configured for External AI. Contact an Administrator to configure it, "
            "or use **Direct MCP Quick-Queries** below."
        )

    if config_errors:
        for err in config_errors:
            st.error(err)

    with st.container(border=True):
        st.subheader("Direct MCP Quick-Queries (No API Key Needed)")
        st.markdown(
            "Run any core management question directly against the live MCP server (`stdio`) "
            "without needing an external LLM API key:"
        )
        selected_preset = st.selectbox(
            "Choose a management question",
            options=list(PRESET_QUESTIONS.keys()),
        )
        if st.button("Query MCP Server", type="primary", key="run_preset_mcp_btn"):
            q_corr = new_correlation_id()
            with st.spinner("Calling MCP analytics server..."):
                resp = run_preset_mcp_query(
                    selected_preset,
                    dataset_path=active_dataset_path,
                    caller_role=user_role,
                    caller_id=user_id,
                    correlation_id=q_corr,
                )
            log_audit_event(
                user_id=user_id,
                role=user_role,
                action="ai.question",
                resource="mcp_direct_query",
                outcome="failure" if resp.error else "success",
                correlation_id=q_corr,
                details={
                    **summarize_prompt_metadata(selected_preset),
                    "mode": "mcp_direct",
                    "tool_count": len(resp.tool_calls),
                },
            )
            if resp.error:
                st.error(f"MCP query error: {resp.error}")
            else:
                st.markdown(resp.answer)
                trace_payload = [
                    {
                        "tool_name": tc.tool_name,
                        "arguments": tc.arguments,
                        "result": tc.result,
                    }
                    for tc in resp.tool_calls
                ]
                _render_attribution_footer(
                    dataset_label=dataset_label,
                    dataset_rows=row_count,
                    tool_calls=trace_payload,
                    provider_label="MCP Direct",
                    model_name="deterministic-summary",
                )
                _render_tool_trace(trace_payload)

    st.subheader("AI Chat (MCP-Grounded)")
    for msg in st.session_state["ai_chat_history"]:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])
            if msg["role"] == "assistant":
                _render_attribution_footer(
                    dataset_label=msg.get("dataset_label", dataset_label),
                    dataset_rows=msg.get("dataset_rows", row_count),
                    tool_calls=msg.get("tool_calls", []),
                    provider_label=msg.get("provider", selected_provider),
                    model_name=msg.get("model", effective_model),
                )
                if msg.get("tool_calls"):
                    _render_tool_trace(msg["tool_calls"])

    if st.session_state["ai_chat_history"]:
        if st.button("Clear Chat History", key="clear_ai_chat"):
            st.session_state["ai_chat_history"] = []
            st.rerun()

    # Keep st.chat_input at top level (outside st.tabs) to avoid Streamlit React #185 loops.
    prompt = st.chat_input("Ask a question about European banking churn...")
    if prompt:
        if not external_ai_enabled:
            st.warning(
                "External AI is disabled by administrator policy. "
                "Use Direct MCP Quick-Queries above."
            )
        elif config_errors:
            st.error("Fix the provider/model configuration above before sending a message.")
        elif not has_effective_key:
            if can_manage_provider:
                st.error(
                    f"No API key configured for '{selected_provider}'. Set "
                    f"'{provider_summary['env_key_name']}' in `.env` or enter an optional override "
                    "in Provider Settings (Optional)."
                )
            else:
                st.error(
                    f"No server API key configured for '{selected_provider}'. "
                    "Contact an Administrator or use Direct MCP Quick-Queries above."
                )
        else:
            st.session_state["ai_chat_history"].append({"role": "user", "content": prompt})
            with st.chat_message("user"):
                st.markdown(prompt)

            with st.chat_message("assistant"):
                q_corr = new_correlation_id()
                with st.spinner("Calling MCP tools and generating grounded answer..."):
                    assistant = BankingChurnAIAssistant(
                        provider=selected_provider,
                        api_key=api_key_override or None,
                        model=model_override or None,
                        base_url=base_url_override or None,
                        dataset_path=active_dataset_path,
                        caller_role=user_role,
                        caller_id=user_id,
                        correlation_id=q_corr,
                        external_ai_enabled=external_ai_enabled,
                    )
                    history_turns = [
                        {"role": m["role"], "content": m["content"]}
                        for m in st.session_state["ai_chat_history"][:-1]
                    ]
                    response = assistant.ask(prompt, history=history_turns)
                log_audit_event(
                    user_id=user_id,
                    role=user_role,
                    action="ai.question",
                    resource="ai_assistant",
                    outcome="failure" if response.error else "success",
                    correlation_id=q_corr,
                    details={
                        **summarize_prompt_metadata(prompt),
                        "provider": selected_provider,
                        "model": effective_model,
                        "tool_count": len(response.tool_calls),
                    },
                )

                if response.error:
                    st.session_state["ai_live_check"] = {
                        "key": live_ai_key,
                        "result": {
                            "connected": False,
                            "provider": selected_provider,
                            "model": effective_model,
                            "status_label": "Connection Error",
                            "error": response.error,
                        },
                    }
                    st.error(response.error)
                else:
                    st.session_state["ai_live_check"] = {
                        "key": live_ai_key,
                        "result": {
                            "connected": True,
                            "provider": selected_provider,
                            "model": effective_model,
                            "status_label": "Connected",
                            "error": None,
                        },
                    }
                    st.markdown(response.answer)
                    trace_payload = [
                        {
                            "tool_name": tc.tool_name,
                            "arguments": tc.arguments,
                            "result": tc.result,
                        }
                        for tc in response.tool_calls
                    ]
                    _render_attribution_footer(
                        dataset_label=dataset_label,
                        dataset_rows=row_count,
                        tool_calls=trace_payload,
                        provider_label=selected_provider,
                        model_name=effective_model,
                    )
                    _render_tool_trace(trace_payload)
                    st.session_state["ai_chat_history"].append(
                        {
                            "role": "assistant",
                            "content": response.answer,
                            "tool_calls": trace_payload,
                            "dataset_label": dataset_label,
                            "dataset_rows": row_count,
                            "provider": selected_provider,
                            "model": effective_model,
                        }
                    )
