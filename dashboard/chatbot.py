"""ChatGPT-style AI Churn Analyst interface backed by user-isolated MCP & DB conversations."""

from __future__ import annotations

import html
from typing import Any

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from ai_assistant.agent import (
    PRESET_QUESTIONS,
    BankingChurnAIAssistant,
    is_external_ai_enabled,
    run_preset_mcp_query,
)
from dashboard.persistence import sync_param_value
from security.audit import log_audit_event, new_correlation_id, summarize_prompt_metadata
from security.authz import ROLE_USER, authorize_action, authorize_page
from security.dataset_store import (
    append_user_conversation_message,
    clear_user_conversation,
    create_user_conversation,
    get_user_conversation_messages,
    list_user_conversations,
)

SUGGESTED_QUESTION_CATEGORIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Overall Churn", ("What is the overall customer churn rate?",)),
    ("Geography", ("Which country has the highest churn rate?",)),
    ("Age Group", ("Which age group has the highest churn?",)),
    ("Gender", ("Compare churn rates between male and female customers.",)),
    ("Credit Score", ("How does credit score relate to customer churn?",)),
    ("Tenure", ("Which tenure group has the highest churn?",)),
    ("Balance", ("Do customers with zero balance have a different churn rate?",)),
    ("Products", ("How does the number of products relate to churn?",)),
    ("Engagement", ("Are inactive customers more likely to churn?",)),
    ("High-Value Customers", ("How many high-balance customers have churned?",)),
    ("Retention", ("What is the overall customer retention rate?",)),
    ("Financial Profile", ("Which financial segment has the highest churn?",)),
)


def _inject_chatbot_css() -> None:
    """Inject clean ChatGPT-inspired responsive bubble styles without visual clutter."""
    st.markdown(
        """
        <style>
        .chatbot-title {
            margin: 0;
            padding: 0;
            font-size: 1.55rem;
            font-weight: 700;
            color: #0F172A;
            letter-spacing: -0.01em;
        }
        .chat-empty-state {
            max-width: 600px;
            margin: 2rem auto 1.5rem auto;
            padding: 2rem 1.5rem;
            text-align: center;
            background: #F8FAFC;
            border: 1px solid #E2E8F0;
            border-radius: 16px;
        }
        .chat-empty-state h3 {
            margin: 0 0 0.5rem 0;
            font-size: 1.25rem;
            color: #0F172A;
            font-weight: 600;
        }
        .chat-empty-state p {
            margin: 0;
            color: #475569;
            font-size: 0.95rem;
        }
        .chat-row-user {
            display: flex;
            justify-content: flex-end;
            width: 100%;
            margin: 0.55rem 0;
        }
        .chat-bubble-user {
            background-color: #1B365D;
            color: #FFFFFF;
            padding: 0.72rem 1rem;
            border-radius: 18px 18px 4px 18px;
            max-width: min(76%, 640px);
            font-size: 0.95rem;
            line-height: 1.5;
            word-break: break-word;
            box-shadow: 0 1px 2px rgba(15, 23, 42, 0.08);
        }
        [data-testid="stChatMessage"] {
            background-color: #F8FAFC;
            border: 1px solid #E2E8F0;
            border-radius: 18px 18px 18px 4px;
            padding: 0.8rem 1rem;
            max-width: min(86%, 760px);
            margin: 0.45rem 0;
        }
        .suggested-category {
            font-size: 0.78rem;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.04em;
            color: #475569;
            margin: 0.5rem 0 0.2rem 0;
        }
        @media (max-width: 768px) {
            .chat-bubble-user,
            [data-testid="stChatMessage"] {
                max-width: 94%;
            }
            .chatbot-title {
                font-size: 1.3rem;
            }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _ensure_active_conversation(user_id: str, dataset_id: str) -> tuple[list[dict[str, Any]], str]:
    """Load persisted conversations scoped strictly to (user_id, dataset_id)."""
    convs = list_user_conversations(user_id, dataset_id=dataset_id)
    if not convs:
        created = create_user_conversation(user_id=user_id, dataset_id=dataset_id, title="New Chat")
        convs = [created]
        st.session_state["chatbot_active_id"] = created["conversation_id"]

    active_id = st.session_state.get("chatbot_active_id")
    conv_ids = [c["conversation_id"] for c in convs]
    if active_id not in conv_ids:
        qp_chat = str(st.query_params.get("chat") or "").strip()
        active_id = qp_chat if qp_chat in conv_ids else conv_ids[0]
        st.session_state["chatbot_active_id"] = active_id
        st.session_state["chatbot_suggested_open"] = False
        st.session_state["chatbot_confirm_clear"] = False
        st.session_state["chatbot_pending_prompt"] = None
        st.session_state["chatbot_is_processing"] = False

    return convs, active_id


def render_chatbot_sidebar_history(*, user_id: str, dataset_id: str) -> None:
    """Render saved conversation selector for the authenticated user's active dataset."""
    convs = list_user_conversations(user_id, dataset_id=dataset_id)
    if len(convs) <= 1:
        return
    with st.sidebar:
        from dashboard.sidebar import render_sidebar_section_label

        render_sidebar_section_label("Conversations")
    conv_map = {c["conversation_id"]: c for c in convs}
    conv_ids = list(conv_map.keys())
    active_id = st.session_state.get("chatbot_active_id")
    idx = conv_ids.index(active_id) if active_id in conv_ids else 0
    selected_id = st.sidebar.selectbox(
        "Saved Conversations",
        options=conv_ids,
        index=idx,
        format_func=lambda cid: f"{conv_map[cid].get('title') or 'New Chat'} ({cid[:6]})",
        key="chatbot_history_selector",
    )
    if selected_id != active_id:
        st.session_state["chatbot_active_id"] = selected_id
        st.session_state["chatbot_suggested_open"] = False
        st.session_state["chatbot_confirm_clear"] = False
        st.rerun()


@st.dialog("Clear Current Conversation?")
def _render_clear_confirmation_dialog(*, user_id: str, conversation_id: str) -> None:
    """Confirm before erasing messages in the currently active user-owned conversation."""
    st.write(
        "This clears only the active conversation and resets its follow-up context. "
        "Your other saved conversations will remain intact."
    )
    col_confirm, col_cancel = st.columns(2)
    with col_confirm:
        if st.button("Confirm Clear", type="primary", key="confirm_clear_conv_btn", use_container_width=True):
            clear_user_conversation(user_id=user_id, conversation_id=conversation_id)
            st.session_state["chatbot_confirm_clear"] = False
            st.session_state["chatbot_pending_prompt"] = None
            st.session_state["chatbot_is_processing"] = False
            st.rerun()
    with col_cancel:
        if st.button("Cancel", key="cancel_clear_conv_btn", use_container_width=True):
            st.session_state["chatbot_confirm_clear"] = False
            st.rerun()


def _enqueue_question(*, user_id: str, conversation_id: str, question_text: str) -> None:
    """Persist user message and trigger single processing turn through shared backend handler."""
    cleaned = (question_text or "").strip()
    if not cleaned or st.session_state.get("chatbot_is_processing"):
        return
    append_user_conversation_message(
        user_id=user_id,
        conversation_id=conversation_id,
        role="user",
        content=cleaned,
    )
    st.session_state["chatbot_suggested_open"] = False
    st.session_state["chatbot_pending_prompt"] = cleaned
    st.session_state["chatbot_is_processing"] = True
    st.rerun()


def _run_assistant_turn(
    *,
    prompt: str,
    history: list[dict[str, str]],
    user_id: str,
    session_id: str,
    dataset_id: str,
    correlation_id: str | None,
) -> tuple[str, bool]:
    """Execute backend Gemini + DB-session-verified MCP analytics call for user's dataset."""
    if not is_external_ai_enabled():
        return (
            "External AI responses are currently disabled on the server. "
            "Use **Direct MCP Quick-Queries** below to run verified analytics on your dataset.",
            True,
        )

    q_corr = new_correlation_id()
    assistant = BankingChurnAIAssistant(
        caller_role=ROLE_USER,
        caller_id=user_id,
        session_id=session_id,
        dataset_id=dataset_id,
        correlation_id=correlation_id or q_corr,
    )
    response = assistant.ask(prompt, history=history)
    log_audit_event(
        user_id=user_id,
        role=ROLE_USER,
        action="ai.question",
        resource="ai_chatbot",
        outcome="failure" if response.error else "success",
        correlation_id=correlation_id or q_corr,
        details={
            **summarize_prompt_metadata(prompt),
            "provider": response.provider,
            "model": response.model,
            "tool_count": len(response.tool_calls),
            "dataset_id": dataset_id,
        },
    )
    if response.error:
        return (
            f"Unable to complete your request right now: {response.error}",
            True,
        )
    answer = response.answer.strip() or "No response returned for this query."
    return answer, False


def _scroll_to_latest_message() -> None:
    """Smoothly scroll viewport to the newest chat bubble after rendering."""
    components.html(
        """
        <script>
        try {
            const doc = window.parent.document;
            const anchor = doc.getElementById("chatbot-scroll-anchor");
            if (anchor) {
                anchor.scrollIntoView({ behavior: "smooth", block: "end" });
            }
        } catch (e) {}
        </script>
        """,
        height=0,
    )


def render_chatbot_page(
    _df: pd.DataFrame,
    *,
    user_id: str,
    session_id: str,
    dataset_id: str,
    dataset_label: str,
    correlation_id: str | None = None,
) -> None:
    """Render clean ChatGPT-style AI Churn Analyst interface scoped to the user's active dataset."""
    authorize_page(ROLE_USER, "AI Churn Analyst")
    authorize_action(ROLE_USER, "use_ai_assistant")
    _inject_chatbot_css()

    convs, active_id = _ensure_active_conversation(user_id=user_id, dataset_id=dataset_id)
    default_chat_id = convs[0]["conversation_id"] if convs else active_id
    sync_param_value("chat", active_id, default=default_chat_id)
    messages = get_user_conversation_messages(user_id=user_id, conversation_id=active_id)

    pending_prompt = st.session_state.pop("chatbot_pending_prompt", None)
    is_processing = bool(pending_prompt) or bool(st.session_state.get("chatbot_is_processing", False))

    header_col, btn_sugg_col, btn_new_col, btn_clear_col = st.columns([3.2, 1.85, 1.7, 1.75])
    with header_col:
        st.markdown('<h2 class="chatbot-title">AI Churn Analyst</h2>', unsafe_allow_html=True)
    with btn_sugg_col:
        if st.button(
            "💡 Suggested Questions",
            key="toggle_suggested_btn",
            disabled=is_processing,
            use_container_width=True,
        ):
            st.session_state["chatbot_suggested_open"] = not st.session_state.get(
                "chatbot_suggested_open", False
            )
            st.rerun()
    with btn_new_col:
        if st.button(
            "➕ New Conversation",
            key="new_conversation_btn",
            disabled=is_processing,
            use_container_width=True,
        ):
            new_conv = create_user_conversation(
                user_id=user_id,
                dataset_id=dataset_id,
                title="New Chat",
            )
            st.session_state["chatbot_active_id"] = new_conv["conversation_id"]
            st.session_state["chatbot_suggested_open"] = False
            st.session_state["chatbot_confirm_clear"] = False
            st.session_state["chatbot_pending_prompt"] = None
            st.session_state["chatbot_is_processing"] = False
            st.rerun()
    with btn_clear_col:
        if st.button(
            "🗑️ Clear Conversation",
            key="clear_conversation_btn",
            disabled=is_processing,
            use_container_width=True,
        ):
            st.session_state["chatbot_confirm_clear"] = True

    if st.session_state.get("chatbot_confirm_clear"):
        _render_clear_confirmation_dialog(user_id=user_id, conversation_id=active_id)

    if st.session_state.get("chatbot_suggested_open", False):
        with st.container(height=290, border=True):
            q_idx = 0
            for category, questions in SUGGESTED_QUESTION_CATEGORIES:
                cat_html = html.escape(category)
                st.markdown(
                    f'<div class="suggested-category">{cat_html}</div>',
                    unsafe_allow_html=True,
                )
                for q_text in questions:
                    q_idx += 1
                    if st.button(
                        q_text,
                        key=f"suggested_q_{q_idx}",
                        disabled=is_processing,
                        use_container_width=True,
                    ):
                        _enqueue_question(
                            user_id=user_id,
                            conversation_id=active_id,
                            question_text=q_text,
                        )

    if not messages and not pending_prompt:
        safe_label = html.escape(dataset_label)
        st.markdown(
            f"""
            <div class="chat-empty-state">
                <h3>How can I help with customer churn today?</h3>
                <p>Analyzing your active dataset (<strong>{safe_label}</strong>).
                Ask a question below or open <strong>💡 Suggested Questions</strong>.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    else:
        for msg in messages:
            if msg["role"] == "user":
                safe_user_text = html.escape(str(msg["content"])).replace("\n", "<br>")
                st.markdown(
                    f'<div class="chat-row-user"><div class="chat-bubble-user">{safe_user_text}</div></div>',
                    unsafe_allow_html=True,
                )
            else:
                with st.chat_message("assistant"):
                    if msg.get("is_error"):
                        st.error(str(msg["content"]))
                    else:
                        st.markdown(str(msg["content"]))

    with st.expander("Direct MCP Quick-Queries (No AI API Key Required)", expanded=False):
        selected_preset = st.selectbox(
            "Choose a management question",
            options=list(PRESET_QUESTIONS.keys()),
            key="direct_mcp_preset_select",
        )
        if st.button("Query MCP Server", type="primary", key="run_preset_mcp_btn"):
            q_corr = correlation_id or new_correlation_id()
            with st.spinner("Retrieving verified MCP analytics..."):
                resp = run_preset_mcp_query(
                    selected_preset,
                    caller_role=ROLE_USER,
                    caller_id=user_id,
                    session_id=session_id,
                    dataset_id=dataset_id,
                    correlation_id=q_corr,
                )
            log_audit_event(
                user_id=user_id,
                role=ROLE_USER,
                action="ai.question",
                resource="mcp_direct_query",
                outcome="failure" if resp.error else "success",
                correlation_id=q_corr,
                details={
                    **summarize_prompt_metadata(selected_preset),
                    "mode": "mcp_direct",
                    "tool_count": len(resp.tool_calls),
                    "dataset_id": dataset_id,
                },
            )
            if resp.error:
                st.error(f"MCP query error: {resp.error}")
            else:
                st.markdown(resp.answer)

    typed_prompt = st.chat_input(
        "Ask anything about customer churn...",
        key="chatbot_input",
        disabled=is_processing,
    )
    if typed_prompt and not is_processing:
        _enqueue_question(
            user_id=user_id,
            conversation_id=active_id,
            question_text=typed_prompt,
        )

    if pending_prompt:
        history_turns = [
            {"role": m["role"], "content": str(m["content"])}
            for m in messages[:-1]
            if m.get("role") in {"user", "assistant"} and not m.get("is_error")
        ]
        try:
            with st.chat_message("assistant"):
                with st.spinner("Analyzing banking churn data..."):
                    reply_text, is_error = _run_assistant_turn(
                        prompt=pending_prompt,
                        history=history_turns,
                        user_id=user_id,
                        session_id=session_id,
                        dataset_id=dataset_id,
                        correlation_id=correlation_id,
                    )
            append_user_conversation_message(
                user_id=user_id,
                conversation_id=active_id,
                role="assistant",
                content=reply_text,
                is_error=is_error,
            )
        finally:
            st.session_state["chatbot_is_processing"] = False
            st.rerun()

    if messages:
        st.markdown('<div id="chatbot-scroll-anchor"></div>', unsafe_allow_html=True)
        _scroll_to_latest_message()
