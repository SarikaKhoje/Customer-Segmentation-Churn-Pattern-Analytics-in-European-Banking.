"""End-to-end tests for the ChatGPT-style AI Churn Analyst interface for common 'User' role."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from streamlit.testing.v1 import AppTest

from dashboard.chatbot import SUGGESTED_QUESTION_CATEGORIES
from security.auth import create_user_account
from security.dataset_store import import_sample_dataset_for_user


@pytest.fixture(autouse=True)
def seed_chatbot_user(monkeypatch: pytest.MonkeyPatch) -> dict:
    """Create isolated User with sample dataset and server GEMINI_API_KEY in env."""
    monkeypatch.setenv("AI_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaSharedChatbotTestKey123456")
    user = create_user_account(
        full_name="Chat Analyst",
        email="chat@bank.eu",
        password="StrongUser!2026",
        confirm_password="StrongUser!2026",
    )
    import_sample_dataset_for_user(user_id=user["user_id"])
    return user


def _login() -> AppTest:
    at = AppTest.from_file("app.py", default_timeout=25).run()
    assert not at.exception
    at.text_input(key="login_email").set_value("chat@bank.eu")
    at.text_input(key="login_password").set_value("StrongUser!2026")
    at.button[0].click().run()
    at.sidebar.radio[0].set_value("AI Churn Analyst").run()
    assert not at.exception
    return at


def test_suggested_questions_12_categories_open_submit_and_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    all_questions = [q for _, qs in SUGGESTED_QUESTION_CATEGORIES for q in qs]
    assert len(SUGGESTED_QUESTION_CATEGORIES) == 12
    assert len(all_questions) == 12

    class _MockOpenAI:
        def __init__(self, **_kwargs) -> None:
            self.chat = SimpleNamespace(completions=self)
            self._turn = 0

        def create(self, **_kwargs):
            self._turn += 1
            if self._turn == 1:
                tc = SimpleNamespace(
                    id="call_overall",
                    type="function",
                    function=SimpleNamespace(name="get_overall_churn", arguments="{}"),
                    extra_content={"google": {"thought_signature": "SIG_SUGG_1"}},
                )
                return SimpleNamespace(
                    choices=[SimpleNamespace(message=SimpleNamespace(content="", tool_calls=[tc]))]
                )
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(
                            content="### Portfolio Churn Summary\n- Overall churn rate: **20.37%**",
                            tool_calls=None,
                        )
                    )
                ]
            )

    monkeypatch.setattr("ai_assistant.agent.OpenAI", _MockOpenAI)

    at = _login()
    assert len(at.metric) == 0
    assert len(at.text_input) == 0
    assert at.chat_input[0].placeholder == "Ask anything about customer churn..."
    assert "What is the overall customer churn rate?" not in [b.label for b in at.button]

    next(b for b in at.button if b.key == "toggle_suggested_btn").click().run()
    assert at.session_state["chatbot_suggested_open"] is True
    btn_labels = {b.label for b in at.button}
    for expected_q in all_questions:
        assert expected_q in btn_labels

    next(b for b in at.button if b.key == "suggested_q_1").click().run()
    assert at.session_state["chatbot_suggested_open"] is False
    rendered_md = "\n".join(m.value for m in at.markdown)
    assert "What is the overall customer churn rate?" in rendered_md
    assert "20.37%" in rendered_md
    assert "AIzaSharedChatbotTestKey123456" not in rendered_md


def test_followup_context_new_conversation_clear_dialog_and_direct_mcp(
    seed_chatbot_user: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorded_histories: list[list[dict]] = []

    class _ContextMockOpenAI:
        def __init__(self, **_kwargs) -> None:
            self.chat = SimpleNamespace(completions=self)
            self._round = 0

        def create(self, **kwargs):
            self._round += 1
            msgs = kwargs["messages"]
            if self._round == 1:
                recorded_histories.append(msgs)
                tc = SimpleNamespace(
                    id="call_geo",
                    type="function",
                    function=SimpleNamespace(name="analyze_geography", arguments="{}"),
                    extra_content={"google": {"thought_signature": "SIG_CTX_1"}},
                )
                return SimpleNamespace(
                    choices=[SimpleNamespace(message=SimpleNamespace(content="", tool_calls=[tc]))]
                )
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(
                            content="| Country | Churn Rate |\n|---|---|\n| Germany | 32.44% |",
                            tool_calls=None,
                        )
                    )
                ]
            )

    monkeypatch.setattr("ai_assistant.agent.OpenAI", _ContextMockOpenAI)

    at = _login()
    at.chat_input[0].set_value("Which country has the highest churn rate?").run()
    assert "32.44%" in "\n".join(m.value for m in at.markdown)

    at.chat_input[0].set_value("What was the rate you just mentioned?").run()
    second_call_contents = [(m["role"], m.get("content")) for m in recorded_histories[1]]
    assert ("user", "Which country has the highest churn rate?") in second_call_contents

    conv1_id = at.session_state["chatbot_active_id"]
    next(b for b in at.button if b.key == "new_conversation_btn").click().run()
    conv2_id = at.session_state["chatbot_active_id"]
    assert conv2_id != conv1_id

    at.chat_input[0].set_value("Compare male and female churn").run()
    third_call_contents = [m.get("content") for m in recorded_histories[2]]
    assert "Which country has the highest churn rate?" not in third_call_contents

    next(b for b in at.button if b.key == "clear_conversation_btn").click().run()
    next(b for b in at.button if b.key == "cancel_clear_conv_btn").click().run()
    assert "Compare male and female churn" in "\n".join(m.value for m in at.markdown)

    next(b for b in at.button if b.key == "clear_conversation_btn").click().run()
    next(b for b in at.button if b.key == "confirm_clear_conv_btn").click().run()

    from security.dataset_store import get_user_conversation_messages

    assert (
        get_user_conversation_messages(
            user_id=seed_chatbot_user["user_id"], conversation_id=conv2_id
        )
        == []
    )
    assert (
        len(
            get_user_conversation_messages(
                user_id=seed_chatbot_user["user_id"], conversation_id=conv1_id
            )
        )
        == 4
    )

    # Direct MCP Quick-Queries work on the user's dataset cleanly.
    next(b for b in at.button if b.key == "run_preset_mcp_btn").click().run()
    assert "Germany" in "\n".join(m.value for m in at.markdown)
