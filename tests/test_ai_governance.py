"""Security tests for approved AI provider allowlists, rate limits, retries, and AI toggle."""

from __future__ import annotations

from types import SimpleNamespace

import httpx
import pytest
from openai import APIConnectionError
from streamlit.testing.v1 import AppTest

from ai_assistant.agent import (
    BankingChurnAIAssistant,
    SlidingWindowRateLimiter,
    _contains_forbidden_pii_keys,
    _sanitize_prompt_for_external_ai,
    check_ai_provider_connection,
    resolve_provider_settings,
    run_preset_mcp_query,
    validate_provider_configuration,
)
from security.auth import DEFAULT_SESSION_MANAGER, create_user_account
from security.authz import ROLE_USER
from security.dataset_store import import_sample_dataset_for_user


def test_model_and_endpoint_allowlist_enforcement(monkeypatch: pytest.MonkeyPatch) -> None:
    assert validate_provider_configuration(
        "gemini",
        "gemini-3.5-flash-lite",
        "https://generativelanguage.googleapis.com/v1beta/openai/",
    ) == []

    unapproved_model = validate_provider_configuration(
        "gemini",
        "gemini-experimental-unapproved",
        "https://generativelanguage.googleapis.com/v1beta/openai/",
    )
    assert any("allowlist" in err.lower() for err in unapproved_model)

    unapproved_host = validate_provider_configuration(
        "gemini",
        "gemini-3.5-flash-lite",
        "https://rogue-proxy.example.com/v1",
    )
    assert any("allowlist" in err.lower() for err in unapproved_host)

    assert validate_provider_configuration(
        "compatible",
        "custom-model",
        "https://internal-llm.bank.local/v1",
    ) != []
    monkeypatch.setenv("CHURN_ALLOWED_MODELS", "custom-model")
    monkeypatch.setenv("CHURN_ALLOWED_ENDPOINT_HOSTS", "internal-llm.bank.local")
    assert validate_provider_configuration(
        "compatible",
        "custom-model",
        "https://internal-llm.bank.local/v1",
    ) == []


def test_no_unintended_ai_api_key_fallback_on_gemini(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AI_API_KEY", "compat-only-secret-key-99")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    key, _, _ = resolve_provider_settings("gemini")
    assert key == ""

    monkeypatch.setenv("GEMINI_API_KEY", "bad")
    bad_conn = check_ai_provider_connection(provider="gemini")
    assert bad_conn["connected"] is False
    assert bad_conn["status_label"] == "Connection Failed"


def test_rate_limiter_and_transient_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaGovernanceTestKey1234")
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)

    attempts = {"count": 0}

    class _FlakyCompletions:
        def create(self, **kwargs):
            attempts["count"] += 1
            if attempts["count"] == 1:
                req = httpx.Request("POST", "https://generativelanguage.googleapis.com")
                raise APIConnectionError(request=req)
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(
                            content="Overall churn rate is 20.37%.",
                            tool_calls=None,
                        )
                    )
                ]
            )

    client = SimpleNamespace(chat=SimpleNamespace(completions=_FlakyCompletions()))
    assistant = BankingChurnAIAssistant(
        provider="gemini",
        client=client,
        rate_limiter=limiter,
        max_retries=2,
        caller_role=ROLE_USER,
        caller_id="user_rate_1",
    )

    resp1 = assistant.ask("What is the overall churn rate?")
    assert resp1.error is None
    assert attempts["count"] == 2

    resp2 = assistant.ask("Which country has the highest churn?")
    assert resp2.error is None

    resp3 = assistant.ask("What is the retention rate?")
    assert resp3.error is not None
    assert "rate limit exceeded" in resp3.error.lower()


def test_outbound_pii_guards() -> None:
    cleaned = _sanitize_prompt_for_external_ai("Check CustomerId: 15634602 churn")
    assert "15634602" not in cleaned
    assert "[REDACTED_ID]" in cleaned

    assert _contains_forbidden_pii_keys({"kpis": {"total": 10}}) is False
    assert _contains_forbidden_pii_keys({"rows": [{"Surname": "Hargrave"}]}) is True
    assert _contains_forbidden_pii_keys({"CustomerId": 15634602}) is True


def test_disable_external_ai_keeps_direct_mcp_operational(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CHURN_EXTERNAL_AI_ENABLED", "false")
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaDisabledModeTestKey1234")

    user = create_user_account(
        full_name="MCP Fallback User",
        email="fallback@bank.eu",
        password="StrongUser!2026",
        confirm_password="StrongUser!2026",
    )
    _, rec, _ = import_sample_dataset_for_user(user_id=user["user_id"])
    assert rec is not None

    conn = check_ai_provider_connection(provider="gemini")
    assert conn["connected"] is False
    assert conn["status_label"] == "Disabled"

    assistant = BankingChurnAIAssistant(
        provider="gemini",
        caller_role=ROLE_USER,
        caller_id=user["user_id"],
        dataset_id=rec.dataset_id,
    )
    blocked = assistant.ask("What is the overall churn rate?")
    assert blocked.error is not None
    assert "disabled" in blocked.error.lower()

    direct = run_preset_mcp_query(
        "Which country has the highest churn?",
        caller_role=ROLE_USER,
        caller_id=user["user_id"],
        dataset_id=rec.dataset_id,
    )
    assert direct.error is None
    assert "Germany" in direct.answer
    assert "32.44%" in direct.answer

    sess = DEFAULT_SESSION_MANAGER.authenticate("fallback@bank.eu", "StrongUser!2026")
    assert sess is not None
    at = AppTest.from_file("app.py", default_timeout=25).run()
    at.text_input(key="login_email").set_value("fallback@bank.eu")
    at.text_input(key="login_password").set_value("StrongUser!2026")
    at.button[0].click().run()
    at.sidebar.radio[0].set_value("AI Churn Analyst").run()

    next(b for b in at.button if b.key == "run_preset_mcp_btn").click().run()
    assert "Germany" in "\n".join(el.value for el in at.markdown)
