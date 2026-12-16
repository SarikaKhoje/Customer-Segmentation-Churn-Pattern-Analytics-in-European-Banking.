"""Phase 4 security tests for approved AI provider allowlists, rate limits, retries, and AI toggle."""

from __future__ import annotations

from pathlib import Path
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
    run_preset_mcp_query,
    validate_provider_configuration,
)
from security.auth import DEFAULT_SESSION_MANAGER, create_user
from security.authz import ROLE_ADMIN, ROLE_MANAGER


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

    # Compatible provider requires explicit admin allowlisting for both model and host.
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
        caller_id="mgr1",
    )

    resp1 = assistant.ask("What is the overall churn rate?")
    assert resp1.error is None
    assert attempts["count"] == 2  # 1st attempt failed transiently, 2nd succeeded

    resp2 = assistant.ask("Which country has the highest churn?")
    assert resp2.error is None

    # 3rd call within 60s exceeds max_requests=2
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
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CHURN_EXTERNAL_AI_ENABLED", "false")
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaDisabledModeTestKey1234")

    conn = check_ai_provider_connection(provider="gemini")
    assert conn["connected"] is False
    assert conn["status_label"] == "Disabled"

    assistant = BankingChurnAIAssistant(provider="gemini")
    blocked = assistant.ask("What is the overall churn rate?")
    assert blocked.error is not None
    assert "disabled" in blocked.error.lower()

    # Direct MCP Quick-Queries must continue working even when external AI is disabled.
    direct = run_preset_mcp_query("Which country has the highest churn?", caller_role=ROLE_MANAGER)
    assert direct.error is None
    assert "Germany" in direct.answer
    assert "32.44%" in direct.answer

    users_file = tmp_path / "users.json"
    monkeypatch.setenv("CHURN_USERS_FILE", str(users_file))
    create_user("admin", "AdminPass!2026", ROLE_ADMIN, users_file=users_file)
    DEFAULT_SESSION_MANAGER._sessions.clear()

    at = AppTest.from_file("app.py", default_timeout=25).run()
    at.text_input(key="login_username").set_value("admin")
    at.text_input(key="login_password").set_value("AdminPass!2026")
    at.button[0].click().run()
    at.sidebar.radio[1].set_value("AI Churn Analyst (MCP)").run()

    metric_labels = {m.label: m.value for m in at.metric}
    assert metric_labels["Gemini / AI Provider Status"] == "Disabled"

    next(b for b in at.button if b.key == "run_preset_mcp_btn").click().run()
    assert "Germany" in "\n".join(el.value for el in at.markdown)
    DEFAULT_SESSION_MANAGER._sessions.clear()
