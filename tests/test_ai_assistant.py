"""Tests for Phase 3 MCP stdio bridge and MCP-grounded AI assistant."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pandas as pd

from ai_assistant.agent import (
    BankingChurnAIAssistant,
    resolve_provider_settings,
    run_preset_mcp_query,
)
from ai_assistant.mcp_bridge import call_mcp_tool, list_mcp_tools


class _FakeCompletions:
    """Mock OpenAI chat.completions client that invokes an MCP tool on turn 1 and answers on turn 2."""

    def __init__(self) -> None:
        self.recorded_messages: list[list[dict]] = []

    def create(self, **kwargs):
        messages = kwargs["messages"]
        self.recorded_messages.append(messages)
        if len(self.recorded_messages) == 1:
            tool_call = SimpleNamespace(
                id="call_geo_1",
                function=SimpleNamespace(name="analyze_geography", arguments="{}"),
            )
            msg = SimpleNamespace(content="", tool_calls=[tool_call])
        else:
            tool_msg = next(m for m in reversed(messages) if m.get("role") == "tool")
            payload = json.loads(tool_msg["content"])
            top = payload["highest_churn_rate_country"]
            msg = SimpleNamespace(
                content=(
                    f"{top['country']} has the highest churn rate at "
                    f"{top['churn_rate_pct']:.2f}%."
                ),
                tool_calls=None,
            )
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)])


class _FakeOpenAIClient:
    def __init__(self) -> None:
        self.chat = SimpleNamespace(completions=_FakeCompletions())


def test_mcp_stdio_bridge_lists_and_calls_tools() -> None:
    schemas = list_mcp_tools()
    names = {s["function"]["name"] for s in schemas}
    assert len(names) == 10
    assert "get_overall_churn" in names
    assert "analyze_geography" in names

    overall = call_mcp_tool("get_overall_churn")
    assert overall["status"] == "ok"
    assert overall["kpis"]["overall_churn_rate_pct"] == 20.37


def test_preset_mcp_query_answers_without_api_key() -> None:
    resp = run_preset_mcp_query("Which country has the highest churn?")
    assert resp.error is None
    assert "Germany" in resp.answer
    assert "32.44%" in resp.answer
    assert [tc.tool_name for tc in resp.tool_calls] == ["analyze_geography"]


def test_ai_assistant_tool_loop_and_zero_pii_with_custom_dataset(tmp_path: Path) -> None:
    custom_df = pd.DataFrame(
        [
            {
                "Year": 2025,
                "CustomerId": 88001122,
                "Surname": "ConfidentialLastName",
                "CreditScore": 690,
                "Geography": "Spain",
                "Gender": "Female",
                "Age": 47,
                "Tenure": 3,
                "Balance": 110000.0,
                "NumOfProducts": 1,
                "HasCrCard": 1,
                "IsActiveMember": 0,
                "EstimatedSalary": 75000.0,
                "Exited": 1,
            },
            {
                "Year": 2025,
                "CustomerId": 88003344,
                "Surname": "HiddenFamilyName",
                "CreditScore": 710,
                "Geography": "France",
                "Gender": "Male",
                "Age": 34,
                "Tenure": 5,
                "Balance": 0.0,
                "NumOfProducts": 2,
                "HasCrCard": 1,
                "IsActiveMember": 1,
                "EstimatedSalary": 65000.0,
                "Exited": 0,
            },
        ]
    )
    csv_path = tmp_path / "custom_phase3.csv"
    custom_df.to_csv(csv_path, index=False)

    fake_client = _FakeOpenAIClient()
    assistant = BankingChurnAIAssistant(
        provider="gemini",
        api_key="test-key",
        dataset_path=csv_path,
        client=fake_client,
    )
    resp = assistant.ask("Which country has the highest churn?")

    assert resp.error is None
    assert "Spain" in resp.answer
    assert "100.00%" in resp.answer
    assert len(resp.tool_calls) == 1
    assert resp.tool_calls[0].tool_name == "analyze_geography"

    sent_to_model = json.dumps(fake_client.chat.completions.recorded_messages)
    assert "ConfidentialLastName" not in sent_to_model
    assert "HiddenFamilyName" not in sent_to_model
    assert "88001122" not in sent_to_model
    assert "88003344" not in sent_to_model


def test_missing_api_key_returns_clear_error(monkeypatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("AI_API_KEY", raising=False)
    key, model, base_url = resolve_provider_settings(provider="gemini")
    assert key == ""
    assert model == "gemini-3.5-flash-lite"
    assert "generativelanguage.googleapis.com" in base_url

    assistant = BankingChurnAIAssistant(provider="gemini", api_key="")
    resp = assistant.ask("What is the overall churn rate?")
    assert resp.error is not None
    assert "API key" in resp.error


def test_mcp_tool_schemas_are_gemini_compatible() -> None:
    schemas = list_mcp_tools()
    seg_tool = next(
        s["function"] for s in schemas if s["function"]["name"] == "analyze_customer_segments"
    )
    props = seg_tool["parameters"]["properties"]
    assert "dimension" in props
    assert props["dimension"]["type"] == "string"
    assert "min_customers" in props
    assert "top_n" in props
    assert "dataset_path" not in props
    serialized = json.dumps(seg_tool)
    assert "anyOf" not in serialized
    assert '"default"' not in serialized


def test_exception_group_is_unwrapped_to_root_error() -> None:
    from ai_assistant.agent import _extract_leaf_error

    inner = RuntimeError("Invalid API key supplied")
    wrapped = ExceptionGroup("unhandled errors in a TaskGroup", [inner])
    assert _extract_leaf_error(wrapped) == "Invalid API key supplied"

    class _FailingCompletions:
        def create(self, **kwargs):
            raise RuntimeError("401 Unauthorized: bad key")

    failing_client = SimpleNamespace(chat=SimpleNamespace(completions=_FailingCompletions()))
    assistant = BankingChurnAIAssistant(
        provider="gemini",
        api_key="test-key",
        client=failing_client,
    )
    resp = assistant.ask("What is the overall churn rate?")
    assert resp.error == "401 Unauthorized: bad key"


def test_gemini_thought_signature_preserved_across_parallel_and_multi_round_calls() -> None:
    import copy
    from openai.types.chat import ChatCompletionMessage

    class _SignatureCheckingCompletions:
        def __init__(self) -> None:
            self.sent_batches: list[list[dict]] = []

        def create(self, **kwargs):
            # Snapshot exact messages passed to the API on each round.
            snapshot = copy.deepcopy(kwargs["messages"])
            self.sent_batches.append(snapshot)
            round_idx = len(self.sent_batches)

            if round_idx == 1:
                msg = ChatCompletionMessage.model_validate(
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_geo_1",
                                "type": "function",
                                "function": {
                                    "name": "analyze_geography",
                                    "arguments": "{}",
                                },
                                "extra_content": {
                                    "google": {"thought_signature": "SIG_GEO_TURN1"}
                                },
                            },
                            {
                                "id": "call_overall_2",
                                "type": "function",
                                "function": {
                                    "name": "get_overall_churn",
                                    "arguments": "{}",
                                },
                                "extra_content": {
                                    "google": {"thought_signature": "SIG_OVERALL_TURN1"}
                                },
                            },
                        ],
                    }
                )
            elif round_idx == 2:
                # Verify round 1 thought signatures survived verbatim.
                assistant_msg = snapshot[-3]
                assert assistant_msg["role"] == "assistant"
                assert (
                    assistant_msg["tool_calls"][0]["extra_content"]["google"][
                        "thought_signature"
                    ]
                    == "SIG_GEO_TURN1"
                )
                assert (
                    assistant_msg["tool_calls"][1]["extra_content"]["google"][
                        "thought_signature"
                    ]
                    == "SIG_OVERALL_TURN1"
                )
                assert snapshot[-2]["tool_call_id"] == "call_geo_1"
                assert snapshot[-1]["tool_call_id"] == "call_overall_2"

                msg = ChatCompletionMessage.model_validate(
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_age_3",
                                "type": "function",
                                "function": {
                                    "name": "analyze_age_segments",
                                    "arguments": "{}",
                                },
                                "extra_content": {
                                    "google": {"thought_signature": "SIG_AGE_TURN2"}
                                },
                            }
                        ],
                    }
                )
            else:
                # Verify both round 1 and round 2 thought signatures are intact in round 3.
                assert (
                    snapshot[2]["tool_calls"][0]["extra_content"]["google"][
                        "thought_signature"
                    ]
                    == "SIG_GEO_TURN1"
                )
                assert (
                    snapshot[5]["tool_calls"][0]["extra_content"]["google"][
                        "thought_signature"
                    ]
                    == "SIG_AGE_TURN2"
                )
                assert snapshot[6]["tool_call_id"] == "call_age_3"
                msg = ChatCompletionMessage.model_validate(
                    {
                        "role": "assistant",
                        "content": "Germany has the highest churn rate at 32.44%.",
                    }
                )

            return SimpleNamespace(choices=[SimpleNamespace(message=msg)])

    fake_client = SimpleNamespace(
        chat=SimpleNamespace(completions=_SignatureCheckingCompletions())
    )
    assistant = BankingChurnAIAssistant(
        provider="gemini",
        api_key="test-key",
        client=fake_client,
    )
    resp = assistant.ask("Which country has the highest churn?")
    assert resp.error is None
    assert "32.44%" in resp.answer
    assert [tc.tool_name for tc in resp.tool_calls] == [
        "analyze_geography",
        "get_overall_churn",
        "analyze_age_segments",
    ]


def test_server_side_env_key_and_empty_override_preservation(monkeypatch) -> None:
    from ai_assistant.agent import get_server_provider_summary, has_server_api_key

    monkeypatch.setenv("AI_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaServerSideSecret123456")
    monkeypatch.setenv("AI_MODEL", "gemini-3.5-flash-lite")

    assert has_server_api_key("gemini") is True
    summary = get_server_provider_summary("gemini")
    assert summary["has_server_key"] is True
    assert summary["model"] == "gemini-3.5-flash-lite"
    assert "AIzaServerSideSecret123456" not in json.dumps(summary)

    # Empty overrides must not erase valid server-side configuration.
    key, model, base_url = resolve_provider_settings(
        provider="gemini",
        api_key="   ",
        model="",
        base_url="  ",
    )
    assert key == "AIzaServerSideSecret123456"
    assert model == "gemini-3.5-flash-lite"
    assert "generativelanguage.googleapis.com" in base_url


def test_optional_provider_override_isolation(monkeypatch) -> None:
    monkeypatch.setenv("AI_PROVIDER", "gemini")
    monkeypatch.setenv("AI_MODEL", "gemini-3.5-flash-lite")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-server-9999")

    # Overriding provider to openai should not inherit Gemini's AI_MODEL.
    key, model, base_url = resolve_provider_settings(provider="openai")
    assert key == "sk-openai-server-9999"
    assert model == "gpt-4o-mini"
    assert base_url == "https://api.openai.com/v1"


def test_invalid_model_and_endpoint_fail_before_api_call(monkeypatch) -> None:
    from ai_assistant.agent import validate_provider_configuration

    monkeypatch.setenv("GEMINI_API_KEY", "AIzaValidLookingKey12345")

    assert validate_provider_configuration("gemini", "bad model!", "") != []
    assert (
        validate_provider_configuration("gemini", "models/gemini-3.5-flash-lite", "")
        != []
    )
    assert validate_provider_configuration("compatible", "gpt-4o-mini", "") != []
    assert (
        validate_provider_configuration(
            "compatible", "gpt-4o-mini", "ftp://invalid-endpoint"
        )
        != []
    )

    called = {"count": 0}

    class _ShouldNotBeCalledCompletions:
        def create(self, **kwargs):
            called["count"] += 1
            raise AssertionError("API client should not be called on invalid config")

    fake_client = SimpleNamespace(
        chat=SimpleNamespace(completions=_ShouldNotBeCalledCompletions())
    )
    assistant = BankingChurnAIAssistant(
        provider="gemini",
        model="invalid model with spaces",
        client=fake_client,
    )
    resp = assistant.ask("What is the overall churn rate?")
    assert resp.error is not None
    assert "Invalid model ID" in resp.error
    assert called["count"] == 0


def test_error_redacts_api_key(monkeypatch) -> None:
    secret = "AIzaVerySecretKeyMustNotLeak999"
    monkeypatch.setenv("GEMINI_API_KEY", secret)

    class _LeakingCompletions:
        def create(self, **kwargs):
            raise RuntimeError(f"Auth failure using key {secret}")

    fake_client = SimpleNamespace(
        chat=SimpleNamespace(completions=_LeakingCompletions())
    )
    assistant = BankingChurnAIAssistant(provider="gemini", client=fake_client)
    resp = assistant.ask("What is the overall churn rate?")
    assert resp.error is not None
    assert secret not in resp.error
    assert "[REDACTED]" in resp.error


def test_check_mcp_connection_status(tmp_path: Path) -> None:
    from ai_assistant.mcp_bridge import check_mcp_connection

    ok_status = check_mcp_connection()
    assert ok_status["connected"] is True
    assert ok_status["transport"] == "stdio"
    assert ok_status["tool_count"] == 10
    assert ok_status["dataset_source"] == "bank_customers.csv"
    assert ok_status["row_count"] == 10000
    assert ok_status["error"] is None

    bad_status = check_mcp_connection(dataset_path=tmp_path / "missing.csv")
    assert bad_status["connected"] is False
    assert bad_status["error"]


def test_check_ai_provider_connection_states(monkeypatch) -> None:
    from ai_assistant.agent import check_ai_provider_connection

    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("AI_API_KEY", raising=False)
    missing = check_ai_provider_connection(provider="gemini")
    assert missing["connected"] is False
    assert missing["status_label"] == "Not Configured"

    bad_cfg = check_ai_provider_connection(provider="gemini", model="bad model!")
    assert bad_cfg["connected"] is False
    assert bad_cfg["status_label"] == "Config Error"

    ok_client = SimpleNamespace(models=SimpleNamespace(retrieve=lambda _m: {"id": _m}))
    ok_res = check_ai_provider_connection(
        provider="gemini",
        api_key="AIzaDummyKey1234",
        client=ok_client,
    )
    assert ok_res["connected"] is True
    assert ok_res["status_label"] == "Connected (Verified)"

    secret = "AIzaSecretForConnectionCheck99"

    def _fail_retrieve(_m):
        raise RuntimeError(f"Rejected key {secret}")

    fail_client = SimpleNamespace(models=SimpleNamespace(retrieve=_fail_retrieve))
    fail_res = check_ai_provider_connection(
        provider="gemini",
        api_key=secret,
        client=fail_client,
    )
    assert fail_res["connected"] is False
    assert fail_res["status_label"] == "Connection Failed"
    assert secret not in fail_res["error"]
    assert "[REDACTED]" in fail_res["error"]


def test_single_mcp_session_reused_across_multi_round_ask(monkeypatch) -> None:
    from contextlib import asynccontextmanager
    from ai_assistant import agent as agent_mod, mcp_bridge as bridge_mod

    bridge_mod._CACHED_OPENAI_SCHEMAS_BY_ROLE.clear()
    session_open_count = 0

    @asynccontextmanager
    async def _counting_open_session(**kwargs):
        nonlocal session_open_count
        session_open_count += 1
        async with bridge_mod.open_mcp_session(**kwargs) as session:
            yield session

    monkeypatch.setattr(agent_mod, "open_mcp_session", _counting_open_session)

    class _MultiRoundCompletions:
        def __init__(self) -> None:
            self.calls = 0

        def create(self, **kwargs):
            self.calls += 1
            if self.calls == 1:
                tc = SimpleNamespace(
                    id="call_r1",
                    function=SimpleNamespace(name="get_overall_churn", arguments="{}"),
                )
                msg = SimpleNamespace(content="", tool_calls=[tc])
            elif self.calls == 2:
                tc = SimpleNamespace(
                    id="call_r2",
                    function=SimpleNamespace(name="analyze_geography", arguments="{}"),
                )
                msg = SimpleNamespace(content="", tool_calls=[tc])
            else:
                msg = SimpleNamespace(content="Overall churn is 20.37%; Germany leads.", tool_calls=None)
            return SimpleNamespace(choices=[SimpleNamespace(message=msg)])

    client = SimpleNamespace(chat=SimpleNamespace(completions=_MultiRoundCompletions()))
    assistant = BankingChurnAIAssistant(provider="gemini", api_key="test-key", client=client)
    resp = assistant.ask("Compare overall churn and geography")

    assert resp.error is None
    assert len(resp.tool_calls) == 2
    assert session_open_count == 1  # Single stdio subprocess across list_tools + both tool rounds.


def test_mcp_user_dataset_cache_hits_and_respects_restoration() -> None:
    from mcp_server import tools as mcp_tools
    from security.auth import create_user_account
    from security.dataset_store import restore_dataset_for_user, save_and_activate_dataset

    mcp_tools._load_cached_user_dataset.cache_clear()
    user = create_user_account(
        full_name="Cache Test User",
        email="cache_user@bank.eu",
        password="StrongCache!2026",
        confirm_password="StrongCache!2026",
    )
    df1 = pd.DataFrame(
        [
            {
                "Year": 2025,
                "CustomerId": 1001,
                "Surname": "Alpha",
                "CreditScore": 650,
                "Geography": "France",
                "Gender": "Female",
                "Age": 35,
                "Tenure": 3,
                "Balance": 50000.0,
                "NumOfProducts": 1,
                "HasCrCard": 1,
                "IsActiveMember": 1,
                "EstimatedSalary": 60000.0,
                "Exited": 1,
            }
        ]
    )
    df2 = df1.copy()
    df2["Exited"] = 0

    _, rec1, _ = save_and_activate_dataset(
        user_id=user["user_id"],
        file_bytes=df1.to_csv(index=False).encode("utf-8"),
        original_filename="first.csv",
    )
    save_and_activate_dataset(
        user_id=user["user_id"],
        file_bytes=df2.to_csv(index=False).encode("utf-8"),
        original_filename="second.csv",
    )

    # Multiple loads of active second.csv should hit cache after the first load.
    mcp_tools.load_validated_dataset(owner_user_id=user["user_id"])
    mcp_tools.load_validated_dataset(owner_user_id=user["user_id"])
    info = mcp_tools._load_cached_user_dataset.cache_info()
    assert info.hits >= 1

    # Restoring first.csv switches active dataset cleanly via live DB check.
    restore_dataset_for_user(user_id=user["user_id"], dataset_id=rec1.dataset_id)
    _, meta, _ = mcp_tools.load_validated_dataset(owner_user_id=user["user_id"])
    assert meta["source_name"] == "first.csv"
