"""Mandatory multi-user dataset isolation, persistence, history, restoration, and MCP tests."""

from __future__ import annotations

import json
import os
from types import SimpleNamespace

import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

from ai_assistant.agent import BankingChurnAIAssistant
from ai_assistant.mcp_bridge import _build_server_params, call_mcp_tool
from dashboard.customer_explorer import render_customer_explorer_page
from mcp_server import tools as mcp_tools
from security.audit import read_audit_events
from security.auth import SessionManager, create_user_account
from security.authz import ROLE_USER, AuthorizationError
from security.dataset_store import (
    append_user_conversation_message,
    create_user_conversation,
    get_user_conversation_messages,
    list_user_datasets,
    load_active_dataset_for_user,
    load_dataset_by_id_for_user,
    restore_dataset_for_user,
    save_and_activate_dataset,
)
from src.kpi_calculator import calculate_overall_kpis


def _csv_bytes(rows: list[dict]) -> bytes:
    return pd.DataFrame(rows).to_csv(index=False).encode("utf-8")


def _sample_rows(
    *,
    geography: str,
    exited_flags: list[int],
    cust_start: int,
    surname_prefix: str,
) -> list[dict]:
    rows = []
    for idx, exited in enumerate(exited_flags):
        rows.append(
            {
                "Year": 2025,
                "CustomerId": cust_start + idx,
                "Surname": f"{surname_prefix}{idx}",
                "CreditScore": 650,
                "Geography": geography,
                "Gender": "Female" if idx % 2 == 0 else "Male",
                "Age": 48 if exited else 32,
                "Tenure": 3,
                "Balance": 120000.0 if exited else 0.0,
                "NumOfProducts": 1,
                "HasCrCard": 1,
                "IsActiveMember": 0 if exited else 1,
                "EstimatedSalary": 85000.0,
                "Exited": exited,
            }
        )
    return rows


def test_user_a_and_user_b_complete_dataset_isolation_and_idor_blocking() -> None:
    user_a = create_user_account(
        full_name="Bank A Analyst",
        email="user_a@banka.eu",
        password="StrongUserA!2026",
        confirm_password="StrongUserA!2026",
    )
    user_b = create_user_account(
        full_name="Bank B Analyst",
        email="user_b@bankb.eu",
        password="StrongUserB!2026",
        confirm_password="StrongUserB!2026",
    )

    csv_a = _csv_bytes(
        _sample_rows(geography="Spain", exited_flags=[1, 1], cust_start=11000, surname_prefix="Alpha")
    )
    csv_b = _csv_bytes(
        _sample_rows(geography="France", exited_flags=[0, 0, 0, 0], cust_start=22000, surname_prefix="Beta")
    )

    df_a, rec_a, val_a = save_and_activate_dataset(
        user_id=user_a["user_id"],
        file_bytes=csv_a,
        original_filename="Bank_A_Customers.csv",
    )
    df_b, rec_b, val_b = save_and_activate_dataset(
        user_id=user_b["user_id"],
        file_bytes=csv_b,
        original_filename="Bank_B_Customers.csv",
    )
    assert val_a.is_valid and rec_a is not None and df_a is not None
    assert val_b.is_valid and rec_b is not None and df_b is not None

    # Analytics are strictly isolated per user.
    assert calculate_overall_kpis(df_a)["overall_churn_rate_pct"] == 100.0
    assert calculate_overall_kpis(df_b)["overall_churn_rate_pct"] == 0.0

    # User A cannot load or restore User B's dataset by ID.
    with pytest.raises(AuthorizationError):
        load_dataset_by_id_for_user(user_id=user_a["user_id"], dataset_id=rec_b.dataset_id)
    with pytest.raises(AuthorizationError):
        restore_dataset_for_user(user_id=user_b["user_id"], dataset_id=rec_a.dataset_id)

    # MCP resolves strictly each authenticated user's active dataset and blocks foreign paths.
    mgr = SessionManager()
    sess_a = mgr.authenticate("user_a@banka.eu", "StrongUserA!2026")
    sess_b = mgr.authenticate("user_b@bankb.eu", "StrongUserB!2026")
    assert sess_a is not None and sess_b is not None

    res_mcp_a = call_mcp_tool(
        "get_overall_churn",
        caller_role=ROLE_USER,
        caller_id=sess_a.user_id,
        session_id=sess_a.session_id,
        dataset_id=rec_a.dataset_id,
    )
    res_mcp_b = call_mcp_tool(
        "get_overall_churn",
        caller_role=ROLE_USER,
        caller_id=sess_b.user_id,
        session_id=sess_b.session_id,
        dataset_id=rec_b.dataset_id,
    )
    assert res_mcp_a["dataset_source"] == "Bank_A_Customers.csv"
    assert res_mcp_a["kpis"]["overall_churn_rate_pct"] == 100.0
    assert res_mcp_b["dataset_source"] == "Bank_B_Customers.csv"
    assert res_mcp_b["kpis"]["overall_churn_rate_pct"] == 0.0

    # User A passing User B's dataset_id via MCP must fail AuthorizationError.
    cross_res = call_mcp_tool(
        "get_overall_churn",
        caller_role=ROLE_USER,
        caller_id=sess_a.user_id,
        session_id=sess_a.session_id,
        dataset_id=rec_b.dataset_id,
    )
    assert cross_res["status"] == "error"
    assert "Access denied" in cross_res["error"]

    # User-scoped MCP refuses arbitrary dataset_path argument.
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv(mcp_tools.MCP_SESSION_ID_ENV_VAR, sess_a.session_id)
        mp.setenv(mcp_tools.MCP_USER_ENV_VAR, sess_a.user_id)
        arb_res = mcp_tools.get_overall_churn(dataset_path="data/bank_customers.csv")
        assert arb_res["status"] == "error"
        assert "Access denied" in arb_res["error"]

    # History & audit logs list only own records.
    hist_a = list_user_datasets(user_a["user_id"])
    assert [h.original_filename for h in hist_a] == ["Bank_A_Customers.csv"]
    with pytest.raises(AuthorizationError):
        read_audit_events(caller_user_id=user_a["user_id"], target_user_id=user_b["user_id"])


def test_dataset_persistence_activation_history_restore_and_invalid_upload_atomicity() -> None:
    user = create_user_account(
        full_name="Persistence User",
        email="persist@bank.eu",
        password="StrongPersist!2026",
        confirm_password="StrongPersist!2026",
    )

    csv1 = _csv_bytes(
        _sample_rows(geography="Germany", exited_flags=[1, 0], cust_start=31000, surname_prefix="First")
    )
    csv2 = _csv_bytes(
        _sample_rows(geography="Spain", exited_flags=[1, 1, 1, 0], cust_start=32000, surname_prefix="Second")
    )
    invalid_csv = b"Year,CustomerId\n2025,1\n"  # Missing required columns

    _, rec1, val1 = save_and_activate_dataset(
        user_id=user["user_id"],
        file_bytes=csv1,
        original_filename="upload_one.csv",
    )
    assert val1.is_valid and rec1 is not None and rec1.is_active is True

    # Upload 2 replaces Upload 1 as active while keeping Upload 1 inactive in history.
    _, rec2, val2 = save_and_activate_dataset(
        user_id=user["user_id"],
        file_bytes=csv2,
        original_filename="upload_two.csv",
    )
    assert val2.is_valid and rec2 is not None and rec2.is_active is True

    history = list_user_datasets(user["user_id"])
    by_id = {h.dataset_id: h for h in history}
    assert by_id[rec2.dataset_id].is_active is True
    assert by_id[rec1.dataset_id].is_active is False
    assert by_id[rec1.dataset_id].dataset_status == "inactive"

    # Invalid upload must record rejection WITHOUT replacing rec2 as active dataset.
    _, rejected_rec, val_bad = save_and_activate_dataset(
        user_id=user["user_id"],
        file_bytes=invalid_csv,
        original_filename="broken_upload.csv",
    )
    assert val_bad.is_valid is False
    assert rejected_rec is not None and rejected_rec.dataset_status == "rejected"

    loaded_after_bad = load_active_dataset_for_user(user["user_id"])
    assert loaded_after_bad is not None
    assert loaded_after_bad[1].dataset_id == rec2.dataset_id
    assert calculate_overall_kpis(loaded_after_bad[0])["overall_churn_rate_pct"] == 75.0

    # Simulate application restart via fresh SessionManager; dataset survives logout/restart.
    fresh_mgr = SessionManager()
    sess = fresh_mgr.authenticate("persist@bank.eu", "StrongPersist!2026")
    assert sess is not None
    fresh_mgr.logout(sess.token)
    loaded_after_logout = load_active_dataset_for_user(user["user_id"])
    assert loaded_after_logout is not None and loaded_after_logout[1].dataset_id == rec2.dataset_id

    # Restore Upload 1 safely; Upload 1 becomes active and Upload 2 becomes inactive.
    restored_df, restored_rec, val_rest = restore_dataset_for_user(
        user_id=user["user_id"],
        dataset_id=rec1.dataset_id,
    )
    assert val_rest.is_valid
    assert restored_rec.dataset_id == rec1.dataset_id and restored_rec.is_active is True
    assert calculate_overall_kpis(restored_df)["overall_churn_rate_pct"] == 50.0


def test_ai_answers_and_conversations_strictly_isolated_per_user(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user_a = create_user_account(
        full_name="AI User A",
        email="aia@bank.eu",
        password="StrongAI!2026",
        confirm_password="StrongAI!2026",
    )
    user_b = create_user_account(
        full_name="AI User B",
        email="aib@bank.eu",
        password="StrongAI!2026",
        confirm_password="StrongAI!2026",
    )

    _, rec_a, _ = save_and_activate_dataset(
        user_id=user_a["user_id"],
        file_bytes=_csv_bytes(
            _sample_rows(geography="Germany", exited_flags=[1, 1], cust_start=41000, surname_prefix="SecretA")
        ),
        original_filename="a.csv",
    )
    _, rec_b, _ = save_and_activate_dataset(
        user_id=user_b["user_id"],
        file_bytes=_csv_bytes(
            _sample_rows(geography="Spain", exited_flags=[0, 1], cust_start=42000, surname_prefix="SecretB")
        ),
        original_filename="b.csv",
    )
    assert rec_a is not None and rec_b is not None

    # Conversation ownership isolation.
    conv_a = create_user_conversation(user_id=user_a["user_id"], dataset_id=rec_a.dataset_id, title="A Chat")
    append_user_conversation_message(
        user_id=user_a["user_id"],
        conversation_id=conv_a["conversation_id"],
        role="user",
        content="Analyze Germany churn",
    )
    with pytest.raises(AuthorizationError):
        get_user_conversation_messages(user_id=user_b["user_id"], conversation_id=conv_a["conversation_id"])
    with pytest.raises(AuthorizationError):
        append_user_conversation_message(
            user_id=user_b["user_id"],
            conversation_id=conv_a["conversation_id"],
            role="user",
            content="Inject cross-user prompt",
        )

    # Mock Gemini AI Assistant answers strictly from user's own active dataset via MCP.
    class _FakeCompletions:
        def __init__(self) -> None:
            self.msgs_sent: list[list[dict]] = []

        def create(self, **kwargs):
            self.msgs_sent.append(kwargs["messages"])
            if len(self.msgs_sent) % 2 == 1:
                tc = SimpleNamespace(
                    id="call_geo_1",
                    type="function",
                    function=SimpleNamespace(name="analyze_geography", arguments="{}"),
                    extra_content={"google": {"thought_signature": "SIG_ISO_1"}},
                )
                return SimpleNamespace(
                    choices=[SimpleNamespace(message=SimpleNamespace(content="", tool_calls=[tc]))]
                )
            tool_msg = next(m for m in reversed(kwargs["messages"]) if m.get("role") == "tool")
            payload = json.loads(tool_msg["content"])
            top = payload["highest_churn_rate_country"]
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(
                            content=f"{top['country']} churn={top['churn_rate_pct']:.2f}%",
                            tool_calls=None,
                        )
                    )
                ]
            )

    mgr = SessionManager()
    sess_a = mgr.authenticate("aia@bank.eu", "StrongAI!2026")
    sess_b = mgr.authenticate("aib@bank.eu", "StrongAI!2026")
    assert sess_a is not None and sess_b is not None

    fake_client = SimpleNamespace(chat=SimpleNamespace(completions=_FakeCompletions()))
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaFakeTestKey999999")

    resp_a = BankingChurnAIAssistant(
        provider="gemini",
        client=fake_client,
        caller_role=ROLE_USER,
        caller_id=sess_a.user_id,
        session_id=sess_a.session_id,
        dataset_id=rec_a.dataset_id,
    ).ask("Which country has highest churn?")
    resp_b = BankingChurnAIAssistant(
        provider="gemini",
        client=fake_client,
        caller_role=ROLE_USER,
        caller_id=sess_b.user_id,
        session_id=sess_b.session_id,
        dataset_id=rec_b.dataset_id,
    ).ask("Which country has highest churn?")

    assert "Germany churn=100.00%" in resp_a.answer
    assert "Spain churn=50.00%" in resp_b.answer

    # Ensure subprocess bridge strips LLM/auth/SMTP secrets.
    monkeypatch.setenv("CHURN_SESSION_SECRET", "session-secret-top")
    monkeypatch.setenv("CHURN_SMTP_PASSWORD", "smtp-secret-top")
    params = _build_server_params(
        caller_role=ROLE_USER,
        caller_id=sess_a.user_id,
        session_id=sess_a.session_id,
    )
    forbidden_secrets = (
        "GEMINI_API_KEY",
        "OPENAI_API_KEY",
        "AI_API_KEY",
        "CHURN_SESSION_SECRET",
        "CHURN_SMTP_PASSWORD",
    )
    for secret_env in forbidden_secrets:
        assert secret_env not in params.env

    # Ensure Customer Explorer rejects wrong role cleanly.
    with pytest.raises(AuthorizationError):
        render_customer_explorer_page(pd.DataFrame(), user_id=sess_a.user_id, user_role="Admin")

    # End-to-end AppTest UI check: User A and User B see only their own analytics & datasets.
    at_a = AppTest.from_file("app.py", default_timeout=25).run()
    at_a.text_input(key="login_email").set_value("aia@bank.eu")
    at_a.text_input(key="login_password").set_value("StrongAI!2026")
    at_a.button[0].click().run()
    assert "100.00%" in "\n".join(m.value for m in at_a.metric)
    assert "Security & Audit" not in at_a.sidebar.radio[0].options
    ui_a_text = "\n".join(el.value for el in at_a.sidebar.markdown)
    assert "a.csv" in ui_a_text
    assert "b.csv" not in ui_a_text
    assert "aib@bank.eu" not in ui_a_text

    at_b = AppTest.from_file("app.py", default_timeout=25).run()
    at_b.text_input(key="login_email").set_value("aib@bank.eu")
    at_b.text_input(key="login_password").set_value("StrongAI!2026")
    at_b.button[0].click().run()
    assert "50.00%" in "\n".join(m.value for m in at_b.metric)
    assert "Security & Audit" not in at_b.sidebar.radio[0].options
    ui_b_text = "\n".join(el.value for el in at_b.sidebar.markdown)
    assert "b.csv" in ui_b_text
    assert "a.csv" not in ui_b_text
    assert "aia@bank.eu" not in ui_b_text

    # Backend audit logging still records and isolates events per authenticated user.
    audit_a_json = json.dumps(read_audit_events(caller_user_id=sess_a.user_id, caller_role=ROLE_USER))
    audit_b_json = json.dumps(read_audit_events(caller_user_id=sess_b.user_id, caller_role=ROLE_USER))
    assert "auth.login" in audit_a_json and "b.csv" not in audit_a_json
    assert "auth.login" in audit_b_json and "a.csv" not in audit_b_json
    assert os.environ.get("CHURN_DB_PATH") is not None
