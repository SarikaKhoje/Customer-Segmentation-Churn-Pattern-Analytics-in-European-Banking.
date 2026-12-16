"""Phase 2 security tests for tamper-evident audit logging, PII exclusion, RBAC, and retention."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from mcp_server import tools as mcp_tools
from security.audit import (
    log_audit_event,
    prune_expired_logs,
    read_audit_events,
    summarize_prompt_metadata,
    verify_audit_log_integrity,
)
from security.auth import DEFAULT_SESSION_MANAGER, create_user
from security.authz import (
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_MANAGER,
    AuthorizationError,
)


def test_audit_event_schema_and_hash_chain_tamper_detection(tmp_path: Path) -> None:
    log_file = tmp_path / "audit.jsonl"

    e1 = log_audit_event(
        user_id="admin",
        role=ROLE_ADMIN,
        action="auth.login",
        resource="auth_session",
        outcome="success",
        correlation_id="corr_111",
        log_file=log_file,
    )
    e2 = log_audit_event(
        user_id="manager",
        role=ROLE_MANAGER,
        action="dataset.upload",
        resource="q4_customers.csv",
        outcome="success",
        correlation_id="corr_222",
        details={"rows": 500},
        log_file=log_file,
    )

    for required_field in (
        "timestamp",
        "correlation_id",
        "user_id",
        "role",
        "action",
        "resource",
        "outcome",
        "prev_hash",
        "entry_hash",
    ):
        assert required_field in e1
        assert required_field in e2

    assert e2["prev_hash"] == e1["entry_hash"]
    assert verify_audit_log_integrity(log_file)["valid"] is True

    # Simulate unauthorized tampering of the second entry on disk.
    lines = log_file.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[1])
    tampered["user_id"] = "impersonated_admin"
    lines[1] = json.dumps(tampered)
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    integrity = verify_audit_log_integrity(log_file)
    assert integrity["valid"] is False
    assert "mismatch" in integrity["error"].lower()


def test_audit_excludes_secrets_pii_and_raw_prompts(tmp_path: Path) -> None:
    log_file = tmp_path / "audit.jsonl"
    raw_prompt = "Analyze churn for customer Hargrave CustomerId 15634602"
    prompt_meta = summarize_prompt_metadata(raw_prompt)

    log_audit_event(
        user_id="manager",
        role=ROLE_MANAGER,
        action="ai.question",
        resource="ai_assistant",
        outcome="success",
        details={
            **prompt_meta,
            "prompt": raw_prompt,
            "api_key": "AIzaSecretApiKeyShouldBeRedacted1234",
            "password": "PlaintextPassword99",
            "surname": "Hargrave",
            "customer_id": "15634602",
            "note": "Using token sk-testsecretvalue987654",
        },
        log_file=log_file,
    )

    disk_text = log_file.read_text(encoding="utf-8")
    assert "AIzaSecretApiKeyShouldBeRedacted1234" not in disk_text
    assert "PlaintextPassword99" not in disk_text
    assert "sk-testsecretvalue987654" not in disk_text
    assert "Hargrave" not in disk_text
    assert "15634602" not in disk_text
    assert raw_prompt not in disk_text
    assert str(prompt_meta["prompt_length"]) in disk_text
    assert prompt_meta["prompt_hash_prefix"] in disk_text


def test_audit_access_restricted_to_admin_and_retention_pruning(tmp_path: Path) -> None:
    log_file = tmp_path / "audit.jsonl"
    log_audit_event(
        user_id="admin",
        role=ROLE_ADMIN,
        action="auth.login",
        resource="auth_session",
        outcome="success",
        log_file=log_file,
    )

    with pytest.raises(AuthorizationError):
        read_audit_events(caller_role=ROLE_MANAGER, log_file=log_file)
    with pytest.raises(AuthorizationError):
        read_audit_events(caller_role=ROLE_ANALYST, log_file=log_file)

    events = read_audit_events(caller_role=ROLE_ADMIN, log_file=log_file)
    assert len(events) == 1

    # Rewrite timestamp on entry 0 to 120 days ago and add a fresh entry, then test pruning.
    old_ts = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
    raw = json.loads(log_file.read_text(encoding="utf-8").splitlines()[0])
    raw["timestamp"] = old_ts
    log_file.write_text(json.dumps(raw) + "\n", encoding="utf-8")
    log_audit_event(
        user_id="admin",
        role=ROLE_ADMIN,
        action="auth.logout",
        resource="auth_session",
        outcome="success",
        log_file=log_file,
    )

    pruned = prune_expired_logs(caller_role=ROLE_ADMIN, retention_days=90, log_file=log_file)
    assert pruned == {"kept": 1, "removed": 1}
    assert verify_audit_log_integrity(log_file)["valid"] is True
    remaining = read_audit_events(caller_role=ROLE_ADMIN, log_file=log_file)
    assert len(remaining) == 1
    assert remaining[0]["action"] == "auth.logout"


def test_mcp_tool_invocations_and_denials_are_audited() -> None:
    ok_res = mcp_tools.get_overall_churn(caller_role=ROLE_MANAGER)
    assert ok_res["status"] == "ok"

    denied_res = mcp_tools.get_business_insights(caller_role=ROLE_ANALYST)
    assert denied_res["status"] == "error"

    events = read_audit_events(caller_role=ROLE_ADMIN)
    actions = {(e["action"], e["resource"], e["outcome"]) for e in events}
    assert ("mcp.tool_invoke", "mcp:get_overall_churn", "success") in actions
    assert ("authz.denied", "mcp:get_business_insights", "failure") in actions


def test_streamlit_auth_and_ai_actions_write_verified_audit_events(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    users_file = tmp_path / "users.json"
    monkeypatch.setenv("CHURN_USERS_FILE", str(users_file))
    create_user("admin", "AdminPass!2026", ROLE_ADMIN, "Audit Admin", users_file=users_file)
    DEFAULT_SESSION_MANAGER._sessions.clear()

    at = AppTest.from_file("app.py", default_timeout=25).run()
    # Failed login
    at.text_input(key="login_username").set_value("admin")
    at.text_input(key="login_password").set_value("WrongPass!1")
    at.button[0].click().run()

    # Successful login
    at.text_input(key="login_username").set_value("admin")
    at.text_input(key="login_password").set_value("AdminPass!2026")
    at.button[0].click().run()

    at.sidebar.radio[1].set_value("AI Churn Analyst (MCP)").run()
    next(b for b in at.button if b.key == "run_preset_mcp_btn").click().run()
    at.sidebar.button(key="logout_btn").click().run()

    events = read_audit_events(caller_role=ROLE_ADMIN)
    recorded_actions = {(e["action"], e["outcome"]) for e in events}
    assert ("auth.login_failed", "failure") in recorded_actions
    assert ("auth.login", "success") in recorded_actions
    assert ("ai.question", "success") in recorded_actions
    assert ("auth.logout", "success") in recorded_actions
    health_check_events = [
        e for e in events
        if e["action"] == "mcp.tool_invoke" and e["resource"] == "mcp:get_dataset_summary"
    ]
    assert any(e["user_id"] == "admin" for e in health_check_events)
    assert verify_audit_log_integrity()["valid"] is True
    DEFAULT_SESSION_MANAGER._sessions.clear()
