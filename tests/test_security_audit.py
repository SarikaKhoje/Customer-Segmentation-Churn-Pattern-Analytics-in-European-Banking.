"""Security tests for tamper-evident user-isolated audit logs, redaction, and retention."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from mcp_server import tools as mcp_tools
from security.audit import (
    log_audit_event,
    prune_expired_logs,
    read_audit_events,
    summarize_prompt_metadata,
    verify_audit_log_integrity,
)
from security.authz import ROLE_USER, AuthorizationError
from security.database import db_connection


def test_audit_hash_chain_and_tamper_detection() -> None:
    e1 = log_audit_event(
        user_id="user_alpha",
        role=ROLE_USER,
        action="auth.login",
        resource="auth_session",
        outcome="success",
        correlation_id="corr_111",
    )
    e2 = log_audit_event(
        user_id="user_alpha",
        role=ROLE_USER,
        action="dataset.upload",
        resource="bank_a.csv",
        outcome="success",
        correlation_id="corr_222",
        details={"rows": 500},
    )
    assert e2["prev_hash"] == e1["entry_hash"]
    assert verify_audit_log_integrity()["valid"] is True

    # Simulate unauthorized DB modification of the 2nd audit row.
    with db_connection(write_transaction=True) as conn:
        conn.execute(
            "UPDATE audit_events SET user_id = 'forged_user' WHERE correlation_id = 'corr_222'"
        )
    integrity = verify_audit_log_integrity()
    assert integrity["valid"] is False
    assert "mismatch" in integrity["error"].lower()


def test_audit_excludes_secrets_pii_emails_tokens_and_prompts() -> None:
    raw_prompt = "Analyze churn for Hargrave CustomerId 15634602"
    prompt_meta = summarize_prompt_metadata(raw_prompt)
    log_audit_event(
        user_id="user_alpha",
        role=ROLE_USER,
        action="ai.question",
        resource="ai_chatbot",
        outcome="success",
        details={
            **prompt_meta,
            "prompt": raw_prompt,
            "api_key": "AIzaSecretApiKeyShouldBeRedacted1234",
            "password": "PlaintextPassword99!",
            "reset_token": "raw-reset-token-abc123",
            "email": "user_alpha@bank.eu",
            "surname": "Hargrave",
            "customer_id": "15634602",
            "note": "Using token sk-testsecretvalue987654",
        },
    )
    events = read_audit_events(caller_user_id="user_alpha", caller_role=ROLE_USER)
    dumped = json.dumps(events)
    for forbidden in (
        "AIzaSecretApiKeyShouldBeRedacted1234",
        "PlaintextPassword99!",
        "raw-reset-token-abc123",
        "user_alpha@bank.eu",
        "sk-testsecretvalue987654",
        "Hargrave",
        "15634602",
        raw_prompt,
    ):
        assert forbidden not in dumped
    assert str(prompt_meta["prompt_length"]) in dumped
    assert prompt_meta["prompt_hash_prefix"] in dumped


def test_audit_user_isolation_and_retention_pruning() -> None:
    log_audit_event(
        user_id="user_a",
        role=ROLE_USER,
        action="auth.login",
        resource="auth_session",
        outcome="success",
    )
    log_audit_event(
        user_id="user_b",
        role=ROLE_USER,
        action="dataset.upload",
        resource="secret_bank_b.csv",
        outcome="success",
    )

    events_a = read_audit_events(caller_user_id="user_a", caller_role=ROLE_USER)
    assert len(events_a) == 1
    assert events_a[0]["user_id"] == "user_a"
    assert "secret_bank_b.csv" not in json.dumps(events_a)

    # Cross-user audit read must raise AuthorizationError.
    with pytest.raises(AuthorizationError):
        read_audit_events(caller_user_id="user_a", target_user_id="user_b", caller_role=ROLE_USER)

    # Age first entry > 120 days and verify pruning re-anchors hash chain cleanly.
    old_ts = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
    with db_connection(write_transaction=True) as conn:
        conn.execute("UPDATE audit_events SET timestamp = ? WHERE user_id = 'user_a'", (old_ts,))

    pruned = prune_expired_logs(retention_days=90)
    assert pruned == {"kept": 1, "removed": 1}
    assert verify_audit_log_integrity()["valid"] is True
    assert len(read_audit_events(caller_user_id="user_b", caller_role=ROLE_USER)) == 1


def test_mcp_tool_invocations_and_denials_are_audited() -> None:
    ok_res = mcp_tools.get_overall_churn(caller_role=ROLE_USER)
    assert ok_res["status"] == "ok"

    denied_res = mcp_tools.get_overall_churn(caller_role="Admin")
    assert denied_res["status"] == "error"

    events = read_audit_events(caller_user_id="mcp_client", caller_role=ROLE_USER)
    actions = {(e["action"], e["resource"], e["outcome"]) for e in events}
    assert ("mcp.tool_invoke", "mcp:get_overall_churn", "success") in actions
    assert ("authz.denied", "mcp:get_overall_churn", "failure") in actions
