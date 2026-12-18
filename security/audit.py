"""Tamper-evident, user-isolated, privacy-preserving audit logging backed by SQLite."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from security.authz import ROLE_USER, authorize_action, authorize_resource_ownership
from security.database import db_connection

AUDIT_RETENTION_DAYS_ENV_VAR = "CHURN_AUDIT_RETENTION_DAYS"
DEFAULT_RETENTION_DAYS = 90

_SENSITIVE_KEY_TOKENS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "surname",
    "customer_id",
    "customerid",
    "prompt",
    "raw_records",
    "raw_data",
    "email",
    "smtp",
)

_SECRET_VALUE_PATTERNS = (
    re.compile(r"AIza[0-9A-Za-z_-]{16,}"),
    re.compile(r"sk-[0-9A-Za-z_-]{12,}"),
    re.compile(r"(?i)bearer\s+[0-9A-Za-z._-]{8,}"),
)


def new_correlation_id() -> str:
    """Generate a unique request/correlation ID for tracing related audit events."""
    return secrets.token_hex(8)


def get_retention_days() -> int:
    """Return configured log retention window in days (default: 90)."""
    raw = os.environ.get(AUDIT_RETENTION_DAYS_ENV_VAR, "").strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return DEFAULT_RETENTION_DAYS


def _redact_string(value: str) -> str:
    cleaned = value
    for pattern in _SECRET_VALUE_PATTERNS:
        cleaned = pattern.sub("[REDACTED_SECRET]", cleaned)
    return cleaned


def sanitize_audit_details(details: dict[str, Any] | None) -> dict[str, Any]:
    """Strip sensitive fields, secrets, PII, reset tokens, emails, and raw prompt text."""
    if not details:
        return {}
    sanitized: dict[str, Any] = {}
    for raw_key, value in details.items():
        key = str(raw_key)
        lowered = key.lower()
        if any(tok in lowered for tok in _SENSITIVE_KEY_TOKENS):
            if lowered not in {"prompt_length", "prompt_hash_prefix"}:
                sanitized[key] = "[REDACTED_POLICY]"
                continue
        if isinstance(value, dict):
            sanitized[key] = sanitize_audit_details(value)
        elif isinstance(value, list):
            sanitized[key] = [
                _redact_string(str(item)) if not isinstance(item, dict) else sanitize_audit_details(item)
                for item in value[:20]
            ]
        elif isinstance(value, str):
            sanitized[key] = _redact_string(value[:200])
        else:
            sanitized[key] = value
    return sanitized


def summarize_prompt_metadata(prompt: str) -> dict[str, Any]:
    """Return privacy-safe prompt metadata without storing raw user prompt text."""
    text = (prompt or "").strip()
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]
    return {
        "prompt_length": len(text),
        "prompt_hash_prefix": digest,
    }


def _compute_entry_hash(event_without_hash: dict[str, Any]) -> str:
    canonical = json.dumps(event_without_hash, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def log_audit_event(
    *,
    user_id: str | None,
    role: str | None,
    action: str,
    resource: str,
    outcome: str,
    correlation_id: str | None = None,
    details: dict[str, Any] | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Append a tamper-evident, sanitized audit event into SQLite with hash chaining."""
    if outcome not in {"success", "failure"}:
        raise ValueError("Audit event outcome must be 'success' or 'failure'.")

    clean_uid = _redact_string((user_id or "anonymous").strip() or "anonymous")
    clean_role = (role or "anonymous").strip() or "anonymous"
    if clean_role not in {ROLE_USER, "anonymous", "system"}:
        clean_role = ROLE_USER
    clean_details = sanitize_audit_details(details)
    timestamp = datetime.now(timezone.utc).isoformat()
    corr = correlation_id or new_correlation_id()
    clean_action = action.strip()
    clean_resource = _redact_string(resource.strip())

    with db_connection(db_path, write_transaction=True) as conn:
        last_row = conn.execute(
            "SELECT entry_hash FROM audit_events ORDER BY event_id DESC LIMIT 1"
        ).fetchone()
        prev_hash = str(last_row["entry_hash"]) if last_row is not None else "GENESIS"
        base_event: dict[str, Any] = {
            "timestamp": timestamp,
            "correlation_id": corr,
            "user_id": clean_uid,
            "role": clean_role,
            "action": clean_action,
            "resource": clean_resource,
            "outcome": outcome,
            "details": clean_details,
            "prev_hash": prev_hash,
        }
        entry_hash = _compute_entry_hash(base_event)
        conn.execute(
            """
            INSERT INTO audit_events (
                timestamp, correlation_id, user_id, role, action,
                resource, outcome, details_json, prev_hash, entry_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                corr,
                clean_uid,
                clean_role,
                clean_action,
                clean_resource,
                outcome,
                json.dumps(clean_details, sort_keys=True),
                prev_hash,
                entry_hash,
            ),
        )
    return {**base_event, "entry_hash": entry_hash}


def verify_audit_log_integrity(db_path: str | Path | None = None) -> dict[str, Any]:
    """Verify SHA-256 hash-chain continuity across stored audit events."""
    with db_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT timestamp, correlation_id, user_id, role, action, resource,
                   outcome, details_json, prev_hash, entry_hash
            FROM audit_events
            ORDER BY event_id ASC
            """
        ).fetchall()

    if not rows:
        return {"valid": True, "entries_checked": 0, "error": None}

    expected_prev = "GENESIS"
    for idx, row in enumerate(rows):
        if str(row["prev_hash"]) != expected_prev:
            return {
                "valid": False,
                "entries_checked": idx,
                "error": f"Hash chain break at entry index {idx}.",
            }
        body = {
            "timestamp": str(row["timestamp"]),
            "correlation_id": str(row["correlation_id"]),
            "user_id": str(row["user_id"]),
            "role": str(row["role"]),
            "action": str(row["action"]),
            "resource": str(row["resource"]),
            "outcome": str(row["outcome"]),
            "details": json.loads(str(row["details_json"])),
            "prev_hash": str(row["prev_hash"]),
        }
        stored_hash = str(row["entry_hash"])
        if _compute_entry_hash(body) != stored_hash:
            return {
                "valid": False,
                "entries_checked": idx,
                "error": f"Entry hash mismatch (tampering detected) at index {idx}.",
            }
        expected_prev = stored_hash

    return {"valid": True, "entries_checked": len(rows), "error": None}


def read_audit_events(
    *,
    caller_user_id: str,
    target_user_id: str | None = None,
    caller_role: str | None = ROLE_USER,
    limit: int = 200,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Return newest-first audit events strictly belonging to the authenticated caller."""
    authorize_action(caller_role, "view_own_security_audit")
    requested_uid = target_user_id if target_user_id is not None else caller_user_id
    authorize_resource_ownership(caller_user_id, requested_uid, resource_label="audit log")

    with db_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT timestamp, correlation_id, user_id, role, action,
                   resource, outcome, details_json, prev_hash, entry_hash
            FROM audit_events
            WHERE user_id = ?
            ORDER BY event_id DESC
            LIMIT ?
            """,
            (caller_user_id, max(1, int(limit))),
        ).fetchall()

    return [
        {
            "timestamp": str(r["timestamp"]),
            "correlation_id": str(r["correlation_id"]),
            "user_id": str(r["user_id"]),
            "role": str(r["role"]),
            "action": str(r["action"]),
            "resource": str(r["resource"]),
            "outcome": str(r["outcome"]),
            "details": json.loads(str(r["details_json"])),
            "prev_hash": str(r["prev_hash"]),
            "entry_hash": str(r["entry_hash"]),
        }
        for r in rows
    ]


def prune_expired_logs(
    *,
    retention_days: int | None = None,
    db_path: str | Path | None = None,
) -> dict[str, int]:
    """Server-side retention pruning that re-anchors the SHA-256 hash chain cleanly."""
    days = retention_days if retention_days is not None else get_retention_days()
    if days <= 0:
        raise ValueError("retention_days must be positive.")
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)

    with db_connection(db_path, write_transaction=True) as conn:
        rows = conn.execute(
            """
            SELECT event_id, timestamp, correlation_id, user_id, role, action,
                   resource, outcome, details_json
            FROM audit_events
            ORDER BY event_id ASC
            """
        ).fetchall()
        kept: list[dict[str, Any]] = []
        removed = 0
        for r in rows:
            try:
                ts = datetime.fromisoformat(str(r["timestamp"]))
            except ValueError:
                removed += 1
                continue
            if ts >= cutoff:
                kept.append(dict(r))
            else:
                removed += 1

        if removed > 0:
            conn.execute("DELETE FROM audit_events;")
            prev_hash = "GENESIS"
            for r in kept:
                body = {
                    "timestamp": str(r["timestamp"]),
                    "correlation_id": str(r["correlation_id"]),
                    "user_id": str(r["user_id"]),
                    "role": str(r["role"]),
                    "action": str(r["action"]),
                    "resource": str(r["resource"]),
                    "outcome": str(r["outcome"]),
                    "details": json.loads(str(r["details_json"])),
                    "prev_hash": prev_hash,
                }
                entry_hash = _compute_entry_hash(body)
                conn.execute(
                    """
                    INSERT INTO audit_events (
                        timestamp, correlation_id, user_id, role, action,
                        resource, outcome, details_json, prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        body["timestamp"],
                        body["correlation_id"],
                        body["user_id"],
                        body["role"],
                        body["action"],
                        body["resource"],
                        body["outcome"],
                        str(r["details_json"]),
                        prev_hash,
                        entry_hash,
                    ),
                )
                prev_hash = entry_hash

    return {"kept": len(kept), "removed": removed}
