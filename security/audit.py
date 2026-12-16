"""Tamper-evident, privacy-preserving audit logging for authentication, data, AI, and MCP."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from security.authz import authorize_action

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_AUDIT_LOG_FILE = PROJECT_ROOT / "data" / "audit" / "audit.jsonl"
AUDIT_LOG_ENV_VAR = "CHURN_AUDIT_LOG_FILE"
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
)

_SECRET_VALUE_PATTERNS = (
    re.compile(r"AIza[0-9A-Za-z_-]{16,}"),
    re.compile(r"sk-[0-9A-Za-z_-]{12,}"),
    re.compile(r"(?i)bearer\s+[0-9A-Za-z._-]{8,}"),
)


def new_correlation_id() -> str:
    """Generate a unique request/correlation ID for tracing related audit events."""
    return secrets.token_hex(8)


def resolve_audit_log_path(log_file: str | Path | None = None) -> Path:
    """Resolve the audit JSONL path from explicit override, env var, or default."""
    if log_file is not None:
        return Path(log_file).expanduser().resolve()
    env_path = os.environ.get(AUDIT_LOG_ENV_VAR, "").strip()
    if env_path:
        return Path(env_path).expanduser().resolve()
    return DEFAULT_AUDIT_LOG_FILE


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
    """Strip sensitive fields, secrets, PII, and raw prompt text from audit metadata."""
    if not details:
        return {}
    sanitized: dict[str, Any] = {}
    for raw_key, value in details.items():
        key = str(raw_key)
        lowered = key.lower()
        if any(tok in lowered for tok in _SENSITIVE_KEY_TOKENS):
            # Allow strictly non-sensitive prompt metadata like prompt_length / prompt_hash_prefix.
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


def _read_raw_entries(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    entries: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        entries.append(json.loads(stripped))
    return entries


def log_audit_event(
    *,
    user_id: str | None,
    role: str | None,
    action: str,
    resource: str,
    outcome: str,
    correlation_id: str | None = None,
    details: dict[str, Any] | None = None,
    log_file: str | Path | None = None,
) -> dict[str, Any]:
    """Append a tamper-evident, sanitized audit event to the JSONL audit log."""
    if outcome not in {"success", "failure"}:
        raise ValueError("Audit event outcome must be 'success' or 'failure'.")

    path = resolve_audit_log_path(log_file)
    path.parent.mkdir(parents=True, exist_ok=True)

    existing = _read_raw_entries(path)
    prev_hash = existing[-1]["entry_hash"] if existing else "GENESIS"

    base_event: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "correlation_id": correlation_id or new_correlation_id(),
        "user_id": _redact_string((user_id or "anonymous").strip() or "anonymous"),
        "role": (role or "anonymous").strip() or "anonymous",
        "action": action.strip(),
        "resource": _redact_string(resource.strip()),
        "outcome": outcome,
        "details": sanitize_audit_details(details),
        "prev_hash": prev_hash,
    }
    entry = {**base_event, "entry_hash": _compute_entry_hash(base_event)}

    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry


def verify_audit_log_integrity(log_file: str | Path | None = None) -> dict[str, Any]:
    """Verify hash-chain continuity across the entire audit log to detect tampering."""
    path = resolve_audit_log_path(log_file)
    if not path.exists():
        return {"valid": True, "entries_checked": 0, "error": None}

    try:
        entries = _read_raw_entries(path)
    except Exception as exc:
        return {"valid": False, "entries_checked": 0, "error": f"Malformed audit log: {exc}"}

    expected_prev = "GENESIS"
    for idx, entry in enumerate(entries):
        if entry.get("prev_hash") != expected_prev:
            return {
                "valid": False,
                "entries_checked": idx,
                "error": f"Hash chain break at entry index {idx}.",
            }
        stored_hash = entry.get("entry_hash")
        body = {k: v for k, v in entry.items() if k != "entry_hash"}
        if _compute_entry_hash(body) != stored_hash:
            return {
                "valid": False,
                "entries_checked": idx,
                "error": f"Entry hash mismatch (tampering detected) at index {idx}.",
            }
        expected_prev = stored_hash

    return {"valid": True, "entries_checked": len(entries), "error": None}


def read_audit_events(
    *,
    caller_role: str | None,
    limit: int = 200,
    log_file: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Return newest-first audit events, strictly restricted to Admin role."""
    authorize_action(caller_role, "view_security_audit")
    path = resolve_audit_log_path(log_file)
    entries = _read_raw_entries(path)
    if limit > 0:
        entries = entries[-limit:]
    return list(reversed(entries))


def prune_expired_logs(
    *,
    caller_role: str | None,
    retention_days: int | None = None,
    log_file: str | Path | None = None,
) -> dict[str, int]:
    """Enforce retention policy (Admin only) and re-anchor hash chain for kept entries."""
    authorize_action(caller_role, "view_security_audit")
    days = retention_days if retention_days is not None else get_retention_days()
    if days <= 0:
        raise ValueError("retention_days must be positive.")

    path = resolve_audit_log_path(log_file)
    entries = _read_raw_entries(path)
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)

    kept: list[dict[str, Any]] = []
    removed = 0
    for entry in entries:
        ts_raw = entry.get("timestamp", "")
        try:
            ts = datetime.fromisoformat(ts_raw)
        except ValueError:
            removed += 1
            continue
        if ts >= cutoff:
            kept.append(entry)
        else:
            removed += 1

    # Re-anchor remaining entries cleanly if older entries were pruned.
    if removed > 0:
        prev_hash = "GENESIS"
        rechained: list[dict[str, Any]] = []
        for entry in kept:
            body = {k: v for k, v in entry.items() if k != "entry_hash"}
            body["prev_hash"] = prev_hash
            new_hash = _compute_entry_hash(body)
            rechained.append({**body, "entry_hash": new_hash})
            prev_hash = new_hash

        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as handle:
            for item in rechained:
                handle.write(json.dumps(item, sort_keys=True) + "\n")

    return {"kept": len(kept), "removed": removed}
