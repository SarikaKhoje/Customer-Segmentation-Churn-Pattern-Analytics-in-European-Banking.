"""Shared pytest fixtures isolating audit log output from real workspace files."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def isolated_audit_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Route audit logs during automated tests to a per-test temporary JSONL file."""
    monkeypatch.setenv("CHURN_AUDIT_LOG_FILE", str(tmp_path / "audit.jsonl"))
