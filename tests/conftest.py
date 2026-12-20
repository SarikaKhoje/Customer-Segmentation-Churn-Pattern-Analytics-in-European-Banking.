"""Shared pytest fixtures isolating DB, user datasets, keys, and legacy files per test."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def isolated_storage_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Isolate SQLite DB, user dataset blobs, dataset key, and legacy users file per test."""
    monkeypatch.setenv("CHURN_DB_PATH", str(tmp_path / "app.db"))
    monkeypatch.setenv("CHURN_USER_DATASETS_DIR", str(tmp_path / "user_datasets"))
    monkeypatch.setenv("CHURN_DATASET_KEY_FILE", str(tmp_path / ".dataset_master.key"))
    monkeypatch.setenv("CHURN_USERS_FILE", str(tmp_path / "legacy_users.json"))

    from security.auth import clear_reset_rate_limits

    clear_reset_rate_limits()
