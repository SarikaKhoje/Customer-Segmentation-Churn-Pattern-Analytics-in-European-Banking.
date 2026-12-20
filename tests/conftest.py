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

    import smtplib
    import streamlit as st

    # Prevent real .env / ~/.streamlit/secrets.toml SMTP credentials or real network emails in tests.
    for smtp_var in (
        "CHURN_SMTP_HOST",
        "SMTP_HOST",
        "CHURN_SMTP_PORT",
        "SMTP_PORT",
        "CHURN_SMTP_USERNAME",
        "SMTP_USERNAME",
        "CHURN_SMTP_PASSWORD",
        "SMTP_PASSWORD",
        "CHURN_SMTP_FROM",
        "SMTP_FROM_EMAIL",
        "SMTP_FROM",
        "CHURN_SMTP_USE_TLS",
        "SMTP_USE_TLS",
        "CHURN_APP_BASE_URL",
        "APP_BASE_URL",
    ):
        monkeypatch.setenv(smtp_var, "")

    monkeypatch.setattr(st.secrets, "_file_paths", [])
    monkeypatch.setattr(st.secrets, "_secrets", {})

    def _block_real_smtp(*_args, **_kwargs):
        raise RuntimeError("Real SMTP network calls are disabled during automated tests.")

    monkeypatch.setattr(smtplib, "SMTP", _block_real_smtp)
    monkeypatch.setattr(smtplib, "SMTP_SSL", _block_real_smtp)

    from security.auth import clear_reset_rate_limits

    clear_reset_rate_limits()
