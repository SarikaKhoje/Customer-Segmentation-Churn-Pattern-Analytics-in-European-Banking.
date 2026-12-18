"""Security tests for AES-256-GCM encryption at rest, persistent dataset key, and TLS."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import pytest

from ai_assistant.mcp_bridge import call_mcp_tool
from security.auth import create_user_account
from security.authz import ROLE_USER
from security.crypto import (
    ENCRYPTION_KEY_ENV_VAR,
    EncryptionError,
    decrypt_bytes,
    encrypt_bytes,
    is_encrypted_payload,
    parse_aes256_key,
    read_encrypted_file,
    validate_tls_endpoint,
    write_encrypted_file,
)
from security.dataset_store import save_and_activate_dataset


def test_aes256_gcm_roundtrip_and_tamper_detection(tmp_path: Path) -> None:
    key = parse_aes256_key("strong-passphrase-for-aes256-gcm")
    assert len(key) == 32

    plaintext = b"Sensitive banking dataset bytes"
    blob1 = encrypt_bytes(plaintext, key=key, associated_data=b".csv")
    blob2 = encrypt_bytes(plaintext, key=key, associated_data=b".csv")
    assert blob1 != blob2
    assert is_encrypted_payload(blob1) is True
    assert plaintext not in blob1
    assert decrypt_bytes(blob1, key=key, associated_data=b".csv") == plaintext

    with pytest.raises(EncryptionError):
        decrypt_bytes(blob1, key=key, associated_data=b".xlsx")
    with pytest.raises(EncryptionError):
        decrypt_bytes(blob1[:-1] + bytes([blob1[-1] ^ 0xFF]), key=key, associated_data=b".csv")
    with pytest.raises(EncryptionError):
        decrypt_bytes(blob1, key=parse_aes256_key("wrong-key"), associated_data=b".csv")

    enc_path = tmp_path / "secret.enc"
    write_encrypted_file(enc_path, plaintext, key=key)
    assert read_encrypted_file(enc_path, key=key) == plaintext


def test_mcp_reads_aes256_encrypted_user_dataset_without_plaintext_on_disk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(ENCRYPTION_KEY_ENV_VAR, "staging-secret-key-2026")
    user = create_user_account(
        full_name="Crypto Tester",
        email="crypto@bank.eu",
        password="StrongUser!2026",
        confirm_password="StrongUser!2026",
    )
    df = pd.DataFrame(
        [
            {
                "Year": 2025,
                "CustomerId": 77001122,
                "Surname": "EncryptedSurnameTest",
                "CreditScore": 660,
                "Geography": "Germany",
                "Gender": "Female",
                "Age": 49,
                "Tenure": 3,
                "Balance": 135000.0,
                "NumOfProducts": 1,
                "HasCrCard": 1,
                "IsActiveMember": 0,
                "EstimatedSalary": 92000.0,
                "Exited": 1,
            },
            {
                "Year": 2025,
                "CustomerId": 77003344,
                "Surname": "RetainedEncrypted",
                "CreditScore": 710,
                "Geography": "France",
                "Gender": "Male",
                "Age": 34,
                "Tenure": 5,
                "Balance": 0.0,
                "NumOfProducts": 2,
                "HasCrCard": 1,
                "IsActiveMember": 1,
                "EstimatedSalary": 78000.0,
                "Exited": 0,
            },
        ]
    )
    csv_bytes = df.to_csv(index=False).encode("utf-8")
    _, rec, validation = save_and_activate_dataset(
        user_id=user["user_id"],
        file_bytes=csv_bytes,
        original_filename="encrypted_portfolio.csv",
    )
    assert validation.is_valid and rec is not None

    import os

    blob_files = list((Path(os.environ["CHURN_USER_DATASETS_DIR"]) / user["user_id"]).glob("*.enc"))
    assert len(blob_files) == 1
    raw_disk = blob_files[0].read_bytes()
    assert is_encrypted_payload(raw_disk) is True
    assert b"EncryptedSurnameTest" not in raw_disk
    assert b"77001122" not in raw_disk

    res = call_mcp_tool(
        "get_overall_churn",
        caller_role=ROLE_USER,
        caller_id=user["user_id"],
        dataset_id=rec.dataset_id,
    )
    assert res["status"] == "ok"
    assert res["kpis"]["total_customers"] == 2
    assert res["kpis"]["overall_churn_rate_pct"] == 50.0


def test_tls_endpoint_validation() -> None:
    assert validate_tls_endpoint("https://generativelanguage.googleapis.com/v1beta/openai/") is True
    assert validate_tls_endpoint("http://localhost:11434/v1") is True
    assert validate_tls_endpoint("http://127.0.0.1:8080/v1") is True
    assert validate_tls_endpoint("http://external.untrusted.example/v1") is False
    assert validate_tls_endpoint("ftp://files.example.com") is False
