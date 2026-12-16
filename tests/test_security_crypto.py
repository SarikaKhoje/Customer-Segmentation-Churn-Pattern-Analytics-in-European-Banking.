"""Phase 3 security tests for AES-256-GCM encryption at rest, secrets, and TLS validation."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import pytest

from ai_assistant.mcp_bridge import call_mcp_tool
from security.auth import create_user, load_users
from security.authz import ROLE_MANAGER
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


def test_aes256_gcm_roundtrip_and_tamper_detection(tmp_path: Path) -> None:
    key = parse_aes256_key("strong-passphrase-for-aes256-gcm")
    assert len(key) == 32

    plaintext = b"Sensitive banking dataset bytes"
    blob1 = encrypt_bytes(plaintext, key=key, associated_data=b".csv")
    blob2 = encrypt_bytes(plaintext, key=key, associated_data=b".csv")
    assert blob1 != blob2  # Random 96-bit nonce per encryption
    assert is_encrypted_payload(blob1) is True
    assert plaintext not in blob1

    assert decrypt_bytes(blob1, key=key, associated_data=b".csv") == plaintext

    # Wrong AAD or tampered ciphertext or wrong key must fail authentication.
    with pytest.raises(EncryptionError):
        decrypt_bytes(blob1, key=key, associated_data=b".xlsx")
    with pytest.raises(EncryptionError):
        decrypt_bytes(blob1[:-1] + bytes([blob1[-1] ^ 0xFF]), key=key, associated_data=b".csv")
    with pytest.raises(EncryptionError):
        decrypt_bytes(blob1, key=parse_aes256_key("wrong-key"), associated_data=b".csv")

    enc_path = tmp_path / "secret.enc"
    write_encrypted_file(enc_path, plaintext, key=key)
    assert read_encrypted_file(enc_path, key=key) == plaintext


def test_encrypted_user_store_at_rest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    users_file = tmp_path / "users.json"
    monkeypatch.setenv(ENCRYPTION_KEY_ENV_VAR, "64" * 32)  # 64-char hex 256-bit key

    create_user("mgr", "ManagerPass!2026", ROLE_MANAGER, users_file=users_file)
    disk_bytes = users_file.read_bytes()
    assert is_encrypted_payload(disk_bytes) is True
    assert b"mgr" not in disk_bytes
    assert b"Bank Manager" not in disk_bytes

    loaded = load_users(users_file)
    assert loaded["mgr"]["role"] == ROLE_MANAGER


def test_mcp_reads_aes256_encrypted_staged_upload_without_plaintext_on_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ENCRYPTION_KEY_ENV_VAR, "staging-secret-key-2026")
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
    enc_path = tmp_path / "active_upload_demo.csv.enc"
    write_encrypted_file(enc_path, csv_bytes, associated_data=b".csv")

    raw_disk = enc_path.read_bytes()
    assert b"EncryptedSurnameTest" not in raw_disk
    assert b"77001122" not in raw_disk

    res = call_mcp_tool("get_overall_churn", dataset_path=enc_path, caller_role=ROLE_MANAGER)
    assert res["status"] == "ok"
    assert res["kpis"]["total_customers"] == 2
    assert res["kpis"]["overall_churn_rate_pct"] == 50.0


def test_tls_endpoint_validation() -> None:
    assert validate_tls_endpoint("https://generativelanguage.googleapis.com/v1beta/openai/") is True
    assert validate_tls_endpoint("http://localhost:11434/v1") is True
    assert validate_tls_endpoint("http://127.0.0.1:8080/v1") is True
    assert validate_tls_endpoint("http://external.untrusted.example/v1") is False
    assert validate_tls_endpoint("ftp://files.example.com") is False
