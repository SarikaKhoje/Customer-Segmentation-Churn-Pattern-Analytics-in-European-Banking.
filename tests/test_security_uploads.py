"""Phase 6 security tests for upload magic bytes, size limits, traversal, formulas, and isolation."""

from __future__ import annotations

import io
import zipfile

import pandas as pd
import pytest

from security.auth import create_user_account
from security.dataset_store import load_active_dataset_for_user, save_and_activate_dataset
from security.upload_guard import (
    UploadSecurityError,
    sanitize_csv_cell,
    sanitize_dataframe_for_export,
    sanitize_upload_filename,
    validate_upload_bytes,
)
from src.data_loader import DataLoadError, load_dataset


def test_malicious_filenames_and_path_traversal_rejected() -> None:
    for bad_name in (
        "",
        "../../etc/passwd.csv",
        "..\\..\\secret.xlsx",
        "dir/sub/file.csv",
        "bad\x00.csv",
        "evil|pipe.csv",
        "script.py",
    ):
        with pytest.raises(UploadSecurityError):
            sanitize_upload_filename(bad_name)


def test_magic_byte_signature_and_macro_rejection() -> None:
    # EXE header disguised as CSV
    with pytest.raises(UploadSecurityError):
        validate_upload_bytes(b"MZ\x90\x00malicious", "fake.csv")

    # Null bytes inside CSV
    with pytest.raises(UploadSecurityError):
        validate_upload_bytes(b"col1,col2\n\x00val1,val2", "nulls.csv")

    # Plain text disguised as XLSX
    with pytest.raises(UploadSecurityError):
        validate_upload_bytes(b"Year,CustomerId\n2025,1001", "fake.xlsx")

    # Plain text disguised as XLS
    with pytest.raises(UploadSecurityError):
        validate_upload_bytes(b"Year,CustomerId\n2025,1001", "fake.xls")

    # XLSX containing VBA macro binary must be rejected
    macro_buf = io.BytesIO()
    with zipfile.ZipFile(macro_buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("xl/workbook.xml", "<workbook/>")
        zf.writestr("xl/vbaProject.bin", b"macro-payload")
    with pytest.raises(UploadSecurityError, match="macro-enabled"):
        validate_upload_bytes(macro_buf.getvalue(), "macro_workbook.xlsx")


def test_oversized_upload_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHURN_MAX_UPLOAD_BYTES", "64")
    oversized = b"Year,CustomerId\n" + (b"2025,1001\n" * 20)

    with pytest.raises(UploadSecurityError, match="exceeds maximum"):
        validate_upload_bytes(oversized, "too_big.csv")

    with pytest.raises(DataLoadError, match="exceeds maximum"):
        load_dataset(io.BytesIO(oversized), file_name="too_big.csv")


def test_formula_injection_sanitization() -> None:
    assert sanitize_csv_cell("=CMD|'/C calc'!A0") == "'=CMD|'/C calc'!A0"
    assert sanitize_csv_cell("+1+1") == "'+1+1"
    assert sanitize_csv_cell("-2+3") == "'-2+3"
    assert sanitize_csv_cell("@SUM(A1:A2)") == "'@SUM(A1:A2)"
    assert sanitize_csv_cell("\t=1+1") == "'\t=1+1"
    assert sanitize_csv_cell("France") == "France"
    assert sanitize_csv_cell(1250.5) == 1250.5

    df = pd.DataFrame(
        {
            "Geography": ["=HYPERLINK(\"http://evil\")", "Germany"],
            "Balance": [1000.0, 2000.0],
        }
    )
    safe = sanitize_dataframe_for_export(df)
    assert safe.loc[0, "Geography"].startswith("'=")
    assert safe.loc[1, "Geography"] == "Germany"
    assert safe.loc[0, "Balance"] == 1000.0


def test_per_user_dataset_directory_isolation() -> None:
    user_a = create_user_account(
        full_name="Team A",
        email="team_a@bank.eu",
        password="StrongUser!2026",
        confirm_password="StrongUser!2026",
    )
    user_b = create_user_account(
        full_name="Team B",
        email="team_b@bank.eu",
        password="StrongUser!2026",
        confirm_password="StrongUser!2026",
    )

    valid_row = (
        "Year,CustomerId,Surname,CreditScore,Geography,Gender,Age,Tenure,Balance,"
        "NumOfProducts,HasCrCard,IsActiveMember,EstimatedSalary,Exited\n"
    )
    csv_a = (valid_row + "2025,1001,Dupont,650,France,Female,35,4,85000,2,1,1,72000,0\n").encode("utf-8")
    csv_b = (valid_row + "2025,2002,Schmidt,540,Germany,Male,52,1,125000,1,1,0,95000,1\n").encode("utf-8")

    _, rec_a, val_a = save_and_activate_dataset(
        user_id=user_a["user_id"],
        file_bytes=csv_a,
        original_filename="team_a.csv",
    )
    _, rec_b, val_b = save_and_activate_dataset(
        user_id=user_b["user_id"],
        file_bytes=csv_b,
        original_filename="team_b.csv",
    )
    assert val_a.is_valid and val_b.is_valid
    assert rec_a is not None and rec_b is not None

    loaded_a = load_active_dataset_for_user(user_a["user_id"])
    loaded_b = load_active_dataset_for_user(user_b["user_id"])
    assert loaded_a is not None and loaded_b is not None
    assert int(loaded_a[0].iloc[0]["CustomerId"]) == 1001
    assert int(loaded_b[0].iloc[0]["CustomerId"]) == 2002


def test_malformed_csv_rejected() -> None:
    malformed_csv = b'Year,CustomerId,Surname\n2025,1001,"Unclosed quote\n2025,1002,Smith'
    with pytest.raises(DataLoadError, match="Failed to read"):
        load_dataset(io.BytesIO(malformed_csv), file_name="broken.csv")
