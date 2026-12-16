"""Phase 6 security tests for upload magic bytes, size limits, traversal, formulas, and isolation."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pandas as pd
import pytest

from app import STAGED_UPLOAD_DIR, _cleanup_staged_uploads, _stage_validated_upload
from security.upload_guard import (
    UploadSecurityError,
    sanitize_csv_cell,
    sanitize_dataframe_for_export,
    sanitize_upload_filename,
    validate_upload_bytes,
    verify_upload_ownership,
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


def test_per_user_staged_upload_isolation_and_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.STAGED_UPLOAD_DIR", tmp_path)
    csv_a = b"Year,CustomerId\n2025,1001\n"
    csv_b = b"Year,CustomerId\n2025,2002\n"

    path_a = _stage_validated_upload(csv_a, "team_a.csv", "aaaa1111bbbb2222", session_id="sess_user_a")
    path_b = _stage_validated_upload(csv_b, "team_b.csv", "cccc3333dddd4444", session_id="sess_user_b")

    assert path_a.exists()
    assert path_b.exists()
    assert verify_upload_ownership(path_a, "sess_user_a") is True
    assert verify_upload_ownership(path_a, "sess_user_b") is False

    # Cleaning up User A's uploads must not remove User B's staged upload.
    _cleanup_staged_uploads(keep_path=None, session_id="sess_user_a")
    assert not path_a.exists()
    assert path_b.exists()

    _cleanup_staged_uploads(keep_path=None, session_id="sess_user_b")
    assert not path_b.exists()
    assert STAGED_UPLOAD_DIR is not None


def test_malformed_csv_rejected() -> None:
    malformed_csv = b'Year,CustomerId,Surname\n2025,1001,"Unclosed quote\n2025,1002,Smith'
    with pytest.raises(DataLoadError, match="Failed to read"):
        load_dataset(io.BytesIO(malformed_csv), file_name="broken.csv")
