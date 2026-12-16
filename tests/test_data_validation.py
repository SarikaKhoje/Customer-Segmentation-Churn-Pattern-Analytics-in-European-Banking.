"""Tests for dataset loading (CSV, Excel, streams) and schema/quality validation."""

from __future__ import annotations

import io
from pathlib import Path

import pandas as pd
import pytest

from src.data_loader import DEFAULT_DATASET_PATH, DataLoadError, load_dataset
from src.validation import REQUIRED_COLUMNS, validate_dataset


def _make_valid_df() -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "Year": 2025,
                "CustomerId": 1001,
                "Surname": "Dupont",
                "CreditScore": 650,
                "Geography": "France",
                "Gender": "Female",
                "Age": 35,
                "Tenure": 4,
                "Balance": 85000.0,
                "NumOfProducts": 2,
                "HasCrCard": 1,
                "IsActiveMember": 1,
                "EstimatedSalary": 72000.0,
                "Exited": 0,
            },
            {
                "Year": 2025,
                "CustomerId": 1002,
                "Surname": "Schmidt",
                "CreditScore": 540,
                "Geography": "Germany",
                "Gender": "Male",
                "Age": 52,
                "Tenure": 1,
                "Balance": 125000.0,
                "NumOfProducts": 1,
                "HasCrCard": 1,
                "IsActiveMember": 0,
                "EstimatedSalary": 95000.0,
                "Exited": 1,
            },
        ]
    )


def test_load_default_dataset_and_validate() -> None:
    df, meta = load_dataset(DEFAULT_DATASET_PATH)
    assert meta["row_count"] == 10000
    assert meta["column_count"] == 14
    result = validate_dataset(df)
    assert result.is_valid is True
    assert result.errors == []
    assert result.summary["duplicate_customer_ids"] == 0
    assert result.summary["missing_values_total"] == 0


def test_load_uploaded_csv_and_xlsx_streams() -> None:
    sample_df = _make_valid_df()

    csv_buf = io.BytesIO(sample_df.to_csv(index=False).encode("utf-8"))
    csv_df, csv_meta = load_dataset(csv_buf, file_name="upload.csv")
    assert csv_meta["file_format"] == "CSV"
    assert validate_dataset(csv_df).is_valid is True

    xlsx_buf = io.BytesIO()
    sample_df.to_excel(xlsx_buf, index=False, engine="openpyxl")
    xlsx_buf.seek(0)
    xlsx_df, xlsx_meta = load_dataset(xlsx_buf, file_name="upload.xlsx")
    assert xlsx_meta["file_format"] == "XLSX"
    assert validate_dataset(xlsx_df).is_valid is True


def test_load_unsupported_extension_raises() -> None:
    with pytest.raises(DataLoadError):
        load_dataset(io.BytesIO(b"{}"), file_name="customers.json")


def test_load_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(DataLoadError):
        load_dataset(tmp_path / "does_not_exist.csv")


def test_empty_dataset_fails_validation() -> None:
    empty_csv = io.BytesIO(b"")
    df, _ = load_dataset(empty_csv, file_name="empty.csv")
    result = validate_dataset(df)
    assert result.is_valid is False
    assert any("empty" in err.lower() for err in result.errors)

    header_only_df = pd.DataFrame(columns=REQUIRED_COLUMNS)
    header_result = validate_dataset(header_only_df)
    assert header_result.is_valid is False


def test_missing_required_column_fails() -> None:
    df = _make_valid_df().drop(columns=["Balance"])
    result = validate_dataset(df)
    assert result.is_valid is False
    assert any("Balance" in err for err in result.errors)


def test_missing_values_fail_validation() -> None:
    df = _make_valid_df()
    df.loc[0, "CreditScore"] = None
    result = validate_dataset(df)
    assert result.is_valid is False
    assert any("CreditScore" in err for err in result.errors)


def test_duplicate_customer_ids_fail_validation() -> None:
    df = _make_valid_df()
    df.loc[1, "CustomerId"] = 1001
    result = validate_dataset(df)
    assert result.is_valid is False
    assert any("Duplicate CustomerId" in err for err in result.errors)


def test_invalid_categorical_values_fail_validation() -> None:
    df_geo = _make_valid_df()
    df_geo.loc[0, "Geography"] = "Atlantis"
    geo_res = validate_dataset(df_geo)
    assert geo_res.is_valid is False
    assert any("Geography" in err for err in geo_res.errors)

    df_gender = _make_valid_df()
    df_gender.loc[1, "Gender"] = "Unknown"
    gender_res = validate_dataset(df_gender)
    assert gender_res.is_valid is False
    assert any("Gender" in err for err in gender_res.errors)


def test_invalid_binary_and_range_values_fail_validation() -> None:
    df = _make_valid_df()
    df.loc[0, "Exited"] = 2
    df.loc[1, "Balance"] = -50.0
    result = validate_dataset(df)
    assert result.is_valid is False
    assert any("Exited" in err for err in result.errors)
    assert any("Balance" in err for err in result.errors)
