"""Schema, data-type, categorical, and range validation for customer datasets."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import numpy as np
import pandas as pd

REQUIRED_COLUMNS: tuple[str, ...] = (
    "Year",
    "CustomerId",
    "Surname",
    "CreditScore",
    "Geography",
    "Gender",
    "Age",
    "Tenure",
    "Balance",
    "NumOfProducts",
    "HasCrCard",
    "IsActiveMember",
    "EstimatedSalary",
    "Exited",
)

NUMERIC_COLUMNS: tuple[str, ...] = (
    "Year",
    "CustomerId",
    "CreditScore",
    "Age",
    "Tenure",
    "Balance",
    "NumOfProducts",
    "HasCrCard",
    "IsActiveMember",
    "EstimatedSalary",
    "Exited",
)

INTEGER_COLUMNS: tuple[str, ...] = (
    "Year",
    "CustomerId",
    "CreditScore",
    "Age",
    "Tenure",
    "NumOfProducts",
    "HasCrCard",
    "IsActiveMember",
    "Exited",
)

BINARY_COLUMNS: tuple[str, ...] = (
    "HasCrCard",
    "IsActiveMember",
    "Exited",
)

STRING_COLUMNS: tuple[str, ...] = ("Surname", "Geography", "Gender")

ALLOWED_GEOGRAPHIES: frozenset[str] = frozenset({"France", "Germany", "Spain"})
ALLOWED_GENDERS: frozenset[str] = frozenset({"Male", "Female"})


@dataclass
class ValidationResult:
    """Structured outcome of dataset schema and quality validation."""

    is_valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)


def _check_missing_values(df: pd.DataFrame, columns: tuple[str, ...]) -> dict[str, int]:
    """Count nulls and blank strings across required columns."""
    missing: dict[str, int] = {}
    for col in columns:
        null_count = int(df[col].isna().sum())
        if col in STRING_COLUMNS:
            blank_count = int(
                df[col].dropna().astype(str).str.strip().eq("").sum()
            )
            total_missing = null_count + blank_count
        else:
            total_missing = null_count
        if total_missing > 0:
            missing[col] = total_missing
    return missing


def _coerce_numeric_series(series: pd.Series) -> tuple[pd.Series, int]:
    """Attempt numeric coercion and return (coerced_series, invalid_non_null_count)."""
    if pd.api.types.is_bool_dtype(series):
        return series.astype(float), len(series)
    non_null_mask = series.notna()
    coerced = pd.to_numeric(series, errors="coerce")
    invalid_count = int((non_null_mask & coerced.isna()).sum())
    return coerced, invalid_count


def _count_non_integer_values(series: pd.Series) -> int:
    """Count numeric values that have a fractional component."""
    valid = series.dropna()
    if valid.empty:
        return 0
    return int((~np.isclose(valid % 1, 0)).sum())


def _validate_numeric_ranges(
    numeric_df: pd.DataFrame,
    errors: list[str],
    warnings: list[str],
) -> None:
    """Validate domain bounds and binary constraints on parsed numeric columns."""
    for col in BINARY_COLUMNS:
        valid_vals = numeric_df[col].dropna()
        invalid_binary = valid_vals[~valid_vals.isin([0, 1])]
        if not invalid_binary.empty:
            bad_samples = sorted(invalid_binary.unique().tolist())[:5]
            errors.append(
                f"Column '{col}' must contain only binary values 0 or 1 "
                f"(found {len(invalid_binary)} invalid row(s), e.g. {bad_samples})."
            )

    range_rules: list[tuple[str, float, float, str]] = [
        ("Year", 1900, 2100, "between 1900 and 2100"),
        ("CustomerId", 1, float("inf"), "positive integers"),
        ("CreditScore", 300, 850, "between 300 and 850"),
        ("Age", 18, 120, "between 18 and 120"),
        ("Tenure", 0, 100, "between 0 and 100"),
        ("Balance", 0, float("inf"), "non-negative (>= 0)"),
        ("EstimatedSalary", 0, float("inf"), "non-negative (>= 0)"),
        ("NumOfProducts", 1, 10, "between 1 and 10"),
    ]

    for col, low, high, label in range_rules:
        valid = numeric_df[col].dropna()
        out_of_range = valid[(valid < low) | (valid > high)]
        if not out_of_range.empty:
            errors.append(
                f"Column '{col}' has {len(out_of_range)} value(s) outside valid range ({label})."
            )

    tenure_valid = numeric_df["Tenure"].dropna()
    if not tenure_valid.empty and (tenure_valid > 10).any():
        warnings.append(
            f"{int((tenure_valid > 10).sum())} customer(s) have Tenure > 10 years; "
            "they are grouped into the 'Long-term' (6+ years) segment."
        )


def validate_dataset(
    df: pd.DataFrame,
    allowed_geographies: frozenset[str] = ALLOWED_GEOGRAPHIES,
    allowed_genders: frozenset[str] = ALLOWED_GENDERS,
) -> ValidationResult:
    """Validate structure, types, uniqueness, categories, and value ranges of a customer dataset.

    Args:
        df: Raw customer DataFrame loaded from CSV or Excel.
        allowed_geographies: Accepted country names in ``Geography``.
        allowed_genders: Accepted gender labels in ``Gender``.

    Returns:
        ``ValidationResult`` with validation status, errors, warnings, and quality metrics.
    """
    errors: list[str] = []
    warnings: list[str] = []

    if df is None or df.empty or df.shape[1] == 0:
        return ValidationResult(
            is_valid=False,
            errors=["Dataset is empty. Provide a non-empty CSV or Excel file with customer records."],
            summary={"rows": 0, "columns": 0},
        )

    missing_columns = [col for col in REQUIRED_COLUMNS if col not in df.columns]
    if missing_columns:
        return ValidationResult(
            is_valid=False,
            errors=[
                "Missing required column(s): " + ", ".join(missing_columns) + "."
            ],
            summary={"rows": int(len(df)), "columns": int(df.shape[1])},
        )

    missing_values = _check_missing_values(df, REQUIRED_COLUMNS)
    if missing_values:
        details = ", ".join(f"{col} ({count})" for col, count in missing_values.items())
        errors.append(f"Missing or blank values detected in required columns: {details}.")

    numeric_parsed: dict[str, pd.Series] = {}
    type_valid = True
    for col in NUMERIC_COLUMNS:
        coerced, invalid_count = _coerce_numeric_series(df[col])
        numeric_parsed[col] = coerced
        if invalid_count > 0:
            type_valid = False
            errors.append(
                f"Column '{col}' contains {invalid_count} non-numeric value(s)."
            )
        elif col in INTEGER_COLUMNS:
            non_int_count = _count_non_integer_values(coerced)
            if non_int_count > 0:
                type_valid = False
                errors.append(
                    f"Column '{col}' must contain integer values "
                    f"(found {non_int_count} fractional value(s))."
                )

    numeric_df = pd.DataFrame(numeric_parsed, index=df.index)

    if type_valid:
        _validate_numeric_ranges(numeric_df, errors, warnings)

    dup_customer_ids = int(df["CustomerId"].dropna().duplicated().sum())
    if dup_customer_ids > 0:
        errors.append(
            f"Duplicate CustomerId values detected: {dup_customer_ids} duplicate record(s). "
            "Each customer record must have a unique CustomerId."
        )

    dup_full_rows = int(df.duplicated().sum())
    if dup_full_rows > 0:
        warnings.append(f"{dup_full_rows} exact duplicate row(s) detected.")

    geo_values = df["Geography"].dropna().astype(str).str.strip()
    invalid_geos = sorted(set(geo_values) - set(allowed_geographies) - {""})
    if invalid_geos:
        errors.append(
            f"Invalid Geography value(s): {invalid_geos}. "
            f"Expected one of {sorted(allowed_geographies)}."
        )

    gender_values = df["Gender"].dropna().astype(str).str.strip()
    invalid_genders = sorted(set(gender_values) - set(allowed_genders) - {""})
    if invalid_genders:
        errors.append(
            f"Invalid Gender value(s): {invalid_genders}. "
            f"Expected one of {sorted(allowed_genders)}."
        )

    years = sorted(numeric_df["Year"].dropna().astype(int).unique().tolist()) if type_valid else []
    summary = {
        "rows": int(len(df)),
        "columns": int(df.shape[1]),
        "missing_values_total": int(sum(missing_values.values())),
        "missing_by_column": missing_values,
        "duplicate_customer_ids": dup_customer_ids,
        "duplicate_full_rows": dup_full_rows,
        "years": years,
        "geographies": sorted(geo_values[geo_values != ""].unique().tolist()),
        "genders": sorted(gender_values[gender_values != ""].unique().tolist()),
    }

    return ValidationResult(
        is_valid=len(errors) == 0,
        errors=errors,
        warnings=warnings,
        summary=summary,
    )
