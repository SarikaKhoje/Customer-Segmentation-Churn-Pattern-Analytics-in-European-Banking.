"""Data cleaning and deterministic customer segmentation preprocessing."""

from __future__ import annotations

import numpy as np
import pandas as pd

AGE_SEGMENT_ORDER: tuple[str, ...] = ("Under 30", "30-45", "46-60", "61+")
TENURE_SEGMENT_ORDER: tuple[str, ...] = ("New", "Mid-term", "Long-term")
CREDIT_SCORE_SEGMENT_ORDER: tuple[str, ...] = ("Low", "Medium", "High")
BALANCE_SEGMENT_ORDER: tuple[str, ...] = ("Zero Balance", "Low Balance", "High Balance")

CREDIT_SCORE_LOW_MAX = 579
CREDIT_SCORE_MEDIUM_MAX = 699
LOW_BALANCE_MAX = 100_000.0
HIGH_VALUE_BALANCE_THRESHOLD = 100_000.0


def assign_age_group(age: int | float) -> str:
    """Map customer age to non-overlapping analytical age groups."""
    if age < 30:
        return "Under 30"
    if age <= 45:
        return "30-45"
    if age <= 60:
        return "46-60"
    return "61+"


def assign_tenure_segment(tenure: int | float) -> str:
    """Map customer tenure in years to New (0-2), Mid-term (3-5), or Long-term (6+)."""
    if tenure <= 2:
        return "New"
    if tenure <= 5:
        return "Mid-term"
    return "Long-term"


def assign_credit_score_segment(score: int | float) -> str:
    """Map CreditScore using documented banking thresholds (<580, 580-699, 700+)."""
    if score <= CREDIT_SCORE_LOW_MAX:
        return "Low"
    if score <= CREDIT_SCORE_MEDIUM_MAX:
        return "Medium"
    return "High"


def assign_balance_segment(balance: float) -> str:
    """Map account Balance into Zero Balance, Low Balance (<=100k), and High Balance (>100k)."""
    if balance == 0:
        return "Zero Balance"
    if balance <= LOW_BALANCE_MAX:
        return "Low Balance"
    return "High Balance"


def get_segmentation_documentation() -> dict[str, dict[str, str]]:
    """Return documented definitions and rationale for all segmentation rules."""
    return {
        "age_group": {
            "Under 30": "Age < 30",
            "30-45": "30 <= Age <= 45",
            "46-60": "46 <= Age <= 60",
            "61+": "Age >= 61",
            "rationale": "Non-overlapping lifecycle brackets from early-career to senior customers.",
        },
        "tenure_segment": {
            "New": "0 <= Tenure <= 2 years",
            "Mid-term": "3 <= Tenure <= 5 years",
            "Long-term": "Tenure >= 6 years",
            "rationale": "Captures onboarding, mid-relationship, and mature banking cohorts.",
        },
        "credit_score_segment": {
            "Low": "CreditScore < 580",
            "Medium": "580 <= CreditScore <= 699",
            "High": "CreditScore >= 700",
            "rationale": (
                "Follows standard retail credit tiers (subprime <580, near-prime 580-699, "
                "prime >=700) and aligns with the baseline dataset quartiles (Q1=584, median=652, Q3=718)."
            ),
        },
        "balance_segment": {
            "Zero Balance": "Balance == 0",
            "Low Balance": "0 < Balance <= 100,000",
            "High Balance": "Balance > 100,000",
            "rationale": (
                "Isolates zero-balance accounts and splits positive balances at 100,000 "
                "(near the baseline dataset median balance of 97,198.54; currency unspecified)."
            ),
        },
        "high_value_criterion": {
            "definition": f"Balance > {HIGH_VALUE_BALANCE_THRESHOLD:,.0f}",
            "rationale": (
                "Identifies customers holding above-100,000 balance exposure (High Balance tier)."
            ),
        },
    }


def preprocess_customers(df: pd.DataFrame) -> pd.DataFrame:
    """Normalize validated customer data and attach deterministic analytical segments.

    Args:
        df: Validated customer DataFrame.

    Returns:
        New DataFrame with clean dtypes and derived segmentation columns.
    """
    processed = df.copy()

    int_cols = [
        "Year",
        "CustomerId",
        "CreditScore",
        "Age",
        "Tenure",
        "NumOfProducts",
        "HasCrCard",
        "IsActiveMember",
        "Exited",
    ]
    for col in int_cols:
        processed[col] = pd.to_numeric(processed[col]).astype(int)

    for col in ("Balance", "EstimatedSalary"):
        processed[col] = pd.to_numeric(processed[col]).astype(float)

    for col in ("Surname", "Geography", "Gender"):
        processed[col] = processed[col].astype(str).str.strip()

    age_values = np.select(
        [
            processed["Age"] < 30,
            processed["Age"] <= 45,
            processed["Age"] <= 60,
        ],
        ["Under 30", "30-45", "46-60"],
        default="61+",
    )
    processed["age_group"] = pd.Categorical(
        age_values, categories=list(AGE_SEGMENT_ORDER), ordered=True
    )

    tenure_values = np.select(
        [
            processed["Tenure"] <= 2,
            processed["Tenure"] <= 5,
        ],
        ["New", "Mid-term"],
        default="Long-term",
    )
    processed["tenure_segment"] = pd.Categorical(
        tenure_values, categories=list(TENURE_SEGMENT_ORDER), ordered=True
    )

    credit_values = np.select(
        [
            processed["CreditScore"] <= CREDIT_SCORE_LOW_MAX,
            processed["CreditScore"] <= CREDIT_SCORE_MEDIUM_MAX,
        ],
        ["Low", "Medium"],
        default="High",
    )
    processed["credit_score_segment"] = pd.Categorical(
        credit_values, categories=list(CREDIT_SCORE_SEGMENT_ORDER), ordered=True
    )

    balance_values = np.select(
        [
            processed["Balance"] == 0,
            processed["Balance"] <= LOW_BALANCE_MAX,
        ],
        ["Zero Balance", "Low Balance"],
        default="High Balance",
    )
    processed["balance_segment"] = pd.Categorical(
        balance_values, categories=list(BALANCE_SEGMENT_ORDER), ordered=True
    )

    processed["churn_status"] = np.where(processed["Exited"] == 1, "Churned", "Retained")
    processed["activity_status"] = np.where(
        processed["IsActiveMember"] == 1, "Active", "Inactive"
    )
    processed["credit_card_status"] = np.where(
        processed["HasCrCard"] == 1, "Has Credit Card", "No Credit Card"
    )
    processed["is_high_value"] = processed["Balance"] > HIGH_VALUE_BALANCE_THRESHOLD

    return processed
