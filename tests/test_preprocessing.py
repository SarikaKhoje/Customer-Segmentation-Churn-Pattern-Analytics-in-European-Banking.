"""Tests for deterministic segmentation rules and preprocessing boundaries."""

from __future__ import annotations

import pandas as pd

from src.preprocessing import (
    assign_age_group,
    assign_balance_segment,
    assign_credit_score_segment,
    assign_tenure_segment,
    get_segmentation_documentation,
    preprocess_customers,
)


def test_age_group_boundaries() -> None:
    assert assign_age_group(18) == "Under 30"
    assert assign_age_group(29) == "Under 30"
    assert assign_age_group(30) == "30-45"
    assert assign_age_group(45) == "30-45"
    assert assign_age_group(46) == "46-60"
    assert assign_age_group(60) == "46-60"
    assert assign_age_group(61) == "61+"
    assert assign_age_group(92) == "61+"


def test_tenure_segment_boundaries() -> None:
    assert assign_tenure_segment(0) == "New"
    assert assign_tenure_segment(2) == "New"
    assert assign_tenure_segment(3) == "Mid-term"
    assert assign_tenure_segment(5) == "Mid-term"
    assert assign_tenure_segment(6) == "Long-term"
    assert assign_tenure_segment(10) == "Long-term"


def test_credit_score_and_balance_boundaries() -> None:
    assert assign_credit_score_segment(350) == "Low"
    assert assign_credit_score_segment(579) == "Low"
    assert assign_credit_score_segment(580) == "Medium"
    assert assign_credit_score_segment(699) == "Medium"
    assert assign_credit_score_segment(700) == "High"
    assert assign_credit_score_segment(850) == "High"

    assert assign_balance_segment(0.0) == "Zero Balance"
    assert assign_balance_segment(0.01) == "Low Balance"
    assert assign_balance_segment(100_000.0) == "Low Balance"
    assert assign_balance_segment(100_000.01) == "High Balance"


def test_preprocess_customers_adds_expected_columns_without_mutation() -> None:
    raw = pd.DataFrame(
        [
            {
                "Year": 2025,
                "CustomerId": 2001,
                "Surname": " Martin ",
                "CreditScore": 575,
                "Geography": " France ",
                "Gender": " Female ",
                "Age": 29,
                "Tenure": 2,
                "Balance": 0.0,
                "NumOfProducts": 1,
                "HasCrCard": 1,
                "IsActiveMember": 0,
                "EstimatedSalary": 50000.0,
                "Exited": 1,
            },
            {
                "Year": 2025,
                "CustomerId": 2002,
                "Surname": "Lopez",
                "CreditScore": 720,
                "Geography": "Spain",
                "Gender": "Male",
                "Age": 61,
                "Tenure": 6,
                "Balance": 150000.0,
                "NumOfProducts": 2,
                "HasCrCard": 0,
                "IsActiveMember": 1,
                "EstimatedSalary": 120000.0,
                "Exited": 0,
            },
        ]
    )
    original_cols = list(raw.columns)
    processed = preprocess_customers(raw)

    assert list(raw.columns) == original_cols
    assert processed.loc[0, "Geography"] == "France"
    assert processed.loc[0, "age_group"] == "Under 30"
    assert processed.loc[0, "tenure_segment"] == "New"
    assert processed.loc[0, "credit_score_segment"] == "Low"
    assert processed.loc[0, "balance_segment"] == "Zero Balance"
    assert processed.loc[0, "churn_status"] == "Churned"
    assert processed.loc[0, "activity_status"] == "Inactive"
    assert bool(processed.loc[0, "is_high_value"]) is False

    assert processed.loc[1, "age_group"] == "61+"
    assert processed.loc[1, "tenure_segment"] == "Long-term"
    assert processed.loc[1, "credit_score_segment"] == "High"
    assert processed.loc[1, "balance_segment"] == "High Balance"
    assert processed.loc[1, "churn_status"] == "Retained"
    assert bool(processed.loc[1, "is_high_value"]) is True

    docs = get_segmentation_documentation()
    assert set(docs.keys()) >= {"age_group", "tenure_segment", "credit_score_segment", "balance_segment"}
