"""Tests for reusable KPI calculations, zero-denominator guards, and dynamic insights."""

from __future__ import annotations

import pandas as pd

from src.data_loader import DEFAULT_DATASET_PATH, load_dataset
from src.insights import generate_business_insights
from src.kpi_calculator import (
    calculate_engagement_drop_indicator,
    calculate_geographic_risk_index,
    calculate_high_value_churn_ratio,
    calculate_overall_churn_rate,
    calculate_overall_kpis,
    calculate_retention_rate,
    calculate_segment_churn,
)
from src.preprocessing import preprocess_customers


def _synthetic_customers(exited_flags: list[int]) -> pd.DataFrame:
    rows = []
    for idx, exited in enumerate(exited_flags, start=1):
        rows.append(
            {
                "Year": 2025,
                "CustomerId": 9000 + idx,
                "Surname": f"Test{idx}",
                "CreditScore": 650,
                "Geography": "France" if idx % 2 == 0 else "Germany",
                "Gender": "Female" if idx % 2 == 0 else "Male",
                "Age": 35 if idx % 2 == 0 else 50,
                "Tenure": 3,
                "Balance": 150000.0 if idx % 2 == 1 else 0.0,
                "NumOfProducts": 1,
                "HasCrCard": 1,
                "IsActiveMember": 1 if idx % 2 == 0 else 0,
                "EstimatedSalary": 80000.0,
                "Exited": exited,
            }
        )
    return preprocess_customers(pd.DataFrame(rows))


def test_overall_kpis_on_sample_dataset() -> None:
    raw, _ = load_dataset(DEFAULT_DATASET_PATH)
    df = preprocess_customers(raw)

    kpis = calculate_overall_kpis(df)
    assert kpis["total_customers"] == 10000
    assert kpis["churned_customers"] == 2037
    assert kpis["retained_customers"] == 7963
    assert kpis["overall_churn_rate_pct"] == 20.37
    assert kpis["retention_rate_pct"] == 79.63
    assert calculate_overall_churn_rate(df) == 20.37
    assert calculate_retention_rate(df) == 79.63


def test_dynamic_kpis_change_with_uploaded_dataset() -> None:
    df_a = _synthetic_customers([1, 0, 0, 0])  # 25% churn
    df_b = _synthetic_customers([1, 1, 1, 0])  # 75% churn

    assert calculate_overall_churn_rate(df_a) == 25.0
    assert calculate_retention_rate(df_a) == 75.0
    assert calculate_overall_churn_rate(df_b) == 75.0
    assert calculate_retention_rate(df_b) == 25.0


def test_high_value_churn_ratio_and_engagement_indicator() -> None:
    df = _synthetic_customers([1, 0, 1, 0])
    # idx=1 (Germany, Balance 150k, Inactive, Exited=1)
    # idx=2 (France, Balance 0, Active, Exited=0)
    # idx=3 (Germany, Balance 150k, Inactive, Exited=1)
    # idx=4 (France, Balance 0, Active, Exited=0)
    hv = calculate_high_value_churn_ratio(df, balance_threshold=100_000.0)
    assert hv["high_value_customers"] == 2
    assert hv["high_value_churned_customers"] == 2
    assert hv["high_value_churn_ratio_pct"] == 100.0
    assert hv["high_value_segment_churn_rate_pct"] == 100.0
    assert hv["high_value_churned_balance"] == 300_000.0

    eng = calculate_engagement_drop_indicator(df)
    assert eng["active_churn_rate_pct"] == 0.0
    assert eng["inactive_churn_rate_pct"] == 100.0
    assert eng["churn_rate_gap_pp"] == 100.0
    assert eng["relative_risk_ratio"] is None  # zero active churn rate guarded
    assert "causation" in eng["interpretation"].lower()


def test_zero_churn_and_empty_dataset_guards() -> None:
    no_churn_df = _synthetic_customers([0, 0, 0, 0])
    geo_risk = calculate_geographic_risk_index(no_churn_df)
    assert geo_risk["geographic_risk_index"].isna().all()
    assert (geo_risk["risk_classification"] == "No Churn Observed").all()

    empty_df = no_churn_df.iloc[0:0].copy()
    empty_kpis = calculate_overall_kpis(empty_df)
    assert empty_kpis["total_customers"] == 0
    assert empty_kpis["overall_churn_rate_pct"] == 0.0
    assert calculate_segment_churn(empty_df, "Geography").empty
    assert calculate_geographic_risk_index(empty_df).empty
    assert calculate_high_value_churn_ratio(empty_df)["high_value_churn_ratio_pct"] == 0.0
    assert calculate_engagement_drop_indicator(empty_df)["active_customers"] == 0


def test_business_insights_reflect_actual_data() -> None:
    raw, _ = load_dataset(DEFAULT_DATASET_PATH)
    df = preprocess_customers(raw)
    insights = generate_business_insights(df)

    assert insights["summary"]["overall_churn_rate_pct"] == 20.37
    assert len(insights["key_findings"]) >= 4
    assert len(insights["recommendations"]) >= 3
    assert any("Germany" in f["finding"] for f in insights["key_findings"])
    assert "causation" in insights["methodology_note"].lower()
