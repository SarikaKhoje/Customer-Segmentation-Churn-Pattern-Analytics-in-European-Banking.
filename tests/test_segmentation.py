"""Tests for customer segmentation, demographic, engagement, and financial analytics."""

from __future__ import annotations

import pandas as pd
import pytest

from src.churn_analysis import analyze_demographics, analyze_engagement, analyze_geography, analyze_tenure
from src.data_loader import DEFAULT_DATASET_PATH, load_dataset
from src.financial_analysis import get_financial_analysis
from src.preprocessing import preprocess_customers
from src.segmentation import analyze_all_single_segments, analyze_cross_segments, get_top_risk_segments


@pytest.fixture(scope="module")
def sample_processed_df() -> pd.DataFrame:
    raw, _ = load_dataset(DEFAULT_DATASET_PATH)
    return preprocess_customers(raw)


def test_single_dimension_segments_partition_total_customers(
    sample_processed_df: pd.DataFrame,
) -> None:
    segments = analyze_all_single_segments(sample_processed_df)
    assert set(segments.keys()) == {
        "Geography",
        "Age Group",
        "Credit Score",
        "Tenure",
        "Balance",
    }
    for name, table in segments.items():
        assert table["total_customers"].sum() == len(sample_processed_df), name
        assert table["churned_customers"].sum() == int((sample_processed_df["Exited"] == 1).sum()), name
        assert pytest.approx(table["churn_contribution_pct"].sum(), abs=0.1) == 100.0


def test_cross_segment_min_customers_filter(sample_processed_df: pd.DataFrame) -> None:
    cross_df = analyze_cross_segments(
        sample_processed_df,
        group_cols=["Geography", "age_group"],
        min_customers=50,
    )
    assert not cross_df.empty
    assert (cross_df["total_customers"] >= 50).all()

    top_risk = get_top_risk_segments(sample_processed_df, top_n=5, min_customers=30)
    assert len(top_risk) == 5
    assert top_risk["churn_rate_pct"].is_monotonic_decreasing


def test_geography_demographics_engagement_and_financial_modules(
    sample_processed_df: pd.DataFrame,
) -> None:
    geo = analyze_geography(sample_processed_df)
    assert len(geo["countries"]) == 3
    assert geo["highest_churn_rate_country"]["country"] == "Germany"

    demo = analyze_demographics(sample_processed_df)
    assert len(demo["age_segments"]) == 4
    assert len(demo["gender_segments"]) == 2
    assert len(demo["age_gender_interaction"]) == 8

    tenure = analyze_tenure(sample_processed_df)
    assert len(tenure["tenure_segments"]) == 3
    assert len(tenure["tenure_by_year"]) == 11

    eng = analyze_engagement(sample_processed_df)
    drop = eng["engagement_drop_indicator"]
    assert drop["inactive_churn_rate_pct"] > drop["active_churn_rate_pct"]

    fin = get_financial_analysis(sample_processed_df)
    assert fin["zero_balance_customers"] == 3617
    assert fin["nonzero_balance_customers"] == 6383
    assert fin["churned_portfolio_balance"] > 0
