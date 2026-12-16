"""Single-dimension and multi-attribute customer segmentation analytics."""

from __future__ import annotations

from typing import Any

import pandas as pd

from src.kpi_calculator import calculate_segment_churn

SEGMENT_DIMENSIONS: dict[str, str] = {
    "Geography": "Geography",
    "Age Group": "age_group",
    "Credit Score": "credit_score_segment",
    "Tenure": "tenure_segment",
    "Balance": "balance_segment",
}


def analyze_all_single_segments(df: pd.DataFrame) -> dict[str, pd.DataFrame]:
    """Return churn breakdowns across Geography, Age, Credit Score, Tenure, and Balance."""
    return {
        label: calculate_segment_churn(df, col, segment_label="segment")
        for label, col in SEGMENT_DIMENSIONS.items()
    }


def analyze_cross_segments(
    df: pd.DataFrame,
    group_cols: list[str],
    min_customers: int = 30,
) -> pd.DataFrame:
    """Compute churn rate and contribution across multi-attribute customer segments.

    Args:
        df: Preprocessed customer DataFrame.
        group_cols: Columns defining the composite segment (e.g. ``["Geography", "age_group"]``).
        min_customers: Minimum cohort size to suppress noisy tiny cells in priority rankings.
    """
    expected_cols = [
        *group_cols,
        "total_customers",
        "churned_customers",
        "retained_customers",
        "churn_rate_pct",
        "churn_contribution_pct",
        "avg_balance",
    ]
    if df.empty:
        return pd.DataFrame(columns=expected_cols)

    total_churned_all = int((df["Exited"] == 1).sum())
    grouped = (
        df.groupby(group_cols, observed=False)
        .agg(
            total_customers=("Exited", "size"),
            churned_customers=("Exited", lambda s: int((s == 1).sum())),
            avg_balance=("Balance", "mean"),
        )
        .reset_index()
    )
    grouped = grouped[grouped["total_customers"] >= min_customers].copy()
    if grouped.empty:
        return pd.DataFrame(columns=expected_cols)

    grouped["retained_customers"] = (
        grouped["total_customers"] - grouped["churned_customers"]
    )
    grouped["churn_rate_pct"] = (
        grouped["churned_customers"] / grouped["total_customers"] * 100.0
    ).round(2)
    grouped["churn_contribution_pct"] = (
        (grouped["churned_customers"] / total_churned_all * 100.0).round(2)
        if total_churned_all > 0
        else 0.0
    )
    grouped["avg_balance"] = grouped["avg_balance"].round(2)

    return grouped.sort_values(
        by=["churn_rate_pct", "churned_customers"],
        ascending=[False, False],
    ).reset_index(drop=True)


def get_top_risk_segments(
    df: pd.DataFrame,
    top_n: int = 10,
    min_customers: int = 30,
) -> pd.DataFrame:
    """Identify multi-dimensional segments (Geography x Age x Balance x Tenure) with highest churn."""
    cross_df = analyze_cross_segments(
        df,
        group_cols=["Geography", "age_group", "balance_segment", "tenure_segment"],
        min_customers=min_customers,
    )
    return cross_df.head(top_n).reset_index(drop=True)


def get_segmentation_summary_payload(df: pd.DataFrame) -> dict[str, Any]:
    """Return JSON-friendly segmentation breakdowns across core dimensions and top composite cohorts."""
    single_tables = analyze_all_single_segments(df)
    top_composite = get_top_risk_segments(df, top_n=10, min_customers=30)
    return {
        "single_dimension_segments": {
            name: table.to_dict(orient="records")
            for name, table in single_tables.items()
        },
        "top_composite_segments": top_composite.to_dict(orient="records"),
    }
