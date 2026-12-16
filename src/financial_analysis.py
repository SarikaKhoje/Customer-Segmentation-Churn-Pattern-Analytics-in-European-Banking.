"""Financial exposure, balance distribution, and salary comparison analytics."""

from __future__ import annotations

from typing import Any

import pandas as pd

from src.kpi_calculator import calculate_high_value_churn_ratio, calculate_segment_churn
from src.preprocessing import HIGH_VALUE_BALANCE_THRESHOLD


def _summarize_numeric_by_churn(df: pd.DataFrame, column: str) -> list[dict[str, Any]]:
    """Compute count, sum, mean, median, quartiles, and max for a numeric metric by churn status."""
    if df.empty:
        return []
    rows: list[dict[str, Any]] = []
    for status in ("Retained", "Churned"):
        subset = df[df["churn_status"] == status][column]
        if subset.empty:
            continue
        rows.append(
            {
                "churn_status": status,
                "customers": int(len(subset)),
                "total": round(float(subset.sum()), 2),
                "mean": round(float(subset.mean()), 2),
                "median": round(float(subset.median()), 2),
                "q25": round(float(subset.quantile(0.25)), 2),
                "q75": round(float(subset.quantile(0.75)), 2),
                "max": round(float(subset.max()), 2),
            }
        )
    return rows


def assign_salary_bands(df: pd.DataFrame) -> pd.Series:
    """Group EstimatedSalary into quartile-aligned readable bands."""
    if df.empty:
        return pd.Series(dtype=str)
    bins = [-0.01, 50_000, 100_000, 150_000, float("inf")]
    labels = ["<= 50k", "50k - 100k", "100k - 150k", "> 150k"]
    return pd.cut(df["EstimatedSalary"], bins=bins, labels=labels)


def get_financial_analysis(
    df: pd.DataFrame,
    high_value_threshold: float = HIGH_VALUE_BALANCE_THRESHOLD,
) -> dict[str, Any]:
    """Compute balance exposure, salary comparisons, and high-balance churn metrics.

    Note:
        Currency denomination for Balance and EstimatedSalary is unspecified in the
        source dataset; all figures represent raw monetary units.
    """
    if df.empty:
        return {
            "currency_note": "Currency unit is unspecified in dataset documentation.",
            "total_portfolio_balance": 0.0,
            "churned_portfolio_balance": 0.0,
            "retained_portfolio_balance": 0.0,
            "balance_exposure_share_pct": 0.0,
            "zero_balance_customers": 0,
            "nonzero_balance_customers": 0,
            "balance_by_churn": [],
            "salary_by_churn": [],
            "balance_segment_churn": [],
            "salary_band_churn": [],
            "high_value_churn": calculate_high_value_churn_ratio(df, high_value_threshold),
        }

    total_balance = float(df["Balance"].sum())
    churned_balance = float(df.loc[df["Exited"] == 1, "Balance"].sum())
    retained_balance = float(df.loc[df["Exited"] == 0, "Balance"].sum())
    exposure_share = (
        round((churned_balance / total_balance) * 100.0, 2) if total_balance > 0 else 0.0
    )

    working = df.copy()
    working["salary_band"] = assign_salary_bands(working)

    balance_seg_df = calculate_segment_churn(
        working, "balance_segment", segment_label="balance_segment"
    )
    if not balance_seg_df.empty:
        bal_totals = (
            working.groupby("balance_segment", observed=False)["Balance"]
            .agg(total_balance="sum", avg_balance="mean")
            .reset_index()
        )
        balance_seg_df = balance_seg_df.merge(bal_totals, on="balance_segment", how="left")
        balance_seg_df["total_balance"] = balance_seg_df["total_balance"].round(2)
        balance_seg_df["avg_balance"] = balance_seg_df["avg_balance"].round(2)

    salary_band_df = calculate_segment_churn(
        working, "salary_band", segment_label="salary_band"
    )
    hv_metrics = calculate_high_value_churn_ratio(working, balance_threshold=high_value_threshold)

    return {
        "currency_note": (
            "Currency unit is unspecified in dataset documentation; values are shown in raw monetary units."
        ),
        "total_portfolio_balance": round(total_balance, 2),
        "churned_portfolio_balance": round(churned_balance, 2),
        "retained_portfolio_balance": round(retained_balance, 2),
        "balance_exposure_share_pct": exposure_share,
        "zero_balance_customers": int((working["Balance"] == 0).sum()),
        "nonzero_balance_customers": int((working["Balance"] > 0).sum()),
        "balance_by_churn": _summarize_numeric_by_churn(working, "Balance"),
        "salary_by_churn": _summarize_numeric_by_churn(working, "EstimatedSalary"),
        "balance_segment_churn": balance_seg_df.to_dict(orient="records"),
        "salary_band_churn": salary_band_df.to_dict(orient="records"),
        "high_value_churn": hv_metrics,
    }
