"""Reusable KPI calculation functions for European banking churn analytics."""

from __future__ import annotations

from typing import Any

import pandas as pd

from src.preprocessing import HIGH_VALUE_BALANCE_THRESHOLD


def calculate_overall_kpis(df: pd.DataFrame) -> dict[str, Any]:
    """Calculate core portfolio-level customer counts, churn rate, and retention rate.

    Formulas:
        - Overall Churn Rate = (Churned Customers / Total Customers) * 100
        - Retention Rate = (Retained Customers / Total Customers) * 100
    """
    total_customers = int(len(df))
    if total_customers == 0:
        return {
            "total_customers": 0,
            "churned_customers": 0,
            "retained_customers": 0,
            "overall_churn_rate_pct": 0.0,
            "retention_rate_pct": 0.0,
        }

    churned_customers = int((df["Exited"] == 1).sum())
    retained_customers = int(total_customers - churned_customers)
    overall_churn_rate = round((churned_customers / total_customers) * 100.0, 2)
    retention_rate = round((retained_customers / total_customers) * 100.0, 2)

    return {
        "total_customers": total_customers,
        "churned_customers": churned_customers,
        "retained_customers": retained_customers,
        "overall_churn_rate_pct": overall_churn_rate,
        "retention_rate_pct": retention_rate,
    }


def calculate_overall_churn_rate(df: pd.DataFrame) -> float:
    """Return Overall Churn Rate = (Churned Customers / Total Customers) * 100."""
    return float(calculate_overall_kpis(df)["overall_churn_rate_pct"])


def calculate_retention_rate(df: pd.DataFrame) -> float:
    """Return Retention Rate = (Retained Customers / Total Customers) * 100."""
    return float(calculate_overall_kpis(df)["retention_rate_pct"])


def calculate_segment_churn(
    df: pd.DataFrame,
    segment_col: str,
    segment_label: str | None = None,
) -> pd.DataFrame:
    """Compute customer counts, churn rates, retention rates, and churn contribution per segment.

    Formulas:
        - Segment Churn Rate = (Churned Customers in Segment / Total Customers in Segment) * 100
        - Contribution to Total Churn = (Churned Customers in Segment / Total Churned Customers) * 100
    """
    label_name = segment_label or segment_col
    expected_cols = [
        label_name,
        "total_customers",
        "churned_customers",
        "retained_customers",
        "churn_rate_pct",
        "retention_rate_pct",
        "customer_share_pct",
        "churn_contribution_pct",
    ]
    if df.empty:
        return pd.DataFrame(columns=expected_cols)

    total_customers_all = len(df)
    total_churned_all = int((df["Exited"] == 1).sum())

    grouped = (
        df.groupby(segment_col, observed=False)
        .agg(
            total_customers=("Exited", "size"),
            churned_customers=("Exited", lambda s: int((s == 1).sum())),
        )
        .reset_index()
        .rename(columns={segment_col: label_name})
    )
    grouped = grouped[grouped["total_customers"] > 0].copy()

    grouped["retained_customers"] = (
        grouped["total_customers"] - grouped["churned_customers"]
    )
    grouped["churn_rate_pct"] = (
        grouped["churned_customers"] / grouped["total_customers"] * 100.0
    ).round(2)
    grouped["retention_rate_pct"] = (
        grouped["retained_customers"] / grouped["total_customers"] * 100.0
    ).round(2)
    grouped["customer_share_pct"] = (
        grouped["total_customers"] / total_customers_all * 100.0
    ).round(2)
    if total_churned_all > 0:
        grouped["churn_contribution_pct"] = (
            grouped["churned_customers"] / total_churned_all * 100.0
        ).round(2)
    else:
        grouped["churn_contribution_pct"] = 0.0

    return grouped[expected_cols].reset_index(drop=True)


def calculate_high_value_churn_ratio(
    df: pd.DataFrame,
    balance_threshold: float = HIGH_VALUE_BALANCE_THRESHOLD,
) -> dict[str, Any]:
    """Calculate high-value customer churn metrics using a documented balance criterion.

    Criterion:
        High-value customer = ``Balance > balance_threshold`` (default: 100,000).

    Returns:
        Dictionary with:
        - ``high_value_churn_ratio_pct``: Proportion of churned customers meeting the criterion.
        - ``high_value_segment_churn_rate_pct``: Churn rate within the high-value customer cohort.
        - Counts and total balance exposure among high-value churned customers.
    """
    if df.empty:
        return {
            "criterion": f"Balance > {balance_threshold:,.0f}",
            "balance_threshold": float(balance_threshold),
            "high_value_customers": 0,
            "high_value_churned_customers": 0,
            "total_churned_customers": 0,
            "high_value_churn_ratio_pct": 0.0,
            "high_value_segment_churn_rate_pct": 0.0,
            "high_value_churned_balance": 0.0,
        }

    high_value_mask = df["Balance"] > balance_threshold
    churned_mask = df["Exited"] == 1

    high_value_df = df[high_value_mask]
    high_value_churned_df = df[high_value_mask & churned_mask]

    total_churned = int(churned_mask.sum())
    hv_total = int(len(high_value_df))
    hv_churned = int(len(high_value_churned_df))

    hv_churn_ratio = (
        round((hv_churned / total_churned) * 100.0, 2) if total_churned > 0 else 0.0
    )
    hv_segment_churn_rate = (
        round((hv_churned / hv_total) * 100.0, 2) if hv_total > 0 else 0.0
    )

    return {
        "criterion": f"Balance > {balance_threshold:,.0f}",
        "balance_threshold": float(balance_threshold),
        "high_value_customers": hv_total,
        "high_value_churned_customers": hv_churned,
        "total_churned_customers": total_churned,
        "high_value_churn_ratio_pct": hv_churn_ratio,
        "high_value_segment_churn_rate_pct": hv_segment_churn_rate,
        "high_value_churned_balance": round(float(high_value_churned_df["Balance"].sum()), 2),
    }


def calculate_geographic_risk_index(df: pd.DataFrame) -> pd.DataFrame:
    """Compare each country's churn rate against the overall churn rate.

    Formula:
        ``Geographic Risk Index = Country Churn Rate / Overall Churn Rate``
        If Overall Churn Rate == 0, Geographic Risk Index is set to ``None``.
        Values > 1.0 indicate above-average geographic churn risk.
    """
    geo_table = calculate_segment_churn(df, "Geography", segment_label="country")
    if geo_table.empty:
        geo_table["overall_churn_rate_pct"] = pd.Series(dtype=float)
        geo_table["geographic_risk_index"] = pd.Series(dtype=float)
        geo_table["risk_classification"] = pd.Series(dtype=str)
        return geo_table

    overall_rate = calculate_overall_churn_rate(df)
    geo_table["overall_churn_rate_pct"] = overall_rate

    if overall_rate > 0:
        geo_table["geographic_risk_index"] = (
            geo_table["churn_rate_pct"] / overall_rate
        ).round(3)
        geo_table["risk_classification"] = geo_table["geographic_risk_index"].apply(
            lambda idx: "Elevated Risk" if idx > 1.05 else ("Below Average" if idx < 0.95 else "Baseline")
        )
    else:
        geo_table["geographic_risk_index"] = None
        geo_table["risk_classification"] = "No Churn Observed"

    return geo_table


def calculate_engagement_drop_indicator(df: pd.DataFrame) -> dict[str, Any]:
    """Compare churn patterns between active and inactive customers (descriptive only).

    Note:
        This indicator measures observed differences in churn rates between active
        and inactive members and does NOT establish causal proof.
    """
    if df.empty:
        return {
            "active_customers": 0,
            "active_churned": 0,
            "active_churn_rate_pct": 0.0,
            "inactive_customers": 0,
            "inactive_churned": 0,
            "inactive_churn_rate_pct": 0.0,
            "churn_rate_gap_pp": 0.0,
            "relative_risk_ratio": None,
            "interpretation": "No records available.",
        }

    active_df = df[df["IsActiveMember"] == 1]
    inactive_df = df[df["IsActiveMember"] == 0]

    active_total = int(len(active_df))
    active_churned = int((active_df["Exited"] == 1).sum())
    active_rate = round((active_churned / active_total) * 100.0, 2) if active_total > 0 else 0.0

    inactive_total = int(len(inactive_df))
    inactive_churned = int((inactive_df["Exited"] == 1).sum())
    inactive_rate = (
        round((inactive_churned / inactive_total) * 100.0, 2) if inactive_total > 0 else 0.0
    )

    gap_pp = round(inactive_rate - active_rate, 2)
    relative_ratio = round(inactive_rate / active_rate, 2) if active_rate > 0 else None

    if gap_pp > 0:
        note = (
            f"Inactive members show an observed churn rate {gap_pp:.2f} percentage points higher "
            f"than active members ({inactive_rate:.2f}% vs. {active_rate:.2f}%). "
            "This reflects an observed association, not proof of causation."
        )
    elif gap_pp < 0:
        note = (
            f"Active members show an observed churn rate {abs(gap_pp):.2f} percentage points higher "
            f"than inactive members ({active_rate:.2f}% vs. {inactive_rate:.2f}%). "
            "This reflects an observed association, not proof of causation."
        )
    else:
        note = "Active and inactive members exhibit identical observed churn rates."

    return {
        "active_customers": active_total,
        "active_churned": active_churned,
        "active_churn_rate_pct": active_rate,
        "inactive_customers": inactive_total,
        "inactive_churned": inactive_churned,
        "inactive_churn_rate_pct": inactive_rate,
        "churn_rate_gap_pp": gap_pp,
        "relative_risk_ratio": relative_ratio,
        "interpretation": note,
    }
