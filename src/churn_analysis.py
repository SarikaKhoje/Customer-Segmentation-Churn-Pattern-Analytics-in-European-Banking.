"""Descriptive and diagnostic churn analytics across geography, demographics, and engagement."""

from __future__ import annotations

from typing import Any

import pandas as pd

from src.kpi_calculator import (
    calculate_engagement_drop_indicator,
    calculate_geographic_risk_index,
    calculate_overall_kpis,
    calculate_segment_churn,
)


def get_overview_summary(df: pd.DataFrame) -> dict[str, Any]:
    """Compute overall KPI metrics and churn/retained status breakdown."""
    kpis = calculate_overall_kpis(df)
    status_breakdown = calculate_segment_churn(df, "churn_status", segment_label="status")
    return {
        "kpis": kpis,
        "status_breakdown": status_breakdown.to_dict(orient="records"),
    }


def analyze_geography(df: pd.DataFrame) -> dict[str, Any]:
    """Compute country-wise customer volume, churn rate, retention rate, contribution, and risk index."""
    geo_df = calculate_geographic_risk_index(df)
    geo_df = geo_df.sort_values(by="churn_rate_pct", ascending=False).reset_index(drop=True)

    highest_rate_country = (
        geo_df.iloc[0].to_dict() if not geo_df.empty else None
    )
    highest_contrib_country = (
        geo_df.sort_values(by="churned_customers", ascending=False).iloc[0].to_dict()
        if not geo_df.empty
        else None
    )

    return {
        "countries": geo_df.to_dict(orient="records"),
        "highest_churn_rate_country": highest_rate_country,
        "highest_churn_contribution_country": highest_contrib_country,
    }


def analyze_demographics(df: pd.DataFrame) -> dict[str, Any]:
    """Compute age-group, gender, and age-by-gender interaction churn statistics."""
    age_df = calculate_segment_churn(df, "age_group", segment_label="age_group")
    gender_df = calculate_segment_churn(df, "Gender", segment_label="gender")

    if df.empty:
        interaction_df = pd.DataFrame(
            columns=[
                "age_group",
                "Gender",
                "total_customers",
                "churned_customers",
                "retained_customers",
                "churn_rate_pct",
                "churn_contribution_pct",
            ]
        )
    else:
        total_churned_all = int((df["Exited"] == 1).sum())
        interaction_df = (
            df.groupby(["age_group", "Gender"], observed=False)
            .agg(
                total_customers=("Exited", "size"),
                churned_customers=("Exited", lambda s: int((s == 1).sum())),
            )
            .reset_index()
        )
        interaction_df = interaction_df[interaction_df["total_customers"] > 0].copy()
        interaction_df["retained_customers"] = (
            interaction_df["total_customers"] - interaction_df["churned_customers"]
        )
        interaction_df["churn_rate_pct"] = (
            interaction_df["churned_customers"] / interaction_df["total_customers"] * 100.0
        ).round(2)
        interaction_df["churn_contribution_pct"] = (
            (interaction_df["churned_customers"] / total_churned_all * 100.0).round(2)
            if total_churned_all > 0
            else 0.0
        )

    return {
        "age_segments": age_df.to_dict(orient="records"),
        "gender_segments": gender_df.to_dict(orient="records"),
        "age_gender_interaction": interaction_df.to_dict(orient="records"),
    }


def analyze_tenure(df: pd.DataFrame) -> dict[str, Any]:
    """Compute tenure-segment and year-by-year tenure churn patterns."""
    tenure_segment_df = calculate_segment_churn(
        df, "tenure_segment", segment_label="tenure_segment"
    )
    tenure_years_df = calculate_segment_churn(df, "Tenure", segment_label="tenure_years")
    if not tenure_years_df.empty:
        tenure_years_df = tenure_years_df.sort_values(by="tenure_years").reset_index(drop=True)

    return {
        "tenure_segments": tenure_segment_df.to_dict(orient="records"),
        "tenure_by_year": tenure_years_df.to_dict(orient="records"),
    }


def analyze_engagement(df: pd.DataFrame) -> dict[str, Any]:
    """Analyze member activity, product holdings, credit card ownership, and tenure engagement."""
    activity_df = calculate_segment_churn(df, "activity_status", segment_label="activity_status")
    products_df = calculate_segment_churn(df, "NumOfProducts", segment_label="num_of_products")
    if not products_df.empty:
        products_df = products_df.sort_values(by="num_of_products").reset_index(drop=True)
    card_df = calculate_segment_churn(df, "credit_card_status", segment_label="credit_card_status")
    tenure_df = calculate_segment_churn(df, "tenure_segment", segment_label="tenure_segment")
    drop_indicator = calculate_engagement_drop_indicator(df)

    if df.empty:
        product_activity_df = pd.DataFrame(
            columns=[
                "NumOfProducts",
                "activity_status",
                "total_customers",
                "churned_customers",
                "churn_rate_pct",
            ]
        )
    else:
        product_activity_df = (
            df.groupby(["NumOfProducts", "activity_status"], observed=False)
            .agg(
                total_customers=("Exited", "size"),
                churned_customers=("Exited", lambda s: int((s == 1).sum())),
            )
            .reset_index()
        )
        product_activity_df = product_activity_df[product_activity_df["total_customers"] > 0].copy()
        product_activity_df["churn_rate_pct"] = (
            product_activity_df["churned_customers"] / product_activity_df["total_customers"] * 100.0
        ).round(2)

    return {
        "engagement_drop_indicator": drop_indicator,
        "activity_breakdown": activity_df.to_dict(orient="records"),
        "product_breakdown": products_df.to_dict(orient="records"),
        "credit_card_breakdown": card_df.to_dict(orient="records"),
        "tenure_breakdown": tenure_df.to_dict(orient="records"),
        "product_activity_matrix": product_activity_df.to_dict(orient="records"),
    }
