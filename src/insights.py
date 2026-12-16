"""Dynamic, evidence-based business insight and retention recommendation generator."""

from __future__ import annotations

from typing import Any

import pandas as pd

from src.churn_analysis import analyze_demographics, analyze_engagement, analyze_geography
from src.financial_analysis import get_financial_analysis
from src.kpi_calculator import calculate_overall_kpis
from src.segmentation import get_top_risk_segments


def generate_business_insights(df: pd.DataFrame) -> dict[str, Any]:
    """Generate factual insights and recommendations strictly from calculated analytics.

    Every statistic in the output is computed dynamically from ``df``; no values are
    hardcoded, and observed associations are distinguished from causal claims.
    """
    overall = calculate_overall_kpis(df)
    if overall["total_customers"] == 0:
        return {
            "summary": overall,
            "key_findings": [],
            "recommendations": [],
            "methodology_note": "No customer records loaded.",
        }

    geo = analyze_geography(df)
    demo = analyze_demographics(df)
    engagement = analyze_engagement(df)
    financial = get_financial_analysis(df)
    top_segments = get_top_risk_segments(df, top_n=5, min_customers=30)

    findings: list[dict[str, str]] = []
    recommendations: list[dict[str, str]] = []

    # 1. Geographic insight (rate vs contribution)
    highest_rate_country = geo.get("highest_churn_rate_country")
    highest_contrib_country = geo.get("highest_churn_contribution_country")
    if highest_rate_country and highest_contrib_country:
        risk_idx = highest_rate_country.get("geographic_risk_index")
        risk_text = f" (Geographic Risk Index: {risk_idx:.2f}x overall)" if risk_idx is not None else ""
        findings.append(
            {
                "topic": "Geographic Churn Pattern",
                "finding": (
                    f"{highest_rate_country['country']} has the highest churn rate at "
                    f"{highest_rate_country['churn_rate_pct']:.2f}% "
                    f"({highest_rate_country['churned_customers']:,} churned of "
                    f"{highest_rate_country['total_customers']:,} customers){risk_text}. "
                    f"In absolute volume, {highest_contrib_country['country']} contributes "
                    f"{highest_contrib_country['churn_contribution_pct']:.2f}% of all churned customers "
                    f"({highest_contrib_country['churned_customers']:,} customers)."
                ),
            }
        )
        recommendations.append(
            {
                "priority": "High",
                "target_segment": f"{highest_rate_country['country']} Customers",
                "action": (
                    f"Prioritize country-specific retention diagnostics in "
                    f"{highest_rate_country['country']} (highest churn intensity at "
                    f"{highest_rate_country['churn_rate_pct']:.2f}%) while maintaining "
                    f"broad retention coverage in {highest_contrib_country['country']} given its "
                    f"{highest_contrib_country['churn_contribution_pct']:.2f}% share of total churn volume."
                ),
            }
        )

    # 2. Age segment insight
    age_rows = demo.get("age_segments", [])
    if age_rows:
        top_age_rate = max(age_rows, key=lambda r: (r["churn_rate_pct"], r["churned_customers"]))
        top_age_contrib = max(age_rows, key=lambda r: (r["churned_customers"], r["churn_rate_pct"]))
        findings.append(
            {
                "topic": "Demographic Age Pattern",
                "finding": (
                    f"The '{top_age_rate['age_group']}' age group exhibits the highest churn rate at "
                    f"{top_age_rate['churn_rate_pct']:.2f}% ({top_age_rate['churned_customers']:,} of "
                    f"{top_age_rate['total_customers']:,} customers), while '{top_age_contrib['age_group']}' "
                    f"accounts for the largest share of churned volume "
                    f"({top_age_contrib['churn_contribution_pct']:.2f}%)."
                ),
            }
        )
        recommendations.append(
            {
                "priority": "High",
                "target_segment": f"Age {top_age_rate['age_group']}",
                "action": (
                    f"Design lifecycle retention check-ins and product-fit reviews tailored for customers "
                    f"aged {top_age_rate['age_group']} (churn rate: {top_age_rate['churn_rate_pct']:.2f}%)."
                ),
            }
        )

    # 3. Engagement & product holding insight (correlation vs causation)
    drop_ind = engagement["engagement_drop_indicator"]
    findings.append(
        {
            "topic": "Customer Engagement Association",
            "finding": drop_ind["interpretation"],
        }
    )
    if drop_ind["churn_rate_gap_pp"] > 0:
        recommendations.append(
            {
                "priority": "Medium-High",
                "target_segment": "Inactive Members",
                "action": (
                    f"Launch re-engagement nudges and relationship outreach for inactive members, "
                    f"who currently show an observed {drop_ind['inactive_churn_rate_pct']:.2f}% churn rate "
                    f"versus {drop_ind['active_churn_rate_pct']:.2f}% for active members."
                ),
            }
        )

    product_rows = engagement.get("product_breakdown", [])
    if product_rows:
        highest_prod = max(product_rows, key=lambda r: (r["churn_rate_pct"], r["churned_customers"]))
        lowest_prod = min(product_rows, key=lambda r: r["churn_rate_pct"])
        findings.append(
            {
                "topic": "Product Holding Pattern",
                "finding": (
                    f"Customers holding {highest_prod['num_of_products']} product(s) show the highest "
                    f"observed churn rate at {highest_prod['churn_rate_pct']:.2f}% "
                    f"({highest_prod['churned_customers']:,} of {highest_prod['total_customers']:,}), "
                    f"compared with {lowest_prod['churn_rate_pct']:.2f}% among customers with "
                    f"{lowest_prod['num_of_products']} product(s)."
                ),
            }
        )

    # 4. High-value & financial exposure insight
    hv = financial["high_value_churn"]
    findings.append(
        {
            "topic": "High-Value Financial Exposure",
            "finding": (
                f"{hv['high_value_churned_customers']:,} high-balance customers ({hv['criterion']}) "
                f"churned, representing {hv['high_value_churn_ratio_pct']:.2f}% of all churned customers "
                f"and {hv['high_value_churned_balance']:,.2f} in balance exposure "
                f"({financial['balance_exposure_share_pct']:.2f}% of total portfolio balance across all "
                f"{overall['churned_customers']:,} churned customers: "
                f"{financial['churned_portfolio_balance']:,.2f})."
            ),
        }
    )
    recommendations.append(
        {
            "priority": "Critical",
            "target_segment": f"High-Balance Segment ({hv['criterion']})",
            "action": (
                f"Assign proactive relationship-manager reviews to high-balance accounts "
                f"({hv['high_value_churned_customers']:,} churned accounts account for "
                f"{hv['high_value_churn_ratio_pct']:.2f}% of total churn and "
                f"{hv['high_value_churned_balance']:,.2f} in balance exposure)."
            ),
        }
    )

    # 5. Composite segment hotspot
    if not top_segments.empty:
        top_seg = top_segments.iloc[0]
        findings.append(
            {
                "topic": "Highest-Risk Composite Segment",
                "finding": (
                    f"Among segments with at least 30 customers, "
                    f"{top_seg['Geography']} | Age {top_seg['age_group']} | "
                    f"{top_seg['balance_segment']} | {top_seg['tenure_segment']} "
                    f"records the highest churn rate at {top_seg['churn_rate_pct']:.2f}% "
                    f"({int(top_seg['churned_customers']):,} churned of "
                    f"{int(top_seg['total_customers']):,} customers, average balance "
                    f"{top_seg['avg_balance']:,.2f})."
                ),
            }
        )

    return {
        "summary": overall,
        "key_findings": findings,
        "recommendations": recommendations,
        "methodology_note": (
            "All findings reflect descriptive and diagnostic historical patterns in the active dataset. "
            "Observed correlations (e.g., inactivity or product count vs. churn) do not prove causation."
        ),
    }
