"""Page 5: Customer Engagement & Product Holding Analysis view."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard.theme import COLORS, apply_banking_theme
from src.churn_analysis import analyze_engagement, analyze_tenure
from src.kpi_calculator import calculate_overall_churn_rate


def render_engagement_page(df: pd.DataFrame) -> None:
    """Render activity status, product count, credit card ownership, and tenure churn analysis."""
    st.header("Customer Engagement & Retention Patterns")
    st.caption(
        "Examines active membership, product holdings, credit card ownership, and tenure. "
        "All metrics describe observed associations rather than causal proof."
    )

    eng = analyze_engagement(df)
    tenure_data = analyze_tenure(df)
    drop = eng["engagement_drop_indicator"]
    overall_churn = calculate_overall_churn_rate(df)

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Active Member Churn Rate", f"{drop['active_churn_rate_pct']:.2f}%")
    k2.metric("Inactive Member Churn Rate", f"{drop['inactive_churn_rate_pct']:.2f}%")
    k3.metric("Engagement Churn Gap", f"{drop['churn_rate_gap_pp']:+.2f} pp")
    ratio_text = (
        f"{drop['relative_risk_ratio']:.2f}x" if drop["relative_risk_ratio"] is not None else "N/A"
    )
    k4.metric("Inactive / Active Risk Ratio", ratio_text)

    st.info(drop["interpretation"])

    activity_df = pd.DataFrame(eng["activity_breakdown"])
    product_df = pd.DataFrame(eng["product_breakdown"])
    card_df = pd.DataFrame(eng["credit_card_breakdown"])
    tenure_seg_df = pd.DataFrame(eng["tenure_breakdown"])
    tenure_year_df = pd.DataFrame(tenure_data["tenure_by_year"])
    prod_act_df = pd.DataFrame(eng["product_activity_matrix"])

    c1, c2 = st.columns(2)
    with c1:
        fig_act = px.bar(
            activity_df,
            x="activity_status",
            y="churn_rate_pct",
            color="activity_status",
            text="churn_rate_pct",
            custom_data=["churned_customers", "total_customers"],
            color_discrete_map={"Active": COLORS["retained"], "Inactive": COLORS["churned"]},
            labels={"activity_status": "Activity Status", "churn_rate_pct": "Churn Rate (%)"},
        )
        fig_act.update_traces(
            texttemplate="%{text:.2f}%",
            textposition="outside",
            cliponaxis=False,
            hovertemplate=(
                "<b>%{x} Members</b><br>Churn Rate: %{y:.2f}%<br>"
                "Churned: %{customdata[0]:,} of %{customdata[1]:,}<extra></extra>"
            ),
        )
        fig_act.update_layout(showlegend=False)
        apply_banking_theme(
            fig_act,
            "Churn Rate: Active vs. Inactive Members",
            height=370,
            y_max=float(activity_df["churn_rate_pct"].max()) if not activity_df.empty else None,
        )
        st.plotly_chart(fig_act, use_container_width=True)

    with c2:
        fig_prod = px.bar(
            product_df,
            x="num_of_products",
            y="churn_rate_pct",
            text="churn_rate_pct",
            color="churn_rate_pct",
            custom_data=["churned_customers", "total_customers"],
            color_continuous_scale=["#60A5FA", COLORS["churned"]],
            labels={"num_of_products": "Number of Products", "churn_rate_pct": "Churn Rate (%)"},
        )
        fig_prod.update_traces(
            texttemplate="%{text:.2f}%",
            textposition="outside",
            cliponaxis=False,
            hovertemplate=(
                "<b>%{x} Product(s)</b><br>Churn Rate: %{y:.2f}%<br>"
                "Churned: %{customdata[0]:,} of %{customdata[1]:,}<extra></extra>"
            ),
        )
        fig_prod.update_layout(coloraxis_showscale=False)
        fig_prod.update_xaxes(type="category")
        apply_banking_theme(
            fig_prod,
            "Churn Rate by Number of Products Held",
            height=370,
            y_max=float(product_df["churn_rate_pct"].max()) if not product_df.empty else None,
        )
        st.plotly_chart(fig_prod, use_container_width=True)

    c3, c4 = st.columns(2)
    with c3:
        fig_card = px.bar(
            card_df,
            x="credit_card_status",
            y="churn_rate_pct",
            color="credit_card_status",
            text="churn_rate_pct",
            custom_data=["churned_customers", "total_customers"],
            color_discrete_sequence=[COLORS["navy"], COLORS["slate_blue"]],
            labels={"credit_card_status": "Credit Card Status", "churn_rate_pct": "Churn Rate (%)"},
        )
        fig_card.update_traces(
            texttemplate="%{text:.2f}%",
            textposition="outside",
            cliponaxis=False,
            hovertemplate=(
                "<b>%{x}</b><br>Churn Rate: %{y:.2f}%<br>"
                "Churned: %{customdata[0]:,} of %{customdata[1]:,}<extra></extra>"
            ),
        )
        fig_card.update_layout(showlegend=False)
        apply_banking_theme(
            fig_card,
            "Churn Rate by Credit Card Ownership",
            height=370,
            y_max=float(card_df["churn_rate_pct"].max()) if not card_df.empty else None,
        )
        st.plotly_chart(fig_card, use_container_width=True)

    with c4:
        fig_ten = px.line(
            tenure_year_df,
            x="tenure_years",
            y="churn_rate_pct",
            markers=True,
            custom_data=["churned_customers", "total_customers"],
            labels={"tenure_years": "Tenure (Years)", "churn_rate_pct": "Churn Rate (%)"},
        )
        fig_ten.update_traces(
            line_color=COLORS["navy"],
            line_width=2.5,
            marker_size=8,
            marker_color=COLORS["churned"],
            hovertemplate=(
                "<b>Tenure: %{x} year(s)</b><br>Churn Rate: %{y:.2f}%<br>"
                "Churned: %{customdata[0]:,} of %{customdata[1]:,}<extra></extra>"
            ),
        )
        fig_ten.add_hline(
            y=overall_churn,
            line_dash="dash",
            line_color=COLORS["muted"],
            annotation_text=f"Portfolio Avg ({overall_churn:.2f}%)",
            annotation_position="top right",
        )
        fig_ten.update_xaxes(dtick=1)
        apply_banking_theme(
            fig_ten,
            "Churn Rate Across Tenure Years (vs. Portfolio Average)",
            height=370,
            y_max=max(overall_churn, float(tenure_year_df["churn_rate_pct"].max()))
            if not tenure_year_df.empty
            else None,
        )
        st.plotly_chart(fig_ten, use_container_width=True)

    if not prod_act_df.empty:
        fig_pa = px.bar(
            prod_act_df,
            x="NumOfProducts",
            y="churn_rate_pct",
            color="activity_status",
            barmode="group",
            text="churn_rate_pct",
            custom_data=["churned_customers", "total_customers"],
            color_discrete_map={"Active": COLORS["retained"], "Inactive": COLORS["churned"]},
            labels={"NumOfProducts": "Number of Products", "churn_rate_pct": "Churn Rate (%)"},
        )
        fig_pa.update_traces(
            texttemplate="%{text:.1f}%",
            textposition="outside",
            cliponaxis=False,
            hovertemplate=(
                "<b>%{fullData.name} — %{x} Product(s)</b><br>Churn Rate: %{y:.2f}%<br>"
                "Churned: %{customdata[0]:,} of %{customdata[1]:,}<extra></extra>"
            ),
        )
        fig_pa.update_xaxes(type="category")
        apply_banking_theme(
            fig_pa,
            "Product Count x Activity Status Interaction",
            height=380,
            y_max=float(prod_act_df["churn_rate_pct"].max()),
        )
        st.plotly_chart(fig_pa, use_container_width=True)

    t1, t2, t3 = st.tabs(["Product Holdings", "Tenure Segments", "Credit Card Ownership"])
    with t1:
        st.dataframe(product_df, use_container_width=True, hide_index=True)
    with t2:
        st.dataframe(tenure_seg_df, use_container_width=True, hide_index=True)
    with t3:
        st.dataframe(card_df, use_container_width=True, hide_index=True)
