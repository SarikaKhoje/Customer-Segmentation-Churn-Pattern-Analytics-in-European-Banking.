"""Page 1: Portfolio Overview dashboard view."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard.theme import CHURN_COLOR_MAP, apply_banking_theme
from src.churn_analysis import get_overview_summary
from src.insights import generate_business_insights


def render_overview_page(df: pd.DataFrame) -> None:
    """Render portfolio KPIs, churn distribution charts, and key business observations."""
    st.header("Executive Portfolio Overview")
    st.caption(
        "Descriptive summary of customer retention, churn volume, and data-driven business insights."
    )

    overview = get_overview_summary(df)
    kpis = overview["kpis"]

    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("Total Customers", f"{kpis['total_customers']:,}")
    col2.metric("Churned Customers", f"{kpis['churned_customers']:,}")
    col3.metric("Retained Customers", f"{kpis['retained_customers']:,}")
    col4.metric("Overall Churn Rate", f"{kpis['overall_churn_rate_pct']:.2f}%")
    col5.metric("Retention Rate", f"{kpis['retention_rate_pct']:.2f}%")

    status_df = pd.DataFrame(overview["status_breakdown"])
    chart_left, chart_right = st.columns(2)

    with chart_left:
        fig_donut = px.pie(
            status_df,
            names="status",
            values="total_customers",
            hole=0.55,
            color="status",
            color_discrete_map=CHURN_COLOR_MAP,
        )
        fig_donut.update_traces(
            textinfo="percent+label",
            textposition="inside",
            hovertemplate="<b>%{label}</b><br>Customers: %{value:,}<br>Share: %{percent}<extra></extra>",
        )
        apply_banking_theme(fig_donut, "Customer Churn vs. Retention Share", height=380)
        st.plotly_chart(fig_donut, use_container_width=True)

    with chart_right:
        max_count = float(status_df["total_customers"].max()) if not status_df.empty else 1.0
        fig_bar = px.bar(
            status_df,
            x="status",
            y="total_customers",
            color="status",
            color_discrete_map=CHURN_COLOR_MAP,
            text="total_customers",
            labels={"status": "Customer Status", "total_customers": "Customer Count"},
        )
        fig_bar.update_traces(
            texttemplate="%{text:,}",
            textposition="outside",
            cliponaxis=False,
            hovertemplate="<b>%{x}</b><br>Customers: %{y:,}<extra></extra>",
        )
        fig_bar.update_layout(showlegend=False)
        apply_banking_theme(
            fig_bar,
            "Customer Volume by Retention Status",
            height=380,
            y_max=max_count,
        )
        st.plotly_chart(fig_bar, use_container_width=True)

    st.subheader("Portfolio Snapshot")
    active_pct = round(float((df["IsActiveMember"] == 1).mean() * 100.0), 2)
    card_pct = round(float((df["HasCrCard"] == 1).mean() * 100.0), 2)
    mean_age = round(float(df["Age"].mean()), 1)
    mean_tenure = round(float(df["Tenure"].mean()), 1)
    mean_credit = round(float(df["CreditScore"].mean()), 1)
    countries = ", ".join(sorted(df["Geography"].unique().tolist()))

    snap1, snap2, snap3, snap4 = st.columns(4)
    snap1.metric("Active Member Share", f"{active_pct:.2f}%")
    snap2.metric("Credit Card Holders", f"{card_pct:.2f}%")
    snap3.metric("Average Age / Tenure", f"{mean_age} yrs / {mean_tenure} yrs")
    snap4.metric("Mean Credit Score", f"{mean_credit:.1f}")
    st.caption(f"Markets represented in active dataset: {countries}")

    st.subheader("Key Business Observations & Priority Actions")
    insights = generate_business_insights(df)

    obs_col, rec_col = st.columns(2)
    with obs_col:
        st.markdown("**Observed Analytical Findings**")
        for item in insights["key_findings"]:
            st.info(f"**{item['topic']}:** {item['finding']}")

    with rec_col:
        st.markdown("**Data-Supported Retention Recommendations**")
        for rec in insights["recommendations"]:
            st.success(
                f"**[{rec['priority']} Priority — {rec['target_segment']}]** {rec['action']}"
            )

    st.caption(insights["methodology_note"])
