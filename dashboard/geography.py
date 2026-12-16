"""Page 2: Geographic Churn & Risk Index dashboard view."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from dashboard.theme import COLORS, apply_banking_theme
from src.churn_analysis import analyze_geography


def render_geography_page(df: pd.DataFrame) -> None:
    """Render country-level churn rate, retention rate, volume, contribution, and risk index."""
    st.header("Geographic Churn Analysis")
    st.caption(
        "Distinguishes country-level churn rate (intensity within a market) from churn contribution "
        "(each country's share of total churned customers)."
    )

    geo_data = analyze_geography(df)
    geo_df = pd.DataFrame(geo_data["countries"])
    if geo_df.empty:
        st.warning("No geographic records available to display.")
        return

    highest_rate = geo_data["highest_churn_rate_country"]
    highest_contrib = geo_data["highest_churn_contribution_country"]

    k1, k2, k3 = st.columns(3)
    if highest_rate:
        risk_val = highest_rate.get("geographic_risk_index")
        risk_txt = f"Risk Index: {risk_val:.2f}x" if risk_val is not None else "Risk Index: N/A"
        k1.metric(
            "Highest Churn Rate Market",
            f"{highest_rate['country']} ({highest_rate['churn_rate_pct']:.2f}%)",
            delta=risk_txt,
            delta_color="off",
        )
    if highest_contrib:
        k2.metric(
            "Largest Churn Volume Contributor",
            f"{highest_contrib['country']} ({highest_contrib['churn_contribution_pct']:.2f}%)",
            delta=f"{highest_contrib['churned_customers']:,} churned customers",
            delta_color="off",
        )
    best_retention = geo_df.sort_values(by="retention_rate_pct", ascending=False).iloc[0]
    k3.metric(
        "Highest Retention Market",
        f"{best_retention['country']} ({best_retention['retention_rate_pct']:.2f}%)",
        delta=f"{best_retention['retained_customers']:,} retained",
        delta_color="off",
    )

    c1, c2 = st.columns(2)
    with c1:
        vol_melted = geo_df.melt(
            id_vars="country",
            value_vars=["retained_customers", "churned_customers"],
            var_name="Status",
            value_name="Customers",
        )
        vol_melted["Status"] = vol_melted["Status"].replace(
            {"retained_customers": "Retained", "churned_customers": "Churned"}
        )
        fig_vol = px.bar(
            vol_melted,
            x="country",
            y="Customers",
            color="Status",
            barmode="group",
            text="Customers",
            color_discrete_map={"Retained": COLORS["retained"], "Churned": COLORS["churned"]},
            labels={"country": "Country", "Customers": "Customer Count"},
        )
        fig_vol.update_traces(
            texttemplate="%{text:,}",
            textposition="outside",
            cliponaxis=False,
            hovertemplate="<b>%{x}</b><br>%{fullData.name}: %{y:,}<extra></extra>",
        )
        apply_banking_theme(
            fig_vol,
            "Customer Volume by Country (Retained vs. Churned)",
            height=400,
            y_max=float(vol_melted["Customers"].max()),
        )
        st.plotly_chart(fig_vol, use_container_width=True)

    with c2:
        rate_melted = geo_df.melt(
            id_vars="country",
            value_vars=["churn_rate_pct", "churn_contribution_pct"],
            var_name="Metric",
            value_name="Percentage",
        )
        rate_melted["Metric"] = rate_melted["Metric"].replace(
            {
                "churn_rate_pct": "Country Churn Rate (%)",
                "churn_contribution_pct": "Contribution to Total Churn (%)",
            }
        )
        fig_rate = px.bar(
            rate_melted,
            x="country",
            y="Percentage",
            color="Metric",
            barmode="group",
            text="Percentage",
            color_discrete_sequence=[COLORS["churned"], COLORS["slate_blue"]],
            labels={"country": "Country", "Percentage": "Percentage (%)"},
        )
        fig_rate.update_traces(
            texttemplate="%{text:.2f}%",
            textposition="outside",
            cliponaxis=False,
            hovertemplate="<b>%{x}</b><br>%{fullData.name}: %{y:.2f}%<extra></extra>",
        )
        apply_banking_theme(
            fig_rate,
            "Churn Rate vs. Contribution to Total Churn",
            height=400,
            y_max=float(rate_melted["Percentage"].max()),
        )
        st.plotly_chart(fig_rate, use_container_width=True)

    if geo_df["geographic_risk_index"].notna().any():
        fig_risk = go.Figure(
            go.Bar(
                x=geo_df["country"],
                y=geo_df["geographic_risk_index"],
                text=geo_df["geographic_risk_index"].map(lambda v: f"{v:.2f}x"),
                textposition="outside",
                cliponaxis=False,
                customdata=geo_df[["churn_rate_pct", "risk_classification"]],
                hovertemplate=(
                    "<b>%{x}</b><br>Risk Index: %{y:.3f}x<br>"
                    "Country Churn Rate: %{customdata[0]:.2f}%<br>"
                    "Tier: %{customdata[1]}<extra></extra>"
                ),
                marker_color=[
                    COLORS["churned"] if v > 1.0 else COLORS["slate_blue"]
                    for v in geo_df["geographic_risk_index"]
                ],
            )
        )
        fig_risk.add_hline(
            y=1.0,
            line_dash="dash",
            line_color=COLORS["navy"],
            annotation_text="Portfolio Baseline (1.00x)",
            annotation_position="top right",
        )
        fig_risk.update_yaxes(title_text="Risk Index (Country Rate / Overall Rate)")
        apply_banking_theme(
            fig_risk,
            "Geographic Risk Index Relative to Portfolio Average",
            height=350,
            y_max=max(1.1, float(geo_df["geographic_risk_index"].max())),
        )
        st.plotly_chart(fig_risk, use_container_width=True)
        st.caption(
            "How to read Geographic Risk Index: values above 1.00x indicate a country's churn rate "
            "exceeds the overall portfolio average; values below 1.00x indicate lower-than-average churn."
        )

    st.subheader("Country Performance Breakdown")
    display_df = geo_df.rename(
        columns={
            "country": "Country",
            "total_customers": "Total Customers",
            "churned_customers": "Churned Customers",
            "retained_customers": "Retained Customers",
            "churn_rate_pct": "Churn Rate (%)",
            "retention_rate_pct": "Retention Rate (%)",
            "customer_share_pct": "Portfolio Share (%)",
            "churn_contribution_pct": "Churn Contribution (%)",
            "geographic_risk_index": "Geographic Risk Index",
            "risk_classification": "Risk Tier",
        }
    )
    st.dataframe(display_df, use_container_width=True, hide_index=True)
