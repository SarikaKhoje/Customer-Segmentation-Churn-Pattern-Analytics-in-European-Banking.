"""Page 4: Customer Segmentation Analytics view."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard.persistence import (
    init_int_from_query_param,
    init_select_from_query_param,
    sync_param_value,
)
from dashboard.theme import COLORS, apply_banking_theme
from src.preprocessing import get_segmentation_documentation
from src.segmentation import (
    SEGMENT_DIMENSIONS,
    analyze_all_single_segments,
    get_top_risk_segments,
)


def render_segmentation_page(df: pd.DataFrame) -> None:
    """Render single-dimension segments, documented rules, and high-risk composite cohorts."""
    st.header("Customer Segmentation & Churn Contribution")
    st.caption(
        "Segments customers by Geography, Age, Credit Score, Tenure, and Balance using documented, "
        "non-overlapping rules."
    )

    with st.expander("Documented Segmentation Rules & Threshold Rationale", expanded=False):
        docs = get_segmentation_documentation()
        for dim_name, rules in docs.items():
            st.markdown(f"**{dim_name.replace('_', ' ').title()}**")
            for key, val in rules.items():
                st.write(f"- `{key}`: {val}")

    all_segments = analyze_all_single_segments(df)
    dim_options = list(SEGMENT_DIMENSIONS.keys())
    init_select_from_query_param("seg_dim_select", "seg_dim", dim_options, dim_options[0])
    selected_dim = st.selectbox(
        "Select Segmentation Dimension",
        options=dim_options,
        key="seg_dim_select",
    )
    sync_param_value("seg_dim", selected_dim, default=dim_options[0])
    seg_df = all_segments[selected_dim]

    if not seg_df.empty:
        c1, c2 = st.columns(2)
        with c1:
            fig_rate = px.bar(
                seg_df,
                x="segment",
                y="churn_rate_pct",
                text="churn_rate_pct",
                color="churn_rate_pct",
                custom_data=["churned_customers", "total_customers"],
                color_continuous_scale=["#60A5FA", COLORS["churned"]],
                labels={"segment": selected_dim, "churn_rate_pct": "Segment Churn Rate (%)"},
            )
            fig_rate.update_traces(
                texttemplate="%{text:.2f}%",
                textposition="outside",
                cliponaxis=False,
                hovertemplate=(
                    "<b>%{x}</b><br>Churn Rate: %{y:.2f}%<br>"
                    "Churned: %{customdata[0]:,} of %{customdata[1]:,}<extra></extra>"
                ),
            )
            fig_rate.update_layout(coloraxis_showscale=False)
            apply_banking_theme(
                fig_rate,
                f"Churn Rate by {selected_dim}",
                height=390,
                y_max=float(seg_df["churn_rate_pct"].max()),
            )
            st.plotly_chart(fig_rate, use_container_width=True)

        with c2:
            fig_contrib = px.bar(
                seg_df,
                x="segment",
                y="churn_contribution_pct",
                text="churn_contribution_pct",
                custom_data=["churned_customers"],
                color_discrete_sequence=[COLORS["slate_blue"]],
                labels={
                    "segment": selected_dim,
                    "churn_contribution_pct": "Share of Total Churn (%)",
                },
            )
            fig_contrib.update_traces(
                texttemplate="%{text:.2f}%",
                textposition="outside",
                cliponaxis=False,
                hovertemplate=(
                    "<b>%{x}</b><br>Share of All Churn: %{y:.2f}%<br>"
                    "Churned Customers: %{customdata[0]:,}<extra></extra>"
                ),
            )
            apply_banking_theme(
                fig_contrib,
                f"Contribution to Total Churn by {selected_dim}",
                height=390,
                y_max=float(seg_df["churn_contribution_pct"].max()),
            )
            st.plotly_chart(fig_contrib, use_container_width=True)

        st.dataframe(
            seg_df.rename(
                columns={
                    "segment": selected_dim,
                    "total_customers": "Total Customers",
                    "churned_customers": "Churned Customers",
                    "retained_customers": "Retained Customers",
                    "churn_rate_pct": "Churn Rate (%)",
                    "retention_rate_pct": "Retention Rate (%)",
                    "customer_share_pct": "Portfolio Share (%)",
                    "churn_contribution_pct": "Churn Contribution (%)",
                }
            ),
            use_container_width=True,
            hide_index=True,
        )

    st.subheader("High-Risk Multi-Attribute Customer Cohorts")
    st.caption(
        "Combines Geography, Age Group, Balance Segment, and Tenure Segment. "
        "Adjust the minimum cohort size filter to avoid drawing conclusions from tiny samples."
    )
    s1, s2 = st.columns(2)
    with s1:
        init_int_from_query_param("seg_min_cohort", "seg_min", min_val=10, max_val=100, default=30)
        min_cohort = st.slider(
            "Minimum Cohort Size (Customers)",
            min_value=10,
            max_value=100,
            step=5,
            key="seg_min_cohort",
        )
        sync_param_value("seg_min", min_cohort, default=30)
    with s2:
        init_int_from_query_param("seg_top_n", "seg_top", min_val=5, max_val=20, default=10)
        top_n = st.slider(
            "Number of Top Cohorts to Display",
            min_value=5,
            max_value=20,
            step=5,
            key="seg_top_n",
        )
        sync_param_value("seg_top", top_n, default=10)

    composite_df = get_top_risk_segments(df, top_n=top_n, min_customers=min_cohort)
    if composite_df.empty:
        st.info("No composite cohorts meet the selected minimum cohort size.")
    else:
        composite_df["cohort_label"] = (
            composite_df["Geography"].astype(str)
            + " | "
            + composite_df["age_group"].astype(str)
            + " | "
            + composite_df["balance_segment"].astype(str)
            + " | "
            + composite_df["tenure_segment"].astype(str)
        )
        chart_height = max(380, 42 * len(composite_df) + 90)
        fig_comp = px.bar(
            composite_df.sort_values(by="churn_rate_pct", ascending=True),
            x="churn_rate_pct",
            y="cohort_label",
            orientation="h",
            text="churn_rate_pct",
            color="churn_rate_pct",
            custom_data=["churned_customers", "total_customers", "avg_balance"],
            color_continuous_scale=["#F59E0B", COLORS["churned"]],
            labels={"churn_rate_pct": "Churn Rate (%)", "cohort_label": "Customer Segment"},
        )
        fig_comp.update_traces(
            texttemplate="%{text:.2f}%",
            textposition="outside",
            cliponaxis=False,
            hovertemplate=(
                "<b>%{y}</b><br>Churn Rate: %{x:.2f}%<br>"
                "Churned: %{customdata[0]:,} of %{customdata[1]:,}<br>"
                "Mean Balance: %{customdata[2]:,.2f}<extra></extra>"
            ),
        )
        fig_comp.update_layout(coloraxis_showscale=False)
        apply_banking_theme(
            fig_comp,
            f"Top {len(composite_df)} Highest-Churn Composite Segments (n >= {min_cohort})",
            height=chart_height,
            x_max=float(composite_df["churn_rate_pct"].max()),
        )
        st.plotly_chart(fig_comp, use_container_width=True)

        st.dataframe(
            composite_df.drop(columns=["cohort_label"]),
            use_container_width=True,
            hide_index=True,
        )
