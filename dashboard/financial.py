"""Page 6: Financial Exposure, Balance & Salary Analysis view."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard.persistence import init_bool_from_query_param, sync_param_value
from dashboard.theme import CHURN_COLOR_MAP, COLORS, apply_banking_theme
from src.financial_analysis import get_financial_analysis


def render_financial_page(df: pd.DataFrame) -> None:
    """Render balance exposure, salary comparison, and high-value churn analysis."""
    st.header("Financial Exposure & Balance Analysis")
    fin = get_financial_analysis(df)
    hv = fin["high_value_churn"]

    st.caption(fin["currency_note"])

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Portfolio Balance", f"{fin['total_portfolio_balance']:,.2f}")
    m2.metric(
        "Churned Balance Exposure",
        f"{fin['churned_portfolio_balance']:,.2f}",
        delta=f"{fin['balance_exposure_share_pct']:.2f}% of total balance",
        delta_color="off",
    )
    m3.metric(
        "High-Value Churned Customers",
        f"{hv['high_value_churned_customers']:,}",
        delta=f"{hv['criterion']}",
        delta_color="off",
    )
    m4.metric(
        "High-Value Churn Ratio",
        f"{hv['high_value_churn_ratio_pct']:.2f}%",
        delta=f"{hv['high_value_segment_churn_rate_pct']:.2f}% segment churn rate",
        delta_color="off",
    )

    init_bool_from_query_param("fin_exclude_zero", "fin_ez", default=True)
    exclude_zero = st.checkbox(
        f"Exclude zero-balance accounts ({fin['zero_balance_customers']:,} customers) "
        "from balance distribution chart",
        key="fin_exclude_zero",
        help=(
            "Separating zero-balance accounts prevents the spike at 0 "
            "from compressing positive balance tiers."
        ),
    )
    sync_param_value("fin_ez", "1" if exclude_zero else "0", default="1")
    bal_plot_df = df[df["Balance"] > 0] if exclude_zero else df

    c1, c2 = st.columns(2)
    with c1:
        if bal_plot_df.empty:
            st.info("All customers in the dataset have zero balance.")
        else:
            fig_bal_hist = px.histogram(
                bal_plot_df,
                x="Balance",
                color="churn_status",
                barmode="overlay",
                nbins=30,
                opacity=0.65,
                color_discrete_map=CHURN_COLOR_MAP,
                labels={"Balance": "Account Balance (raw units)", "churn_status": "Status"},
            )
            title_suffix = " (Positive Balances Only)" if exclude_zero else " (All Accounts)"
            apply_banking_theme(
                fig_bal_hist, f"Account Balance Distribution{title_suffix}", height=380
            )
            st.plotly_chart(fig_bal_hist, use_container_width=True)

    with c2:
        fig_sal_box = px.box(
            df,
            x="churn_status",
            y="EstimatedSalary",
            color="churn_status",
            color_discrete_map=CHURN_COLOR_MAP,
            labels={"churn_status": "Customer Status", "EstimatedSalary": "Estimated Salary (raw units)"},
        )
        fig_sal_box.update_layout(showlegend=False)
        apply_banking_theme(
            fig_sal_box, "Estimated Salary Quartiles by Churn Status", height=380
        )
        st.plotly_chart(fig_sal_box, use_container_width=True)

    bal_seg_df = pd.DataFrame(fin["balance_segment_churn"])
    sal_band_df = pd.DataFrame(fin["salary_band_churn"])

    c3, c4 = st.columns(2)
    with c3:
        if not bal_seg_df.empty:
            fig_bseg = px.bar(
                bal_seg_df,
                x="balance_segment",
                y="churn_rate_pct",
                text="churn_rate_pct",
                color="balance_segment",
                custom_data=["churned_customers", "total_customers", "total_balance"],
                color_discrete_sequence=[COLORS["slate_blue"], COLORS["amber"], COLORS["churned"]],
                labels={"balance_segment": "Balance Segment", "churn_rate_pct": "Churn Rate (%)"},
            )
            fig_bseg.update_traces(
                texttemplate="%{text:.2f}%",
                textposition="outside",
                cliponaxis=False,
                hovertemplate=(
                    "<b>%{x}</b><br>Churn Rate: %{y:.2f}%<br>"
                    "Churned: %{customdata[0]:,} of %{customdata[1]:,}<br>"
                    "Segment Balance: %{customdata[2]:,.2f}<extra></extra>"
                ),
            )
            fig_bseg.update_layout(showlegend=False)
            apply_banking_theme(
                fig_bseg,
                "Churn Rate by Balance Segment",
                height=370,
                y_max=float(bal_seg_df["churn_rate_pct"].max()),
            )
            st.plotly_chart(fig_bseg, use_container_width=True)

    with c4:
        if not sal_band_df.empty:
            fig_sband = px.bar(
                sal_band_df,
                x="salary_band",
                y="churn_rate_pct",
                text="churn_rate_pct",
                custom_data=["churned_customers", "total_customers"],
                color_discrete_sequence=[COLORS["navy"]],
                labels={"salary_band": "Estimated Salary Band", "churn_rate_pct": "Churn Rate (%)"},
            )
            fig_sband.update_traces(
                texttemplate="%{text:.2f}%",
                textposition="outside",
                cliponaxis=False,
                hovertemplate=(
                    "<b>Salary %{x}</b><br>Churn Rate: %{y:.2f}%<br>"
                    "Churned: %{customdata[0]:,} of %{customdata[1]:,}<extra></extra>"
                ),
            )
            apply_banking_theme(
                fig_sband,
                "Churn Rate by Estimated Salary Band",
                height=370,
                y_max=float(sal_band_df["churn_rate_pct"].max()),
            )
            st.plotly_chart(fig_sband, use_container_width=True)

    t1, t2, t3 = st.tabs(
        ["Balance Segments & Exposure", "Balance vs. Churn Summary", "Salary vs. Churn Summary"]
    )
    with t1:
        st.dataframe(bal_seg_df, use_container_width=True, hide_index=True)
    with t2:
        st.dataframe(pd.DataFrame(fin["balance_by_churn"]), use_container_width=True, hide_index=True)
    with t3:
        st.dataframe(pd.DataFrame(fin["salary_by_churn"]), use_container_width=True, hide_index=True)
