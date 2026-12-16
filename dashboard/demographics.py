"""Page 3: Demographic Analysis (Age Groups, Gender, and Interaction) view."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard.theme import COLORS, apply_banking_theme
from src.churn_analysis import analyze_demographics
from src.preprocessing import AGE_SEGMENT_ORDER


def render_demographics_page(df: pd.DataFrame) -> None:
    """Render age-group, gender, and age-by-gender interaction churn visualizations."""
    st.header("Demographic Churn Analysis")
    st.caption(
        "Evaluates churn across non-overlapping age brackets (Under 30, 30-45, 46-60, 61+), "
        "gender, and their combined interaction."
    )

    demo = analyze_demographics(df)
    age_df = pd.DataFrame(demo["age_segments"])
    gender_df = pd.DataFrame(demo["gender_segments"])
    inter_df = pd.DataFrame(demo["age_gender_interaction"])

    if not age_df.empty and not gender_df.empty:
        top_age = age_df.sort_values(by="churn_rate_pct", ascending=False).iloc[0]
        top_gender = gender_df.sort_values(by="churn_rate_pct", ascending=False).iloc[0]
        top_inter = (
            inter_df.sort_values(by="churn_rate_pct", ascending=False).iloc[0]
            if not inter_df.empty
            else None
        )

        m1, m2, m3 = st.columns(3)
        m1.metric(
            "Highest-Churn Age Group",
            f"{top_age['age_group']} ({top_age['churn_rate_pct']:.2f}%)",
            delta=f"{top_age['churned_customers']:,} churned",
            delta_color="off",
        )
        m2.metric(
            "Higher-Churn Gender",
            f"{top_gender['gender']} ({top_gender['churn_rate_pct']:.2f}%)",
            delta=f"{top_gender['churned_customers']:,} churned",
            delta_color="off",
        )
        if top_inter is not None:
            m3.metric(
                "Highest-Churn Age x Gender Cohort",
                f"{top_inter['Gender']}, {top_inter['age_group']}",
                delta=f"{top_inter['churn_rate_pct']:.2f}% churn rate",
                delta_color="off",
            )

    c1, c2 = st.columns(2)
    with c1:
        fig_age = px.bar(
            age_df,
            x="age_group",
            y="churn_rate_pct",
            text="churn_rate_pct",
            color="churn_rate_pct",
            custom_data=["churned_customers", "total_customers"],
            color_continuous_scale=["#60A5FA", COLORS["churned"]],
            category_orders={"age_group": list(AGE_SEGMENT_ORDER)},
            labels={"age_group": "Age Group", "churn_rate_pct": "Churn Rate (%)"},
        )
        fig_age.update_traces(
            texttemplate="%{text:.2f}%",
            textposition="outside",
            cliponaxis=False,
            hovertemplate=(
                "<b>Age %{x}</b><br>Churn Rate: %{y:.2f}%<br>"
                "Churned: %{customdata[0]:,} of %{customdata[1]:,}<extra></extra>"
            ),
        )
        fig_age.update_layout(coloraxis_showscale=False)
        apply_banking_theme(
            fig_age,
            "Churn Rate by Age Group",
            height=380,
            y_max=float(age_df["churn_rate_pct"].max()) if not age_df.empty else None,
        )
        st.plotly_chart(fig_age, use_container_width=True)

    with c2:
        fig_gender = px.bar(
            gender_df,
            x="gender",
            y="churn_rate_pct",
            text="churn_rate_pct",
            color="gender",
            custom_data=["churned_customers", "total_customers"],
            color_discrete_sequence=[COLORS["navy"], COLORS["amber"]],
            labels={"gender": "Gender", "churn_rate_pct": "Churn Rate (%)"},
        )
        fig_gender.update_traces(
            texttemplate="%{text:.2f}%",
            textposition="outside",
            cliponaxis=False,
            hovertemplate=(
                "<b>%{x}</b><br>Churn Rate: %{y:.2f}%<br>"
                "Churned: %{customdata[0]:,} of %{customdata[1]:,}<extra></extra>"
            ),
        )
        fig_gender.update_layout(showlegend=False)
        apply_banking_theme(
            fig_gender,
            "Churn Rate by Gender",
            height=380,
            y_max=float(gender_df["churn_rate_pct"].max()) if not gender_df.empty else None,
        )
        st.plotly_chart(fig_gender, use_container_width=True)

    st.subheader("Age Group and Gender Interaction")
    i1, i2 = st.columns(2)
    with i1:
        fig_inter = px.bar(
            inter_df,
            x="age_group",
            y="churn_rate_pct",
            color="Gender",
            barmode="group",
            text="churn_rate_pct",
            custom_data=["churned_customers", "total_customers"],
            category_orders={"age_group": list(AGE_SEGMENT_ORDER)},
            color_discrete_sequence=[COLORS["navy"], COLORS["churned"]],
            labels={"age_group": "Age Group", "churn_rate_pct": "Churn Rate (%)"},
        )
        fig_inter.update_traces(
            texttemplate="%{text:.1f}%",
            textposition="outside",
            cliponaxis=False,
            hovertemplate=(
                "<b>%{fullData.name} — Age %{x}</b><br>Churn Rate: %{y:.2f}%<br>"
                "Churned: %{customdata[0]:,} of %{customdata[1]:,}<extra></extra>"
            ),
        )
        apply_banking_theme(
            fig_inter,
            "Churn Rate by Age Group & Gender",
            height=400,
            y_max=float(inter_df["churn_rate_pct"].max()) if not inter_df.empty else None,
        )
        st.plotly_chart(fig_inter, use_container_width=True)

    with i2:
        pivot = inter_df.pivot(
            index="Gender", columns="age_group", values="churn_rate_pct"
        ).reindex(columns=[c for c in AGE_SEGMENT_ORDER if c in inter_df["age_group"].astype(str).unique()])
        fig_heat = px.imshow(
            pivot,
            text_auto=".2f",
            aspect="auto",
            color_continuous_scale="Reds",
            labels={"x": "Age Group", "y": "Gender", "color": "Churn Rate (%)"},
        )
        fig_heat.update_traces(
            hovertemplate="<b>%{y} | Age %{x}</b><br>Churn Rate: %{z:.2f}%<extra></extra>"
        )
        apply_banking_theme(fig_heat, "Churn Rate Heatmap: Gender x Age Group (%)", height=400)
        st.plotly_chart(fig_heat, use_container_width=True)

    st.caption(
        "Heatmap reading guide: darker red cells represent higher churn rates for that Age x Gender cohort."
    )

    tab1, tab2, tab3 = st.tabs(["Age Group Table", "Gender Table", "Age x Gender Matrix"])
    with tab1:
        st.dataframe(age_df, use_container_width=True, hide_index=True)
    with tab2:
        st.dataframe(gender_df, use_container_width=True, hide_index=True)
    with tab3:
        st.dataframe(inter_df, use_container_width=True, hide_index=True)
