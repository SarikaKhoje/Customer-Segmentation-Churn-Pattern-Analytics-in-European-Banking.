"""Page 7: Privacy-Safe Customer Explorer dashboard view."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from dashboard.persistence import init_multiselect_from_query_param, sync_multiselect_param
from dashboard.theme import mask_customer_id
from security.audit import log_audit_event
from security.authz import ROLE_USER, authorize_action, authorize_page, can_perform_action
from security.upload_guard import sanitize_dataframe_for_export
from src.kpi_calculator import calculate_overall_kpis
from src.preprocessing import AGE_SEGMENT_ORDER, BALANCE_SEGMENT_ORDER, TENURE_SEGMENT_ORDER


def render_customer_explorer_page(
    df: pd.DataFrame,
    user_id: str = "system",
    user_role: str = ROLE_USER,
    correlation_id: str | None = None,
) -> None:
    """Render interactive multi-filter customer table with masked identifiers."""
    authorize_page(user_role, "Customer Explorer")
    authorize_action(user_role, "view_customer_explorer")
    st.header("Customer Explorer")
    st.caption(
        "Filter customer cohorts across geography, demographics, tenure, balance, and churn status. "
        "Personal surnames are excluded and Customer IDs are masked to protect customer privacy."
    )

    f1, f2, f3 = st.columns(3)
    with f1:
        geo_options = sorted(df["Geography"].unique().tolist())
        init_multiselect_from_query_param("exp_geo_ms", "exp_geo", geo_options)
        selected_geos = st.multiselect("Geography", options=geo_options, key="exp_geo_ms")
        sync_multiselect_param("exp_geo", selected_geos, geo_options)

        gender_options = sorted(df["Gender"].unique().tolist())
        init_multiselect_from_query_param("exp_gen_ms", "exp_gen", gender_options)
        selected_genders = st.multiselect("Gender", options=gender_options, key="exp_gen_ms")
        sync_multiselect_param("exp_gen", selected_genders, gender_options)

    with f2:
        age_options = [grp for grp in AGE_SEGMENT_ORDER if grp in set(df["age_group"].astype(str))]
        init_multiselect_from_query_param("exp_age_ms", "exp_age", age_options)
        selected_ages = st.multiselect("Age Group", options=age_options, key="exp_age_ms")
        sync_multiselect_param("exp_age", selected_ages, age_options)

        tenure_options = [
            seg for seg in TENURE_SEGMENT_ORDER if seg in set(df["tenure_segment"].astype(str))
        ]
        init_multiselect_from_query_param("exp_ten_ms", "exp_ten", tenure_options)
        selected_tenures = st.multiselect("Tenure Segment", options=tenure_options, key="exp_ten_ms")
        sync_multiselect_param("exp_ten", selected_tenures, tenure_options)

    with f3:
        churn_options = ["Churned", "Retained"]
        init_multiselect_from_query_param("exp_churn_ms", "exp_churn", churn_options)
        selected_churn = st.multiselect("Churn Status", options=churn_options, key="exp_churn_ms")
        sync_multiselect_param("exp_churn", selected_churn, churn_options)

        bal_options = [
            seg for seg in BALANCE_SEGMENT_ORDER if seg in set(df["balance_segment"].astype(str))
        ]
        init_multiselect_from_query_param("exp_bal_ms", "exp_bal", bal_options)
        selected_balances = st.multiselect("Balance Segment", options=bal_options, key="exp_bal_ms")
        sync_multiselect_param("exp_bal", selected_balances, bal_options)

    filtered = df[
        df["Geography"].isin(selected_geos)
        & df["Gender"].isin(selected_genders)
        & df["age_group"].astype(str).isin(selected_ages)
        & df["tenure_segment"].astype(str).isin(selected_tenures)
        & df["churn_status"].isin(selected_churn)
        & df["balance_segment"].astype(str).isin(selected_balances)
    ].copy()

    kpis = calculate_overall_kpis(filtered)
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Filtered Customers", f"{kpis['total_customers']:,}")
    m2.metric("Filtered Churned", f"{kpis['churned_customers']:,}")
    m3.metric("Filtered Churn Rate", f"{kpis['overall_churn_rate_pct']:.2f}%")
    m4.metric("Filtered Retained", f"{kpis['retained_customers']:,}")

    if filtered.empty:
        st.warning("No customer records match the selected filter combination.")
        return

    display_df = pd.DataFrame(
        {
            "Masked Customer ID": filtered["CustomerId"].map(mask_customer_id),
            "Year": filtered["Year"],
            "Geography": filtered["Geography"],
            "Gender": filtered["Gender"],
            "Age": filtered["Age"],
            "Age Group": filtered["age_group"].astype(str),
            "Credit Score": filtered["CreditScore"],
            "Credit Tier": filtered["credit_score_segment"].astype(str),
            "Tenure (Yrs)": filtered["Tenure"],
            "Tenure Segment": filtered["tenure_segment"].astype(str),
            "Balance": filtered["Balance"].round(2),
            "Balance Segment": filtered["balance_segment"].astype(str),
            "Products": filtered["NumOfProducts"],
            "Credit Card": filtered["credit_card_status"],
            "Activity": filtered["activity_status"],
            "Estimated Salary": filtered["EstimatedSalary"].round(2),
            "Churn Status": filtered["churn_status"],
        }
    )

    max_rows = st.slider(
        "Maximum Rows to Display in Table",
        min_value=25,
        max_value=min(1000, max(25, len(display_df))),
        value=min(100, len(display_df)),
        step=25,
    )
    st.dataframe(display_df.head(max_rows), use_container_width=True, hide_index=True)

    if can_perform_action(user_role, "export_data"):
        export_df = sanitize_dataframe_for_export(display_df)
        csv_bytes = export_df.to_csv(index=False).encode("utf-8")
        if st.download_button(
            label="Download Filtered Privacy-Safe View (CSV)",
            data=csv_bytes,
            file_name="filtered_customers_privacy_safe.csv",
            mime="text/csv",
        ):
            log_audit_event(
                user_id=user_id,
                role=user_role,
                action="report.export_csv",
                resource="customer_explorer_csv",
                outcome="success",
                correlation_id=correlation_id,
                details={"exported_rows": int(len(display_df))},
            )
