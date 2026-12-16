"""Shared color palette, Plotly styling, and formatting helpers for the dashboard."""

from __future__ import annotations

import plotly.graph_objects as go
import streamlit as st

COLORS = {
    "navy": "#1B365D",
    "slate_blue": "#2E6B9E",
    "retained": "#0F766E",
    "churned": "#D9480F",
    "amber": "#D9822B",
    "muted": "#64748B",
    "border": "#E2E8F0",
    "surface": "#F8FAFC",
}

CHURN_COLOR_MAP = {
    "Retained": COLORS["retained"],
    "Churned": COLORS["churned"],
}


def apply_banking_theme(
    fig: go.Figure,
    title: str,
    height: int = 400,
    y_max: float | None = None,
    x_max: float | None = None,
) -> go.Figure:
    """Apply consistent clean banking typography, spacing, and label headroom to a Plotly figure."""
    fig.update_layout(
        title={
            "text": title,
            "x": 0.0,
            "xanchor": "left",
            "y": 0.96,
            "yanchor": "top",
            "font": {"size": 15, "color": COLORS["navy"]},
        },
        height=height,
        margin={"l": 48, "r": 28, "t": 74, "b": 48},
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(248,250,252,0.85)",
        font={"family": "Inter, Segoe UI, sans-serif", "color": "#1E293B", "size": 12},
        legend={
            "orientation": "h",
            "yanchor": "bottom",
            "y": 1.02,
            "xanchor": "right",
            "x": 1.0,
            "title_text": "",
        },
        hoverlabel={"bgcolor": "#FFFFFF", "font_size": 12, "font_family": "Inter, Segoe UI, sans-serif"},
    )
    fig.update_xaxes(showgrid=False, linecolor=COLORS["border"], automargin=True)
    fig.update_yaxes(gridcolor="#E2E8F0", linecolor=COLORS["border"], automargin=True)
    if y_max is not None and y_max > 0:
        fig.update_yaxes(range=[0, y_max * 1.18])
    if x_max is not None and x_max > 0:
        fig.update_xaxes(range=[0, x_max * 1.18])
    return fig


def inject_custom_css() -> None:
    """Inject lightweight CSS for clean KPI cards and structured section headers."""
    st.markdown(
        """
        <style>
        .block-container {
            padding-top: 1.5rem;
            padding-bottom: 2rem;
        }
        [data-testid="stMetric"] {
            background-color: #F8FAFC;
            border: 1px solid #E2E8F0;
            border-left: 4px solid #1B365D;
            border-radius: 8px;
            padding: 12px 16px;
        }
        [data-testid="stMetricLabel"] {
            color: #475569;
            font-weight: 600;
        }
        [data-testid="stMetricValue"] {
            color: #0F172A;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def mask_customer_id(customer_id: int | str) -> str:
    """Mask CustomerId for privacy-safe table display (e.g., 15634602 -> ****4602)."""
    text = str(customer_id)
    if len(text) <= 4:
        return "****"
    return "*" * (len(text) - 4) + text[-4:]
