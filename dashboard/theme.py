"""Shared color palette, Plotly styling, and formatting helpers for the dashboard."""

from __future__ import annotations

import textwrap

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


STREAMLIT_CHROME_HIDE_CSS = textwrap.dedent(
    """
    header[data-testid="stHeader"] {
        background: transparent !important;
    }
    [data-testid="stToolbarActions"],
    [data-testid="stDeployButton"],
    .stDeployButton,
    [data-testid="stMainMenu"],
    #MainMenu,
    [data-testid="stDecoration"],
    footer,
    [class*="viewerBadge"],
    [data-testid="manage-app-button"] {
        display: none !important;
        visibility: hidden !important;
    }
    div:has(> iframe[height="0"]) {
        position: fixed !important;
        width: 1px !important;
        height: 1px !important;
        overflow: hidden !important;
        opacity: 0 !important;
        pointer-events: none !important;
        margin: 0 !important;
        padding: 0 !important;
        border: 0 !important;
    }
    """
).strip()


def inject_custom_css() -> None:
    """Inject lightweight CSS for KPI cards and hide unnecessary default Streamlit chrome."""
    body_css = textwrap.dedent(
        """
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
        """
    ).strip()
    css = f"<style>\n{STREAMLIT_CHROME_HIDE_CSS}\n{body_css}\n</style>"
    st.markdown(css, unsafe_allow_html=True)


def mask_customer_id(customer_id: int | str) -> str:
    """Mask CustomerId for privacy-safe table display (e.g., 15634602 -> ****4602)."""
    text = str(customer_id)
    if len(text) <= 4:
        return "****"
    return "*" * (len(text) - 4) + text[-4:]
