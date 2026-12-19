"""Premium FinTech SaaS left sidebar components and Midnight Navy styling."""

from __future__ import annotations

import html
import textwrap
import time

import streamlit as st

from security.auth import AuthenticatedSession
from security.dataset_store import DatasetRecord

_PAGE_NAV_LABELS: dict[str, str] = {
    "Overview": "📊  Overview",
    "Geographic Analysis": "🌍  Geographic Analysis",
    "Demographic Analysis": "👥  Demographic Analysis",
    "Customer Segmentation": "🎯  Customer Segmentation",
    "Engagement Analysis": "⚡  Engagement Analysis",
    "Financial Analysis": "💳  Financial Analysis",
    "Customer Explorer": "🔎  Customer Explorer",
    "AI Churn Analyst": "✨  AI Churn Analyst",
}


def format_nav_label(page_name: str) -> str:
    """Format sidebar navigation label with subtle icon while keeping raw page key intact."""
    return _PAGE_NAV_LABELS.get(page_name, page_name)


def _compute_user_initials(full_name: str, email: str) -> str:
    """Derive 1-2 uppercase avatar initials safely from authenticated user info."""
    parts = [p for p in (full_name or "").strip().split() if p]
    if len(parts) >= 2:
        return (parts[0][0] + parts[-1][0]).upper()
    if len(parts) == 1 and len(parts[0]) >= 2:
        return parts[0][:2].upper()
    if len(parts) == 1:
        return parts[0][0].upper()
    cleaned_email = (email or "U").strip()
    return cleaned_email[:2].upper() if len(cleaned_email) >= 2 else "U"


def inject_sidebar_css() -> None:
    """Scope dark FinTech SaaS Midnight Navy styling strictly to the left sidebar."""
    css = textwrap.dedent(
        """
        <style>
        /* Sidebar Container Background & Typography */
        [data-testid="stSidebar"] {
            background-color: #101B32;
            border-right: 1px solid rgba(120, 175, 255, 0.16);
            color: #FFFFFF;
        }
        [data-testid="stSidebar"] > div:first-child {
            background-color: #101B32;
            padding-top: 0.9rem;
        }
        [data-testid="stSidebar"] [data-testid="stSidebarUserContent"] {
            padding: 0.5rem 1rem 1.4rem 1rem;
        }
        [data-testid="stSidebar"] p,
        [data-testid="stSidebar"] span,
        [data-testid="stSidebar"] label,
        [data-testid="stSidebar"] div {
            color: #FFFFFF;
        }
        /* Sidebar Collapse & Expand Control */
        [data-testid="stSidebarCollapseButton"] button,
        [data-testid="collapsedControl"] button {
            color: #78AFFF !important;
            background-color: rgba(25, 43, 69, 0.85) !important;
            border: 1px solid rgba(120, 175, 255, 0.25) !important;
            border-radius: 8px !important;
        }
        [data-testid="stSidebarCollapseButton"] button:hover,
        [data-testid="collapsedControl"] button:hover {
            border-color: #78AFFF !important;
            background-color: #315C9B !important;
            color: #FFFFFF !important;
        }
        /* Brand Header */
        .sb-brand-card {
            display: flex;
            align-items: center;
            gap: 0.75rem;
            padding: 0.25rem 0.15rem 0.85rem 0.15rem;
            margin-bottom: 0.75rem;
            border-bottom: 1px solid rgba(120, 175, 255, 0.16);
        }
        .sb-logo-box {
            width: 48px;
            height: 48px;
            flex-shrink: 0;
            border-radius: 12px;
            background: linear-gradient(135deg, #315C9B 0%, #4C84D3 100%);
            border: 1px solid rgba(120, 175, 255, 0.45);
            display: flex;
            align-items: center;
            justify-content: center;
            box-shadow: 0 2px 8px rgba(10, 20, 40, 0.35);
        }
        .sb-brand-text {
            min-width: 0;
            flex: 1;
        }
        .sb-brand-title {
            font-size: 1.22rem !important;
            font-weight: 800 !important;
            letter-spacing: 0.04em;
            color: #FFFFFF !important;
            line-height: 1.18 !important;
            white-space: normal;
        }
        .sb-brand-sub {
            font-size: 0.9rem !important;
            font-weight: 500;
            color: #B9CBE0 !important;
            margin-top: 0.2rem;
            line-height: 1.3 !important;
            white-space: normal;
        }
        /* User Profile Card */
        .sb-profile-card {
            background-color: #192B45;
            border: 1px solid rgba(120, 175, 255, 0.18);
            border-radius: 12px;
            padding: 0.82rem 0.85rem;
            margin-bottom: 0.75rem;
        }
        .sb-profile-top {
            display: flex;
            align-items: center;
            gap: 0.7rem;
            min-width: 0;
        }
        .sb-avatar {
            width: 40px;
            height: 40px;
            flex-shrink: 0;
            border-radius: 50%;
            background: linear-gradient(135deg, #315C9B 0%, #24477A 100%);
            border: 1.5px solid #78AFFF;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 0.85rem;
            font-weight: 700;
            color: #FFFFFF !important;
            letter-spacing: 0.03em;
        }
        .sb-identity {
            min-width: 0;
            flex: 1;
        }
        .sb-user-name {
            font-size: 0.94rem;
            font-weight: 600;
            color: #FFFFFF !important;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
            line-height: 1.25;
        }
        .sb-user-email {
            font-size: 0.78rem;
            color: #A8BAD2 !important;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
            line-height: 1.3;
            margin-top: 0.1rem;
        }
        .sb-profile-meta {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 0.5rem;
            margin-top: 0.65rem;
            padding-top: 0.55rem;
            border-top: 1px solid rgba(168, 186, 210, 0.14);
            font-size: 0.76rem;
        }
        .sb-role-pill {
            display: inline-flex;
            align-items: center;
            background-color: rgba(49, 92, 155, 0.45);
            border: 1px solid rgba(120, 175, 255, 0.35);
            color: #78AFFF !important;
            padding: 0.14rem 0.55rem;
            border-radius: 999px;
            font-weight: 600;
            font-size: 0.72rem;
        }
        .sb-session-pill {
            display: inline-flex;
            align-items: center;
            gap: 0.34rem;
            color: #A8BAD2 !important;
            white-space: nowrap;
        }
        .sb-dot-live {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background-color: #34D399;
            display: inline-block;
        }
        /* Section Headings */
        .sb-section-label {
            font-size: 0.85rem;
            font-weight: 700;
            letter-spacing: 0.08em;
            text-transform: uppercase;
            color: #9EC5FF !important;
            margin: 1.15rem 0 0.55rem 0.1rem;
            padding-bottom: 0.25rem;
            border-bottom: 1px solid rgba(120, 175, 255, 0.14);
        }
        /* FinTech Vertical Navigation (Restyled Radio Group) */
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] {
            gap: 0.32rem !important;
        }
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] > label {
            background-color: transparent !important;
            border: 1px solid transparent !important;
            border-radius: 10px !important;
            padding: 0.62rem 0.85rem !important;
            margin: 0 !important;
            width: 100% !important;
            align-items: center !important;
            transition: background-color 0.16s ease, border-color 0.16s ease;
            cursor: pointer;
        }
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] > label
        > div:first-child {
            display: none !important;
        }
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] > label:hover {
            background-color: #192B45 !important;
            border-color: rgba(120, 175, 255, 0.22) !important;
        }
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"]
        > label:has(input:checked) {
            background: linear-gradient(
                90deg, rgba(49, 92, 155, 0.88) 0%, rgba(49, 92, 155, 0.45) 100%
            ) !important;
            border-color: rgba(120, 175, 255, 0.5) !important;
            box-shadow: inset 3px 0 0 #78AFFF;
        }
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] > label p,
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"]
        > label [data-testid="stMarkdownContainer"] p {
            font-size: 1.08rem !important;
            font-weight: 500 !important;
            line-height: 1.4 !important;
            color: #D2DFEF !important;
            margin: 0 !important;
            display: flex !important;
            align-items: center !important;
            gap: 0.65rem !important;
        }
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"]
        > label:has(input:checked) p {
            color: #FFFFFF !important;
            font-weight: 600 !important;
        }
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"]
        > label p::before {
            font-size: 1.15rem !important;
            opacity: 0.9;
            width: 1.35rem;
            text-align: center;
            display: inline-block;
            flex-shrink: 0;
        }
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"]
        > label:has(input:checked) p::before {
            opacity: 1;
        }
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"]
        > label:nth-of-type(1) p::before {
            content: "📊";
        }
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"]
        > label:nth-of-type(2) p::before {
            content: "🌍";
        }
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"]
        > label:nth-of-type(3) p::before {
            content: "👥";
        }
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"]
        > label:nth-of-type(4) p::before {
            content: "🎯";
        }
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"]
        > label:nth-of-type(5) p::before {
            content: "⚡";
        }
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"]
        > label:nth-of-type(6) p::before {
            content: "💳";
        }
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"]
        > label:nth-of-type(7) p::before {
            content: "🔎";
        }
        html body [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"]
        > label:nth-of-type(8) p::before {
            content: "✨";
        }
        /* Active Dataset Card */
        .sb-dataset-card {
            background-color: #192B45;
            border: 1px solid rgba(52, 211, 153, 0.35);
            border-radius: 11px;
            padding: 0.72rem 0.82rem;
            margin-top: 0.45rem;
        }
        .sb-dataset-card.empty {
            border-color: rgba(251, 191, 36, 0.35);
        }
        .sb-ds-status {
            display: flex;
            align-items: center;
            gap: 0.35rem;
            font-size: 0.75rem;
            font-weight: 600;
            color: #34D399 !important;
            margin-bottom: 0.25rem;
        }
        .sb-dataset-card.empty .sb-ds-status {
            color: #FBBF24 !important;
        }
        .sb-ds-name {
            font-size: 0.88rem;
            font-weight: 600;
            color: #FFFFFF !important;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .sb-ds-meta {
            font-size: 0.76rem;
            color: #A8BAD2 !important;
            margin-top: 0.2rem;
        }
        /* Uploader, Expander, Selectbox & Default Sidebar Buttons */
        [data-testid="stSidebar"] [data-testid="stFileUploader"] section {
            background-color: #192B45 !important;
            border: 1px dashed rgba(120, 175, 255, 0.35) !important;
            border-radius: 10px !important;
            padding: 0.65rem !important;
        }
        [data-testid="stSidebar"] [data-testid="stFileUploader"] small,
        [data-testid="stSidebar"] [data-testid="stFileUploader"] span {
            color: #A8BAD2 !important;
        }
        [data-testid="stSidebar"] [data-testid="stFileUploader"] button {
            background-color: #315C9B !important;
            border: 1px solid rgba(120, 175, 255, 0.4) !important;
            color: #FFFFFF !important;
            border-radius: 8px !important;
        }
        [data-testid="stSidebar"] [data-testid="stExpander"] {
            background-color: #192B45;
            border: 1px solid rgba(120, 175, 255, 0.18);
            border-radius: 10px;
            margin-top: 0.45rem;
        }
        [data-testid="stSidebar"] [data-testid="stExpander"] summary {
            color: #FFFFFF !important;
            font-size: 0.86rem !important;
        }
        [data-testid="stSidebar"] [data-baseweb="select"] > div {
            background-color: #192B45 !important;
            border-color: rgba(120, 175, 255, 0.24) !important;
            color: #FFFFFF !important;
        }
        [data-testid="stSidebar"] button {
            background-color: #192B45;
            color: #FFFFFF !important;
            border: 1px solid rgba(120, 175, 255, 0.28);
            border-radius: 9px;
            font-size: 0.86rem;
            font-weight: 500;
            transition: all 0.16s ease;
        }
        [data-testid="stSidebar"] button:hover {
            background-color: #315C9B;
            border-color: #78AFFF;
        }
        /* Soft Coral Red Logout Action */
        [data-testid="stSidebar"] .element-container:has(.sb-logout-anchor) + .element-container button {
            background-color: rgba(248, 113, 113, 0.12) !important;
            border: 1px solid rgba(248, 113, 113, 0.45) !important;
            color: #FCA5A5 !important;
            font-weight: 600 !important;
            margin-top: 0.25rem;
        }
        [data-testid="stSidebar"] .element-container:has(.sb-logout-anchor)
        + .element-container button:hover {
            background-color: rgba(239, 68, 68, 0.26) !important;
            border-color: #F87171 !important;
            color: #FFFFFF !important;
        }
        /* History Item Pills */
        .sb-hist-item {
            padding: 0.35rem 0;
            border-bottom: 1px solid rgba(168, 186, 210, 0.12);
        }
        .sb-hist-title {
            font-size: 0.82rem;
            font-weight: 600;
            color: #FFFFFF !important;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .sb-hist-sub {
            font-size: 0.74rem;
            color: #A8BAD2 !important;
            margin-top: 0.12rem;
        }
        .sb-pill-active {
            color: #34D399 !important;
            font-weight: 600;
        }
        .sb-pill-inactive {
            color: #A8BAD2 !important;
        }
        .sb-pill-rejected {
            color: #FCA5A5 !important;
            font-weight: 600;
        }
        </style>
        """
    ).strip()
    st.markdown(css, unsafe_allow_html=True)


def render_brand_header() -> None:
    """Render FinTech institutional logo, application title, and platform subtitle."""
    brand_html = textwrap.dedent(
        """
        <div class="sb-brand-card">
            <div class="sb-logo-box" aria-hidden="true">
                <svg width="25" height="25" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF"
                     stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M3 21h18"></path>
                    <path d="M3 10h18"></path>
                    <path d="M5 6l7-3 7 3"></path>
                    <path d="M4 10v11"></path>
                    <path d="M20 10v11"></path>
                    <path d="M8 14v3"></path>
                    <path d="M12 14v3"></path>
                    <path d="M16 14v3"></path>
                </svg>
            </div>
            <div class="sb-brand-text">
                <div class="sb-brand-title">BANKING ANALYTICS</div>
                <div class="sb-brand-sub">Customer Intelligence Platform</div>
            </div>
        </div>
        """
    ).strip()
    st.sidebar.markdown(brand_html, unsafe_allow_html=True)


def render_user_profile_card(active_session: AuthenticatedSession) -> bool:
    """Render authenticated user profile card and Soft Coral Red logout button.

    Returns True when the user clicks Logout.
    """
    initials = html.escape(_compute_user_initials(active_session.full_name, active_session.email))
    safe_name = html.escape(active_session.full_name)
    safe_email = html.escape(active_session.email)
    safe_role = html.escape(active_session.role)
    ttl_minutes = max(1, int((active_session.expires_at - time.time()) // 60))

    profile_html = textwrap.dedent(
        f"""
        <div class="sb-profile-card">
            <div class="sb-profile-top">
                <div class="sb-avatar">{initials}</div>
                <div class="sb-identity">
                    <div class="sb-user-name" title="{safe_name}">{safe_name}</div>
                    <div class="sb-user-email" title="{safe_email}">{safe_email}</div>
                </div>
            </div>
            <div class="sb-profile-meta">
                <span class="sb-role-pill">{safe_role}</span>
                <span class="sb-session-pill"><span class="sb-dot-live"></span>Active · ~{ttl_minutes}m</span>
            </div>
        </div>
        """
    ).strip()
    st.sidebar.markdown(profile_html, unsafe_allow_html=True)
    st.sidebar.markdown('<span class="sb-logout-anchor"></span>', unsafe_allow_html=True)
    return st.sidebar.button("⏻  Sign Out", key="logout_btn", use_container_width=True)


def render_sidebar_section_label(label: str) -> None:
    """Render subtle uppercase section label matching FinTech SaaS hierarchy."""
    safe_label = html.escape(label)
    st.sidebar.markdown(f'<div class="sb-section-label">{safe_label}</div>', unsafe_allow_html=True)


def render_active_dataset_card(active_record: DatasetRecord | None) -> None:
    """Render compact active dataset status card or awaiting-upload indicator."""
    if active_record is None:
        empty_html = textwrap.dedent(
            """
            <div class="sb-dataset-card empty">
                <div class="sb-ds-status">● Awaiting Dataset</div>
                <div class="sb-ds-name">No active dataset</div>
                <div class="sb-ds-meta">Upload a CSV or Excel file above</div>
            </div>
            """
        ).strip()
        st.sidebar.markdown(empty_html, unsafe_allow_html=True)
        return

    safe_name = html.escape(active_record.original_filename)
    safe_fmt = html.escape(active_record.file_format)
    years_text = (
        ", ".join(str(yr) for yr in active_record.years) if active_record.years else "Unspecified"
    )
    safe_years = html.escape(years_text)
    active_html = textwrap.dedent(
        f"""
        <div class="sb-dataset-card">
            <div class="sb-ds-status">● Active Dataset · {safe_fmt}</div>
            <div class="sb-ds-name" title="{safe_name}">{safe_name}</div>
            <div class="sb-ds-meta">
                {active_record.row_count:,} rows × {active_record.column_count} cols · Year {safe_years}
            </div>
        </div>
        """
    ).strip()
    st.sidebar.markdown(active_html, unsafe_allow_html=True)
