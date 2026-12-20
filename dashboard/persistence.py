"""Browser-refresh safe session cookie, URL navigation, and non-sensitive filter persistence."""

from __future__ import annotations

import json
from typing import Any

import streamlit as st
import streamlit.components.v1 as components

AUTH_COOKIE_NAME = "ebca_auth_session"

NAV_AND_FILTER_QUERY_KEYS: tuple[str, ...] = (
    "page",
    "seg_dim",
    "seg_min",
    "seg_top",
    "fin_ez",
    "exp_geo",
    "exp_gen",
    "exp_age",
    "exp_ten",
    "exp_churn",
    "exp_bal",
    "exp_rows",
    "chat",
)


def read_browser_session_cookie() -> str | None:
    """Read signed session token from initial browser HTTP cookies without trusting client claims."""
    try:
        raw = st.context.cookies.get(AUTH_COOKIE_NAME)
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    except Exception:
        pass
    return None


def emit_browser_cookie_script(token: str | None, max_age_seconds: int = 0) -> None:
    """Sync or clear the signed session cookie in the browser for F5 refresh continuity."""
    encoded_name = json.dumps(AUTH_COOKIE_NAME)
    encoded_val = json.dumps(token or "")
    ttl = max(0, int(max_age_seconds)) if token else 0
    script = f"""
    <script>
    (function() {{
        const name = {encoded_name};
        const value = {encoded_val};
        const ttl = {ttl};
        function applyCookie(doc, proto) {{
            const isHttps = proto === "https:";
            if (!value || ttl <= 0) {{
                if (isHttps) {{
                    doc.cookie = name + "=; Path=/; Max-Age=0; SameSite=None; Secure; Partitioned";
                    doc.cookie = name + "=; Path=/; Max-Age=0; SameSite=None; Secure";
                    doc.cookie = name + "=; Path=/; Max-Age=0; SameSite=Lax; Secure";
                }}
                doc.cookie = name + "=; Path=/; Max-Age=0; SameSite=Lax";
                return;
            }}
            const encoded = name + "=" + encodeURIComponent(value) + "; Path=/; Max-Age=" + ttl;
            if (isHttps) {{
                doc.cookie = encoded + "; SameSite=None; Secure; Partitioned";
                if (!doc.cookie.includes(name + "=")) {{
                    doc.cookie = encoded + "; SameSite=None; Secure";
                }}
                if (!doc.cookie.includes(name + "=")) {{
                    doc.cookie = encoded + "; SameSite=Lax; Secure";
                }}
            }} else {{
                doc.cookie = encoded + "; SameSite=Lax";
            }}
        }}
        try {{
            const targetDoc = (window.parent && window.parent.document)
                ? window.parent.document
                : document;
            const proto = (window.parent && window.parent.location)
                ? window.parent.location.protocol
                : window.location.protocol;
            applyCookie(targetDoc, proto);
        }} catch (e) {{
            try {{
                applyCookie(document, window.location.protocol);
            }} catch (_) {{}}
        }}
    }})();
    </script>
    """
    components.html(script, height=0)


def clear_dashboard_query_params() -> None:
    """Clear dashboard navigation and filter query params (preserving auth reset tokens)."""
    for key in NAV_AND_FILTER_QUERY_KEYS:
        if key in st.query_params:
            del st.query_params[key]


def resolve_navigation_page(allowed_pages: list[str]) -> str:
    """Render sidebar page selector synced bidirectionally with ?page= and Back/Forward."""
    qp_page = str(st.query_params.get("page") or "").strip()
    valid_qp_page = qp_page if qp_page in allowed_pages else None

    if "nav_page_radio" not in st.session_state:
        st.session_state["nav_page_radio"] = valid_qp_page or allowed_pages[0]
    elif valid_qp_page is not None and valid_qp_page != st.session_state.get("_last_qp_page"):
        st.session_state["nav_page_radio"] = valid_qp_page

    selected_page = st.sidebar.radio(
        "Analytics View",
        options=allowed_pages,
        key="nav_page_radio",
        label_visibility="collapsed",
    )

    if str(st.query_params.get("page") or "") != selected_page:
        st.query_params["page"] = selected_page
    st.session_state["_last_qp_page"] = selected_page
    return str(selected_page)


def init_select_from_query_param(state_key: str, param_name: str, options: list[str], default: str) -> None:
    """Initialize a selectbox state key from URL query param on fresh load/refresh."""
    if state_key not in st.session_state:
        qp_val = str(st.query_params.get(param_name) or "").strip()
        st.session_state[state_key] = qp_val if qp_val in options else default


def sync_param_value(param_name: str, value: Any) -> None:
    """Persist a non-sensitive UI filter or dimension value into URL query params."""
    text = str(value)
    if str(st.query_params.get(param_name) or "") != text:
        st.query_params[param_name] = text


def init_int_from_query_param(
    state_key: str,
    param_name: str,
    *,
    min_val: int,
    max_val: int,
    default: int,
) -> None:
    """Initialize an integer slider state key safely from URL query param."""
    if state_key not in st.session_state:
        raw = str(st.query_params.get(param_name) or "").strip()
        try:
            parsed = int(raw)
        except ValueError:
            parsed = default
        st.session_state[state_key] = parsed if min_val <= parsed <= max_val else default


def init_bool_from_query_param(state_key: str, param_name: str, *, default: bool) -> None:
    """Initialize a boolean checkbox state key safely from URL query param."""
    if state_key not in st.session_state:
        raw = str(st.query_params.get(param_name) or "").strip().lower()
        if raw in {"1", "true", "yes"}:
            st.session_state[state_key] = True
        elif raw in {"0", "false", "no"}:
            st.session_state[state_key] = False
        else:
            st.session_state[state_key] = default


def init_multiselect_from_query_param(
    state_key: str,
    param_name: str,
    options: list[str],
) -> None:
    """Initialize multiselect state from comma-separated query param, intersected with options."""
    if state_key not in st.session_state:
        raw = str(st.query_params.get(param_name) or "").strip()
        if raw == "__none__":
            st.session_state[state_key] = []
        elif raw:
            selected = [item for item in raw.split(",") if item in options]
            st.session_state[state_key] = selected if selected else list(options)
        else:
            st.session_state[state_key] = list(options)
    else:
        # Ensure dataset switch never fails if prior selections aren't in new dataset options.
        existing = st.session_state[state_key]
        filtered = [item for item in existing if item in options]
        if filtered != existing:
            st.session_state[state_key] = filtered or list(options)


def sync_multiselect_param(param_name: str, selected: list[str], options: list[str]) -> None:
    """Persist customized multiselect values cleanly into URL query params."""
    if set(selected) == set(options):
        if param_name in st.query_params:
            del st.query_params[param_name]
    elif not selected:
        sync_param_value(param_name, "__none__")
    else:
        sync_param_value(param_name, ",".join(selected))
