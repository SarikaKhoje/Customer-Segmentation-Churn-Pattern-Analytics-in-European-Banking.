"""Browser-refresh safe session cookie, URL navigation, and non-sensitive filter persistence."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import streamlit as st
import streamlit.components.v1 as components

AUTH_COOKIE_NAME = "ebca_auth_session"
_COOKIE_BRIDGE_DIR = Path(__file__).resolve().parent / "cookie_bridge"
_COOKIE_BRIDGE_COMPONENT = (
    components.declare_component("ebca_cookie_bridge", path=str(_COOKIE_BRIDGE_DIR))
    if _COOKIE_BRIDGE_DIR.is_dir()
    else None
)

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

FILTER_AND_CHAT_QUERY_KEYS: tuple[str, ...] = tuple(
    key for key in NAV_AND_FILTER_QUERY_KEYS if key != "page"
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


def invoke_browser_cookie_bridge(
    action: str,
    *,
    token: str | None = None,
    max_age_seconds: int = 0,
    key: str = "ebca_cookie_bridge_widget",
) -> str | None:
    """Read, write, or clear the signed session cookie over Streamlit's component WebSocket."""
    if _COOKIE_BRIDGE_COMPONENT is None:
        return None
    try:
        result = _COOKIE_BRIDGE_COMPONENT(
            action=action,
            name=AUTH_COOKIE_NAME,
            token=token or "",
            max_age=max(0, int(max_age_seconds)) if token else 0,
            key=key,
            default=None,
        )
    except Exception:
        return None
    if isinstance(result, dict):
        raw_tok = str(result.get("token") or "").strip()
        return raw_tok or None
    if isinstance(result, str) and result.strip():
        return result.strip()
    return None


def read_browser_cookie_via_bridge() -> str | None:
    """Read the signed session cookie via JS component bridge (works when Cloud strips headers)."""
    return invoke_browser_cookie_bridge("read", key="ebca_cookie_bridge_read")


def is_cookie_bridge_ready() -> bool:
    """Return True once the browser cookie bridge has reported its initial read state."""
    raw = st.session_state.get("ebca_cookie_bridge_read")
    return isinstance(raw, dict) and bool(raw.get("ready"))


def is_live_browser_session() -> bool:
    """Return True when executing for a real browser client rather than headless AppTest."""
    try:
        return bool(str(st.context.headers.get("User-Agent") or "").strip())
    except Exception:
        return False


def render_session_restore_placeholder() -> None:
    """Render a minimal dark transition state while awaiting the initial cookie bridge read."""
    st.markdown(
        """
        <style>
        [data-testid="stSidebar"],
        [data-testid="collapsedControl"],
        [data-testid="stSidebarCollapsedControl"] { display: none !important; }
        html, body, .stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"] {
            background-color: #070A12 !important;
            color: #DCE5F2 !important;
        }
        div:has(> iframe[height="0"]) {
            position: fixed !important; width: 1px !important; height: 1px !important;
            overflow: hidden !important; opacity: 0 !important; pointer-events: none !important;
        }
        .ebca-restore-wrap {
            max-width: 360px; margin: 28vh auto 0 auto; text-align: center;
            padding: 1.5rem 1.8rem; border-radius: 16px;
            background: #0E1525; border: 1px solid rgba(120, 175, 255, 0.2);
            color: #DCE5F2; font-family: Inter, Segoe UI, sans-serif;
        }
        </style>
        <div class="ebca-restore-wrap">
            <div style="font-weight:700;font-size:1.02rem;color:#FFFFFF;">
                European Banking Analytics
            </div>
            <div style="font-size:0.86rem;color:#9FB0C7;margin-top:0.35rem;">
                Restoring your workspace...
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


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
        function applyCookie(doc, proto, isCrossOrigin) {{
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
                if (isCrossOrigin) {{
                    doc.cookie = encoded + "; SameSite=None; Secure; Partitioned";
                    if (!doc.cookie.includes(name + "=")) {{
                        doc.cookie = encoded + "; SameSite=None; Secure";
                    }}
                    if (!doc.cookie.includes(name + "=")) {{
                        doc.cookie = encoded + "; SameSite=Lax; Secure";
                    }}
                }} else {{
                    doc.cookie = encoded + "; SameSite=Lax; Secure";
                    if (!doc.cookie.includes(name + "=")) {{
                        doc.cookie = encoded + "; SameSite=None; Secure";
                    }}
                }}
            }} else {{
                doc.cookie = encoded + "; SameSite=Lax";
            }}
        }}
        try {{
            const targetWin = (window.parent && window.parent.document) ? window.parent : window;
            const targetDoc = targetWin.document;
            const proto = targetWin.location ? targetWin.location.protocol : window.location.protocol;
            let isCrossOrigin = false;
            try {{
                isCrossOrigin = Boolean(
                    window.top && window.top.location && targetWin.location
                    && window.top.location.origin !== targetWin.location.origin
                );
            }} catch (_) {{
                isCrossOrigin = true;
            }}
            applyCookie(targetDoc, proto, isCrossOrigin);
        }} catch (e) {{
            try {{
                applyCookie(document, window.location.protocol, true);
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


def clear_filter_and_chat_query_params() -> None:
    """Clear dataset filter and chat params while keeping a valid ?page= deep link intact."""
    for key in FILTER_AND_CHAT_QUERY_KEYS:
        if key in st.query_params:
            del st.query_params[key]


def normalize_page_param(raw_page: str | None, allowed_pages: list[str]) -> str | None:
    """Validate and normalize a URL ?page= value strictly against authorized allowed_pages."""
    if not allowed_pages:
        return None
    cleaned = str(raw_page or "").strip()
    if not cleaned:
        return None
    if cleaned in allowed_pages:
        return cleaned
    canonical_map = {
        page.lower().replace("-", " ").replace("_", " "): page
        for page in allowed_pages
    }
    normalized = " ".join(cleaned.lower().replace("-", " ").replace("_", " ").split())
    return canonical_map.get(normalized)


def _on_nav_radio_change() -> None:
    """Flag explicit user sidebar radio selection before the next script execution."""
    st.session_state["_nav_widget_changed"] = True


def init_navigation_state(allowed_pages: list[str]) -> str:
    """Synchronize URL ?page= and st.session_state['current_page'] as a single source of truth."""
    if not allowed_pages:
        return ""
    raw_qp = str(st.query_params.get("page") or "").strip()
    valid_qp_page = normalize_page_param(raw_qp, allowed_pages)
    last_qp = st.session_state.get("_last_qp_page")
    current_page = st.session_state.get("current_page")
    widget_changed = bool(st.session_state.pop("_nav_widget_changed", False))

    if not widget_changed and (
        "nav_page_radio" in st.session_state
        and current_page in allowed_pages
        and st.session_state.get("nav_page_radio") != current_page
        and valid_qp_page == last_qp
    ):
        widget_changed = True

    if widget_changed:
        candidate = st.session_state.get("nav_page_radio")
        target_page = candidate if candidate in allowed_pages else allowed_pages[0]
        if current_page in allowed_pages and target_page != current_page:
            # Clear previous page's custom filter/chat params on explicit tab switch.
            clear_filter_and_chat_query_params()
    elif valid_qp_page is not None and valid_qp_page != last_qp:
        target_page = valid_qp_page
    elif current_page in allowed_pages:
        target_page = str(current_page)
    elif valid_qp_page is not None:
        target_page = valid_qp_page
    else:
        target_page = allowed_pages[0]

    st.session_state["current_page"] = target_page
    st.session_state["_last_qp_page"] = target_page
    if st.session_state.get("nav_page_radio") != target_page:
        st.session_state["nav_page_radio"] = target_page
    if str(st.query_params.get("page") or "") != target_page:
        st.query_params["page"] = target_page
    return target_page


def resolve_navigation_page(allowed_pages: list[str]) -> str:
    """Render sidebar page selector synced cleanly with the single current_page source of truth."""
    init_navigation_state(allowed_pages)
    selected_page = st.sidebar.radio(
        "Analytics View",
        options=allowed_pages,
        key="nav_page_radio",
        on_change=_on_nav_radio_change,
        label_visibility="collapsed",
    )
    selected_str = str(selected_page) if selected_page in allowed_pages else allowed_pages[0]
    st.session_state["current_page"] = selected_str
    st.session_state["_last_qp_page"] = selected_str
    if str(st.query_params.get("page") or "") != selected_str:
        st.query_params["page"] = selected_str
    return selected_str


def init_select_from_query_param(state_key: str, param_name: str, options: list[str], default: str) -> None:
    """Initialize a selectbox state key from URL query param on fresh load/refresh."""
    if state_key not in st.session_state:
        qp_val = str(st.query_params.get(param_name) or "").strip()
        st.session_state[state_key] = qp_val if qp_val in options else default


def sync_param_value(param_name: str, value: Any, *, default: Any = None) -> None:
    """Persist non-default UI filter/dimension values in query params without history loops."""
    text = str(value)
    if default is not None and text == str(default):
        if param_name in st.query_params:
            del st.query_params[param_name]
        return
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
