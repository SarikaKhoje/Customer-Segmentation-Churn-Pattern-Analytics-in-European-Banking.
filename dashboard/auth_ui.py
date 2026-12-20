"""Premium dark-theme FinTech SaaS Login, Sign Up, and Password Reset UI components."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import textwrap

import streamlit as st

from dashboard.persistence import (
    clear_filter_and_chat_query_params,
    emit_browser_cookie_script,
    invoke_browser_cookie_bridge,
)
from dashboard.theme import STREAMLIT_CHROME_HIDE_CSS
from security.audit import log_audit_event, new_correlation_id
from security.auth import (
    DEFAULT_SESSION_MANAGER,
    AuthenticatedSession,
    create_user_account,
    is_smtp_configured,
    normalize_email,
    request_password_reset,
    reset_password_with_token,
    validate_email_address,
    validate_password_reset_token,
)
from security.authz import ROLE_USER
from security.crypto import get_secret

AUTH_SESSION_STATE_KEYS: tuple[str, ...] = (
    "auth_subview",
    "auth_mode_toggle",
    "_pending_reset_token",
    "_clear_reset_token_qp",
    "reset_new_password",
    "reset_confirm_password",
)


def _anonymized_email_actor(email: str) -> str:
    """Return non-reversible hash identifier for unauthenticated audit log entries."""
    cleaned = normalize_email(email)
    if not cleaned:
        return "anonymous"
    return "email_" + hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:10]


def clear_auth_ui_state() -> None:
    """Reset temporary authentication screen state after sign-in or logout."""
    for key in AUTH_SESSION_STATE_KEYS:
        st.session_state.pop(key, None)


def inject_auth_css() -> None:
    """Apply FinTech deep-midnight canvas and single elevated card styling."""
    auth_css = textwrap.dedent(
        """
        /* Hide sidebar & chrome before authentication */
        [data-testid="stSidebar"],
        [data-testid="collapsedControl"],
        [data-testid="stSidebarCollapsedControl"] {
            display: none !important;
        }
        /* Deep FinTech Midnight-to-Obsidian Canvas */
        html,
        body,
        .stApp,
        [data-testid="stAppViewContainer"],
        [data-testid="stMain"] {
            background: radial-gradient(
                ellipse 85% 55% at 50% -10%,
                rgba(49, 92, 155, 0.34) 0%,
                rgba(16, 27, 50, 0.52) 40%,
                #070A12 100%
            ) !important;
            background-color: #070A12 !important;
            color: #FFFFFF !important;
        }
        /* Centered compact authentication layout */
        .block-container,
        [data-testid="stAppViewBlockContainer"] {
            max-width: 440px !important;
            margin: 0 auto !important;
            padding-top: clamp(0.95rem, 3.2vh, 2.6rem) !important;
            padding-left: 1rem !important;
            padding-right: 1rem !important;
            padding-bottom: 2rem !important;
        }
        /* Institutional Brand Header above Card */
        .auth-hero-brand {
            display: flex;
            flex-direction: column;
            align-items: center;
            text-align: center;
            margin-bottom: 0.9rem;
        }
        .auth-hero-badge {
            width: 46px;
            height: 46px;
            border-radius: 14px;
            background: linear-gradient(135deg, rgba(49, 92, 155, 0.85) 0%, rgba(85, 214, 160, 0.25) 100%);
            border: 1px solid rgba(120, 175, 255, 0.42);
            display: flex;
            align-items: center;
            justify-content: center;
            box-shadow: 0 8px 24px rgba(15, 35, 70, 0.5);
            margin-bottom: 0.7rem;
        }
        .auth-hero-title {
            font-size: 1.12rem;
            font-weight: 800;
            letter-spacing: 0.08em;
            color: #FFFFFF !important;
            line-height: 1.2;
        }
        .auth-hero-sub {
            font-size: 0.84rem;
            color: #9FB0C7 !important;
            margin-top: 0.22rem;
        }
        /* Reset ALL vertical block wrappers so nested forms/columns never show double boxes */
        [data-testid="stVerticalBlockBorderWrapper"] {
            background: transparent !important;
            border: none !important;
            padding: 0 !important;
            box-shadow: none !important;
        }
        /* Style ONLY the single authentication card container marked by .auth-card-marker */
        [data-testid="stVerticalBlockBorderWrapper"]:has(
            > div > [data-testid="stVerticalBlock"] > .element-container .auth-card-marker
        ) {
            background: linear-gradient(180deg, #121A2D 0%, #0E1525 100%) !important;
            border: 1px solid rgba(120, 175, 255, 0.22) !important;
            border-radius: 18px !important;
            padding: 1.65rem 1.7rem 1.45rem 1.7rem !important;
            box-shadow: 0 24px 60px rgba(0, 0, 0, 0.65),
                        0 0 0 1px rgba(255, 255, 255, 0.03) inset !important;
        }
        .auth-card-marker {
            display: none;
        }
        /* Remove default st.form box completely */
        [data-testid="stForm"] {
            border: none !important;
            padding: 0 !important;
            background: transparent !important;
        }
        /* Segmented Sign Up / Log In pill toggle */
        [data-testid="stRadio"] > div[role="radiogroup"] {
            display: grid !important;
            grid-template-columns: 1fr 1fr !important;
            gap: 0.3rem !important;
            background-color: #090E1A !important;
            border: 1px solid rgba(120, 175, 255, 0.16) !important;
            border-radius: 12px !important;
            padding: 4px !important;
            margin-bottom: 0.55rem !important;
            width: 100% !important;
        }
        [data-testid="stRadio"] label {
            margin: 0 !important;
            padding: 0.55rem 0.7rem !important;
            border-radius: 9px !important;
            justify-content: center !important;
            cursor: pointer !important;
            transition: background-color 0.18s ease, color 0.18s ease !important;
            width: 100% !important;
        }
        [data-testid="stRadio"] label > div:first-child {
            display: none !important;
        }
        [data-testid="stRadio"] label p {
            font-size: 0.94rem !important;
            font-weight: 500 !important;
            color: #94A3B8 !important;
            margin: 0 !important;
            text-align: center !important;
        }
        [data-testid="stRadio"] label:hover p {
            color: #E2E8F0 !important;
        }
        [data-testid="stRadio"] label:has(input:checked) {
            background: linear-gradient(135deg, #243B64 0%, #192B45 100%) !important;
            border: 1px solid rgba(120, 175, 255, 0.35) !important;
            box-shadow: 0 2px 6px rgba(0, 0, 0, 0.35) !important;
        }
        [data-testid="stRadio"] label:has(input:checked) p {
            color: #FFFFFF !important;
            font-weight: 600 !important;
        }
        /* Card Headings */
        .auth-card-title {
            font-size: 1.55rem;
            font-weight: 700;
            color: #FFFFFF !important;
            letter-spacing: -0.02em;
            line-height: 1.25;
            margin: 0.35rem 0 0.28rem 0;
        }
        .auth-card-subtitle {
            font-size: 0.92rem;
            color: #9FB0C7 !important;
            line-height: 1.45;
            margin: 0 0 1.05rem 0;
        }
        /* Inputs & Native Password Show/Hide Eye Button */
        [data-testid="stWidgetLabel"] p {
            font-size: 0.88rem !important;
            font-weight: 500 !important;
            color: #DCE5F2 !important;
            margin-bottom: 0.22rem !important;
        }
        [data-testid="stTextInput"] > div > div {
            background-color: #162036 !important;
            border: 1px solid rgba(148, 163, 184, 0.24) !important;
            border-radius: 10px !important;
            overflow: hidden !important;
            transition: border-color 0.16s ease, box-shadow 0.16s ease !important;
        }
        [data-testid="stTextInput"] [data-baseweb="input"],
        [data-testid="stTextInput"] [data-baseweb="base-input"],
        [data-testid="stTextInput"] [data-baseweb="input"] > div,
        [data-testid="stTextInput"] [data-baseweb="base-input"] > div {
            background-color: #162036 !important;
            color: #FFFFFF !important;
        }
        [data-testid="stTextInput"] [data-baseweb="base-input"] {
            border: none !important;
            box-shadow: none !important;
        }
        [data-testid="stTextInput"] > div > div:focus-within {
            border-color: #55D6A0 !important;
            box-shadow: 0 0 0 2px rgba(85, 214, 160, 0.22) !important;
        }
        [data-testid="stTextInput"] input {
            color: #FFFFFF !important;
            background-color: transparent !important;
            font-size: 0.96rem !important;
            padding: 0.62rem 0.82rem !important;
        }
        [data-testid="stTextInput"] input::placeholder {
            color: #64748B !important;
        }
        [data-testid="stTextInput"] button {
            color: #94A3B8 !important;
            background-color: #162036 !important;
            border: none !important;
            box-shadow: none !important;
        }
        [data-testid="stTextInput"] button:hover {
            color: #FFFFFF !important;
            background-color: rgba(49, 92, 155, 0.35) !important;
        }
        /* Primary Mint Green Action Button (#55D6A0) */
        [data-testid="stFormSubmitButton"] button {
            width: 100% !important;
            min-height: 44px !important;
            background: linear-gradient(135deg, #55D6A0 0%, #3AC98F 100%) !important;
            color: #061A12 !important;
            border: none !important;
            border-radius: 10px !important;
            font-weight: 700 !important;
            font-size: 0.98rem !important;
            padding: 0.62rem 1rem !important;
            margin-top: 0.45rem !important;
            box-shadow: 0 6px 18px rgba(85, 214, 160, 0.22) !important;
            transition: filter 0.16s ease, transform 0.12s ease !important;
        }
        [data-testid="stFormSubmitButton"] button:hover {
            filter: brightness(1.06) !important;
            transform: translateY(-1px);
            color: #04130D !important;
        }
        [data-testid="stFormSubmitButton"] button:focus {
            box-shadow: 0 0 0 3px rgba(85, 214, 160, 0.34) !important;
        }
        /* Subtle Link Buttons (Forgot Password / Back to Log In) */
        [data-testid="stButton"] button {
            background: transparent !important;
            border: none !important;
            color: #9FB0C7 !important;
            font-size: 0.86rem !important;
            font-weight: 500 !important;
            padding: 0.2rem 0 !important;
            box-shadow: none !important;
            width: auto !important;
        }
        [data-testid="stButton"] button:hover {
            color: #55D6A0 !important;
            background: transparent !important;
        }
        .auth-footer-note {
            text-align: center;
            font-size: 0.78rem;
            color: #7E90A9 !important;
            margin-top: 1.1rem;
        }
        """
    ).strip()
    css = f"<style>\n{STREAMLIT_CHROME_HIDE_CSS}\n{auth_css}\n</style>"
    st.markdown(css, unsafe_allow_html=True)


def _render_card_heading(title: str, subtitle: str) -> None:
    """Render clean card heading and muted secondary subtitle."""
    st.markdown(
        f'<div class="auth-card-title">{title}</div>'
        f'<div class="auth-card-subtitle">{subtitle}</div>',
        unsafe_allow_html=True,
    )


def _detect_deployed_base_url() -> str | None:
    """Infer deployed https:// base URL cleanly, preferring configured secrets over headers."""
    configured = get_secret("CHURN_APP_BASE_URL") or get_secret("APP_BASE_URL")
    if configured:
        return configured.rstrip("/")
    try:
        headers = st.context.headers
        host = str(headers.get("X-Forwarded-Host") or headers.get("Host") or "").strip()
        if (
            host
            and not host.startswith(("localhost", "127.0.0.1", "[::1]"))
            and not host.endswith("share.streamlit.io")
        ):
            return f"https://{host}"
        origin = str(headers.get("Origin") or "").strip()
        if (
            origin.startswith("https://")
            and "localhost" not in origin
            and "127.0.0.1" not in origin
            and "share.streamlit.io" not in origin
        ):
            return origin.rstrip("/")
    except Exception:
        pass
    return None


def _establish_authenticated_session(
    session: AuthenticatedSession,
    corr_id: str,
    on_login_clear: Callable[[], None] | None = None,
) -> None:
    """Initialize authenticated Streamlit state and schedule persistent browser cookie sync."""
    if on_login_clear is not None:
        on_login_clear()
    clear_auth_ui_state()
    st.session_state.pop("auth_reset_success_msg", None)
    st.session_state["auth_token"] = session.token
    st.session_state["session_correlation_id"] = corr_id
    st.session_state["_sync_auth_cookie"] = True
    st.session_state.pop("_clear_auth_cookie", None)
    st.session_state.pop("_just_logged_out", None)


def _render_login_form(on_login_clear: Callable[[], None] | None = None) -> None:
    """Render 'Welcome back' login form with mint green primary button and Forgot Password link."""
    _render_card_heading(
        "Welcome back",
        "Log in to access your banking analytics dashboard.",
    )
    reset_msg = st.session_state.pop("auth_reset_success_msg", None)
    if reset_msg:
        st.success(reset_msg)
    with st.form("login_form", clear_on_submit=False):
        email = st.text_input(
            "Email",
            placeholder="name@bank.eu",
            key="login_email",
        )
        password = st.text_input(
            "Password",
            type="password",
            placeholder="Enter your password",
            key="login_password",
        )
        submitted = st.form_submit_button("Log In", type="primary", use_container_width=True)

    if submitted:
        corr_id = new_correlation_id()
        session = DEFAULT_SESSION_MANAGER.authenticate(email=email, password=password)
        if session is None:
            log_audit_event(
                user_id=_anonymized_email_actor(email),
                role="anonymous",
                action="auth.login_failed",
                resource="auth_session",
                outcome="failure",
                correlation_id=corr_id,
            )
            st.error("Invalid email or password.")
        else:
            _establish_authenticated_session(session, corr_id, on_login_clear=on_login_clear)
            log_audit_event(
                user_id=session.user_id,
                role=session.role,
                action="auth.login",
                resource="auth_session",
                outcome="success",
                correlation_id=corr_id,
            )
            st.session_state.pop("login_password", None)
            st.rerun()

    col_spacer, col_forgot = st.columns([1.2, 1])
    with col_forgot:
        if st.button("Forgot password?", key="goto_forgot_pw_btn"):
            st.session_state["auth_subview"] = "forgot"
            st.rerun()


def _render_signup_form(on_login_clear: Callable[[], None] | None = None) -> None:
    """Render 'Create your account' registration form with immediate automatic sign-in."""
    _render_card_heading(
        "Create your account",
        "Start analyzing customer churn and discovering banking insights.",
    )
    with st.form("register_form", clear_on_submit=False):
        full_name = st.text_input(
            "Full Name",
            placeholder="Jane Doe",
            key="reg_full_name",
        )
        reg_email = st.text_input(
            "Email",
            placeholder="name@bank.eu",
            key="reg_email",
        )
        reg_password = st.text_input(
            "Password",
            type="password",
            placeholder="Create a strong password",
            help="Minimum 8 chars with uppercase, lowercase, digit, and special character.",
            key="reg_password",
        )
        reg_confirm = st.text_input(
            "Confirm Password",
            type="password",
            placeholder="Re-enter your password",
            key="reg_confirm_password",
        )
        reg_submitted = st.form_submit_button("Create Account", type="primary", use_container_width=True)

    if reg_submitted:
        corr_id = new_correlation_id()
        try:
            created = create_user_account(
                full_name=full_name,
                email=reg_email,
                password=reg_password,
                confirm_password=reg_confirm,
            )
            log_audit_event(
                user_id=created["user_id"],
                role=ROLE_USER,
                action="auth.register",
                resource="user_account",
                outcome="success",
                correlation_id=corr_id,
            )
            session = DEFAULT_SESSION_MANAGER.authenticate(email=created["email"], password=reg_password)
            for key in ("reg_password", "reg_confirm_password"):
                st.session_state.pop(key, None)
            if session is None:
                st.error("Account created, but automatic sign-in failed. Please log in manually.")
                return
            clear_filter_and_chat_query_params()
            _establish_authenticated_session(session, corr_id, on_login_clear=on_login_clear)
            st.session_state["auth_flash_welcome"] = (
                "Account created successfully! Welcome to your European Banking Analytics workspace."
            )
            log_audit_event(
                user_id=session.user_id,
                role=session.role,
                action="auth.login",
                resource="auth_session",
                outcome="success",
                correlation_id=corr_id,
                details={"auto_login_after_signup": True},
            )
            st.rerun()
        except ValueError as exc:
            log_audit_event(
                user_id=_anonymized_email_actor(reg_email),
                role="anonymous",
                action="auth.register",
                resource="user_account",
                outcome="failure",
                correlation_id=corr_id,
                details={"reason": str(exc)},
            )
            st.error(str(exc))


def _render_forgot_password_form() -> None:
    """Render Forgot Password email submission flow preserving secure reset tokens."""
    _render_card_heading(
        "Forgot password",
        "Enter your registered email address and we will send a password reset link.",
    )
    with st.form("forgot_password_form", clear_on_submit=False):
        forgot_email = st.text_input(
            "Email",
            placeholder="name@bank.eu",
            key="forgot_email",
        )
        forgot_submitted = st.form_submit_button(
            "Send Reset Link",
            type="primary",
            use_container_width=True,
        )

    if forgot_submitted:
        corr_id = new_correlation_id()
        try:
            clean_email = validate_email_address(forgot_email)
        except ValueError as exc:
            st.error(str(exc))
            clean_email = ""
        if clean_email:
            if not is_smtp_configured():
                log_audit_event(
                    user_id=_anonymized_email_actor(clean_email),
                    role="anonymous",
                    action="auth.password_reset_request",
                    resource="password_reset",
                    outcome="failure",
                    correlation_id=corr_id,
                    details={"reason": "smtp_not_configured"},
                )
                st.warning(
                    "SMTP email delivery is not configured on this server. "
                    "Set `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, and "
                    "`SMTP_FROM_EMAIL` in Streamlit Secrets or `.env`."
                )
            else:
                res = request_password_reset(clean_email, app_base_url=_detect_deployed_base_url())
                delivery_failed = bool(res.get("delivery_error"))
                log_audit_event(
                    user_id=_anonymized_email_actor(clean_email),
                    role="anonymous",
                    action="auth.password_reset_request",
                    resource="password_reset",
                    outcome="failure" if (delivery_failed or res.get("rate_limited")) else "success",
                    correlation_id=corr_id,
                )
                if res.get("rate_limited"):
                    st.warning(res["message"])
                else:
                    # Always display generic confirmation message regardless of registration/delivery.
                    st.success(res["message"])

    if st.button("← Back to Log In", key="forgot_back_login_btn"):
        st.session_state["auth_subview"] = None
        st.rerun()


def _render_reset_password_form(query_token: str) -> None:
    """Validate emailed reset token server-side, update password, and redirect to Log In."""
    _render_card_heading(
        "Set a new password",
        "Choose a strong new password for your European Banking Analytics account.",
    )
    active_token = (query_token or "").strip() or str(
        st.session_state.get("_pending_reset_token") or ""
    ).strip()

    if not validate_password_reset_token(active_token):
        st.session_state.pop("_pending_reset_token", None)
        st.error("This password reset link is invalid or has expired. Please request a new one.")
        col_req, col_back = st.columns(2)
        with col_req:
            if st.button("Request New Link", key="invalid_reset_req_btn"):
                st.session_state["_clear_reset_token_qp"] = True
                st.session_state["auth_subview"] = "forgot"
                st.rerun()
        with col_back:
            if st.button("← Back to Log In", key="reset_back_login_btn"):
                st.session_state["_clear_reset_token_qp"] = True
                st.session_state["auth_subview"] = None
                st.rerun()
        return

    st.session_state["_pending_reset_token"] = active_token
    with st.form("reset_password_form", clear_on_submit=False):
        new_pw = st.text_input(
            "New Password",
            type="password",
            placeholder="Create a strong password",
            key="reset_new_password",
        )
        confirm_pw = st.text_input(
            "Confirm New Password",
            type="password",
            placeholder="Re-enter new password",
            key="reset_confirm_password",
        )
        reset_submitted = st.form_submit_button("Reset Password", type="primary", use_container_width=True)

    if reset_submitted:
        corr_id = new_correlation_id()
        try:
            updated_uid = reset_password_with_token(
                raw_token=active_token,
                new_password=new_pw,
                confirm_password=confirm_pw,
            )
            log_audit_event(
                user_id=updated_uid,
                role=ROLE_USER,
                action="auth.password_reset",
                resource="password_reset",
                outcome="success",
                correlation_id=corr_id,
            )
            for key in (
                "_pending_reset_token",
                "reset_token_input",
                "reset_new_password",
                "reset_confirm_password",
            ):
                st.session_state.pop(key, None)
            st.session_state["_clear_reset_token_qp"] = True
            st.session_state["auth_subview"] = None
            st.session_state["auth_mode_toggle"] = "Log In"
            st.session_state["auth_reset_success_msg"] = (
                "Your password has been reset successfully. Please log in with your new password."
            )
            st.rerun()
        except ValueError as exc:
            log_audit_event(
                user_id="anonymous",
                role="anonymous",
                action="auth.password_reset",
                resource="password_reset",
                outcome="failure",
                correlation_id=corr_id,
                details={"reason": str(exc)},
            )
            st.error(str(exc))

    if st.button("← Back to Log In", key="reset_back_login_btn"):
        st.session_state.pop("_pending_reset_token", None)
        st.session_state["_clear_reset_token_qp"] = True
        st.session_state["auth_subview"] = None
        st.rerun()


def render_auth_screens(on_login_clear: Callable[[], None] | None = None) -> None:
    """Render centered FinTech dark SaaS authentication card for Login, Sign Up, and Reset."""
    inject_auth_css()

    brand_html = textwrap.dedent(
        """
        <div class="auth-hero-brand">
            <div class="auth-hero-badge" aria-hidden="true">
                <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#55D6A0"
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
            <div class="auth-hero-title">EUROPEAN BANKING ANALYTICS</div>
            <div class="auth-hero-sub">Customer Segmentation &amp; Churn Intelligence</div>
        </div>
        """
    ).strip()
    st.markdown(brand_html, unsafe_allow_html=True)

    if st.session_state.pop("_clear_reset_token_qp", False) and "reset_token" in st.query_params:
        del st.query_params["reset_token"]
    query_token = str(st.query_params.get("reset_token") or "").strip()
    subview = st.session_state.get("auth_subview")
    if query_token and subview is None:
        subview = "reset"
        st.session_state["auth_subview"] = "reset"

    with st.container(border=True):
        st.markdown('<span class="auth-card-marker"></span>', unsafe_allow_html=True)
        if subview == "forgot":
            _render_forgot_password_form()
        elif subview == "reset":
            _render_reset_password_form(query_token)
        else:
            mode = st.radio(
                "Authentication Mode",
                options=["Sign Up", "Log In"],
                index=1,
                horizontal=True,
                label_visibility="collapsed",
                key="auth_mode_toggle",
            )
            if mode == "Sign Up":
                _render_signup_form(on_login_clear=on_login_clear)
            else:
                _render_login_form(on_login_clear=on_login_clear)

    st.markdown(
        '<div class="auth-footer-note">'
        'Argon2id Protected Auth · Private Per-User Workspaces · AES-256-GCM Datasets'
        '</div>',
        unsafe_allow_html=True,
    )
    if st.session_state.pop("_clear_auth_cookie", False):
        emit_browser_cookie_script(None, 0)
        invoke_browser_cookie_bridge("clear", key="ebca_cookie_bridge_clear")
