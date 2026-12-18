"""Unified single-role ('User') authorization rules for pages, actions, and MCP tools."""

from __future__ import annotations

from dataclasses import dataclass

ROLE_USER = "User"
ALLOWED_ROLES: tuple[str, ...] = (ROLE_USER,)


class AuthorizationError(PermissionError):
    """Raised when an unauthenticated caller or invalid identity requests protected access."""


@dataclass(frozen=True)
class RolePolicy:
    """Defines permitted pages, UI actions, and MCP analytics tools."""

    pages: frozenset[str]
    actions: frozenset[str]
    mcp_tools: frozenset[str]


COMMON_DASHBOARD_PAGES: frozenset[str] = frozenset(
    {
        "Overview",
        "Geographic Analysis",
        "Demographic Analysis",
        "Customer Segmentation",
        "Engagement Analysis",
        "Financial Analysis",
        "Customer Explorer",
        "AI Churn Analyst",
        "Security & Audit",
    }
)

ALL_MCP_TOOLS: frozenset[str] = frozenset(
    {
        "get_overall_churn",
        "analyze_geography",
        "analyze_age_segments",
        "analyze_tenure",
        "analyze_customer_segments",
        "get_high_value_churners",
        "analyze_engagement",
        "get_financial_analysis",
        "get_business_insights",
        "get_dataset_summary",
    }
)

USER_POLICY = RolePolicy(
    pages=COMMON_DASHBOARD_PAGES,
    actions=frozenset(
        {
            "view_analytics",
            "view_customer_explorer",
            "upload_dataset",
            "restore_dataset",
            "export_data",
            "use_ai_assistant",
            "view_own_security_audit",
        }
    ),
    mcp_tools=ALL_MCP_TOOLS,
)

ROLE_POLICIES: dict[str, RolePolicy] = {ROLE_USER: USER_POLICY}


def normalize_effective_role(role: str | None) -> str | None:
    """Ensure legacy roles cannot retain elevated privileges; only 'User' is active."""
    if role == ROLE_USER:
        return ROLE_USER
    return None


def get_role_policy(role: str | None) -> RolePolicy:
    """Return the RBAC policy for the authenticated User role, else raise AuthorizationError."""
    if role != ROLE_USER:
        raise AuthorizationError("Authentication required: valid 'User' role missing.")
    return USER_POLICY


def can_access_page(role: str | None, page_name: str) -> bool:
    """Return True if the authenticated user role may access the dashboard page."""
    return role == ROLE_USER and page_name in USER_POLICY.pages


def authorize_page(role: str | None, page_name: str) -> None:
    """Enforce dashboard page access permission."""
    policy = get_role_policy(role)
    if page_name not in policy.pages:
        raise AuthorizationError(f"Access denied: page '{page_name}' is not permitted.")


def can_perform_action(role: str | None, action: str) -> bool:
    """Return True if the authenticated user role may perform the named action."""
    return role == ROLE_USER and action in USER_POLICY.actions


def authorize_action(role: str | None, action: str) -> None:
    """Enforce action-level permission."""
    policy = get_role_policy(role)
    if action not in policy.actions:
        raise AuthorizationError(f"Access denied: action '{action}' is not permitted.")


def can_invoke_mcp_tool(role: str | None, tool_name: str) -> bool:
    """Return True if the authenticated user role is authorized for the MCP analytics tool."""
    return role == ROLE_USER and tool_name in USER_POLICY.mcp_tools


def authorize_mcp_tool(role: str | None, tool_name: str) -> None:
    """Enforce MCP tool invocation authorization."""
    policy = get_role_policy(role)
    if tool_name not in policy.mcp_tools:
        raise AuthorizationError(f"Access denied: MCP tool '{tool_name}' is not authorized.")


def authorize_resource_ownership(
    authenticated_user_id: str | None,
    resource_owner_user_id: str | None,
    resource_label: str = "resource",
) -> None:
    """Ensure the authenticated user strictly owns the requested dataset, conversation, or audit record."""
    if not authenticated_user_id or not resource_owner_user_id:
        raise AuthorizationError(f"Access denied: invalid ownership context for {resource_label}.")
    if authenticated_user_id != resource_owner_user_id:
        raise AuthorizationError(
            f"Access denied: you do not have permission to access this {resource_label}."
        )


def get_allowed_pages(role: str | None, ordered_pages: list[str]) -> list[str]:
    """Filter an ordered list of page names down to permitted pages."""
    policy = get_role_policy(role)
    return [page for page in ordered_pages if page in policy.pages]
