"""Centralized Role-Based Access Control (RBAC) for Streamlit pages, actions, and MCP tools."""

from __future__ import annotations

from dataclasses import dataclass

ROLE_ADMIN = "Admin"
ROLE_MANAGER = "Bank Manager"
ROLE_ANALYST = "Analyst"

ALLOWED_ROLES: tuple[str, ...] = (ROLE_ADMIN, ROLE_MANAGER, ROLE_ANALYST)


class AuthorizationError(PermissionError):
    """Raised when an authenticated or anonymous user lacks permission for a resource."""


@dataclass(frozen=True)
class RolePolicy:
    """Defines permitted pages, UI actions, and MCP tools for a single role."""

    pages: frozenset[str]
    actions: frozenset[str]
    mcp_tools: frozenset[str]


CORE_ANALYTICS_PAGES: frozenset[str] = frozenset(
    {
        "Overview",
        "Geographic Analysis",
        "Demographic Analysis",
        "Customer Segmentation",
        "Engagement Analysis",
        "Financial Analysis",
    }
)

ALL_ANALYTICS_PAGES: frozenset[str] = CORE_ANALYTICS_PAGES | frozenset(
    {
        "Customer Explorer",
        "AI Churn Analyst (MCP)",
    }
)

ANALYST_MCP_TOOLS: frozenset[str] = frozenset(
    {
        "get_overall_churn",
        "analyze_geography",
        "analyze_age_segments",
        "analyze_tenure",
        "analyze_customer_segments",
        "get_high_value_churners",
        "analyze_engagement",
        "get_financial_analysis",
        "get_dataset_summary",
    }
)

ALL_MCP_TOOLS: frozenset[str] = ANALYST_MCP_TOOLS | frozenset({"get_business_insights"})

ROLE_POLICIES: dict[str, RolePolicy] = {
    ROLE_ADMIN: RolePolicy(
        pages=ALL_ANALYTICS_PAGES | frozenset({"Security & Audit"}),
        actions=frozenset(
            {
                "view_analytics",
                "view_customer_explorer",
                "upload_dataset",
                "export_data",
                "use_ai_assistant",
                "manage_ai_provider",
                "manage_users",
                "view_security_audit",
            }
        ),
        mcp_tools=ALL_MCP_TOOLS,
    ),
    ROLE_MANAGER: RolePolicy(
        pages=ALL_ANALYTICS_PAGES,
        actions=frozenset(
            {
                "view_analytics",
                "view_customer_explorer",
                "upload_dataset",
                "export_data",
                "use_ai_assistant",
            }
        ),
        mcp_tools=ALL_MCP_TOOLS,
    ),
    ROLE_ANALYST: RolePolicy(
        pages=CORE_ANALYTICS_PAGES,
        actions=frozenset({"view_analytics"}),
        mcp_tools=ANALYST_MCP_TOOLS,
    ),
}


def get_role_policy(role: str | None) -> RolePolicy:
    """Return the RBAC policy for a validated role, raising AuthorizationError otherwise."""
    if not role or role not in ROLE_POLICIES:
        raise AuthorizationError(f"Unrecognized or missing role: '{role}'.")
    return ROLE_POLICIES[role]


def can_access_page(role: str | None, page_name: str) -> bool:
    """Return True if the role is authorized to view the given dashboard page."""
    if not role or role not in ROLE_POLICIES:
        return False
    return page_name in ROLE_POLICIES[role].pages


def authorize_page(role: str | None, page_name: str) -> None:
    """Enforce page access permission for a role."""
    policy = get_role_policy(role)
    if page_name not in policy.pages:
        raise AuthorizationError(
            f"Access denied: role '{role}' is not authorized to view '{page_name}'."
        )


def can_perform_action(role: str | None, action: str) -> bool:
    """Return True if the role is permitted to perform the named action."""
    if not role or role not in ROLE_POLICIES:
        return False
    return action in ROLE_POLICIES[role].actions


def authorize_action(role: str | None, action: str) -> None:
    """Enforce action-level permission for a role."""
    policy = get_role_policy(role)
    if action not in policy.actions:
        raise AuthorizationError(
            f"Access denied: role '{role}' cannot perform action '{action}'."
        )


def can_invoke_mcp_tool(role: str | None, tool_name: str) -> bool:
    """Return True if the role is permitted to invoke the given MCP tool."""
    if not role or role not in ROLE_POLICIES:
        return False
    return tool_name in ROLE_POLICIES[role].mcp_tools


def authorize_mcp_tool(role: str | None, tool_name: str) -> None:
    """Enforce MCP tool invocation permission for a role."""
    policy = get_role_policy(role)
    if tool_name not in policy.mcp_tools:
        raise AuthorizationError(
            f"Access denied: role '{role}' is not authorized to invoke MCP tool '{tool_name}'."
        )


def get_allowed_pages(role: str | None, ordered_pages: list[str]) -> list[str]:
    """Filter an ordered list of page names down to those permitted for the role."""
    policy = get_role_policy(role)
    return [page for page in ordered_pages if page in policy.pages]
