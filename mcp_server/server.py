"""Official Python MCP SDK server exposing read-only banking churn analytics tools."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from typing import Literal

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from mcp_server import tools

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)

mcp = MCPServer(
    name="european-banking-churn-analytics",
    title="European Banking Churn Analytics MCP Server",
    version="1.0.0",
    description=(
        "Read-only analytical MCP server providing customer segmentation, churn KPIs, "
        "geographic risk index, engagement diagnostics, and financial exposure insights "
        "without exposing customer PII."
    ),
    instructions=(
        "Use these read-only tools to query verified descriptive and diagnostic banking "
        "churn metrics. Never extrapolate unprinted numbers or treat observed correlations "
        "(such as inactivity vs. churn) as causal proof."
    ),
)

_TOOL_FUNCTIONS = (
    tools.get_overall_churn,
    tools.analyze_geography,
    tools.analyze_age_segments,
    tools.analyze_tenure,
    tools.analyze_customer_segments,
    tools.get_high_value_churners,
    tools.analyze_engagement,
    tools.get_financial_analysis,
    tools.get_business_insights,
    tools.get_dataset_summary,
)

for _tool_fn in _TOOL_FUNCTIONS:
    mcp.tool(annotations=READ_ONLY_ANNOTATIONS)(_tool_fn)


def _print_registered_tools() -> None:
    """List registered MCP tools and verify dataset access for terminal diagnostics."""
    registered = asyncio.run(mcp.list_tools())
    summary = tools.get_dataset_summary()
    print(f"Server: {mcp.name} (v{mcp.version})")
    print(f"Dataset Status: {summary.get('status')} | Source: {summary.get('dataset_source', 'N/A')}")
    print(f"Registered Read-Only Tools ({len(registered)}):")
    for tool in registered:
        first_line = (tool.description or "").strip().splitlines()[0]
        print(f"  - {tool.name}: {first_line}")


def main() -> None:
    """Run the European Banking Churn Analytics MCP server."""
    parser = argparse.ArgumentParser(
        description="Run the European Banking Churn Analytics MCP server."
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "sse"),
        default="stdio",
        help="MCP transport protocol (default: stdio).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Print registered MCP tools and dataset readiness, then exit.",
    )
    args = parser.parse_args()

    if args.check:
        _print_registered_tools()
        return

    transport: Literal["stdio", "streamable-http", "sse"] = args.transport
    if transport != "stdio":
        allow_http = os.environ.get("CHURN_MCP_ALLOW_HTTP", "").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        enforce_auth = os.environ.get(
            tools.MCP_ENFORCE_AUTH_ENV_VAR, ""
        ).strip().lower() in {"1", "true", "yes"}
        if not (allow_http and enforce_auth):
            print(
                f"[{mcp.name}] Security block: network transport '{transport}' requires both "
                "CHURN_MCP_ALLOW_HTTP=true and CHURN_MCP_ENFORCE_AUTH=true behind an "
                "authenticated TLS reverse proxy.",
                file=sys.stderr,
                flush=True,
            )
            sys.exit(2)

    print(
        f"[{mcp.name}] Listening on '{transport}' transport. "
        "Waiting for MCP client JSON-RPC requests (press Ctrl+C to stop)...",
        file=sys.stderr,
        flush=True,
    )
    try:
        mcp.run(transport=transport)
    except KeyboardInterrupt:
        print(f"\n[{mcp.name}] Server stopped cleanly.", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
