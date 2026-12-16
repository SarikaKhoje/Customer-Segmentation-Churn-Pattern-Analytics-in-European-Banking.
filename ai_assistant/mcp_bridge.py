"""MCP stdio client bridge exposing mcp_server tools to AI assistants."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mcp_server.tools import (
    CORRELATION_ID_ENV_VAR,
    DATASET_ENV_VAR,
    LOCK_DATASET_ENV_VAR,
    MCP_ENFORCE_AUTH_ENV_VAR,
    MCP_ROLE_ENV_VAR,
    MCP_USER_ENV_VAR,
)
from security.crypto import ENCRYPTION_KEY_ENV_VAR, get_exportable_session_key_b64

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _build_server_params(
    dataset_path: str | Path | None = None,
    caller_role: str | None = None,
    caller_id: str | None = None,
    correlation_id: str | None = None,
) -> StdioServerParameters:
    """Construct stdio launch parameters for the independent mcp_server.server process."""
    env = os.environ.copy()
    if dataset_path is not None:
        resolved_ds = Path(dataset_path).resolve()
        env[DATASET_ENV_VAR] = str(resolved_ds)
        if resolved_ds.suffix.lower() == ".enc":
            env[ENCRYPTION_KEY_ENV_VAR] = get_exportable_session_key_b64()
    if caller_role is not None:
        env[MCP_ROLE_ENV_VAR] = caller_role
        env[MCP_ENFORCE_AUTH_ENV_VAR] = "true"
        env[LOCK_DATASET_ENV_VAR] = "true"
    if caller_id is not None:
        env[MCP_USER_ENV_VAR] = caller_id
    if correlation_id is not None:
        env[CORRELATION_ID_ENV_VAR] = correlation_id
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "mcp_server.server", "--transport", "stdio"],
        env=env,
        cwd=PROJECT_ROOT,
    )


@asynccontextmanager
async def open_mcp_session(
    dataset_path: str | Path | None = None,
    caller_role: str | None = None,
    caller_id: str | None = None,
    correlation_id: str | None = None,
) -> AsyncIterator[ClientSession]:
    """Open an initialized MCP ClientSession connected to mcp_server.server over stdio."""
    server_params = _build_server_params(
        dataset_path=dataset_path,
        caller_role=caller_role,
        caller_id=caller_id,
        correlation_id=correlation_id,
    )
    async with stdio_client(server_params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            yield session


def _sanitize_property_schema(prop_schema: dict[str, Any]) -> dict[str, Any]:
    """Simplify Pydantic v2 JSON schemas so Gemini and OpenAI endpoints accept them."""
    cleaned: dict[str, Any] = {}
    if "anyOf" in prop_schema and isinstance(prop_schema["anyOf"], list):
        non_null = [
            branch for branch in prop_schema["anyOf"] if branch.get("type") != "null"
        ]
        if non_null:
            cleaned.update(_sanitize_property_schema(non_null[0]))
    for key, value in prop_schema.items():
        if key in {"title", "default", "anyOf", "additionalProperties"}:
            continue
        cleaned[key] = value
    if "type" not in cleaned:
        cleaned["type"] = "string"
    return cleaned


def _sanitize_parameters_schema(raw_schema: dict[str, Any] | None) -> dict[str, Any]:
    """Remove session-controlled args and unsupported JSON-schema keywords."""
    if not raw_schema:
        return {"type": "object", "properties": {}}

    raw_props = raw_schema.get("properties") or {}
    clean_props: dict[str, Any] = {}
    for prop_name, prop_def in raw_props.items():
        if prop_name in {"dataset_path", "caller_role"}:
            continue
        if isinstance(prop_def, dict):
            clean_props[prop_name] = _sanitize_property_schema(prop_def)

    clean_schema: dict[str, Any] = {
        "type": "object",
        "properties": clean_props,
    }
    required = [
        req for req in (raw_schema.get("required") or []) if req in clean_props
    ]
    if required:
        clean_schema["required"] = required
    return clean_schema


def mcp_tools_to_openai_schemas(mcp_tools: list[Any]) -> list[dict[str, Any]]:
    """Convert MCP Tool definitions into Gemini/OpenAI-compatible function schemas."""
    openai_tools: list[dict[str, Any]] = []
    for tool in mcp_tools:
        raw_schema = getattr(tool, "input_schema", None) or getattr(
            tool, "inputSchema", None
        )
        openai_tools.append(
            {
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": (tool.description or "").strip(),
                    "parameters": _sanitize_parameters_schema(raw_schema),
                },
            }
        )
    return openai_tools


def extract_tool_result_payload(call_result: Any) -> dict[str, Any]:
    """Extract structured JSON dict from an MCP CallToolResult."""
    structured = getattr(call_result, "structuredContent", None)
    if isinstance(structured, dict):
        return structured

    content_items = getattr(call_result, "content", None) or []
    texts: list[str] = []
    for item in content_items:
        text = getattr(item, "text", None)
        if text:
            texts.append(text)
    combined = "\n".join(texts).strip()
    if not combined:
        return {"status": "error", "error": "Empty response returned from MCP tool."}
    try:
        parsed = json.loads(combined)
        return parsed if isinstance(parsed, dict) else {"result": parsed}
    except json.JSONDecodeError:
        return {"raw_text": combined}


async def _list_tools_async(
    dataset_path: str | Path | None = None,
    caller_role: str | None = None,
    caller_id: str | None = None,
    correlation_id: str | None = None,
) -> list[dict[str, Any]]:
    from security.authz import can_invoke_mcp_tool

    async with open_mcp_session(
        dataset_path=dataset_path,
        caller_role=caller_role,
        caller_id=caller_id,
        correlation_id=correlation_id,
    ) as session:
        result = await session.list_tools()
        tools_list = list(result.tools)
        if caller_role is not None:
            tools_list = [t for t in tools_list if can_invoke_mcp_tool(caller_role, t.name)]
        return mcp_tools_to_openai_schemas(tools_list)


async def _call_tool_batch_async(
    calls: list[tuple[str, dict[str, Any]]],
    dataset_path: str | Path | None = None,
    caller_role: str | None = None,
    caller_id: str | None = None,
    correlation_id: str | None = None,
) -> list[dict[str, Any]]:
    async with open_mcp_session(
        dataset_path=dataset_path,
        caller_role=caller_role,
        caller_id=caller_id,
        correlation_id=correlation_id,
    ) as session:
        outputs: list[dict[str, Any]] = []
        for tool_name, arguments in calls:
            result = await session.call_tool(tool_name, arguments=arguments or {})
            outputs.append(extract_tool_result_payload(result))
        return outputs


def list_mcp_tools(
    dataset_path: str | Path | None = None,
    caller_role: str | None = None,
    caller_id: str | None = None,
    correlation_id: str | None = None,
) -> list[dict[str, Any]]:
    """Synchronously fetch available MCP tools as Gemini/OpenAI function schemas."""
    return asyncio.run(
        _list_tools_async(
            dataset_path=dataset_path,
            caller_role=caller_role,
            caller_id=caller_id,
            correlation_id=correlation_id,
        )
    )


def call_mcp_tools_batch(
    calls: list[tuple[str, dict[str, Any]]],
    dataset_path: str | Path | None = None,
    caller_role: str | None = None,
    caller_id: str | None = None,
    correlation_id: str | None = None,
) -> list[dict[str, Any]]:
    """Synchronously invoke one or more MCP tools in a single stdio session."""
    return asyncio.run(
        _call_tool_batch_async(
            calls=calls,
            dataset_path=dataset_path,
            caller_role=caller_role,
            caller_id=caller_id,
            correlation_id=correlation_id,
        )
    )


def call_mcp_tool(
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    dataset_path: str | Path | None = None,
    caller_role: str | None = None,
) -> dict[str, Any]:
    """Synchronously invoke a single MCP tool over stdio and return its parsed payload."""
    return call_mcp_tools_batch(
        [(tool_name, arguments or {})],
        dataset_path=dataset_path,
        caller_role=caller_role,
    )[0]


async def _check_mcp_connection_async(
    dataset_path: str | Path | None = None,
    caller_role: str | None = None,
    caller_id: str | None = None,
    correlation_id: str | None = None,
) -> dict[str, Any]:
    async with open_mcp_session(
        dataset_path=dataset_path,
        caller_role=caller_role,
        caller_id=caller_id,
        correlation_id=correlation_id,
    ) as session:
        listed = await session.list_tools()
        summary_res = await session.call_tool("get_dataset_summary", arguments={})
        summary_payload = extract_tool_result_payload(summary_res)
        if summary_payload.get("status") != "ok":
            return {
                "connected": False,
                "transport": "stdio",
                "tool_count": len(listed.tools),
                "dataset_source": None,
                "row_count": 0,
                "error": summary_payload.get("error", "Dataset summary check failed."),
            }
        quality = summary_payload.get("quality_summary", {})
        return {
            "connected": True,
            "transport": "stdio",
            "tool_count": len(listed.tools),
            "dataset_source": summary_payload.get("dataset_source"),
            "row_count": int(quality.get("rows", 0)),
            "error": None,
        }


def check_mcp_connection(
    dataset_path: str | Path | None = None,
    caller_role: str | None = None,
    caller_id: str | None = None,
    correlation_id: str | None = None,
) -> dict[str, Any]:
    """Probe the live MCP stdio server and return connection and dataset readiness status."""
    try:
        return asyncio.run(
            _check_mcp_connection_async(
                dataset_path=dataset_path,
                caller_role=caller_role,
                caller_id=caller_id,
                correlation_id=correlation_id,
            )
        )
    except Exception as exc:
        return {
            "connected": False,
            "transport": "stdio",
            "tool_count": 0,
            "dataset_source": None,
            "row_count": 0,
            "error": str(exc) or exc.__class__.__name__,
        }
