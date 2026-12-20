"""MCP stdio client bridge exposing mcp_server tools to AI assistants."""

from __future__ import annotations

import asyncio
import copy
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
    DATASET_ID_ENV_VAR,
    LOCK_DATASET_ENV_VAR,
    MCP_ENFORCE_AUTH_ENV_VAR,
    MCP_ROLE_ENV_VAR,
    MCP_SESSION_ID_ENV_VAR,
    MCP_USER_ENV_VAR,
    RESTRICT_DIR_ENV_VAR,
)
from security.crypto import (
    DATASET_KEY_FILE_ENV_VAR,
    ENCRYPTION_KEY_ENV_VAR,
    get_exportable_session_key_b64,
    get_secret,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Explicit allowlist passed to stdio MCP subprocesses; excludes LLM API keys & auth secrets.
_MCP_ALLOWED_ENV_VARS: tuple[str, ...] = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "APPDATA",
    "LANG",
    "LC_ALL",
    "PYTHONHOME",
    "PYTHONPATH",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
    DATASET_ENV_VAR,
    DATASET_ID_ENV_VAR,
    RESTRICT_DIR_ENV_VAR,
    LOCK_DATASET_ENV_VAR,
    MCP_ROLE_ENV_VAR,
    MCP_USER_ENV_VAR,
    MCP_SESSION_ID_ENV_VAR,
    CORRELATION_ID_ENV_VAR,
    MCP_ENFORCE_AUTH_ENV_VAR,
    "CHURN_DB_PATH",
    "CHURN_USER_DATASETS_DIR",
    DATASET_KEY_FILE_ENV_VAR,
    "CHURN_AUDIT_RETENTION_DAYS",
    "CHURN_MAX_UPLOAD_BYTES",
)


def _build_server_params(
    dataset_path: str | Path | None = None,
    caller_role: str | None = None,
    caller_id: str | None = None,
    correlation_id: str | None = None,
    session_id: str | None = None,
    dataset_id: str | None = None,
) -> StdioServerParameters:
    """Construct stdio launch parameters with a minimal allowlisted environment."""
    env = {
        key: os.environ[key]
        for key in _MCP_ALLOWED_ENV_VARS
        if key in os.environ
    }
    needs_dataset_key = False
    if dataset_path is not None and session_id is None and caller_id is None:
        resolved_ds = Path(dataset_path).resolve()
        env[DATASET_ENV_VAR] = str(resolved_ds)
        if resolved_ds.suffix.lower() == ".enc":
            env[ENCRYPTION_KEY_ENV_VAR] = get_exportable_session_key_b64()
    if session_id is not None:
        env[MCP_SESSION_ID_ENV_VAR] = session_id
        env[MCP_ENFORCE_AUTH_ENV_VAR] = "true"
        needs_dataset_key = True
    if dataset_id is not None:
        env[DATASET_ID_ENV_VAR] = dataset_id
        needs_dataset_key = True
    if caller_role is not None:
        env[MCP_ROLE_ENV_VAR] = caller_role
        env[MCP_ENFORCE_AUTH_ENV_VAR] = "true"
        env[LOCK_DATASET_ENV_VAR] = "true"
    if caller_id is not None:
        env[MCP_USER_ENV_VAR] = caller_id
        needs_dataset_key = True
    if correlation_id is not None:
        env[CORRELATION_ID_ENV_VAR] = correlation_id
    if needs_dataset_key:
        enc_key = get_secret(ENCRYPTION_KEY_ENV_VAR)
        if enc_key:
            env[ENCRYPTION_KEY_ENV_VAR] = enc_key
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
    session_id: str | None = None,
    dataset_id: str | None = None,
) -> AsyncIterator[ClientSession]:
    """Open an initialized MCP ClientSession connected to mcp_server.server over stdio."""
    server_params = _build_server_params(
        dataset_path=dataset_path,
        caller_role=caller_role,
        caller_id=caller_id,
        correlation_id=correlation_id,
        session_id=session_id,
        dataset_id=dataset_id,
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
    session_id: str | None = None,
    dataset_id: str | None = None,
) -> list[dict[str, Any]]:
    from security.authz import can_invoke_mcp_tool

    async with open_mcp_session(
        dataset_path=dataset_path,
        caller_role=caller_role,
        caller_id=caller_id,
        correlation_id=correlation_id,
        session_id=session_id,
        dataset_id=dataset_id,
    ) as session:
        result = await session.list_tools()
        tools_list = list(result.tools)
        if caller_role is not None:
            tools_list = [t for t in tools_list if can_invoke_mcp_tool(caller_role, t.name)]
        return mcp_tools_to_openai_schemas(tools_list)


_CACHED_OPENAI_SCHEMAS_BY_ROLE: dict[str | None, list[dict[str, Any]]] = {}


async def call_mcp_tools_on_session(
    session: ClientSession,
    calls: list[tuple[str, dict[str, Any]]],
) -> list[dict[str, Any]]:
    """Invoke one or more MCP tools on an already-open ClientSession."""
    outputs: list[dict[str, Any]] = []
    for tool_name, arguments in calls:
        result = await session.call_tool(tool_name, arguments=arguments or {})
        outputs.append(extract_tool_result_payload(result))
    return outputs


async def _call_tool_batch_async(
    calls: list[tuple[str, dict[str, Any]]],
    dataset_path: str | Path | None = None,
    caller_role: str | None = None,
    caller_id: str | None = None,
    correlation_id: str | None = None,
    session_id: str | None = None,
    dataset_id: str | None = None,
) -> list[dict[str, Any]]:
    async with open_mcp_session(
        dataset_path=dataset_path,
        caller_role=caller_role,
        caller_id=caller_id,
        correlation_id=correlation_id,
        session_id=session_id,
        dataset_id=dataset_id,
    ) as session:
        return await call_mcp_tools_on_session(session, calls)


def cache_openai_tools(caller_role: str | None, schemas: list[dict[str, Any]]) -> None:
    """Store a defensive copy of sanitized OpenAI tool schemas in the per-role cache."""
    _CACHED_OPENAI_SCHEMAS_BY_ROLE[caller_role] = copy.deepcopy(schemas)


def get_cached_mcp_tools(
    dataset_path: str | Path | None = None,
    caller_role: str | None = None,
    caller_id: str | None = None,
    correlation_id: str | None = None,
    session_id: str | None = None,
    dataset_id: str | None = None,
) -> list[dict[str, Any]]:
    """Return cached OpenAI tool schemas per role, fetching via MCP stdio once on cold start."""
    cached = _CACHED_OPENAI_SCHEMAS_BY_ROLE.get(caller_role)
    if cached is not None:
        return copy.deepcopy(cached)
    schemas = list_mcp_tools(
        dataset_path=dataset_path,
        caller_role=caller_role,
        caller_id=caller_id,
        correlation_id=correlation_id,
        session_id=session_id,
        dataset_id=dataset_id,
    )
    cache_openai_tools(caller_role, schemas)
    return schemas


def list_mcp_tools(
    dataset_path: str | Path | None = None,
    caller_role: str | None = None,
    caller_id: str | None = None,
    correlation_id: str | None = None,
    session_id: str | None = None,
    dataset_id: str | None = None,
) -> list[dict[str, Any]]:
    """Synchronously fetch available MCP tools as Gemini/OpenAI function schemas."""
    return asyncio.run(
        _list_tools_async(
            dataset_path=dataset_path,
            caller_role=caller_role,
            caller_id=caller_id,
            correlation_id=correlation_id,
            session_id=session_id,
            dataset_id=dataset_id,
        )
    )


def call_mcp_tools_batch(
    calls: list[tuple[str, dict[str, Any]]],
    dataset_path: str | Path | None = None,
    caller_role: str | None = None,
    caller_id: str | None = None,
    correlation_id: str | None = None,
    session_id: str | None = None,
    dataset_id: str | None = None,
) -> list[dict[str, Any]]:
    """Synchronously invoke one or more MCP tools in a single stdio session."""
    return asyncio.run(
        _call_tool_batch_async(
            calls=calls,
            dataset_path=dataset_path,
            caller_role=caller_role,
            caller_id=caller_id,
            correlation_id=correlation_id,
            session_id=session_id,
            dataset_id=dataset_id,
        )
    )


def call_mcp_tool(
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    dataset_path: str | Path | None = None,
    caller_role: str | None = None,
    caller_id: str | None = None,
    session_id: str | None = None,
    dataset_id: str | None = None,
) -> dict[str, Any]:
    """Synchronously invoke a single MCP tool over stdio and return its parsed payload."""
    return call_mcp_tools_batch(
        [(tool_name, arguments or {})],
        dataset_path=dataset_path,
        caller_role=caller_role,
        caller_id=caller_id,
        session_id=session_id,
        dataset_id=dataset_id,
    )[0]


async def _check_mcp_connection_async(
    dataset_path: str | Path | None = None,
    caller_role: str | None = None,
    caller_id: str | None = None,
    correlation_id: str | None = None,
    session_id: str | None = None,
    dataset_id: str | None = None,
) -> dict[str, Any]:
    async with open_mcp_session(
        dataset_path=dataset_path,
        caller_role=caller_role,
        caller_id=caller_id,
        correlation_id=correlation_id,
        session_id=session_id,
        dataset_id=dataset_id,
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
    session_id: str | None = None,
    dataset_id: str | None = None,
) -> dict[str, Any]:
    """Probe the live MCP stdio server and return connection and dataset readiness status."""
    try:
        return asyncio.run(
            _check_mcp_connection_async(
                dataset_path=dataset_path,
                caller_role=caller_role,
                caller_id=caller_id,
                correlation_id=correlation_id,
                session_id=session_id,
                dataset_id=dataset_id,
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
