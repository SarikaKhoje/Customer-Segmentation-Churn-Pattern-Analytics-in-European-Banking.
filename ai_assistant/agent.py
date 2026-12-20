"""Grounded AI analyst orchestrating Gemini, OpenAI, or compatible models via MCP tools."""

from __future__ import annotations

import asyncio
from contextlib import AsyncExitStack
import hashlib
import json
import os
import re
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from dotenv import load_dotenv
from openai import (
    APIConnectionError,
    APITimeoutError,
    InternalServerError,
    OpenAI,
    RateLimitError,
)

from ai_assistant.mcp_bridge import (
    _CACHED_OPENAI_SCHEMAS_BY_ROLE,
    cache_openai_tools,
    call_mcp_tools_on_session,
    call_mcp_tools_batch,
    get_cached_mcp_tools,
    mcp_tools_to_openai_schemas,
    open_mcp_session,
)
from security.authz import authorize_action, authorize_mcp_tool
from security.crypto import get_secret, validate_tls_endpoint

load_dotenv()

PROVIDER_CONFIGS: dict[str, dict[str, str]] = {
    "gemini": {
        "label": "Google Gemini (OpenAI-Compatible)",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "default_model": "gemini-3.5-flash-lite",
        "env_key": "GEMINI_API_KEY",
    },
    "openai": {
        "label": "OpenAI",
        "base_url": "https://api.openai.com/v1",
        "default_model": "gpt-4o-mini",
        "env_key": "OPENAI_API_KEY",
    },
    "compatible": {
        "label": "OpenAI-Compatible Endpoint",
        "base_url": "",
        "default_model": "gpt-4o-mini",
        "env_key": "AI_API_KEY",
    },
}

APPROVED_MODELS_BY_PROVIDER: dict[str, frozenset[str]] = {
    "gemini": frozenset(
        {
            "gemini-3.5-flash-lite",
            "gemini-3.5-flash",
            "gemini-3.0-flash",
            "gemini-2.5-pro",
        }
    ),
    "openai": frozenset({"gpt-4o-mini", "gpt-4o", "gpt-4.1-mini", "gpt-4.1"}),
    "compatible": frozenset(),
}

APPROVED_ENDPOINT_HOSTS: dict[str, frozenset[str]] = {
    "gemini": frozenset({"generativelanguage.googleapis.com"}),
    "openai": frozenset({"api.openai.com"}),
    "compatible": frozenset(),
}

EXTERNAL_AI_ENABLED_ENV_VAR = "CHURN_EXTERNAL_AI_ENABLED"
ALLOWED_MODELS_ENV_VAR = "CHURN_ALLOWED_MODELS"
ALLOWED_HOSTS_ENV_VAR = "CHURN_ALLOWED_ENDPOINT_HOSTS"
AI_TIMEOUT_ENV_VAR = "CHURN_AI_TIMEOUT_SECONDS"
AI_MAX_RETRIES_ENV_VAR = "CHURN_AI_MAX_RETRIES"
AI_RATE_LIMIT_ENV_VAR = "CHURN_AI_RATE_LIMIT_PER_MIN"

DEFAULT_AI_TIMEOUT_SECONDS = 30.0
DEFAULT_AI_MAX_RETRIES = 2
DEFAULT_RATE_LIMIT_PER_MIN = 20
_TRANSIENT_AI_ERRORS = (
    APITimeoutError,
    APIConnectionError,
    RateLimitError,
    InternalServerError,
)
_FORBIDDEN_PII_KEYS = frozenset({"surname", "customerid", "customer_id"})

SYSTEM_PROMPT = (
    "You are an expert European Banking Churn Analytics Assistant.\n"
    "Rules you must strictly follow:\n"
    "1. Always call the available read-only MCP tools to retrieve verified metrics before answering.\n"
    "2. Base every statistic, segment name, and recommendation strictly on the actual MCP tool outputs.\n"
    "3. Never fabricate, extrapolate, or guess numbers that were not returned by a tool.\n"
    "4. Distinguish churn rate (%) from contribution to total churn (%).\n"
    "5. Distinguish observed associations from causation "
    "(e.g., inactivity vs. churn does not prove causation).\n"
    "6. Do not assume currency units (such as euros) for Balance or EstimatedSalary "
    "because currency is unspecified.\n"
    "7. Never expose or request personal customer identifiers."
)

PRESET_QUESTIONS: dict[str, list[str]] = {
    "Which country has the highest churn?": ["analyze_geography"],
    "Which customer segment should the bank prioritize?": [
        "analyze_customer_segments",
        "get_business_insights",
    ],
    "What are the major churn patterns?": [
        "get_overall_churn",
        "analyze_geography",
        "analyze_age_segments",
        "analyze_engagement",
    ],
    "What is the overall churn rate?": ["get_overall_churn"],
    "What retention actions can the bank consider?": [
        "get_business_insights",
        "get_high_value_churners",
    ],
}


@dataclass
class ToolCallRecord:
    """Captures one MCP tool invocation and its parsed response for auditability."""

    tool_name: str
    arguments: dict[str, Any]
    result: dict[str, Any]


@dataclass
class AssistantResponse:
    """Structured response returned by the MCP-backed AI assistant."""

    answer: str
    provider: str
    model: str
    tool_calls: list[ToolCallRecord] = field(default_factory=list)
    error: str | None = None


def _clean_secret(value: str | None) -> str:
    """Trim whitespace and accidental surrounding quotes from API keys."""
    return (value or "").strip().strip('"').strip("'")


def _redact_secrets(text: str, *secrets: str) -> str:
    """Redact any sensitive key substrings before surfacing messages to UI or logs."""
    redacted = text
    for secret in secrets:
        cleaned = _clean_secret(secret)
        if cleaned and len(cleaned) >= 4:
            redacted = redacted.replace(cleaned, "[REDACTED]")
    return redacted


def compute_key_fingerprint(api_key: str | None) -> str:
    """Return a short non-reversible SHA-256 prefix for cache keying without exposing secrets."""
    cleaned = _clean_secret(api_key)
    if not cleaned:
        return "none"
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:12]


def is_external_ai_enabled() -> bool:
    """Return True unless external AI is disabled via CHURN_EXTERNAL_AI_ENABLED env var."""
    raw = os.environ.get(EXTERNAL_AI_ENABLED_ENV_VAR, "true").strip().lower()
    return raw not in {"0", "false", "no", "off", "disabled"}


def get_approved_models(provider: str) -> frozenset[str]:
    """Return administrator-approved model IDs for a provider (including env additions)."""
    normalized = provider.lower().strip()
    base = set(APPROVED_MODELS_BY_PROVIDER.get(normalized, frozenset()))
    extra = {
        m.strip()
        for m in os.environ.get(ALLOWED_MODELS_ENV_VAR, "").split(",")
        if m.strip()
    }
    return frozenset(base | extra)


def get_approved_endpoint_hosts(provider: str) -> frozenset[str]:
    """Return administrator-approved API hostnames for a provider."""
    normalized = provider.lower().strip()
    base = set(APPROVED_ENDPOINT_HOSTS.get(normalized, frozenset()))
    extra = {
        h.strip().lower()
        for h in os.environ.get(ALLOWED_HOSTS_ENV_VAR, "").split(",")
        if h.strip()
    }
    return frozenset(base | extra)


class SlidingWindowRateLimiter:
    """In-memory per-caller sliding-window rate limiter for external AI API calls."""

    def __init__(self, max_requests: int | None = None, window_seconds: int = 60) -> None:
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._events: dict[str, deque[float]] = {}

    def _effective_limit(self) -> int:
        if self._max_requests is not None:
            return self._max_requests
        raw = os.environ.get(AI_RATE_LIMIT_ENV_VAR, "").strip()
        if raw.isdigit() and int(raw) > 0:
            return int(raw)
        return DEFAULT_RATE_LIMIT_PER_MIN

    def check_and_consume(self, caller_key: str = "default") -> None:
        """Record an API call or raise RuntimeError if the caller exceeds the rate limit."""
        now = time.monotonic()
        cutoff = now - self._window_seconds
        bucket = self._events.setdefault(caller_key, deque())
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        limit = self._effective_limit()
        if len(bucket) >= limit:
            raise RuntimeError(
                f"AI request rate limit exceeded ({limit} requests per {self._window_seconds}s). "
                "Wait briefly or use Direct MCP Quick-Queries."
            )
        bucket.append(now)


DEFAULT_AI_RATE_LIMITER = SlidingWindowRateLimiter()


def _sanitize_prompt_for_external_ai(text: str) -> str:
    """Redact accidental customer ID patterns before sending user prompts to external AI."""
    cleaned = re.sub(
        r"(?i)\b(customer\s*id|cust_?id)\s*[:=#]?\s*\d{4,12}\b",
        r"\1: [REDACTED_ID]",
        text,
    )
    return cleaned


def _contains_forbidden_pii_keys(payload: Any) -> bool:
    """Return True if a payload dict/list unexpectedly contains PII identifier keys."""
    if isinstance(payload, dict):
        for k, v in payload.items():
            if str(k).lower() in _FORBIDDEN_PII_KEYS:
                return True
            if _contains_forbidden_pii_keys(v):
                return True
    elif isinstance(payload, list):
        return any(_contains_forbidden_pii_keys(item) for item in payload)
    return False


def get_default_provider() -> str:
    """Return server-side AI provider configured in AI_PROVIDER (default: 'gemini')."""
    configured = os.environ.get("AI_PROVIDER", "gemini").strip().lower()
    return configured if configured in PROVIDER_CONFIGS else "gemini"


def validate_api_key_format(api_key: str | None) -> str | None:
    """Validate basic API key hygiene without revealing key content. Returns error or None."""
    cleaned = _clean_secret(api_key)
    if not cleaned:
        return "API key cannot be empty."
    if any(ch.isspace() for ch in cleaned):
        return "Invalid API key format: whitespace characters are not permitted."
    if len(cleaned) < 8 or cleaned.lower() in {
        "your_api_key",
        "your-api-key",
        "changeme",
        "placeholder",
        "replace-me",
        "none",
        "null",
    }:
        return "Invalid API key format: value appears to be empty or a placeholder."
    return None


def _resolve_key_with_source(
    provider: str,
    api_key: str | None = None,
) -> tuple[str, str]:
    """Resolve (api_key, key_source) strictly from server env/secrets or test injection."""
    normalized = provider.lower().strip()
    cfg = PROVIDER_CONFIGS[normalized]

    override_key = _clean_secret(api_key)
    if override_key:
        return override_key, "override"

    env_key = _clean_secret(get_secret(cfg["env_key"]))
    if env_key:
        return env_key, "server_env"

    return "", "none"


def has_server_api_key(provider: str | None = None) -> bool:
    """Return True if a non-empty server-side key exists (encrypted store or provider env var)."""
    normalized = (provider or get_default_provider()).lower().strip()
    if normalized not in PROVIDER_CONFIGS:
        return False
    resolved_key, _ = _resolve_key_with_source(normalized, api_key=None)
    return bool(resolved_key)


def validate_provider_configuration(
    provider: str,
    model: str,
    base_url: str,
) -> list[str]:
    """Validate provider, model identifier, and endpoint URL before calling external APIs."""
    errors: list[str] = []
    normalized = provider.lower().strip()
    if normalized not in PROVIDER_CONFIGS:
        errors.append(
            f"Unsupported provider '{provider}'. Choose from: {', '.join(PROVIDER_CONFIGS)}."
        )
        return errors

    cleaned_model = (model or "").strip()
    if not cleaned_model:
        errors.append("Model ID cannot be empty.")
    elif not re.fullmatch(r"[A-Za-z0-9._:-]+", cleaned_model):
        errors.append(
            "Invalid model ID format. Use a valid model identifier without spaces or special "
            "characters (e.g., 'gemini-3.5-flash-lite' or 'gpt-4o-mini')."
        )
    elif normalized == "gemini" and cleaned_model.startswith("models/"):
        errors.append(
            "Invalid Gemini OpenAI-compatible model ID: omit the 'models/' prefix "
            "(use 'gemini-3.5-flash-lite')."
        )
    else:
        approved_models = get_approved_models(normalized)
        if cleaned_model not in approved_models:
            errors.append(
                f"Model '{cleaned_model}' is not in the administrator-approved allowlist for "
                f"'{normalized}'."
            )

    cleaned_url = (base_url or "").strip()
    if normalized == "compatible" and not cleaned_url:
        errors.append(
            "An OpenAI-compatible Base URL (https://...) is required when using the "
            "'compatible' provider."
        )
    elif cleaned_url and not validate_tls_endpoint(cleaned_url, allow_local_http=True):
        errors.append(
            "Insecure or invalid Base URL. Deployed endpoints must use HTTPS/TLS "
            "(plain http:// is allowed only for localhost/127.0.0.1)."
        )
    elif cleaned_url:
        host = (urlparse(cleaned_url).hostname or "").lower()
        approved_hosts = get_approved_endpoint_hosts(normalized)
        if host not in approved_hosts:
            errors.append(
                f"Endpoint host '{host}' is not in the administrator-approved allowlist for "
                f"'{normalized}'."
            )

    return errors


def _extract_leaf_error(exc: BaseException) -> str:
    """Unwrap nested BaseExceptionGroup/TaskGroup wrappers to expose the real root cause."""
    if isinstance(exc, BaseExceptionGroup):
        leaf_messages = [_extract_leaf_error(sub) for sub in exc.exceptions]
        unique = [msg for msg in dict.fromkeys(leaf_messages) if msg]
        if unique:
            return " | ".join(unique)
    return str(exc) or exc.__class__.__name__


def _serialize_assistant_message(choice: Any) -> dict[str, Any]:
    """Serialize the model's assistant message while preserving Gemini thought signatures.

    Gemini 2.5+ models on the OpenAI-compatible endpoint attach ``thought_signature``
    under ``extra_content.google.thought_signature`` on tool-call parts (and/or message
    extras). Dumping the original Pydantic message preserves all extension metadata
    verbatim across multi-turn function-calling loops.
    """
    if hasattr(choice, "model_dump"):
        dumped = choice.model_dump(exclude_none=True)
        # Drop empty default annotations list if present; keep all extra_content/thought_signature fields.
        if dumped.get("annotations") == []:
            dumped.pop("annotations", None)
        dumped.setdefault("role", "assistant")
        return dumped

    serialized_calls = []
    for tc in getattr(choice, "tool_calls", None) or []:
        tc_dict: dict[str, Any] = {
            "id": tc.id,
            "type": getattr(tc, "type", "function") or "function",
            "function": {
                "name": tc.function.name,
                "arguments": tc.function.arguments or "{}",
            },
        }
        extra_content = getattr(tc, "extra_content", None)
        if extra_content is not None:
            tc_dict["extra_content"] = extra_content
        thought_sig = getattr(tc, "thought_signature", None)
        if thought_sig is not None:
            tc_dict["thought_signature"] = thought_sig
        serialized_calls.append(tc_dict)

    message_dict: dict[str, Any] = {
        "role": "assistant",
        "tool_calls": serialized_calls,
    }
    if getattr(choice, "content", None) is not None:
        message_dict["content"] = choice.content
    msg_extra = getattr(choice, "extra_content", None)
    if msg_extra is not None:
        message_dict["extra_content"] = msg_extra
    return message_dict


def resolve_provider_key_context(
    provider: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
) -> dict[str, Any]:
    """Resolve server-side provider settings plus collision-free live-check cache key."""
    server_provider = get_default_provider()
    normalized = (provider or server_provider).lower().strip()
    if normalized not in PROVIDER_CONFIGS:
        raise ValueError(
            f"Unsupported provider '{provider}'. Choose from: {', '.join(PROVIDER_CONFIGS)}."
        )

    cfg = PROVIDER_CONFIGS[normalized]
    resolved_key, key_source = _resolve_key_with_source(normalized, api_key=api_key)

    same_as_env_provider = normalized == server_provider
    env_model = os.environ.get("AI_MODEL", "").strip() if same_as_env_provider else ""
    env_base_url = os.environ.get("AI_BASE_URL", "").strip() if same_as_env_provider else ""

    resolved_model = (model or "").strip() or env_model or cfg["default_model"]
    resolved_base_url = (base_url or "").strip() or env_base_url or cfg["base_url"]
    key_fp = compute_key_fingerprint(resolved_key)
    cache_key = f"{normalized}::{resolved_model}::{resolved_base_url}::{key_source}::{key_fp}"

    return {
        "provider": normalized,
        "api_key": resolved_key,
        "key_source": key_source,
        "key_fingerprint": key_fp,
        "model": resolved_model,
        "base_url": resolved_base_url,
        "cache_key": cache_key,
    }


def resolve_provider_settings(
    provider: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
) -> tuple[str, str, str]:
    """Resolve (api_key, model, base_url) using server environment defaults."""
    ctx = resolve_provider_key_context(
        provider=provider,
        api_key=api_key,
        model=model,
        base_url=base_url,
    )
    return ctx["api_key"], ctx["model"], ctx["base_url"]


def get_server_provider_summary(provider: str | None = None) -> dict[str, Any]:
    """Return strictly non-secret server-side provider status for UI display."""
    normalized = (provider or get_default_provider()).lower().strip()
    if normalized not in PROVIDER_CONFIGS:
        normalized = get_default_provider()
    ctx = resolve_provider_key_context(provider=normalized)
    key_source = ctx["key_source"]
    masked_status = (
        "Configured (Server Environment)" if key_source == "server_env" else "Not Configured"
    )

    return {
        "provider": normalized,
        "provider_label": PROVIDER_CONFIGS[normalized]["label"],
        "model": ctx["model"],
        "base_url": ctx["base_url"],
        "has_server_key": key_source == "server_env",
        "key_source": key_source,
        "key_fingerprint": ctx["key_fingerprint"],
        "cache_key": ctx["cache_key"],
        "masked_key_status": masked_status,
        "env_key_name": PROVIDER_CONFIGS[normalized]["env_key"],
        "external_ai_enabled": is_external_ai_enabled(),
        "decrypt_error": None,
    }


class BankingChurnAIAssistant:
    """AI assistant that connects to the MCP server and answers strictly from MCP tool calls."""

    def __init__(
        self,
        provider: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        dataset_path: str | Path | None = None,
        client: Any | None = None,
        max_tool_rounds: int = 6,
        caller_role: str | None = None,
        caller_id: str | None = None,
        correlation_id: str | None = None,
        session_id: str | None = None,
        dataset_id: str | None = None,
        external_ai_enabled: bool | None = None,
        rate_limiter: SlidingWindowRateLimiter | None = None,
        timeout_seconds: float | None = None,
        max_retries: int | None = None,
    ) -> None:
        self.provider = (provider or get_default_provider()).lower().strip()
        self.api_key, self.model, self.base_url = resolve_provider_settings(
            provider=self.provider,
            api_key=api_key,
            model=model,
            base_url=base_url,
        )
        self.dataset_path = dataset_path
        self.max_tool_rounds = max_tool_rounds
        self.caller_role = caller_role
        self.caller_id = caller_id
        self.correlation_id = correlation_id
        self.session_id = session_id
        self.dataset_id = dataset_id
        self.external_ai_enabled = (
            is_external_ai_enabled() if external_ai_enabled is None else external_ai_enabled
        )
        self.rate_limiter = rate_limiter or DEFAULT_AI_RATE_LIMITER
        self.timeout_seconds = timeout_seconds or float(
            os.environ.get(AI_TIMEOUT_ENV_VAR, DEFAULT_AI_TIMEOUT_SECONDS)
        )
        self.max_retries = (
            max_retries
            if max_retries is not None
            else int(os.environ.get(AI_MAX_RETRIES_ENV_VAR, DEFAULT_AI_MAX_RETRIES))
        )
        self._injected_client = client

    def _get_client(self) -> Any:
        if not self.external_ai_enabled:
            raise ValueError(
                "External AI is disabled by administrator policy. "
                "Use Direct MCP Quick-Queries instead."
            )
        config_errors = validate_provider_configuration(
            provider=self.provider,
            model=self.model,
            base_url=self.base_url,
        )
        if config_errors:
            raise ValueError(" ".join(config_errors))
        if self._injected_client is not None:
            return self._injected_client
        if not self.api_key:
            env_name = PROVIDER_CONFIGS[self.provider]["env_key"]
            raise ValueError(
                f"No API key configured for '{self.provider}'. Set '{env_name}' in server `.env`."
            )
        key_err = validate_api_key_format(self.api_key)
        if key_err:
            raise ValueError(key_err)
        kwargs: dict[str, Any] = {
            "api_key": self.api_key,
            "timeout": self.timeout_seconds,
        }
        if self.base_url:
            kwargs["base_url"] = self.base_url
        return OpenAI(**kwargs)

    def _call_completion_with_retries(
        self,
        client: Any,
        messages: list[dict[str, Any]],
        openai_tools: list[dict[str, Any]],
    ) -> Any:
        """Invoke chat.completions.create with rate-limiting and bounded transient retries."""
        caller_key = f"{self.caller_id or 'anon'}::{self.provider}"
        self.rate_limiter.check_and_consume(caller_key)

        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                return client.chat.completions.create(
                    model=self.model,
                    messages=messages,
                    tools=openai_tools,
                    tool_choice="auto",
                    temperature=0.1,
                )
            except _TRANSIENT_AI_ERRORS as exc:
                last_exc = exc
                if attempt >= self.max_retries:
                    break
                time.sleep(min(2.0, 0.5 * (attempt + 1)))
        assert last_exc is not None
        raise last_exc

    async def _ask_async(
        self,
        question: str,
        history: list[dict[str, str]] | None = None,
    ) -> AssistantResponse:
        if self.caller_role is not None:
            authorize_action(self.caller_role, "use_ai_assistant")
        client = self._get_client()
        recorded_calls: list[ToolCallRecord] = []

        messages: list[dict[str, Any]] = [{"role": "system", "content": SYSTEM_PROMPT}]
        for turn in history or []:
            if turn.get("role") in ("user", "assistant") and turn.get("content"):
                messages.append(
                    {
                        "role": turn["role"],
                        "content": _sanitize_prompt_for_external_ai(turn["content"]),
                    }
                )
        messages.append(
            {"role": "user", "content": _sanitize_prompt_for_external_ai(question)}
        )

        async with AsyncExitStack() as stack:
            mcp_session: Any = None
            cached_schemas = _CACHED_OPENAI_SCHEMAS_BY_ROLE.get(self.caller_role)
            if cached_schemas is not None:
                openai_tools = get_cached_mcp_tools(caller_role=self.caller_role)
            else:
                mcp_session = await stack.enter_async_context(
                    open_mcp_session(
                        dataset_path=self.dataset_path,
                        caller_role=self.caller_role,
                        caller_id=self.caller_id,
                        correlation_id=self.correlation_id,
                        session_id=self.session_id,
                        dataset_id=self.dataset_id,
                    )
                )
                listed = await mcp_session.list_tools()
                tools_list = list(listed.tools)
                if self.caller_role is not None:
                    from security.authz import can_invoke_mcp_tool

                    tools_list = [
                        t for t in tools_list if can_invoke_mcp_tool(self.caller_role, t.name)
                    ]
                openai_tools = mcp_tools_to_openai_schemas(tools_list)
                cache_openai_tools(self.caller_role, openai_tools)

            for _ in range(self.max_tool_rounds):
                completion = await asyncio.to_thread(
                    self._call_completion_with_retries,
                    client=client,
                    messages=messages,
                    openai_tools=openai_tools,
                )
                choice = completion.choices[0].message
                tool_calls = getattr(choice, "tool_calls", None) or []

                if not tool_calls:
                    return AssistantResponse(
                        answer=(choice.content or "").strip(),
                        provider=self.provider,
                        model=self.model,
                        tool_calls=recorded_calls,
                    )

                messages.append(_serialize_assistant_message(choice))

                parsed_batch: list[tuple[str, dict[str, Any]]] = []
                for tc in tool_calls:
                    if self.caller_role is not None:
                        authorize_mcp_tool(self.caller_role, tc.function.name)
                    raw_args = tc.function.arguments or "{}"
                    try:
                        parsed_args = json.loads(raw_args) if raw_args.strip() else {}
                    except json.JSONDecodeError:
                        parsed_args = {}
                    parsed_batch.append((tc.function.name, parsed_args))

                if mcp_session is None:
                    mcp_session = await stack.enter_async_context(
                        open_mcp_session(
                            dataset_path=self.dataset_path,
                            caller_role=self.caller_role,
                            caller_id=self.caller_id,
                            correlation_id=self.correlation_id,
                            session_id=self.session_id,
                            dataset_id=self.dataset_id,
                        )
                    )

                results = await call_mcp_tools_on_session(mcp_session, parsed_batch)

                for tc, (tool_name, parsed_args), payload in zip(
                    tool_calls, parsed_batch, results, strict=True
                ):
                    if _contains_forbidden_pii_keys(payload):
                        raise ValueError(
                            f"Blocked outbound payload from '{tool_name}': unexpected PII key detected."
                        )
                    recorded_calls.append(
                        ToolCallRecord(
                            tool_name=tool_name,
                            arguments=parsed_args,
                            result=payload,
                        )
                    )
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "content": json.dumps(payload),
                        }
                    )

        return AssistantResponse(
            answer=(
                "Tool call limit reached before the model finalized an answer. "
                "Review the retrieved MCP tool results below."
            ),
            provider=self.provider,
            model=self.model,
            tool_calls=recorded_calls,
        )

    def _ask_sync(
        self,
        question: str,
        history: list[dict[str, str]] | None = None,
    ) -> AssistantResponse:
        return asyncio.run(self._ask_async(question=question, history=history))

    def ask(
        self,
        question: str,
        history: list[dict[str, str]] | None = None,
    ) -> AssistantResponse:
        """Ask a natural-language question backed by live MCP tool execution."""
        if not question.strip():
            return AssistantResponse(
                answer="",
                provider=self.provider,
                model=self.model,
                error="Please enter a non-empty analytical question.",
            )
        try:
            return self._ask_sync(question=question, history=history)
        except Exception as exc:
            return AssistantResponse(
                answer="",
                provider=self.provider,
                model=self.model,
                error=_redact_secrets(_extract_leaf_error(exc), self.api_key),
            )


def _format_deterministic_mcp_summary(
    question: str,
    tool_calls: list[ToolCallRecord],
) -> str:
    """Format exact MCP tool outputs into a readable executive summary without an LLM."""
    by_name = {rec.tool_name: rec.result for rec in tool_calls}
    lines = [f"**Direct MCP Tool Result for:** *{question}*\n"]

    if "get_overall_churn" in by_name:
        kpis = by_name["get_overall_churn"].get("kpis", {})
        lines.append(
            f"- **Overall Churn:** {kpis.get('overall_churn_rate_pct', 0):.2f}% "
            f"({kpis.get('churned_customers', 0):,} churned / {kpis.get('total_customers', 0):,} total; "
            f"retention rate {kpis.get('retention_rate_pct', 0):.2f}%)."
        )

    if "analyze_geography" in by_name:
        geo = by_name["analyze_geography"]
        top_rate = geo.get("highest_churn_rate_country") or {}
        top_vol = geo.get("highest_churn_contribution_country") or {}
        if top_rate:
            lines.append(
                f"- **Highest Churn Country:** {top_rate.get('country')} at "
                f"{top_rate.get('churn_rate_pct', 0):.2f}% "
                f"(Risk Index: {top_rate.get('geographic_risk_index', 0):.2f}x; "
                f"largest churn volume contributor: {top_vol.get('country')} at "
                f"{top_vol.get('churn_contribution_pct', 0):.2f}%)."
            )

    if "analyze_age_segments" in by_name:
        ages = by_name["analyze_age_segments"].get("age_segments", [])
        if ages:
            top_age = max(ages, key=lambda r: r.get("churn_rate_pct", 0))
            lines.append(
                f"- **Highest Churn Age Group:** {top_age.get('age_group')} at "
                f"{top_age.get('churn_rate_pct', 0):.2f}% ({top_age.get('churned_customers', 0):,} churned)."
            )

    if "analyze_engagement" in by_name:
        drop = by_name["analyze_engagement"].get("engagement_drop_indicator", {})
        if drop:
            lines.append(f"- **Engagement Association:** {drop.get('interpretation', '')}")

    if "analyze_customer_segments" in by_name:
        top_comp = by_name["analyze_customer_segments"].get("top_composite_segments", [])
        if top_comp:
            seg = top_comp[0]
            lines.append(
                f"- **Top Composite Risk Segment:** {seg.get('Geography')} | Age {seg.get('age_group')} | "
                f"{seg.get('balance_segment')} | {seg.get('tenure_segment')} — "
                f"{seg.get('churn_rate_pct', 0):.2f}% churn rate ({int(seg.get('churned_customers', 0)):,} "
                f"of {int(seg.get('total_customers', 0)):,})."
            )

    if "get_high_value_churners" in by_name:
        hv = by_name["get_high_value_churners"].get("high_value_summary", {})
        if hv:
            lines.append(
                f"- **High-Value Churn (`{hv.get('criterion')}`):** "
                f"{hv.get('high_value_churned_customers', 0):,} "
                f"accounts ({hv.get('high_value_churn_ratio_pct', 0):.2f}% of all churned customers; "
                f"{hv.get('high_value_churned_balance', 0):,.2f} balance exposure)."
            )

    if "get_business_insights" in by_name:
        recs = by_name["get_business_insights"].get("recommendations", [])
        if recs:
            lines.append("\n**MCP Retention Recommendations:**")
            for rec in recs:
                lines.append(
                    f"- **[{rec.get('priority')}] {rec.get('target_segment')}:** {rec.get('action')}"
                )

    return "\n".join(lines)


def run_preset_mcp_query(
    question: str,
    dataset_path: str | Path | None = None,
    caller_role: str | None = None,
    caller_id: str | None = None,
    correlation_id: str | None = None,
    session_id: str | None = None,
    dataset_id: str | None = None,
) -> AssistantResponse:
    """Run a preset analytical question directly against the MCP server without an LLM API key."""
    try:
        if caller_role is not None:
            authorize_action(caller_role, "use_ai_assistant")
        tool_names = PRESET_QUESTIONS.get(
            question, ["get_overall_churn", "get_business_insights"]
        )
        results = call_mcp_tools_batch(
            [(name, {}) for name in tool_names],
            dataset_path=dataset_path,
            caller_role=caller_role,
            caller_id=caller_id,
            correlation_id=correlation_id,
            session_id=session_id,
            dataset_id=dataset_id,
        )
        recorded_calls = [
            ToolCallRecord(tool_name=name, arguments={}, result=payload)
            for name, payload in zip(tool_names, results, strict=True)
        ]
        answer = _format_deterministic_mcp_summary(question, recorded_calls)
        return AssistantResponse(
            answer=answer,
            provider="mcp-direct",
            model="deterministic-summary",
            tool_calls=recorded_calls,
        )
    except Exception as exc:
        return AssistantResponse(
            answer="",
            provider="mcp-direct",
            model="deterministic-summary",
            error=_extract_leaf_error(exc),
        )


def check_ai_provider_connection(
    provider: str | None = None,
    api_key: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    client: Any | None = None,
    external_ai_enabled: bool | None = None,
) -> dict[str, Any]:
    """Verify AI provider configuration and live endpoint connectivity without spending tokens."""
    ctx = resolve_provider_key_context(
        provider=provider,
        api_key=api_key,
        model=model,
        base_url=base_url,
    )
    normalized = ctx["provider"]
    resolved_key = ctx["api_key"]
    resolved_model = ctx["model"]
    resolved_base_url = ctx["base_url"]
    key_source = ctx["key_source"]
    key_fp = ctx["key_fingerprint"]
    cache_key = ctx["cache_key"]

    enabled = is_external_ai_enabled() if external_ai_enabled is None else external_ai_enabled
    if not enabled:
        return {
            "connected": False,
            "provider": normalized,
            "model": resolved_model,
            "key_source": key_source,
            "key_fingerprint": key_fp,
            "cache_key": cache_key,
            "status_label": "Disabled",
            "error": "External AI is disabled by administrator policy.",
        }
    config_errors = validate_provider_configuration(
        provider=normalized,
        model=resolved_model,
        base_url=resolved_base_url,
    )
    if config_errors:
        return {
            "connected": False,
            "provider": normalized,
            "model": resolved_model,
            "key_source": key_source,
            "key_fingerprint": key_fp,
            "cache_key": cache_key,
            "status_label": "Config Error",
            "error": " ".join(config_errors),
        }

    if client is None and not resolved_key:
        return {
            "connected": False,
            "provider": normalized,
            "model": resolved_model,
            "key_source": key_source,
            "key_fingerprint": key_fp,
            "cache_key": cache_key,
            "status_label": "Not Configured",
            "error": "No server or session API key is configured.",
        }

    if resolved_key:
        key_err = validate_api_key_format(resolved_key)
        if key_err:
            return {
                "connected": False,
                "provider": normalized,
                "model": resolved_model,
                "key_source": key_source,
                "key_fingerprint": key_fp,
                "cache_key": cache_key,
                "status_label": "Connection Failed",
                "error": key_err,
            }

    try:
        active_client = client
        if active_client is None:
            kwargs: dict[str, Any] = {"api_key": resolved_key, "timeout": 8.0}
            if resolved_base_url:
                kwargs["base_url"] = resolved_base_url
            active_client = OpenAI(**kwargs)
        active_client.models.retrieve(resolved_model)
        return {
            "connected": True,
            "provider": normalized,
            "model": resolved_model,
            "key_source": key_source,
            "key_fingerprint": key_fp,
            "cache_key": cache_key,
            "status_label": "Connected (Verified)",
            "error": None,
        }
    except Exception as exc:
        return {
            "connected": False,
            "provider": normalized,
            "model": resolved_model,
            "key_source": key_source,
            "key_fingerprint": key_fp,
            "cache_key": cache_key,
            "status_label": "Connection Failed",
            "error": _redact_secrets(_extract_leaf_error(exc), resolved_key),
        }


def resolve_provider_status_display(
    *,
    external_ai_enabled: bool,
    config_errors: list[str],
    provider_summary: dict[str, Any],
    effective_model: str,
    live_check_entry: dict[str, Any] | None = None,
    expected_cache_key: str | None = None,
) -> tuple[str, str, str | None]:
    """Return consistent (status_label, delta_detail, error_text) across dashboard pages."""
    provider = provider_summary["provider"]
    if not external_ai_enabled:
        return "Disabled", "Direct MCP Quick-Queries active", None
    if provider_summary.get("decrypt_error"):
        return "Connection Failed", f"{provider} | Config decrypt error", provider_summary["decrypt_error"]
    if config_errors:
        return "Config Error", f"Model: {effective_model}", None

    has_key = bool(provider_summary.get("has_server_key"))
    if not has_key:
        return "Not Configured", f"{provider} | {effective_model}", None

    resolved_key, _ = _resolve_key_with_source(provider, api_key=None)
    key_format_err = validate_api_key_format(resolved_key)
    if key_format_err:
        return "Connection Failed", f"{provider} | Invalid key format", key_format_err

    target_cache_key = expected_cache_key or provider_summary.get("cache_key")
    live_res = (
        live_check_entry.get("result")
        if isinstance(live_check_entry, dict)
        and live_check_entry.get("key") == target_cache_key
        else None
    )
    if isinstance(live_res, dict):
        if live_res.get("connected"):
            return "Connected (Verified)", f"{provider} | {effective_model}", None
        return (
            "Connection Failed",
            f"{provider} | {effective_model}",
            live_res.get("error") or live_res.get("status_label", "Endpoint check failed"),
        )

    return "Ready (Unverified)", f"{provider} | {effective_model}", None
