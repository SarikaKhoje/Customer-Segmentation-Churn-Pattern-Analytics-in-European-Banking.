"""Read-only MCP analytics tool implementations reusing src/ analytics modules."""

from __future__ import annotations

import io
import math
import os
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
import time
from typing import Any

import pandas as pd

from security.audit import log_audit_event, new_correlation_id
from security.authz import (
    ROLE_USER,
    AuthorizationError,
    authorize_mcp_tool,
    authorize_resource_ownership,
)
from security.crypto import EncryptionError, read_encrypted_file
from security.database import db_connection
from security.dataset_store import (
    DatasetRecord,
    load_dataset_by_id_for_user,
)
from src.churn_analysis import (
    analyze_demographics as core_analyze_demographics,
    analyze_engagement as core_analyze_engagement,
    analyze_geography as core_analyze_geography,
    analyze_tenure as core_analyze_tenure,
    get_overview_summary,
)
from src.data_loader import DEFAULT_DATASET_PATH, PROJECT_ROOT, DataLoadError, load_dataset
from src.financial_analysis import get_financial_analysis as core_get_financial_analysis
from src.insights import generate_business_insights
from src.kpi_calculator import calculate_high_value_churn_ratio, calculate_segment_churn
from src.preprocessing import get_segmentation_documentation, preprocess_customers
from src.segmentation import (
    SEGMENT_DIMENSIONS,
    analyze_all_single_segments,
    get_top_risk_segments,
)
from src.validation import ValidationResult, validate_dataset

DATASET_ENV_VAR = "CHURN_DATASET_PATH"
DATASET_ID_ENV_VAR = "CHURN_DATASET_ID"
RESTRICT_DIR_ENV_VAR = "CHURN_RESTRICT_DATA_DIR"
LOCK_DATASET_ENV_VAR = "CHURN_LOCK_DATASET"
MCP_ROLE_ENV_VAR = "CHURN_MCP_ROLE"
MCP_USER_ENV_VAR = "CHURN_MCP_USER"
MCP_SESSION_ID_ENV_VAR = "CHURN_MCP_SESSION_ID"
CORRELATION_ID_ENV_VAR = "CHURN_CORRELATION_ID"
MCP_ENFORCE_AUTH_ENV_VAR = "CHURN_MCP_ENFORCE_AUTH"
ALLOWED_DATA_DIR = (PROJECT_ROOT / "data").resolve()
ALLOWED_MCP_EXTENSIONS = frozenset({".csv", ".xlsx", ".xls", ".enc"})
_FORBIDDEN_OUTPUT_KEYS = frozenset({"surname", "customerid", "customer_id"})


def resolve_dataset_path(dataset_path: str | None = None) -> Path:
    """Resolve and validate the target dataset path from arg, env var, or default CSV."""
    locked_env = os.environ.get(LOCK_DATASET_ENV_VAR, "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    env_dataset = os.environ.get(DATASET_ENV_VAR, "").strip()
    authorized_target = Path(env_dataset).expanduser().resolve() if env_dataset else DEFAULT_DATASET_PATH

    if locked_env and dataset_path is not None:
        candidate = Path(dataset_path).expanduser().resolve()
        if candidate != authorized_target:
            raise ValueError(
                "Access denied: MCP tools are restricted to the currently authorized dataset."
            )

    raw_path = dataset_path or env_dataset
    if not raw_path:
        return DEFAULT_DATASET_PATH

    if "\x00" in raw_path:
        raise ValueError("Invalid dataset path: null byte detected.")

    resolved = Path(raw_path).expanduser().resolve()
    if resolved.suffix.lower() not in ALLOWED_MCP_EXTENSIONS:
        raise ValueError(
            f"Unsupported or unauthorized dataset extension '{resolved.suffix or 'unknown'}'."
        )

    restrict_mode = os.environ.get(RESTRICT_DIR_ENV_VAR, "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    if restrict_mode and dataset_path is not None:
        try:
            resolved.relative_to(ALLOWED_DATA_DIR)
        except ValueError as exc:
            raise ValueError(
                "Access denied: dataset_path must reside inside the project data/ directory."
            ) from exc

    return resolved


@lru_cache(maxsize=8)
def _load_cached_dataset(
    resolved_str: str,
    mtime_ns: int,
) -> tuple[pd.DataFrame, dict[str, Any], ValidationResult]:
    """Load, validate, and preprocess a dataset once per (path, modification timestamp)."""
    _ = mtime_ns  # Used as cache-invalidation key when file contents change on disk.
    target = Path(resolved_str)
    if target.suffix.lower() == ".enc":
        inner_name = target.stem  # e.g., active_upload_abcd1234.csv
        inner_ext = Path(inner_name).suffix.lower() or ".csv"
        plaintext_bytes = read_encrypted_file(
            target,
            associated_data=inner_ext.encode("utf-8"),
        )
        raw_df, metadata = load_dataset(io.BytesIO(plaintext_bytes), file_name=inner_name)
    else:
        raw_df, metadata = load_dataset(resolved_str)
    validation = validate_dataset(raw_df)
    if not validation.is_valid:
        error_msg = "; ".join(validation.errors)
        raise ValueError(
            f"Dataset validation failed for '{metadata['source_name']}': {error_msg}"
        )
    processed_df = preprocess_customers(raw_df)
    return processed_df, metadata, validation


def _resolve_verified_session_user() -> str | None:
    """Resolve authenticated user_id from server DB session if MCP is running user-scoped."""
    env_session_id = os.environ.get(MCP_SESSION_ID_ENV_VAR, "").strip()
    env_user_id = os.environ.get(MCP_USER_ENV_VAR, "").strip()
    enforce_auth = os.environ.get(MCP_ENFORCE_AUTH_ENV_VAR, "").strip().lower() in {
        "1",
        "true",
        "yes",
    }

    if env_session_id:
        now_ts = time.time()
        with db_connection() as conn:
            row = conn.execute(
                """
                SELECT s.user_id, s.expires_at, s.revoked_at, u.is_active
                FROM sessions s
                JOIN users u ON u.user_id = s.user_id
                WHERE s.session_id = ?
                """,
                (env_session_id,),
            ).fetchone()
        if (
            row is None
            or row["revoked_at"] is not None
            or int(row["is_active"]) != 1
            or float(row["expires_at"]) <= now_ts
        ):
            raise AuthorizationError("Access denied: invalid or expired server session.")
        resolved_uid = str(row["user_id"])
        if env_user_id and env_user_id != resolved_uid:
            raise AuthorizationError("Access denied: user_id mismatch for active session.")
        return resolved_uid

    if enforce_auth:
        if not env_user_id:
            raise AuthorizationError("Access denied: authenticated user context is required for MCP.")
        return env_user_id

    return env_user_id or None


@lru_cache(maxsize=8)
def _load_cached_user_dataset(
    owner_user_id: str,
    dataset_id: str,
    content_sha256: str,
    stored_relpath: str,
    db_path_env: str,
    datasets_dir_env: str,
) -> tuple[pd.DataFrame, DatasetRecord, ValidationResult]:
    """Decrypt, validate, and preprocess an active verified user dataset once per MCP process."""
    _ = (content_sha256, stored_relpath, db_path_env, datasets_dir_env)
    return load_dataset_by_id_for_user(
        user_id=owner_user_id,
        dataset_id=dataset_id,
    )


def load_validated_dataset(
    dataset_path: str | None = None,
    *,
    owner_user_id: str | None = None,
    dataset_id: str | None = None,
) -> tuple[pd.DataFrame, dict[str, Any], ValidationResult]:
    """Load, verify ownership, validate, and preprocess either user active dataset or controlled path."""
    if owner_user_id is not None:
        if dataset_path is not None:
            raise AuthorizationError(
                "Access denied: arbitrary dataset_path is not permitted in user-scoped MCP requests."
            )
        requested_ds_id = (dataset_id or os.environ.get(DATASET_ID_ENV_VAR, "")).strip() or None
        with db_connection() as conn:
            if requested_ds_id is not None:
                row = conn.execute(
                    """
                    SELECT dataset_id, user_id, is_active, validation_status,
                           content_sha256, stored_relpath
                    FROM datasets
                    WHERE dataset_id = ?
                    """,
                    (requested_ds_id,),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT dataset_id, user_id, is_active, validation_status,
                           content_sha256, stored_relpath
                    FROM datasets
                    WHERE user_id = ? AND is_active = 1 AND validation_status = 'valid'
                    LIMIT 1
                    """,
                    (owner_user_id,),
                ).fetchone()

        if requested_ds_id is not None:
            if row is None:
                raise AuthorizationError(
                    "Access denied: requested dataset was not found for your account."
                )
            authorize_resource_ownership(owner_user_id, str(row["user_id"]), resource_label="dataset")
            if int(row["is_active"]) != 1:
                raise AuthorizationError(
                    "Access denied: MCP queries may run only against your active dataset."
                )
            if str(row["validation_status"]) != "valid" or not row["stored_relpath"]:
                raise ValueError(
                    "Selected dataset failed validation and cannot be activated or queried."
                )
        elif row is None:
            raise DataLoadError(
                "No active validated dataset found for your account. "
                "Upload or restore a dataset first."
            )

        processed_df, record, validation = _load_cached_user_dataset(
            owner_user_id,
            str(row["dataset_id"]),
            str(row["content_sha256"]),
            str(row["stored_relpath"]),
            os.environ.get("CHURN_DB_PATH", ""),
            os.environ.get("CHURN_USER_DATASETS_DIR", ""),
        )

        metadata = {
            "source_name": record.original_filename,
            "file_format": record.file_format,
            "row_count": record.row_count,
            "column_count": record.column_count,
            "dataset_id": record.dataset_id,
        }
        return processed_df, metadata, validation

    resolved = resolve_dataset_path(dataset_path)
    if not resolved.exists() or not resolved.is_file():
        load_dataset(resolved)
    mtime_ns = resolved.stat().st_mtime_ns
    return _load_cached_dataset(str(resolved), mtime_ns)


def _assert_no_raw_pii_in_output(payload: Any) -> None:
    """Ensure MCP outputs never leak raw customer identifier fields."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            if str(key).lower() in _FORBIDDEN_OUTPUT_KEYS:
                raise ValueError(
                    f"Blocked MCP output containing forbidden identifier field '{key}'."
                )
            _assert_no_raw_pii_in_output(value)
    elif isinstance(payload, list):
        for item in payload:
            _assert_no_raw_pii_in_output(item)


def _authorize_mcp_caller(tool_name: str, caller_role: str | None = None) -> str | None:
    """Enforce server-verified user identity and tool authorization."""
    verified_uid = _resolve_verified_session_user()
    env_role = os.environ.get(MCP_ROLE_ENV_VAR, "").strip() or None
    if caller_role is not None and caller_role != ROLE_USER:
        raise AuthorizationError("Access denied: unrecognized role.")
    if env_role is not None and caller_role is not None and env_role != caller_role:
        raise AuthorizationError(
            "Access denied: caller_role does not match authenticated session role."
        )
    effective_role = caller_role or env_role
    enforce_auth = os.environ.get(MCP_ENFORCE_AUTH_ENV_VAR, "").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    if effective_role is not None or enforce_auth or verified_uid is not None:
        authorize_mcp_tool(effective_role or ROLE_USER, tool_name)
    return verified_uid


def _run_tool(
    tool_name: str,
    dataset_path: str | None,
    handler: Callable[[pd.DataFrame, dict[str, Any], ValidationResult], dict[str, Any]],
    caller_role: str | None = None,
) -> dict[str, Any]:
    """Execute an analytics handler with standardized RBAC, ownership checks, and audit logging."""
    effective_role = caller_role or os.environ.get(MCP_ROLE_ENV_VAR, "").strip() or ROLE_USER
    corr_id = os.environ.get(CORRELATION_ID_ENV_VAR, "").strip() or new_correlation_id()
    effective_user = os.environ.get(MCP_USER_ENV_VAR, "").strip() or "mcp_client"
    try:
        verified_uid = _authorize_mcp_caller(tool_name, caller_role=caller_role)
        if verified_uid is not None:
            effective_user = verified_uid
        processed_df, metadata, validation = load_validated_dataset(
            dataset_path,
            owner_user_id=verified_uid,
        )
        payload = handler(processed_df, metadata, validation)
        _assert_no_raw_pii_in_output(payload)
        log_audit_event(
            user_id=effective_user,
            role=effective_role,
            action="mcp.tool_invoke",
            resource=f"mcp:{tool_name}",
            outcome="success",
            correlation_id=corr_id,
            details={"dataset_source": metadata["source_name"]},
        )
        return {
            "status": "ok",
            "dataset_source": metadata["source_name"],
            **payload,
        }
    except AuthorizationError as exc:
        log_audit_event(
            user_id=effective_user,
            role=effective_role,
            action="authz.denied",
            resource=f"mcp:{tool_name}",
            outcome="failure",
            correlation_id=corr_id,
            details={"reason": str(exc)},
        )
        return {
            "status": "error",
            "error": str(exc),
        }
    except (DataLoadError, ValueError, EncryptionError) as exc:
        log_audit_event(
            user_id=effective_user,
            role=effective_role,
            action="mcp.tool_invoke",
            resource=f"mcp:{tool_name}",
            outcome="failure",
            correlation_id=corr_id,
            details={"reason": str(exc)},
        )
        return {
            "status": "error",
            "error": str(exc),
        }
    except Exception as exc:  # pragma: no cover - defensive fallback
        return {
            "status": "error",
            "error": f"Unexpected analytics error: {exc}",
        }


def get_overall_churn(
    dataset_path: str | None = None, caller_role: str | None = None
) -> dict[str, Any]:
    """Return total customers, churned customers, retained customers, and churn/retention rates."""
    return _run_tool(
        "get_overall_churn",
        dataset_path,
        lambda df, _m, _v: get_overview_summary(df),
        caller_role=caller_role,
    )


def analyze_geography(
    dataset_path: str | None = None, caller_role: str | None = None
) -> dict[str, Any]:
    """Return country-wise customer counts, churn counts, churn rates, contribution, and risk index."""
    return _run_tool(
        "analyze_geography",
        dataset_path,
        lambda df, _m, _v: core_analyze_geography(df),
        caller_role=caller_role,
    )


def analyze_age_segments(
    dataset_path: str | None = None, caller_role: str | None = None
) -> dict[str, Any]:
    """Return age-group segmentation, gender breakdown, and age-by-gender churn statistics."""
    return _run_tool(
        "analyze_age_segments",
        dataset_path,
        lambda df, _m, _v: {
            **core_analyze_demographics(df),
            "age_segment_rules": get_segmentation_documentation()["age_group"],
        },
        caller_role=caller_role,
    )


def analyze_tenure(
    dataset_path: str | None = None, caller_role: str | None = None
) -> dict[str, Any]:
    """Return tenure-segment and year-by-year tenure churn statistics."""
    return _run_tool(
        "analyze_tenure",
        dataset_path,
        lambda df, _m, _v: {
            **core_analyze_tenure(df),
            "tenure_segment_rules": get_segmentation_documentation()["tenure_segment"],
        },
        caller_role=caller_role,
    )


def analyze_customer_segments(
    dimension: str | None = None,
    min_customers: int = 30,
    top_n: int = 10,
    dataset_path: str | None = None,
    caller_role: str | None = None,
) -> dict[str, Any]:
    """Compare churn across single-dimension customer segments and top composite cohorts.

    Args:
        dimension: Optional filter among ``Geography``, ``Age Group``, ``Credit Score``,
            ``Tenure``, or ``Balance``. If omitted, returns all five dimensions.
        min_customers: Minimum cohort size for composite segment ranking.
        top_n: Maximum number of top composite segments to return.
        dataset_path: Optional path to a validated CSV/Excel dataset.
    """
    if dimension is not None and dimension not in SEGMENT_DIMENSIONS:
        valid_dims = ", ".join(SEGMENT_DIMENSIONS.keys())
        return {
            "status": "error",
            "error": f"Unknown dimension '{dimension}'. Valid options: {valid_dims}.",
        }
    if not isinstance(min_customers, int) or isinstance(min_customers, bool) or not (
        1 <= min_customers <= 10_000
    ):
        return {
            "status": "error",
            "error": "min_customers must be an integer between 1 and 10,000.",
        }
    if not isinstance(top_n, int) or isinstance(top_n, bool) or not (1 <= top_n <= 50):
        return {
            "status": "error",
            "error": "top_n must be an integer between 1 and 50.",
        }

    def _compute(df: pd.DataFrame, _m: dict[str, Any], _v: ValidationResult) -> dict[str, Any]:
        single = analyze_all_single_segments(df)
        if dimension is not None:
            selected_single = {dimension: single[dimension].to_dict(orient="records")}
        else:
            selected_single = {k: v.to_dict(orient="records") for k, v in single.items()}
        top_composite = get_top_risk_segments(df, top_n=top_n, min_customers=min_customers)
        return {
            "single_dimension_segments": selected_single,
            "top_composite_segments": top_composite.to_dict(orient="records"),
            "segmentation_rules": get_segmentation_documentation(),
        }

    return _run_tool(
        "analyze_customer_segments", dataset_path, _compute, caller_role=caller_role
    )


def get_high_value_churners(
    balance_threshold: float = 100_000.0,
    dataset_path: str | None = None,
    caller_role: str | None = None,
) -> dict[str, Any]:
    """Return aggregated metrics for high-value churned customers without exposing PII."""
    if (
        not isinstance(balance_threshold, (int, float))
        or isinstance(balance_threshold, bool)
        or not math.isfinite(balance_threshold)
        or balance_threshold < 0
        or balance_threshold > 100_000_000
    ):
        return {
            "status": "error",
            "error": "balance_threshold must be a finite number between 0 and 100,000,000.",
        }

    def _compute(df: pd.DataFrame, _m: dict[str, Any], _v: ValidationResult) -> dict[str, Any]:
        hv_metrics = calculate_high_value_churn_ratio(df, balance_threshold=balance_threshold)
        hv_df = df[df["Balance"] > balance_threshold]
        by_country = calculate_segment_churn(hv_df, "Geography", segment_label="country")
        by_age = calculate_segment_churn(hv_df, "age_group", segment_label="age_group")
        return {
            "high_value_summary": hv_metrics,
            "high_value_by_country": by_country.to_dict(orient="records"),
            "high_value_by_age_group": by_age.to_dict(orient="records"),
            "privacy_note": "Aggregated statistics only; individual customer identifiers are withheld.",
        }

    return _run_tool(
        "get_high_value_churners", dataset_path, _compute, caller_role=caller_role
    )


def analyze_engagement(
    dataset_path: str | None = None, caller_role: str | None = None
) -> dict[str, Any]:
    """Compare active vs. inactive churn patterns, product count, card ownership, and tenure."""
    return _run_tool(
        "analyze_engagement",
        dataset_path,
        lambda df, _m, _v: core_analyze_engagement(df),
        caller_role=caller_role,
    )


def get_financial_analysis(
    high_value_threshold: float = 100_000.0,
    dataset_path: str | None = None,
    caller_role: str | None = None,
) -> dict[str, Any]:
    """Return aggregated balance exposure, salary comparisons, and high-balance churn analytics."""
    if (
        not isinstance(high_value_threshold, (int, float))
        or isinstance(high_value_threshold, bool)
        or not math.isfinite(high_value_threshold)
        or high_value_threshold < 0
        or high_value_threshold > 100_000_000
    ):
        return {
            "status": "error",
            "error": "high_value_threshold must be a finite number between 0 and 100,000,000.",
        }

    return _run_tool(
        "get_financial_analysis",
        dataset_path,
        lambda df, _m, _v: core_get_financial_analysis(df, high_value_threshold=high_value_threshold),
        caller_role=caller_role,
    )


def get_business_insights(
    dataset_path: str | None = None, caller_role: str | None = None
) -> dict[str, Any]:
    """Return evidence-based analytical findings and retention recommendations."""
    return _run_tool(
        "get_business_insights",
        dataset_path,
        lambda df, _m, _v: generate_business_insights(df),
        caller_role=caller_role,
    )


def get_dataset_summary(
    dataset_path: str | None = None, caller_role: str | None = None
) -> dict[str, Any]:
    """Return validated dataset metadata, data-quality checks, and segmentation rules."""
    return _run_tool(
        "get_dataset_summary",
        dataset_path,
        lambda _df, metadata, validation: {
            "metadata": metadata,
            "validation_passed": validation.is_valid,
            "warnings": validation.warnings,
            "quality_summary": validation.summary,
            "segmentation_rules": get_segmentation_documentation(),
            "privacy_note": "No raw customer records or Surname/CustomerId values are returned.",
        },
        caller_role=caller_role,
    )
