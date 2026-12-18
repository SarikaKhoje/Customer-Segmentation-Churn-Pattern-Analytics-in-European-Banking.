"""Persistent encrypted per-user dataset storage, upload history, atomic activation, and chat isolation."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from security.authz import AuthorizationError, authorize_resource_ownership
from security.crypto import (
    get_persistent_dataset_key,
    read_encrypted_file,
    write_encrypted_file,
)
from security.database import db_connection
from security.upload_guard import (
    sanitize_upload_filename,
    validate_upload_bytes,
)
from src.data_loader import PROJECT_ROOT, DataLoadError, load_dataset
from src.preprocessing import preprocess_customers
from src.validation import ValidationResult, validate_dataset

DEFAULT_USER_DATASETS_DIR = PROJECT_ROOT / "data" / "user_datasets"
USER_DATASETS_DIR_ENV_VAR = "CHURN_USER_DATASETS_DIR"


@dataclass(frozen=True)
class DatasetRecord:
    """Metadata record for a single user-owned dataset upload."""

    dataset_id: str
    user_id: str
    original_filename: str
    file_format: str
    content_sha256: str
    row_count: int
    column_count: int
    years: list[int]
    validation_status: str
    dataset_status: str
    is_active: bool
    uploaded_at: str


def resolve_user_datasets_dir(datasets_dir: str | Path | None = None) -> Path:
    """Resolve persistent per-user encrypted dataset root directory."""
    if datasets_dir is not None:
        return Path(datasets_dir).expanduser().resolve()
    env_dir = os.environ.get(USER_DATASETS_DIR_ENV_VAR, "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return DEFAULT_USER_DATASETS_DIR


def _safe_user_dir_segment(user_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "", user_id or "")
    if not cleaned:
        raise ValueError("Invalid user identifier.")
    return cleaned


def _row_to_record(row: Any) -> DatasetRecord:
    return DatasetRecord(
        dataset_id=str(row["dataset_id"]),
        user_id=str(row["user_id"]),
        original_filename=str(row["original_filename"]),
        file_format=str(row["file_format"]),
        content_sha256=str(row["content_sha256"]),
        row_count=int(row["row_count"]),
        column_count=int(row["column_count"]),
        years=json.loads(str(row["years_json"] or "[]")),
        validation_status=str(row["validation_status"]),
        dataset_status=str(row["dataset_status"]),
        is_active=bool(int(row["is_active"]) == 1),
        uploaded_at=str(row["uploaded_at"]),
    )


def _associated_data(user_id: str, dataset_id: str, ext: str) -> bytes:
    return f"{user_id}:{dataset_id}:{ext}".encode("utf-8")


def _resolve_encrypted_blob_path(
    *,
    datasets_dir: str | Path | None,
    user_id: str,
    stored_relpath: str,
) -> Path:
    root = resolve_user_datasets_dir(datasets_dir).resolve()
    user_root = (root / _safe_user_dir_segment(user_id)).resolve()
    candidate = (root / stored_relpath).resolve()
    try:
        candidate.relative_to(user_root)
    except ValueError as exc:
        raise AuthorizationError("Access denied: dataset path escapes user storage scope.") from exc
    return candidate


def save_and_activate_dataset(
    *,
    user_id: str,
    file_bytes: bytes,
    original_filename: str,
    db_path: str | Path | None = None,
    datasets_dir: str | Path | None = None,
) -> tuple[pd.DataFrame | None, DatasetRecord | None, ValidationResult]:
    """Validate an uploaded dataset, persist history, and atomically activate if valid.

    Security & atomicity guarantees:
    - Rejects bad extensions, magic bytes, macros, traversal, or oversized files before saving.
    - On schema/quality validation failure, preserves any existing active dataset untouched.
    - Stores valid uploads encrypted with AES-256-GCM under a generated internal UUID path.
    - Uses a single SQLite BEGIN IMMEDIATE transaction to switch active status atomically.
    """
    clean_uid = _safe_user_dir_segment(user_id)
    safe_name = validate_upload_bytes(file_bytes, original_filename)
    ext = Path(safe_name).suffix.lower() or ".csv"
    content_hash = hashlib.sha256(file_bytes).hexdigest()
    now_iso = datetime.now(timezone.utc).isoformat()
    dataset_id = uuid.uuid4().hex

    raw_df, metadata = load_dataset(io.BytesIO(file_bytes), file_name=safe_name)
    validation = validate_dataset(raw_df)
    years_list = list(validation.summary.get("years") or [])

    if not validation.is_valid:
        row_cnt = int(validation.summary.get("rows", len(raw_df)))
        col_cnt = int(validation.summary.get("columns", raw_df.shape[1] if not raw_df.empty else 0))
        with db_connection(db_path, write_transaction=True) as conn:
            conn.execute(
                """
                INSERT INTO datasets (
                    dataset_id, user_id, original_filename, stored_relpath, file_format,
                    content_sha256, row_count, column_count, years_json,
                    validation_status, validation_errors_json, dataset_status, is_active, uploaded_at
                ) VALUES (?, ?, ?, '', ?, ?, ?, ?, ?, 'invalid', ?, 'rejected', 0, ?)
                """,
                (
                    dataset_id,
                    clean_uid,
                    sanitize_upload_filename(safe_name),
                    str(metadata["file_format"]),
                    content_hash,
                    row_cnt,
                    col_cnt,
                    json.dumps(years_list),
                    json.dumps(validation.errors[:20]),
                    now_iso,
                ),
            )
            saved_row = conn.execute(
                "SELECT * FROM datasets WHERE dataset_id = ?",
                (dataset_id,),
            ).fetchone()
        return None, (_row_to_record(saved_row) if saved_row else None), validation

    processed_df = preprocess_customers(raw_df)

    root_dir = resolve_user_datasets_dir(datasets_dir)
    rel_path = f"{clean_uid}/{dataset_id}{ext}.enc"
    enc_path = _resolve_encrypted_blob_path(
        datasets_dir=root_dir,
        user_id=clean_uid,
        stored_relpath=rel_path,
    )
    write_encrypted_file(
        enc_path,
        file_bytes,
        key=get_persistent_dataset_key(),
        associated_data=_associated_data(clean_uid, dataset_id, ext),
    )

    try:
        with db_connection(db_path, write_transaction=True) as conn:
            conn.execute(
                """
                UPDATE datasets
                SET is_active = 0, dataset_status = 'inactive'
                WHERE user_id = ? AND is_active = 1
                """,
                (clean_uid,),
            )
            conn.execute(
                """
                INSERT INTO datasets (
                    dataset_id, user_id, original_filename, stored_relpath, file_format,
                    content_sha256, row_count, column_count, years_json,
                    validation_status, validation_errors_json, dataset_status, is_active, uploaded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'valid', '[]', 'active', 1, ?)
                """,
                (
                    dataset_id,
                    clean_uid,
                    sanitize_upload_filename(safe_name),
                    rel_path,
                    str(metadata["file_format"]),
                    content_hash,
                    int(validation.summary["rows"]),
                    int(validation.summary["columns"]),
                    json.dumps(years_list),
                    now_iso,
                ),
            )
            saved_row = conn.execute(
                "SELECT * FROM datasets WHERE dataset_id = ?",
                (dataset_id,),
            ).fetchone()
    except Exception:
        enc_path.unlink(missing_ok=True)
        raise

    return processed_df, _row_to_record(saved_row), validation


def _decrypt_and_prepare_row(
    row: Any,
    *,
    user_id: str,
    datasets_dir: str | Path | None = None,
) -> tuple[pd.DataFrame, DatasetRecord, ValidationResult]:
    authorize_resource_ownership(user_id, str(row["user_id"]), resource_label="dataset")
    record = _row_to_record(row)
    if record.validation_status != "valid" or not row["stored_relpath"]:
        raise ValueError("Selected dataset failed validation and cannot be activated or queried.")

    enc_path = _resolve_encrypted_blob_path(
        datasets_dir=datasets_dir,
        user_id=user_id,
        stored_relpath=str(row["stored_relpath"]),
    )
    if not enc_path.exists():
        raise DataLoadError("Encrypted dataset artifact missing from storage.")

    ext = Path(record.original_filename).suffix.lower() or f".{record.file_format.lower()}"
    plaintext_bytes = read_encrypted_file(
        enc_path,
        key=get_persistent_dataset_key(),
        associated_data=_associated_data(user_id, record.dataset_id, ext),
    )
    raw_df, _ = load_dataset(io.BytesIO(plaintext_bytes), file_name=record.original_filename)
    validation = validate_dataset(raw_df)
    if not validation.is_valid:
        raise ValueError("Stored dataset failed validation checks: " + "; ".join(validation.errors))
    processed_df = preprocess_customers(raw_df)
    return processed_df, record, validation


def load_active_dataset_for_user(
    user_id: str,
    *,
    db_path: str | Path | None = None,
    datasets_dir: str | Path | None = None,
) -> tuple[pd.DataFrame, DatasetRecord, ValidationResult] | None:
    """Load, verify ownership, decrypt, validate, and preprocess the user's active dataset."""
    clean_uid = _safe_user_dir_segment(user_id)
    with db_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT * FROM datasets
            WHERE user_id = ? AND is_active = 1 AND validation_status = 'valid'
            LIMIT 1
            """,
            (clean_uid,),
        ).fetchone()
    if row is None:
        return None
    return _decrypt_and_prepare_row(row, user_id=clean_uid, datasets_dir=datasets_dir)


def load_dataset_by_id_for_user(
    *,
    user_id: str,
    dataset_id: str,
    db_path: str | Path | None = None,
    datasets_dir: str | Path | None = None,
) -> tuple[pd.DataFrame, DatasetRecord, ValidationResult]:
    """Load a specific dataset strictly verifying ownership against authenticated ``user_id``."""
    clean_uid = _safe_user_dir_segment(user_id)
    with db_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM datasets WHERE dataset_id = ?",
            ((dataset_id or "").strip(),),
        ).fetchone()
    if row is None:
        raise AuthorizationError("Access denied: requested dataset was not found for your account.")
    authorize_resource_ownership(clean_uid, str(row["user_id"]), resource_label="dataset")
    return _decrypt_and_prepare_row(row, user_id=clean_uid, datasets_dir=datasets_dir)


def restore_dataset_for_user(
    *,
    user_id: str,
    dataset_id: str,
    db_path: str | Path | None = None,
    datasets_dir: str | Path | None = None,
) -> tuple[pd.DataFrame, DatasetRecord, ValidationResult]:
    """Verify ownership & validity, then atomically restore a previous dataset as active."""
    clean_uid = _safe_user_dir_segment(user_id)
    processed_df, record, validation = load_dataset_by_id_for_user(
        user_id=clean_uid,
        dataset_id=dataset_id,
        db_path=db_path,
        datasets_dir=datasets_dir,
    )
    with db_connection(db_path, write_transaction=True) as conn:
        conn.execute(
            """
            UPDATE datasets
            SET is_active = 0, dataset_status = 'inactive'
            WHERE user_id = ? AND is_active = 1 AND dataset_id != ?
            """,
            (clean_uid, record.dataset_id),
        )
        conn.execute(
            """
            UPDATE datasets
            SET is_active = 1, dataset_status = 'active'
            WHERE user_id = ? AND dataset_id = ?
            """,
            (clean_uid, record.dataset_id),
        )
        refreshed = conn.execute(
            "SELECT * FROM datasets WHERE dataset_id = ? AND user_id = ?",
            (record.dataset_id, clean_uid),
        ).fetchone()
    return processed_df, _row_to_record(refreshed), validation


def list_user_datasets(
    user_id: str,
    *,
    db_path: str | Path | None = None,
) -> list[DatasetRecord]:
    """List upload history strictly for ``user_id`` (newest first), excluding storage paths."""
    clean_uid = _safe_user_dir_segment(user_id)
    with db_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT * FROM datasets
            WHERE user_id = ?
            ORDER BY uploaded_at DESC, rowid DESC
            """,
            (clean_uid,),
        ).fetchall()
    return [_row_to_record(r) for r in rows]


def import_sample_dataset_for_user(
    *,
    user_id: str,
    db_path: str | Path | None = None,
    datasets_dir: str | Path | None = None,
) -> tuple[pd.DataFrame | None, DatasetRecord | None, ValidationResult]:
    """Explicitly import baseline sample CSV into the user's own private dataset workspace."""
    sample_path = PROJECT_ROOT / "data" / "bank_customers.csv"
    if not sample_path.exists():
        raise DataLoadError("Sample dataset file is unavailable.")
    return save_and_activate_dataset(
        user_id=user_id,
        file_bytes=sample_path.read_bytes(),
        original_filename="bank_customers.csv",
        db_path=db_path,
        datasets_dir=datasets_dir,
    )


# ---------------------------------------------------------------------------
# User-Isolated Persisted AI Conversations
# ---------------------------------------------------------------------------


def create_user_conversation(
    *,
    user_id: str,
    dataset_id: str | None = None,
    title: str = "New Chat",
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Create a persisted conversation owned strictly by ``user_id``."""
    clean_uid = _safe_user_dir_segment(user_id)
    conv_id = uuid.uuid4().hex
    now_iso = datetime.now(timezone.utc).isoformat()
    clean_title = (title or "New Chat").strip()[:80] or "New Chat"

    with db_connection(db_path, write_transaction=True) as conn:
        if dataset_id is not None:
            ds_row = conn.execute(
                "SELECT user_id FROM datasets WHERE dataset_id = ?",
                (dataset_id,),
            ).fetchone()
            if ds_row is None:
                dataset_id = None
            else:
                authorize_resource_ownership(clean_uid, str(ds_row["user_id"]), resource_label="dataset")
        conn.execute(
            """
            INSERT INTO user_conversations (
                conversation_id, user_id, dataset_id, title, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (conv_id, clean_uid, dataset_id, clean_title, now_iso, now_iso),
        )
    return {
        "conversation_id": conv_id,
        "user_id": clean_uid,
        "dataset_id": dataset_id,
        "title": clean_title,
        "created_at": now_iso,
        "updated_at": now_iso,
    }


def list_user_conversations(
    user_id: str,
    *,
    dataset_id: str | None = None,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """List conversations belonging strictly to ``user_id`` (optionally filtered by active dataset)."""
    clean_uid = _safe_user_dir_segment(user_id)
    with db_connection(db_path) as conn:
        if dataset_id is not None:
            rows = conn.execute(
                """
                SELECT conversation_id, user_id, dataset_id, title, created_at, updated_at
                FROM user_conversations
                WHERE user_id = ? AND dataset_id = ?
                ORDER BY updated_at DESC, rowid DESC
                """,
                (clean_uid, dataset_id),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT conversation_id, user_id, dataset_id, title, created_at, updated_at
                FROM user_conversations
                WHERE user_id = ?
                ORDER BY updated_at DESC, rowid DESC
                """,
                (clean_uid,),
            ).fetchall()
    return [dict(r) for r in rows]


def _assert_conversation_owner(conn: Any, user_id: str, conversation_id: str) -> Any:
    row = conn.execute(
        "SELECT * FROM user_conversations WHERE conversation_id = ?",
        (conversation_id,),
    ).fetchone()
    if row is None:
        raise AuthorizationError("Access denied: conversation not found for your account.")
    authorize_resource_ownership(user_id, str(row["user_id"]), resource_label="conversation")
    return row


def get_user_conversation_messages(
    *,
    user_id: str,
    conversation_id: str,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Return ordered messages for a user-owned conversation."""
    clean_uid = _safe_user_dir_segment(user_id)
    with db_connection(db_path) as conn:
        _assert_conversation_owner(conn, clean_uid, conversation_id)
        rows = conn.execute(
            """
            SELECT role, content, is_error, created_at
            FROM user_messages
            WHERE conversation_id = ? AND user_id = ?
            ORDER BY message_id ASC
            """,
            (conversation_id, clean_uid),
        ).fetchall()
    return [
        {
            "role": str(r["role"]),
            "content": str(r["content"]),
            "is_error": bool(int(r["is_error"]) == 1),
            "created_at": str(r["created_at"]),
        }
        for r in rows
    ]


def append_user_conversation_message(
    *,
    user_id: str,
    conversation_id: str,
    role: str,
    content: str,
    is_error: bool = False,
    db_path: str | Path | None = None,
) -> None:
    """Append a message strictly inside a user-owned conversation."""
    clean_uid = _safe_user_dir_segment(user_id)
    now_iso = datetime.now(timezone.utc).isoformat()
    if role not in {"user", "assistant"}:
        raise ValueError("Invalid message role.")

    with db_connection(db_path, write_transaction=True) as conn:
        conv_row = _assert_conversation_owner(conn, clean_uid, conversation_id)
        existing_cnt = conn.execute(
            "SELECT COUNT(*) AS cnt FROM user_messages WHERE conversation_id = ?",
            (conversation_id,),
        ).fetchone()["cnt"]
        if role == "user" and int(existing_cnt) == 0 and str(conv_row["title"]) in {"New Chat", ""}:
            new_title = content.strip()[:36] + ("..." if len(content.strip()) > 36 else "")
            conn.execute(
                "UPDATE user_conversations SET title = ?, updated_at = ? WHERE conversation_id = ?",
                (new_title or "New Chat", now_iso, conversation_id),
            )
        else:
            conn.execute(
                "UPDATE user_conversations SET updated_at = ? WHERE conversation_id = ?",
                (now_iso, conversation_id),
            )
        conn.execute(
            """
            INSERT INTO user_messages (conversation_id, user_id, role, content, is_error, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (conversation_id, clean_uid, role, content, 1 if is_error else 0, now_iso),
        )


def clear_user_conversation(
    *,
    user_id: str,
    conversation_id: str,
    db_path: str | Path | None = None,
) -> None:
    """Erase messages only inside the targeted user-owned conversation."""
    clean_uid = _safe_user_dir_segment(user_id)
    now_iso = datetime.now(timezone.utc).isoformat()
    with db_connection(db_path, write_transaction=True) as conn:
        _assert_conversation_owner(conn, clean_uid, conversation_id)
        conn.execute(
            "DELETE FROM user_messages WHERE conversation_id = ? AND user_id = ?",
            (conversation_id, clean_uid),
        )
        conn.execute(
            "UPDATE user_conversations SET title = 'New Chat', updated_at = ? WHERE conversation_id = ?",
            (now_iso, conversation_id),
        )
