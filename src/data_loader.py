"""Data loading utilities for CSV and Excel customer datasets."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any, BinaryIO

import pandas as pd

from security.upload_guard import (
    UploadSecurityError,
    get_max_upload_bytes,
    sanitize_upload_filename,
    validate_file_signature,
    validate_upload_bytes,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATASET_PATH = PROJECT_ROOT / "data" / "bank_customers.csv"
SUPPORTED_EXTENSIONS = {".csv", ".xlsx", ".xls"}


class DataLoadError(Exception):
    """Raised when a customer dataset cannot be loaded or has an unsupported format."""


def _resolve_extension(source: str | Path | BinaryIO, file_name: str | None = None) -> str:
    """Determine the lowercase file extension from a path or uploaded file object."""
    candidate = file_name
    if candidate is None:
        if isinstance(source, (str, Path)):
            candidate = str(source)
        else:
            candidate = getattr(source, "name", "")
    return Path(candidate).suffix.lower()


def _reset_stream(source: Any) -> None:
    """Rewind a file-like object before reading if supported."""
    if hasattr(source, "seek"):
        source.seek(0)


def load_dataset(
    source: str | Path | BinaryIO | None = None,
    file_name: str | None = None,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load a customer dataset from the default CSV, a file path, or an uploaded stream.

    Args:
        source: Optional file path or binary stream. Defaults to ``data/bank_customers.csv``.
        file_name: Optional original file name used to detect format for stream inputs.

    Returns:
        Tuple of ``(dataframe, metadata)`` where metadata describes source name and shape.

    Raises:
        DataLoadError: If the file is missing, unreadable, fails security checks, or uses
            an unsupported extension.
    """
    target: str | Path | BinaryIO = DEFAULT_DATASET_PATH if source is None else source
    extension = _resolve_extension(target, file_name=file_name)

    if extension not in SUPPORTED_EXTENSIONS:
        supported_list = ", ".join(sorted(SUPPORTED_EXTENSIONS))
        raise DataLoadError(
            f"Unsupported file format '{extension or 'unknown'}'. "
            f"Supported formats: {supported_list}."
        )

    max_bytes = get_max_upload_bytes()

    if isinstance(target, (str, Path)):
        path = Path(target)
        if not path.exists():
            raise DataLoadError(f"Dataset file not found: {path}")
        if not path.is_file():
            raise DataLoadError(f"Expected a file path, got directory: {path}")
        source_name = path.name
        try:
            raw_bytes = path.read_bytes()
            if len(raw_bytes) > max_bytes:
                raise UploadSecurityError(
                    f"Dataset '{source_name}' exceeds maximum size limit ({max_bytes:,} bytes)."
                )
            validate_file_signature(raw_bytes, extension)
        except UploadSecurityError as exc:
            raise DataLoadError(str(exc)) from exc
        read_target: Any = io.BytesIO(raw_bytes)
    else:
        raw_name = file_name or getattr(target, "name", "uploaded_dataset.csv")
        _reset_stream(target)
        raw_bytes = target.read()
        try:
            source_name = validate_upload_bytes(raw_bytes, raw_name, max_bytes=max_bytes)
        except UploadSecurityError as exc:
            raise DataLoadError(str(exc)) from exc
        read_target = io.BytesIO(raw_bytes)

    try:
        if extension == ".csv":
            try:
                df = pd.read_csv(read_target)
            except pd.errors.EmptyDataError:
                df = pd.DataFrame()
        elif extension == ".xlsx":
            df = pd.read_excel(read_target, engine="openpyxl")
        else:
            try:
                df = pd.read_excel(read_target, engine="xlrd")
            except ImportError as exc:
                raise DataLoadError(
                    "Reading legacy .xls files requires the 'xlrd' package. "
                    "Install it with: pip install xlrd>=2.0.1"
                ) from exc
    except DataLoadError:
        raise
    except Exception as exc:
        raise DataLoadError(f"Failed to read '{source_name}': {exc}") from exc

    # Ensure safe sanitized filename in metadata
    safe_source_name = sanitize_upload_filename(source_name)
    metadata = {
        "source_name": safe_source_name,
        "file_format": extension.lstrip(".").upper(),
        "row_count": int(df.shape[0]),
        "column_count": int(df.shape[1]),
    }
    return df, metadata


if __name__ == "__main__":
    loaded_df, meta = load_dataset()
    print(f"Loaded {meta['source_name']} ({meta['file_format']}): {loaded_df.shape}")
    print(loaded_df.head())
