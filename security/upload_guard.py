"""Upload validation, magic-byte inspection, formula-injection guard, and session isolation."""

from __future__ import annotations

import io
import os
import re
import zipfile
from pathlib import Path
from typing import Any

import pandas as pd

MAX_UPLOAD_BYTES_ENV_VAR = "CHURN_MAX_UPLOAD_BYTES"
DEFAULT_MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB
MAX_XLSX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MB zip-bomb cap

ALLOWED_UPLOAD_EXTENSIONS = frozenset({".csv", ".xlsx", ".xls"})
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_BINARY_MAGIC_PREFIXES = (
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
    b"MZ",
    b"%PDF-",
    b"\x7fELF",
)
_XLS_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06")


class UploadSecurityError(ValueError):
    """Raised when an uploaded filename, size, or file signature fails security checks."""


def get_max_upload_bytes() -> int:
    """Return configured maximum allowed upload size in bytes (default: 25 MB)."""
    raw = os.environ.get(MAX_UPLOAD_BYTES_ENV_VAR, "").strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return DEFAULT_MAX_UPLOAD_BYTES


def sanitize_upload_filename(file_name: str) -> str:
    """Validate an uploaded filename against path traversal, null bytes, and bad extensions."""
    raw = (file_name or "").strip()
    if not raw:
        raise UploadSecurityError("Uploaded filename cannot be empty.")
    if "\x00" in raw:
        raise UploadSecurityError("Invalid filename: null byte detected.")
    if "/" in raw or "\\" in raw or ".." in raw:
        raise UploadSecurityError(
            "Invalid filename: path traversal or directory separators are not allowed."
        )

    safe_name = Path(raw).name
    if safe_name in {"", ".", ".."} or re.search(r'[<>:"|?*]', safe_name):
        raise UploadSecurityError("Invalid filename characters detected.")

    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        allowed = ", ".join(sorted(ALLOWED_UPLOAD_EXTENSIONS))
        raise UploadSecurityError(
            f"Unsupported file extension '{ext or 'unknown'}'. Allowed: {allowed}."
        )
    return safe_name


def validate_file_signature(data: bytes, extension: str) -> None:
    """Verify actual file bytes match the declared CSV, XLSX, or XLS format without macros."""
    ext = extension.lower().strip()
    if ext == ".csv":
        if not data:
            return
        if b"\x00" in data or any(data.startswith(sig) for sig in _BINARY_MAGIC_PREFIXES):
            raise UploadSecurityError(
                "Invalid CSV content: binary signature or null bytes detected."
            )
        sample = data[:65536]
        for encoding in ("utf-8-sig", "utf-8", "latin-1"):
            try:
                sample.decode(encoding)
                return
            except UnicodeDecodeError:
                continue
        raise UploadSecurityError("Invalid CSV content: file is not readable text.")

    if ext == ".xlsx":
        if not any(data.startswith(sig) for sig in _ZIP_MAGICS):
            raise UploadSecurityError(
                "Invalid XLSX file: content does not match OpenXML ZIP signature."
            )
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                infos = zf.infolist()
                total_uncompressed = sum(info.file_size for info in infos)
                if total_uncompressed > MAX_XLSX_UNCOMPRESSED_BYTES:
                    raise UploadSecurityError(
                        "Rejected XLSX upload: uncompressed archive exceeds safety limit."
                    )
                names = {info.filename.lower() for info in infos}
                if not any(n.startswith("xl/") for n in names) or "[content_types].xml" not in names:
                    raise UploadSecurityError(
                        "Invalid XLSX structure: missing required workbook entries."
                    )
                if any("vbaproject.bin" in n for n in names):
                    raise UploadSecurityError(
                        "Rejected Excel file: macro-enabled workbooks are not permitted."
                    )
        except UploadSecurityError:
            raise
        except zipfile.BadZipFile as exc:
            raise UploadSecurityError("Corrupted or invalid XLSX archive.") from exc
        return

    if ext == ".xls":
        if not data.startswith(_XLS_OLE2_MAGIC):
            raise UploadSecurityError(
                "Invalid XLS file: content does not match legacy Excel binary signature."
            )
        return

    raise UploadSecurityError(f"Unsupported file extension '{ext}'.")


def validate_upload_bytes(
    data: bytes,
    file_name: str,
    max_bytes: int | None = None,
) -> str:
    """Run filename, size-limit, and magic-byte validation on uploaded dataset bytes."""
    safe_name = sanitize_upload_filename(file_name)
    limit = max_bytes if max_bytes is not None else get_max_upload_bytes()
    if len(data) > limit:
        raise UploadSecurityError(
            f"Uploaded file '{safe_name}' ({len(data):,} bytes) exceeds maximum allowed "
            f"upload limit ({limit:,} bytes)."
        )
    ext = Path(safe_name).suffix.lower()
    validate_file_signature(data, ext)
    return safe_name


def sanitize_csv_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula injection payloads in string export cells."""
    if isinstance(value, str) and value and value[0] in _FORMULA_PREFIXES:
        return "'" + value
    return value


def sanitize_dataframe_for_export(df: pd.DataFrame) -> pd.DataFrame:
    """Return a copy of a DataFrame with string cells neutralized against formula injection."""
    safe_df = df.copy()
    for col in safe_df.columns:
        if pd.api.types.is_string_dtype(safe_df[col]) or safe_df[col].dtype == object:
            safe_df[col] = safe_df[col].map(sanitize_csv_cell)
    return safe_df


def build_session_upload_prefix(session_id: str) -> str:
    """Return a deterministic per-session prefix isolating one user's staged uploads."""
    clean_sid = re.sub(r"[^A-Za-z0-9_-]", "", (session_id or "anon"))[:12] or "anon"
    return f"active_upload_{clean_sid}_"


def verify_upload_ownership(staged_path: str | Path, session_id: str) -> bool:
    """Return True only if the staged encrypted upload belongs to the active session."""
    name = Path(staged_path).name
    return name.startswith(build_session_upload_prefix(session_id))
