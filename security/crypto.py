"""Authenticated AES-256-GCM encryption at rest, secrets lookup, and TLS URL checks.

Encryption at Rest vs. Encryption in Transit:
    - Encryption at Rest protects stored bytes on disk (temporary uploaded datasets and
      optional encrypted user stores) using authenticated AES-256-GCM so raw filesystem
      reads or stolen disk backups cannot expose data or tamper with ciphertext undetected.
    - Encryption in Transit protects data moving over network sockets using TLS (HTTPS)
      between clients, reverse proxies, and external AI APIs (Gemini/OpenAI).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import secrets
from pathlib import Path
from urllib.parse import urlparse

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENCRYPTION_KEY_ENV_VAR = "CHURN_DATA_ENCRYPTION_KEY"
DATASET_KEY_FILE_ENV_VAR = "CHURN_DATASET_KEY_FILE"
DEFAULT_LOCAL_DATASET_KEY_FILE = (
    Path(__file__).resolve().parent.parent / "data" / "auth" / ".dataset_master.key"
)
MAGIC_HEADER = b"EBCA_AES256GCM_V1"
NONCE_SIZE = 12

# Ephemeral 256-bit key used for temporary staged session uploads when no env key is set.
_EPHEMERAL_AES_KEY = secrets.token_bytes(32)


class EncryptionError(RuntimeError):
    """Raised when encrypted payloads cannot be authenticated or decrypted."""


def get_secret(name: str, default: str = "") -> str:
    """Retrieve a secret from environment variables (or Streamlit secrets if a secrets.toml exists)."""
    raw = os.environ.get(name, "").strip()
    if raw:
        return raw.strip('"').strip("'")
    try:
        import streamlit as st

        secrets_paths = getattr(st.secrets, "_file_paths", ())
        has_loaded_secrets = getattr(st.secrets, "_secrets", None) is not None
        if has_loaded_secrets or any(Path(p).is_file() for p in secrets_paths):
            if name in st.secrets:
                return str(st.secrets[name]).strip().strip('"').strip("'")
            smtp_section = st.secrets.get("smtp")
            if isinstance(smtp_section, dict) or hasattr(smtp_section, "get"):
                nested = smtp_section.get(name) or smtp_section.get(name.lower())
                if nested is not None:
                    return str(nested).strip().strip('"').strip("'")
    except Exception:
        pass
    return default


def parse_aes256_key(raw_key: str) -> bytes:
    """Normalize an env key (hex, urlsafe/standard base64, or passphrase) to 32 bytes."""
    cleaned = (raw_key or "").strip()
    if not cleaned:
        raise ValueError("Encryption key cannot be empty.")

    # Check 64-char hex string (32 bytes)
    if len(cleaned) == 64:
        try:
            decoded_hex = bytes.fromhex(cleaned)
            if len(decoded_hex) == 32:
                return decoded_hex
        except ValueError:
            pass

    # Check base64-encoded 32-byte key
    try:
        decoded_b64 = base64.urlsafe_b64decode(cleaned.encode("ascii"))
        if len(decoded_b64) == 32:
            return decoded_b64
    except (binascii.Error, UnicodeEncodeError):
        pass

    # Derive deterministic 32-byte key for passphrase strings using domain-separated SHA-256
    return hashlib.sha256(b"EBCA_KEY_V1:" + cleaned.encode("utf-8")).digest()


def get_active_aes256_key(allow_ephemeral: bool = True) -> bytes:
    """Return the configured 256-bit AES-GCM key or ephemeral session key."""
    env_key = get_secret(ENCRYPTION_KEY_ENV_VAR)
    if env_key:
        return parse_aes256_key(env_key)
    if allow_ephemeral:
        return _EPHEMERAL_AES_KEY
    raise EncryptionError(
        f"'{ENCRYPTION_KEY_ENV_VAR}' is required for persistent encryption."
    )


def get_persistent_dataset_key() -> bytes:
    """Return a persistent 256-bit AES-GCM key for user-uploaded dataset storage at rest.

    Uses ``CHURN_DATA_ENCRYPTION_KEY`` when set in the environment/secrets manager.
    If unset in local single-node development, loads or creates an untracked 32-byte
    server key file so persisted user datasets remain readable across restarts.
    """
    env_key = get_secret(ENCRYPTION_KEY_ENV_VAR)
    if env_key:
        return parse_aes256_key(env_key)

    env_path = os.environ.get(DATASET_KEY_FILE_ENV_VAR, "").strip()
    key_path = Path(env_path).expanduser().resolve() if env_path else DEFAULT_LOCAL_DATASET_KEY_FILE
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        raw_hex = key_path.read_text(encoding="utf-8").strip()
        return parse_aes256_key(raw_hex)

    generated_hex = secrets.token_hex(32)
    key_path.write_text(generated_hex, encoding="utf-8")
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return bytes.fromhex(generated_hex)


def get_exportable_session_key_b64() -> str:
    """Return base64-encoded active AES-256 key for local stdio child-process handoff."""
    return base64.urlsafe_b64encode(get_active_aes256_key(allow_ephemeral=True)).decode("ascii")


def encrypt_bytes(
    plaintext: bytes,
    key: bytes | None = None,
    associated_data: bytes | None = None,
) -> bytes:
    """Encrypt bytes using authenticated AES-256-GCM with a random 96-bit nonce."""
    active_key = key if key is not None else get_active_aes256_key(allow_ephemeral=True)
    if len(active_key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key.")
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(active_key).encrypt(nonce, plaintext, associated_data)
    return MAGIC_HEADER + nonce + ciphertext


def is_encrypted_payload(data: bytes) -> bool:
    """Return True if data begins with the EBCA AES-256-GCM versioned header."""
    return data.startswith(MAGIC_HEADER)


def decrypt_bytes(
    blob: bytes,
    key: bytes | None = None,
    associated_data: bytes | None = None,
) -> bytes:
    """Verify AES-256-GCM authentication tag and decrypt ciphertext."""
    header_len = len(MAGIC_HEADER)
    if len(blob) <= header_len + NONCE_SIZE or not blob.startswith(MAGIC_HEADER):
        raise EncryptionError("Invalid encrypted payload header.")

    active_key = key if key is not None else get_active_aes256_key(allow_ephemeral=True)
    nonce_end = header_len + NONCE_SIZE
    nonce = blob[header_len:nonce_end]
    ciphertext = blob[nonce_end:]
    try:
        return AESGCM(active_key).decrypt(nonce, ciphertext, associated_data)
    except InvalidTag as exc:
        raise EncryptionError(
            "Decryption failed: authentication tag mismatch or wrong key."
        ) from exc


def write_encrypted_file(
    path: str | Path,
    plaintext: bytes,
    key: bytes | None = None,
    associated_data: bytes | None = None,
) -> Path:
    """Write AES-256-GCM encrypted bytes to disk."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    blob = encrypt_bytes(plaintext, key=key, associated_data=associated_data)
    target.write_bytes(blob)
    return target


def read_encrypted_file(
    path: str | Path,
    key: bytes | None = None,
    associated_data: bytes | None = None,
) -> bytes:
    """Read and authenticate/decrypt an AES-256-GCM encrypted file."""
    target = Path(path)
    return decrypt_bytes(target.read_bytes(), key=key, associated_data=associated_data)


def validate_tls_endpoint(url: str, allow_local_http: bool = True) -> bool:
    """Ensure external endpoints use HTTPS/TLS (allow plain HTTP only for localhost if enabled)."""
    parsed = urlparse((url or "").strip())
    if parsed.scheme == "https" and bool(parsed.netloc):
        return True
    if (
        allow_local_http
        and parsed.scheme == "http"
        and parsed.hostname in {"localhost", "127.0.0.1"}
    ):
        return True
    return False
