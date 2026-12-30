"""Envelope encryption for helpdesk internal notes and canonical effect fingerprinting.

Uses AES-256-GCM with 96-bit random nonces, explicit key-ID versioning, and
mandatory Associated Authenticated Data (AAD) binding so ciphertexts cannot be
transplanted across tenants or actions.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
import hashlib
import hmac
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from harness.strict_json import StrictJSONError, canonical_json

AES256_KEY_BYTES: int = 32
GCM_NONCE_BYTES: int = 12
GCM_TAG_BYTES: int = 16
CIPHERTEXT_VERSION: str = "v1"


class CryptoError(ValueError):
    """Raised when key validation, encryption, decryption, or fingerprinting fails."""


def _validate_key_id(key_id: str) -> str:
    if not isinstance(key_id, str) or not key_id.strip():
        raise CryptoError("key_id must be a non-empty string")
    if key_id != key_id.strip() or ":" in key_id or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in key_id):
        raise CryptoError("key_id must not contain ':', whitespace, or control characters")
    return key_id


def _decode_aes256_key(key_b64: str, name: str = "key_b64") -> bytes:
    if not isinstance(key_b64, str) or not key_b64.strip():
        raise CryptoError(f"{name} must be a non-empty base64 string")
    try:
        key_bytes = base64.b64decode(key_b64, validate=True)
    except (ValueError, TypeError) as exc:
        raise CryptoError(f"{name} is not valid base64") from exc
    if len(key_bytes) != AES256_KEY_BYTES:
        raise CryptoError(
            f"Encryption key ({name}) must decode to {AES256_KEY_BYTES} bytes for AES-256-GCM "
            f"(got {len(key_bytes)} bytes)"
        )
    return key_bytes


class NoteCipher:
    """AES-256-GCM cipher producing versioned tokens ``v1:<key_id>:<b64_nonce>:<b64_ct>``."""

    def __init__(
        self,
        key_id: str,
        key_b64: str,
        previous_keys: Mapping[str, str] | None = None,
    ) -> None:
        self._key_id = _validate_key_id(key_id)
        active_key_bytes = _decode_aes256_key(key_b64, "key_b64")
        self._aesgcm = AESGCM(active_key_bytes)

        keyring: dict[str, AESGCM] = {self._key_id: self._aesgcm}
        if previous_keys is not None:
            if not isinstance(previous_keys, Mapping):
                raise CryptoError("previous_keys must be a mapping of key_id -> key_b64")
            for prev_id, prev_b64 in previous_keys.items():
                validated_prev_id = _validate_key_id(prev_id)
                prev_key_bytes = _decode_aes256_key(
                    prev_b64,
                    f"previous_keys[{validated_prev_id!r}]",
                )
                if validated_prev_id == self._key_id:
                    if not hmac.compare_digest(prev_key_bytes, active_key_bytes):
                        raise CryptoError(
                            "previous_keys cannot redefine active key_id with different key material"
                        )
                    continue
                keyring[validated_prev_id] = AESGCM(prev_key_bytes)

        self._keyrings: tuple[tuple[str, AESGCM], ...] = tuple(keyring.items())

    @property
    def key_id(self) -> str:
        return self._key_id

    def __repr__(self) -> str:
        return f"NoteCipher(key_id={self._key_id!r})"

    def encrypt(self, plaintext: str, aad: bytes) -> str:
        """Encrypt UTF-8 ``plaintext`` bound to ``aad`` bytes."""
        if not isinstance(plaintext, str):
            raise CryptoError("plaintext must be a string")
        if not isinstance(aad, bytes):
            raise CryptoError("aad must be bytes")

        try:
            pt_bytes = plaintext.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CryptoError("plaintext is not valid UTF-8") from exc

        nonce = os.urandom(GCM_NONCE_BYTES)
        ct_bytes = self._aesgcm.encrypt(nonce, pt_bytes, aad)
        b64_nonce = base64.b64encode(nonce).decode("ascii")
        b64_ct = base64.b64encode(ct_bytes).decode("ascii")
        return f"{CIPHERTEXT_VERSION}:{self._key_id}:{b64_nonce}:{b64_ct}"

    def decrypt(self, token: str, aad: bytes) -> str:
        """Verify version, key_id, and GCM authentication tag with ``aad``, returning UTF-8 plaintext."""
        if not isinstance(token, str) or not token:
            raise CryptoError("Ciphertext token must be a non-empty string")
        if not isinstance(aad, bytes):
            raise CryptoError("aad must be bytes")

        parts = token.split(":")
        if len(parts) != 4:
            raise CryptoError("Malformed ciphertext token format")
        version, token_key_id, b64_nonce, b64_ct = parts

        if not hmac.compare_digest(version, CIPHERTEXT_VERSION):
            raise CryptoError("Unsupported ciphertext token version")

        matched_aesgcm: AESGCM | None = None
        for candidate_id, candidate_aesgcm in self._keyrings:
            if hmac.compare_digest(token_key_id, candidate_id):
                matched_aesgcm = candidate_aesgcm
        if matched_aesgcm is None:
            raise CryptoError("Ciphertext key_id does not match any configured NoteCipher key")

        try:
            nonce = base64.b64decode(b64_nonce, validate=True)
            ct_bytes = base64.b64decode(b64_ct, validate=True)
        except (ValueError, TypeError) as exc:
            raise CryptoError("Malformed base64 in ciphertext token") from exc

        if len(nonce) != GCM_NONCE_BYTES:
            raise CryptoError("Invalid AES-GCM nonce length")
        if len(ct_bytes) < GCM_TAG_BYTES:
            raise CryptoError("Ciphertext payload shorter than AES-GCM authentication tag")

        try:
            pt_bytes = matched_aesgcm.decrypt(nonce, ct_bytes, aad)
        except InvalidTag as exc:
            raise CryptoError("Ciphertext authentication tag verification failed") from exc
        except Exception as exc:
            raise CryptoError("Ciphertext decryption failed") from exc

        try:
            return pt_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CryptoError("Decrypted payload is not valid UTF-8") from exc


def build_note_aad(
    tenant: str,
    *,
    action_id: str,
    idempotency_key: str | None = None,
) -> bytes:
    """Build deterministic tenant-bound AAD bytes for note envelope encryption."""
    if not isinstance(tenant, str) or not tenant.strip():
        raise CryptoError("AAD tenant must be a non-empty string")
    if not isinstance(action_id, str) or not action_id.strip():
        raise CryptoError("AAD action_id must be a non-empty string")
    aad_obj: dict[str, str] = {
        "action_id": action_id,
        "tenant": tenant,
    }
    if idempotency_key is not None:
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise CryptoError("AAD idempotency_key must be a non-empty string when provided")
        aad_obj["idempotency_key"] = idempotency_key
    return canonical_json(aad_obj).encode("utf-8")


def compute_effect_fingerprint(
    tenant: str,
    action_type: str,
    target_id: str,
    ticket_revision: str,
    note: str,
    idempotency_key: str,
) -> str:
    """Compute canonical SHA-256 effect fingerprint prefixed with ``sha256:``."""
    fields = {
        "action_type": action_type,
        "idempotency_key": idempotency_key,
        "note": note,
        "target_id": target_id,
        "tenant": tenant,
        "ticket_revision": ticket_revision,
    }
    for field_name, field_val in fields.items():
        if not isinstance(field_val, str) or not field_val.strip():
            raise CryptoError(f"effect_fingerprint field '{field_name}' must be a non-empty string")

    try:
        serialized = canonical_json(fields)
    except StrictJSONError as exc:
        raise CryptoError("Failed to serialize effect fingerprint fields") from exc

    digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def generate_encryption_key_b64() -> str:
    """Generate a cryptographically random 32-byte AES-256 key encoded as standard base64."""
    return base64.b64encode(os.urandom(AES256_KEY_BYTES)).decode("ascii")


__all__ = [
    "AES256_KEY_BYTES",
    "CIPHERTEXT_VERSION",
    "CryptoError",
    "GCM_NONCE_BYTES",
    "GCM_TAG_BYTES",
    "NoteCipher",
    "build_note_aad",
    "compute_effect_fingerprint",
    "generate_encryption_key_b64",
]
