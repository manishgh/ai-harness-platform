"""Envelope encryption for helpdesk internal notes, canonical effect fingerprinting,
and Ed25519 (pluggable KMS) cryptographic signing of review approval envelopes.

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
from typing import Protocol

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from harness.strict_json import StrictJSONError, canonical_json

AES256_KEY_BYTES: int = 32
ED25519_KEY_BYTES: int = 32
GCM_NONCE_BYTES: int = 12
GCM_TAG_BYTES: int = 16
CIPHERTEXT_VERSION: str = "v1"
APPROVAL_ENVELOPE_VERSION: str = "approval:v1"


class CryptoError(ValueError):
    """Raised when key validation, encryption, decryption, signing, or fingerprinting fails."""


def _validate_key_id(key_id: str) -> str:
    if not isinstance(key_id, str) or not key_id.strip():
        raise CryptoError("key_id must be a non-empty string")
    if key_id != key_id.strip() or ":" in key_id or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in key_id):
        raise CryptoError("key_id must not contain ':', whitespace, or control characters")
    return key_id


def _decode_fixed_key(key_b64: str, expected_bytes: int, name: str) -> bytes:
    if not isinstance(key_b64, str) or not key_b64.strip():
        raise CryptoError(f"{name} must be a non-empty base64 string")
    try:
        key_bytes = base64.b64decode(key_b64, validate=True)
    except (ValueError, TypeError) as exc:
        raise CryptoError(f"{name} is not valid base64") from exc
    if len(key_bytes) != expected_bytes:
        raise CryptoError(
            f"Key ({name}) must decode to {expected_bytes} bytes (got {len(key_bytes)} bytes)"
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
        active_key_bytes = _decode_fixed_key(key_b64, AES256_KEY_BYTES, "key_b64")
        self._aesgcm = AESGCM(active_key_bytes)

        keyring: dict[str, AESGCM] = {self._key_id: self._aesgcm}
        if previous_keys is not None:
            if not isinstance(previous_keys, Mapping):
                raise CryptoError("previous_keys must be a mapping of key_id -> key_b64")
            for prev_id, prev_b64 in previous_keys.items():
                validated_prev_id = _validate_key_id(prev_id)
                prev_key_bytes = _decode_fixed_key(
                    prev_b64,
                    AES256_KEY_BYTES,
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


def build_approval_envelope_bytes(
    *,
    key_id: str,
    action_id: str,
    tenant: str,
    actor_sub: str,
    reviewer_sub: str,
    reviewed_at_iso: str,
    decision: str,
    effect_fingerprint: str,
    policy_version: str,
    dispatch_expires_at_iso: str,
) -> bytes:
    """Build deterministic canonical UTF-8 payload for cryptographic approval attestation."""
    fields = {
        "action_id": action_id,
        "actor_sub": actor_sub,
        "decision": decision,
        "dispatch_expires_at": dispatch_expires_at_iso,
        "effect_fingerprint": effect_fingerprint,
        "key_id": _validate_key_id(key_id),
        "policy_version": policy_version,
        "reviewed_at": reviewed_at_iso,
        "reviewer_sub": reviewer_sub,
        "tenant": tenant,
        "version": APPROVAL_ENVELOPE_VERSION,
    }
    for fname, fval in fields.items():
        if not isinstance(fval, str) or not fval.strip():
            raise CryptoError(f"Approval envelope field '{fname}' must be a non-empty string")
    return canonical_json(fields).encode("utf-8")


class ApprovalSigner(Protocol):
    """Pluggable approval-envelope signing contract (Ed25519 or enterprise KMS/HSM)."""

    @property
    def key_id(self) -> str: ...

    def sign_approval(self, envelope_bytes: bytes) -> str: ...


class ApprovalVerifier(Protocol):
    """Pluggable approval-envelope verification contract (worker verify-only public keys)."""

    def verify_approval(self, *, key_id: str, signature_b64: str, envelope_bytes: bytes) -> bool: ...


class Ed25519ApprovalSigner:
    """Ed25519 private-key signer held exclusively by the API / Review role."""

    def __init__(self, key_id: str, private_key_b64: str) -> None:
        self._key_id = _validate_key_id(key_id)
        raw = _decode_fixed_key(private_key_b64, ED25519_KEY_BYTES, "approval_signing_key_b64")
        self._private_key = Ed25519PrivateKey.from_private_bytes(raw)

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def public_key_b64(self) -> str:
        pub_raw = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.b64encode(pub_raw).decode("ascii")

    def __repr__(self) -> str:
        return f"Ed25519ApprovalSigner(key_id={self._key_id!r})"

    def sign_approval(self, envelope_bytes: bytes) -> str:
        if not isinstance(envelope_bytes, bytes) or not envelope_bytes:
            raise CryptoError("envelope_bytes must be non-empty bytes")
        sig = self._private_key.sign(envelope_bytes)
        return base64.b64encode(sig).decode("ascii")


class Ed25519ApprovalVerifier:
    """Ed25519 verify-only public-key verifier held exclusively by the Worker role."""

    def __init__(self, verify_keys: Mapping[str, str]) -> None:
        if not isinstance(verify_keys, Mapping) or not verify_keys:
            raise CryptoError("approval_verify_keys must be a non-empty mapping of key_id -> public_key_b64")
        loaded: dict[str, Ed25519PublicKey] = {}
        for kid, pub_b64 in verify_keys.items():
            valid_kid = _validate_key_id(kid)
            pub_raw = _decode_fixed_key(pub_b64, ED25519_KEY_BYTES, f"approval_verify_keys[{valid_kid!r}]")
            loaded[valid_kid] = Ed25519PublicKey.from_public_bytes(pub_raw)
        self._keys: tuple[tuple[str, Ed25519PublicKey], ...] = tuple(loaded.items())

    def verify_approval(self, *, key_id: str, signature_b64: str, envelope_bytes: bytes) -> bool:
        if not key_id or not signature_b64 or not isinstance(envelope_bytes, bytes) or not envelope_bytes:
            return False
        matched_key: Ed25519PublicKey | None = None
        for candidate_id, pub_key in self._keys:
            if hmac.compare_digest(key_id, candidate_id):
                matched_key = pub_key
        if matched_key is None:
            return False
        try:
            sig_bytes = base64.b64decode(signature_b64, validate=True)
            matched_key.verify(sig_bytes, envelope_bytes)
            return True
        except (ValueError, TypeError, InvalidSignature):
            return False


def generate_encryption_key_b64() -> str:
    """Generate a cryptographically random 32-byte AES-256 key encoded as standard base64."""
    return base64.b64encode(os.urandom(AES256_KEY_BYTES)).decode("ascii")


def generate_ed25519_keypair_b64() -> tuple[str, str]:
    """Generate a fresh Ed25519 keypair returning ``(private_key_b64, public_key_b64)``."""
    priv = Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return (
        base64.b64encode(priv_raw).decode("ascii"),
        base64.b64encode(pub_raw).decode("ascii"),
    )


__all__ = [
    "AES256_KEY_BYTES",
    "APPROVAL_ENVELOPE_VERSION",
    "ApprovalSigner",
    "ApprovalVerifier",
    "CIPHERTEXT_VERSION",
    "CryptoError",
    "ED25519_KEY_BYTES",
    "Ed25519ApprovalSigner",
    "Ed25519ApprovalVerifier",
    "GCM_NONCE_BYTES",
    "GCM_TAG_BYTES",
    "NoteCipher",
    "build_approval_envelope_bytes",
    "build_note_aad",
    "compute_effect_fingerprint",
    "generate_ed25519_keypair_b64",
    "generate_encryption_key_b64",
]
