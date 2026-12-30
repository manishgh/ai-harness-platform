"""RFC 8725 RS256 JWT authentication and strict ASGI bearer extraction.

Enforces explicit RS256 algorithm pinning, trusted key IDs (kid), bounded token
lifetimes (<= 300s), explicit clock validation, duplicate JSON claim rejection,
and duplicate Authorization / identity header rejection.
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import math
import re
import threading
import time
from typing import Any

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey, RSAPublicNumbers
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key
import jwt
from jwt.exceptions import InvalidTokenError

from harness.config import ConfigError, JWTConfig
from harness.strict_json import PayloadTooLargeError, StrictJSONError, loads_strict_object

MAX_JWT_BYTES: int = 8 * 1024
MIN_RSA_KEY_BITS: int = 2048

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")

_ALLOWED_JOSE_HEADERS: frozenset[str] = frozenset(
    {
        "alg",
        "typ",
        "kid",
    }
)

_IDENTITY_HEADER_NAMES: frozenset[bytes] = frozenset(
    {
        b"x-tenant-id",
        b"x-tenant",
        b"x-user-id",
        b"x-user",
        b"x-forwarded-user",
        b"x-app-id",
        b"x-app",
        b"x-actor",
        b"x-subject",
        b"proxy-authorization",
    }
)


class AuthError(Exception):
    """Raised when HTTP authentication or JWT verification fails."""

    def __init__(
        self,
        message: str,
        code: str = "unauthorized",
        status_code: int = 401,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code


@dataclass(frozen=True)
class Principal:
    """Verified caller identity derived exclusively from an RS256 JWT."""

    tenant: str
    app: str
    sub: str
    kid: str
    iss: str
    aud: str
    jti: str | None = None


def _b64url_decode_strict(segment: str) -> bytes:
    if not segment or len(segment) % 4 == 1 or not _B64URL_RE.match(segment):
        raise AuthError("Malformed JWT base64url segment", code="malformed_token")
    padding = "=" * ((4 - (len(segment) % 4)) % 4)
    try:
        return base64.urlsafe_b64decode(segment + padding)
    except (ValueError, TypeError) as exc:
        raise AuthError("Invalid JWT base64url encoding", code="malformed_token") from exc


def _require_numeric_timestamp(claims: dict[str, Any], name: str) -> float:
    raw = claims.get(name)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise AuthError(f"JWT claim '{name}' must be a finite number", code="invalid_claim")
    val = float(raw)
    if not math.isfinite(val):
        raise AuthError(f"JWT claim '{name}' must be finite", code="invalid_claim")
    return val


def _require_claim_str(claims: dict[str, Any], name: str, *, max_len: int = 256) -> str:
    raw = claims.get(name)
    if not isinstance(raw, str) or not raw.strip():
        raise AuthError(f"JWT claim '{name}' must be a non-empty string", code="invalid_claim")
    if raw != raw.strip() or len(raw) > max_len:
        raise AuthError(
            f"JWT claim '{name}' has invalid whitespace or exceeds length limit",
            code="invalid_claim",
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise AuthError(
            f"JWT claim '{name}' must not contain control characters",
            code="invalid_claim",
        )
    return raw


class JWTAuthenticator:
    """RFC 8725 compliant RS256 JWT verifier with atomic live keyring rotation."""

    def __init__(
        self,
        config: JWTConfig,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if not isinstance(config, JWTConfig):
            raise ConfigError("JWTAuthenticator requires a JWTConfig instance")
        self._config = config
        self._clock: Callable[[], float] = clock or time.time
        self._key_lock = threading.RLock()
        self._public_keys: dict[str, RSAPublicKey] = self._parse_key_map(config.trusted_public_keys)

    @staticmethod
    def _parse_key_map(raw_keys: Mapping[str, str]) -> dict[str, RSAPublicKey]:
        if not isinstance(raw_keys, Mapping) or not raw_keys:
            raise ConfigError("Trusted public key map must be non-empty")
        parsed: dict[str, RSAPublicKey] = {}
        for kid, pem in raw_keys.items():
            if not isinstance(kid, str) or not kid.strip() or kid != kid.strip():
                raise ConfigError("Trusted key map contains an invalid kid")
            if not isinstance(pem, str) or not pem.strip():
                raise ConfigError(f"Trusted public key for kid={kid!r} must be non-empty PEM")
            try:
                loaded_key = load_pem_public_key(pem.encode("utf-8"))
            except Exception as exc:
                raise ConfigError(
                    f"Failed to load trusted RSA public key for kid={kid!r}"
                ) from exc
            if not isinstance(loaded_key, RSAPublicKey):
                raise ConfigError(
                    f"Trusted public key for kid={kid!r} must be an RSA public key"
                )
            if loaded_key.key_size < MIN_RSA_KEY_BITS:
                raise ConfigError(
                    f"Trusted RSA public key for kid={kid!r} must be >= {MIN_RSA_KEY_BITS} bits"
                )
            parsed[kid] = loaded_key
        return parsed

    def reload_keys(self, new_public_keys: Mapping[str, str]) -> int:
        """Atomically validate and swap the active trusted RSA keyring."""
        parsed = self._parse_key_map(new_public_keys)
        with self._key_lock:
            self._public_keys = parsed
            return len(parsed)

    @property
    def trusted_kids(self) -> tuple[str, ...]:
        with self._key_lock:
            return tuple(sorted(self._public_keys.keys()))

    def verify_token(self, token: str) -> Principal:
        """Verify an RS256 JWT and return the authenticated :class:`Principal`."""
        if not isinstance(token, str) or not token:
            raise AuthError("Bearer token must be a non-empty string", code="missing_token")
        if len(token) > MAX_JWT_BYTES or any(ch.isspace() or ord(ch) < 32 or ord(ch) >= 127 for ch in token):
            raise AuthError("Bearer token contains invalid characters or exceeds size cap", code="malformed_token")

        parts = token.split(".")
        if len(parts) != 3 or not all(parts):
            raise AuthError("Malformed JWT compact serialization", code="malformed_token")
        header_b64, payload_b64, sig_b64 = parts

        # Validate signature segment format up front
        _b64url_decode_strict(sig_b64)

        # Decode and strictly parse JOSE header (rejecting duplicate JSON keys)
        header_bytes = _b64url_decode_strict(header_b64)
        try:
            header = loads_strict_object(header_bytes, max_bytes=MAX_JWT_BYTES)
        except (StrictJSONError, PayloadTooLargeError) as exc:
            raise AuthError("Invalid or non-strict JSON in JWT header", code="malformed_header") from exc

        if header.get("alg") != "RS256":
            raise AuthError("JWT header alg must be 'RS256'", code="invalid_alg")

        if not set(header.keys()).issubset(_ALLOWED_JOSE_HEADERS):
            raise AuthError(
                "Unsupported or forbidden JOSE header parameter",
                code="forbidden_header",
            )

        if "typ" in header:
            typ_val = header["typ"]
            if not isinstance(typ_val, str) or typ_val.lower() not in {"jwt", "at+jwt"}:
                raise AuthError("Unsupported JWT typ header", code="invalid_typ")

        kid = header.get("kid")
        with self._key_lock:
            public_key = (
                self._public_keys.get(kid)
                if isinstance(kid, str) and kid.strip()
                else None
            )
        if public_key is None or not isinstance(kid, str):
            raise AuthError("Untrusted or missing JWT kid", code="unknown_kid")

        # Cryptographically verify RS256 signature, issuer, audience, and required standard claims
        try:
            jwt.decode(
                token,
                key=public_key,
                algorithms=["RS256"],
                audience=self._config.audience,
                issuer=self._config.issuer,
                options={
                    "require": ["exp", "iat", "iss", "aud", "sub"],
                    "verify_signature": True,
                    "verify_exp": False,
                    "verify_iat": False,
                    "verify_nbf": False,
                    "verify_iss": True,
                    "verify_aud": True,
                },
            )
        except InvalidTokenError as exc:
            raise AuthError("JWT signature or standard claim verification failed", code="invalid_token") from exc

        # Strictly parse the signed payload bytes to reject duplicate claim keys or NaN/Infinity
        payload_bytes = _b64url_decode_strict(payload_b64)
        try:
            claims = loads_strict_object(payload_bytes, max_bytes=MAX_JWT_BYTES)
        except (StrictJSONError, PayloadTooLargeError) as exc:
            raise AuthError("Invalid or non-strict JSON in JWT payload", code="malformed_payload") from exc

        # Explicit timestamp and max-lifetime validation against injected clock
        now = float(self._clock())
        skew = float(self._config.clock_skew_seconds)
        exp = _require_numeric_timestamp(claims, "exp")
        iat = _require_numeric_timestamp(claims, "iat")

        if exp <= iat:
            raise AuthError("JWT exp must be strictly greater than iat", code="invalid_lifetime")
        if (exp - iat) > float(self._config.max_lifetime_seconds):
            raise AuthError(
                "JWT lifetime exceeds maximum allowed lifetime",
                code="lifetime_exceeded",
            )
        if now >= exp + skew:
            raise AuthError("JWT has expired", code="token_expired")
        if iat > now + skew:
            raise AuthError("JWT iat is in the future", code="token_not_yet_valid")

        if "nbf" in claims:
            nbf = _require_numeric_timestamp(claims, "nbf")
            if nbf >= exp:
                raise AuthError("JWT nbf must be strictly less than exp", code="invalid_lifetime")
            if now + skew < nbf:
                raise AuthError("JWT nbf is in the future", code="token_not_yet_valid")

        # Validate issuer and audience claim types strictly
        iss = _require_claim_str(claims, "iss")
        if iss != self._config.issuer:
            raise AuthError("JWT issuer mismatch", code="invalid_issuer")

        aud_raw = claims.get("aud")
        if isinstance(aud_raw, str):
            if aud_raw != self._config.audience:
                raise AuthError("JWT audience mismatch", code="invalid_audience")
        elif isinstance(aud_raw, list):
            if (
                not aud_raw
                or not all(isinstance(item, str) and bool(item.strip()) for item in aud_raw)
                or self._config.audience not in aud_raw
            ):
                raise AuthError("JWT audience list invalid or missing required audience", code="invalid_audience")
        else:
            raise AuthError("JWT aud claim must be a string or list of strings", code="invalid_audience")

        tenant = _require_claim_str(claims, "tenant")
        app = _require_claim_str(claims, "app")
        sub = _require_claim_str(claims, "sub")

        jti: str | None = None
        if "jti" in claims:
            jti = _require_claim_str(claims, "jti")

        return Principal(
            tenant=tenant,
            app=app,
            sub=sub,
            kid=kid,
            iss=self._config.issuer,
            aud=self._config.audience,
            jti=jti,
        )


def extract_bearer_token(raw_headers: Sequence[tuple[bytes, bytes]]) -> str:
    """Extract a single Bearer token from raw ASGI headers, rejecting duplicates.

    Fails closed if:
    - ``Authorization`` header is missing or appears more than once
    - Any custom identity header (``x-tenant-id``, ``x-user-id``, ``x-forwarded-user``,
      ``x-app-id``, etc.) appears more than once
    - ``Authorization`` value is not strictly formatted as ``Bearer <token>``
    """
    auth_values: list[bytes] = []
    identity_counts: dict[bytes, int] = {}

    for raw_name, raw_val in raw_headers:
        name_bytes = raw_name.encode("latin-1") if isinstance(raw_name, str) else bytes(raw_name)
        val_bytes = raw_val.encode("latin-1") if isinstance(raw_val, str) else bytes(raw_val)
        name_lower = name_bytes.lower()

        if name_lower == b"authorization":
            auth_values.append(val_bytes)
        elif name_lower in _IDENTITY_HEADER_NAMES:
            new_count = identity_counts.get(name_lower, 0) + 1
            if new_count > 1:
                raise AuthError(
                    "Duplicate custom identity header rejected",
                    code="duplicate_identity_header",
                )
            identity_counts[name_lower] = new_count

    if not auth_values:
        raise AuthError("Missing Authorization header", code="missing_authorization")
    if len(auth_values) > 1:
        raise AuthError("Duplicate Authorization header rejected", code="duplicate_authorization")

    try:
        auth_str = auth_values[0].decode("ascii")
    except UnicodeDecodeError as exc:
        raise AuthError("Authorization header must be valid ASCII", code="malformed_authorization") from exc

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in auth_str):
        raise AuthError("Authorization header contains control characters", code="malformed_authorization")

    prefix = "Bearer "
    if not auth_str.startswith(prefix):
        raise AuthError("Authorization header must use exact 'Bearer <token>' format", code="invalid_scheme")

    token = auth_str[len(prefix) :]
    if not token or any(ch.isspace() for ch in token) or "," in token:
        raise AuthError("Malformed Bearer token in Authorization header", code="malformed_authorization")

    return token


def jwks_document_to_pem_map(jwks: Mapping[str, Any]) -> dict[str, str]:
    """Convert an RFC 7517 JWKS object (or direct kid->PEM map) into RSA PEM strings."""
    if not isinstance(jwks, Mapping):
        raise ConfigError("JWKS document must be a JSON object")

    raw_keys = jwks.get("keys")
    if isinstance(raw_keys, list):
        out: dict[str, str] = {}
        for item in raw_keys:
            if not isinstance(item, Mapping):
                continue
            if item.get("kty") != "RSA":
                continue
            if item.get("use") not in (None, "sig"):
                continue
            if item.get("alg") not in (None, "RS256"):
                continue
            kid = item.get("kid")
            n_b64 = item.get("n")
            e_b64 = item.get("e")
            if not (isinstance(kid, str) and kid.strip() and isinstance(n_b64, str) and isinstance(e_b64, str)):
                continue
            try:
                n_int = int.from_bytes(_b64url_decode_strict(n_b64), "big")
                e_int = int.from_bytes(_b64url_decode_strict(e_b64), "big")
                pub = RSAPublicNumbers(e_int, n_int).public_key()
            except Exception as exc:
                raise ConfigError(f"Invalid RSA JWK parameters for kid={kid!r}") from exc
            if pub.key_size < MIN_RSA_KEY_BITS:
                raise ConfigError(
                    f"JWK RSA key for kid={kid!r} must be >= {MIN_RSA_KEY_BITS} bits"
                )
            pem = pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("ascii")
            out[kid] = pem
        if not out:
            raise ConfigError("JWKS document contained zero valid RS256 RSA signing keys")
        return out

    # Also accept direct {"kid": "-----BEGIN PUBLIC KEY-----..."} maps
    direct: dict[str, str] = {}
    for kid, pem in jwks.items():
        if isinstance(kid, str) and isinstance(pem, str):
            direct[kid] = pem
    if not direct:
        raise ConfigError("JWKS payload contained no valid signing keys")
    return direct


class JWKSRefresher:
    """Periodic HTTPS JWKS refresher keeping last-known-good keys on transient failure."""

    def __init__(
        self,
        authenticator: JWTAuthenticator,
        fetch_jwks: Callable[[], Mapping[str, Any]],
        *,
        refresh_interval_seconds: float = 300.0,
    ) -> None:
        self._authenticator = authenticator
        self._fetch_jwks = fetch_jwks
        self._interval = max(1.0, float(refresh_interval_seconds))
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.refresh_success_count: int = 0
        self.refresh_error_count: int = 0

    def refresh_once(self) -> bool:
        """Fetch and atomically rotate trusted keys; retain prior keys on failure."""
        try:
            doc = self._fetch_jwks()
            pem_map = jwks_document_to_pem_map(doc)
            self._authenticator.reload_keys(pem_map)
        except Exception:
            with self._lock:
                self.refresh_error_count += 1
            return False
        with self._lock:
            self.refresh_success_count += 1
        return True

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.wait(self._interval):
                self.refresh_once()

        self._thread = threading.Thread(
            target=_loop,
            name="harness-jwks-refresher",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None


__all__ = [
    "AuthError",
    "JWKSRefresher",
    "JWTAuthenticator",
    "MAX_JWT_BYTES",
    "MIN_RSA_KEY_BITS",
    "Principal",
    "extract_bearer_token",
    "jwks_document_to_pem_map",
]
