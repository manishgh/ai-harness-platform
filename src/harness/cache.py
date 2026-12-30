"""Thread-safe bounded exact-match inference cache (disabled by default).

Enforces full principal + route + prompt + policy_generation + CacheScope
(entitlements, model_revision, data_revisions) hashing with SHA-256 so raw
prompts are never stored as dictionary keys or exposed in diagnostics.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
import hashlib
import threading
import time
from typing import TYPE_CHECKING

from harness.strict_json import canonical_json

if TYPE_CHECKING:
    from harness.models import CacheScope


@dataclass(frozen=True)
class CachedInference:
    """Immutable cached inference result and provenance metadata."""

    output: str = field(repr=False)
    provider: str
    model: str
    region: str
    policy_version: str = ""
    policy_generation: str = ""
    data_classification: str = ""


class BoundedExactCache:
    """LRU + TTL bounded exact-match inference cache (`capacity=0` disables caching)."""

    def __init__(
        self,
        capacity: int = 0,
        ttl_seconds: int = 30,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if isinstance(capacity, bool) or not isinstance(capacity, int) or capacity < 0:
            raise ValueError("capacity must be a non-negative integer")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds < 0:
            raise ValueError("ttl_seconds must be a non-negative integer")

        self._capacity: int = capacity
        self._ttl_seconds: int = ttl_seconds
        self._clock: Callable[[], float] = clock or time.monotonic
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, tuple[float, CachedInference]] = OrderedDict()

        self._hits: int = 0
        self._misses: int = 0
        self._evictions: int = 0
        self._provider_calls_avoided: int = 0
        self._stale_or_rejected_hits: int = 0

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def ttl_seconds(self) -> int:
        return self._ttl_seconds

    @property
    def enabled(self) -> bool:
        return self._capacity > 0 and self._ttl_seconds > 0

    @property
    def hits(self) -> int:
        with self._lock:
            return self._hits

    @property
    def misses(self) -> int:
        with self._lock:
            return self._misses

    @property
    def evictions(self) -> int:
        with self._lock:
            return self._evictions

    @property
    def provider_calls_avoided(self) -> int:
        with self._lock:
            return self._provider_calls_avoided

    @property
    def stale_or_rejected_hits(self) -> int:
        with self._lock:
            return self._stale_or_rejected_hits

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def __repr__(self) -> str:
        with self._lock:
            return (
                f"BoundedExactCache(capacity={self._capacity}, ttl_seconds={self._ttl_seconds}, "
                f"size={len(self._entries)}, hits={self._hits}, misses={self._misses}, "
                f"evictions={self._evictions})"
            )

    @staticmethod
    def make_key(
        tenant: str,
        sub: str,
        app: str,
        route: str,
        prompt: str,
        policy_generation: str,
        cache_scope: CacheScope | None,
    ) -> str | None:
        """Build a SHA-256 exact cache key, or return ``None`` if scope is missing/incomplete."""
        for required_val in (tenant, sub, app, route, prompt, policy_generation):
            if not isinstance(required_val, str) or not required_val.strip():
                return None

        if cache_scope is None:
            return None

        entitlements = getattr(cache_scope, "entitlements", None)
        model_revision = getattr(cache_scope, "model_revision", None)
        data_revisions = getattr(cache_scope, "data_revisions", None)

        if not isinstance(entitlements, list) or not entitlements:
            return None
        if any(not isinstance(ent, str) or not ent.strip() for ent in entitlements):
            return None

        if not isinstance(model_revision, str) or not model_revision.strip():
            return None

        if not isinstance(data_revisions, dict) or not data_revisions:
            return None
        if any(
            not isinstance(k, str)
            or not k.strip()
            or not isinstance(v, str)
            or not v.strip()
            for k, v in data_revisions.items()
        ):
            return None

        key_material = {
            "app": app,
            "cache_scope": {
                "data_revisions": dict(sorted(data_revisions.items())),
                "entitlements": sorted(entitlements),
                "model_revision": model_revision,
            },
            "policy_generation": policy_generation,
            "prompt": prompt,
            "route": route,
            "sub": sub,
            "tenant": tenant,
        }
        digest = hashlib.sha256(canonical_json(key_material).encode("utf-8")).hexdigest()
        return f"sha256:{digest}"

    def get(self, key: str | None) -> CachedInference | None:
        """Look up a non-expired cached entry, updating LRU order and metrics."""
        with self._lock:
            if self._capacity <= 0 or self._ttl_seconds <= 0 or key is None:
                self._misses += 1
                return None

            entry = self._entries.get(key)
            if entry is None:
                self._misses += 1
                return None

            inserted_at, value = entry
            now = float(self._clock())
            if (now - inserted_at) > float(self._ttl_seconds):
                del self._entries[key]
                self._stale_or_rejected_hits += 1
                self._evictions += 1
                self._misses += 1
                return None

            self._entries.move_to_end(key)
            self._hits += 1
            self._provider_calls_avoided += 1
            return value

    def put(self, key: str | None, value: CachedInference) -> None:
        """Insert or update a cached entry, evicting the oldest entry if at capacity."""
        if not isinstance(value, CachedInference):
            raise TypeError("value must be a CachedInference instance")

        with self._lock:
            if self._capacity <= 0 or self._ttl_seconds <= 0 or key is None:
                return

            now = float(self._clock())
            if key in self._entries:
                self._entries[key] = (now, value)
                self._entries.move_to_end(key)
                return

            while len(self._entries) >= self._capacity:
                self._entries.popitem(last=False)
                self._evictions += 1

            self._entries[key] = (now, value)

    def record_rejected_hit(self, key: str | None = None) -> None:
        """Invalidate a cached entry whose post-hit verification or release check failed."""
        with self._lock:
            self._stale_or_rejected_hits += 1
            self._provider_calls_avoided = max(0, self._provider_calls_avoided - 1)
            if key is not None and key in self._entries:
                del self._entries[key]
                self._evictions += 1

    def clear(self) -> None:
        """Remove all entries without resetting cumulative telemetry counters."""
        with self._lock:
            self._entries.clear()

    def stats(self) -> dict[str, int]:
        """Return a safe telemetry snapshot containing only numeric counters."""
        with self._lock:
            return {
                "capacity": self._capacity,
                "size": len(self._entries),
                "hits": self._hits,
                "misses": self._misses,
                "evictions": self._evictions,
                "provider_calls_avoided": self._provider_calls_avoided,
                "stale_or_rejected_hits": self._stale_or_rejected_hits,
            }


__all__ = [
    "BoundedExactCache",
    "CachedInference",
]
