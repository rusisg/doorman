"""In-memory sliding-window IP rate limiter with proxy header support."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import math
import threading
import time
from typing import Callable

from fastapi import Request


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    """Outcome of a single rate-limit evaluation."""

    allowed: bool
    retry_after_seconds: int
    remaining: int


def extract_client_ip(request: Request, *, trust_proxy_headers: bool) -> str:
    """Resolve client IP from X-Forwarded-For (when trusted) or direct socket peer."""
    if trust_proxy_headers:
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            for part in xff.split(","):
                candidate = part.strip()
                if candidate:
                    return candidate

    if request.client and request.client.host:
        return request.client.host
    return "unknown"


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window per-(scope, IP) rate limiter with bucket pruning."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[tuple[str, str], deque[float]] = {}
        self._last_sweep: float = self._clock()

    def _prune_bucket(
        self, bucket: deque[float], cutoff: float
    ) -> None:
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def prune_expired(self, now: float | None = None, window_seconds: int = 3600) -> int:
        """Remove expired timestamps and delete empty IP buckets. Returns pruned key count."""
        current = self._clock() if now is None else now
        cutoff = current - window_seconds
        with self._lock:
            return self._prune_all_locked(cutoff)

    def _prune_all_locked(self, cutoff: float) -> int:
        stale_keys: list[tuple[str, str]] = []
        for key, bucket in self._buckets.items():
            self._prune_bucket(bucket, cutoff)
            if not bucket:
                stale_keys.append(key)
        for key in stale_keys:
            del self._buckets[key]
        return len(stale_keys)

    def active_bucket_count(self) -> int:
        """Return the number of currently tracked (scope, client_ip) buckets."""
        with self._lock:
            return len(self._buckets)

    def check(
        self,
        *,
        scope: str,
        client_ip: str,
        limit: int,
        window_seconds: int = 3600,
        enabled: bool = True,
    ) -> RateLimitDecision:
        """Check and record a request against the sliding window."""
        if not enabled:
            return RateLimitDecision(allowed=True, retry_after_seconds=0, remaining=limit)

        now = self._clock()
        cutoff = now - window_seconds
        key = (scope, client_ip)

        with self._lock:
            if (now - self._last_sweep) >= min(window_seconds, 60) or len(self._buckets) > 1024:
                self._prune_all_locked(cutoff)
                self._last_sweep = now

            bucket = self._buckets.get(key)
            if bucket is not None:
                self._prune_bucket(bucket, cutoff)
                if not bucket:
                    del self._buckets[key]
                    bucket = None

            if bucket is not None and len(bucket) >= limit:
                oldest = bucket[0]
                retry_after = max(1, int(math.ceil(window_seconds - (now - oldest))))
                return RateLimitDecision(
                    allowed=False,
                    retry_after_seconds=retry_after,
                    remaining=0,
                )

            if bucket is None:
                bucket = deque()
                self._buckets[key] = bucket

            bucket.append(now)
            remaining = max(0, limit - len(bucket))
            return RateLimitDecision(
                allowed=True,
                retry_after_seconds=0,
                remaining=remaining,
            )
