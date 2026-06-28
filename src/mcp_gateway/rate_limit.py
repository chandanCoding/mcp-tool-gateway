"""Per-principal token-bucket rate limiting."""
from __future__ import annotations
import time
from dataclasses import dataclass, field

from .errors import RateLimitError


@dataclass
class TokenBucket:
    rate: float           # tokens per second
    capacity: float
    tokens: float = field(default=0.0)
    ts: float = field(default_factory=time.monotonic)

    def __post_init__(self) -> None:
        self.tokens = self.capacity

    def allow(self, n: float = 1.0) -> bool:
        now = time.monotonic()
        self.tokens = min(self.capacity, self.tokens + (now - self.ts) * self.rate)
        self.ts = now
        if self.tokens >= n:
            self.tokens -= n
            return True
        return False


class RateLimiter:
    def __init__(self, rate: float = 5.0, capacity: float = 10.0) -> None:
        self.rate, self.capacity = rate, capacity
        self._buckets: dict[str, TokenBucket] = {}

    def check(self, principal: str) -> None:
        bucket = self._buckets.setdefault(principal, TokenBucket(self.rate, self.capacity))
        if not bucket.allow():
            raise RateLimitError(f"rate limit exceeded for '{principal}'")
