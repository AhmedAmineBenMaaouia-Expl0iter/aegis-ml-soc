"""Per-IP rate limiting with a token bucket (mitigation for floods / DoS).

Each limited IP gets a bucket of ``burst`` tokens refilled at ``rate`` tokens per
second. A request consumes one token; with an empty bucket the request is refused
(HTTP 429 Too Many Requests). Normal users rarely notice, floods are throttled.
Unlike a ban, a rate limit keeps the service usable if the detection was wrong.
"""
from __future__ import annotations

import time
from dataclasses import dataclass


@dataclass
class _Bucket:
    rate: float
    burst: float
    tokens: float
    updated: float
    expires: float
    reason: str
    alert_id: int | None = None
    refused: int = 0


class RateLimiter:
    def __init__(self, rate: float = 5.0, burst: float = 10, ttl_s: float = 300) -> None:
        self.default_rate = float(rate)
        self.default_burst = float(burst)
        self.default_ttl = float(ttl_s)
        self._buckets: dict[str, _Bucket] = {}

    def limit(self, ip: str, *, rate: float | None = None, burst: float | None = None, ttl_s: float | None = None,
              reason: str = "", alert_id: int | None = None, now: float | None = None) -> dict:
        now = time.time() if now is None else now
        b = _Bucket(rate=rate or self.default_rate, burst=burst or self.default_burst,
                    tokens=burst or self.default_burst, updated=now, expires=now + (ttl_s or self.default_ttl),
                    reason=reason, alert_id=alert_id)
        self._buckets[ip] = b
        return {"ip": ip, "rate": b.rate, "burst": b.burst, "expires": b.expires, "reason": reason}

    def unlimit(self, ip: str) -> bool:
        return self._buckets.pop(ip, None) is not None

    def is_limited(self, ip: str, now: float | None = None) -> bool:
        b = self._buckets.get(ip)
        if b is None:
            return False
        if b.expires <= (time.time() if now is None else now):
            del self._buckets[ip]
            return False
        return True

    def allow(self, ip: str, now: float | None = None) -> bool:
        """True if the request may pass (IP not limited, or a token is available)."""
        now = time.time() if now is None else now
        if not self.is_limited(ip, now):
            return True
        b = self._buckets[ip]
        b.tokens = min(b.burst, b.tokens + (now - b.updated) * b.rate)
        b.updated = now
        if b.tokens >= 1.0:
            b.tokens -= 1.0
            return True
        b.refused += 1
        return False

    def active(self, now: float | None = None) -> list[dict]:
        now = time.time() if now is None else now
        return [{"ip": ip, "rate": b.rate, "burst": b.burst, "expires": b.expires, "remaining_s": round(b.expires - now, 1),
                 "refused": b.refused, "reason": b.reason, "alert_id": b.alert_id}
                for ip, b in self._buckets.items() if b.expires > now]
