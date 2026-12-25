"""Account protection: temporary lock of an account under password attack.

Blocking the attacker's IP is not enough against brute force from many IPs
(botnets rotate addresses). Locking the targeted ACCOUNT for a few minutes stops
the guessing whatever the source - at the cost of locking out the real user for
that time, which is why the lock is short and the SOC is alerted.
"""
from __future__ import annotations

import time


class AccountGuard:
    def __init__(self, lock_s: float = 300) -> None:
        self.default_lock_s = float(lock_s)
        self._locks: dict[str, dict] = {}

    def lock(self, username: str, ttl_s: float | None = None, reason: str = "", alert_id: int | None = None,
             now: float | None = None) -> dict:
        now = time.time() if now is None else now
        entry = {"username": username, "created": now, "expires": now + (ttl_s or self.default_lock_s),
                 "reason": reason, "alert_id": alert_id, "refused": 0}
        self._locks[username] = entry
        return entry

    def unlock(self, username: str) -> bool:
        return self._locks.pop(username, None) is not None

    def is_locked(self, username: str | None, now: float | None = None) -> bool:
        if not username:
            return False
        entry = self._locks.get(username)
        if entry is None:
            return False
        if entry["expires"] <= (time.time() if now is None else now):
            del self._locks[username]
            return False
        return True

    def refuse(self, username: str) -> None:
        if username in self._locks:
            self._locks[username]["refused"] += 1

    def active(self, now: float | None = None) -> list[dict]:
        now = time.time() if now is None else now
        return [dict(e, remaining_s=round(e["expires"] - now, 1)) for e in self._locks.values() if e["expires"] > now]
