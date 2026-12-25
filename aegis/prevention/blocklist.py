"""IP blocklist with time-to-live and escalation (the idea behind fail2ban).

* A ban is temporary (TTL): an attacker's IP may later belong to someone else
  (DHCP, NAT, mobile networks), so permanent bans hurt legitimate users.
* Repeat offenders get longer bans: TTL = base x factor^(previous bans), capped.
* A whitelist protects critical sources (e.g. the SOC's own monitoring host).
"""
from __future__ import annotations

import ipaddress
import time
from dataclasses import asdict, dataclass


@dataclass
class BlockEntry:
    ip: str
    reason: str
    created: float
    expires: float
    ttl_s: float
    source: str = "auto"              # auto (IPS playbook) | manual (analyst) | assistant
    alert_id: int | None = None
    offense: int = 1                  # 1st, 2nd, 3rd ... ban of this IP

    def remaining(self, now: float | None = None) -> float:
        return max(0.0, self.expires - (time.time() if now is None else now))

    def to_dict(self) -> dict:
        d = asdict(self)
        d["remaining_s"] = round(self.remaining(), 1)
        return d


class BlockList:
    def __init__(self, default_ttl: float = 900, max_ttl: float = 86400, escalation: float = 2.0,
                 whitelist: list[str] | None = None) -> None:
        self.default_ttl = float(default_ttl)
        self.max_ttl = float(max_ttl)
        self.escalation = float(escalation)
        self._whitelist = [ipaddress.ip_network(w, strict=False) for w in (whitelist or [])]
        self._active: dict[str, BlockEntry] = {}
        self._history: dict[str, list[float]] = {}

    def is_whitelisted(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self._whitelist)

    def block(self, ip: str, ttl: float | None = None, reason: str = "", *, alert_id: int | None = None,
              source: str = "auto", now: float | None = None) -> BlockEntry | None:
        """Ban ``ip``. Returns the entry, or None if the IP is whitelisted or invalid."""
        now = time.time() if now is None else now
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return None
        if self.is_whitelisted(ip):
            return None
        past = [t for t in self._history.get(ip, []) if now - t < 86400]
        base = float(ttl) if ttl else self.default_ttl
        effective = min(self.max_ttl, base * (self.escalation ** len(past))) if source == "auto" else base
        entry = BlockEntry(ip=ip, reason=reason, created=now, expires=now + effective, ttl_s=effective,
                           source=source, alert_id=alert_id, offense=len(past) + 1)
        self._active[ip] = entry
        past.append(now)
        self._history[ip] = past
        return entry

    def unblock(self, ip: str) -> bool:
        return self._active.pop(ip, None) is not None

    def is_blocked(self, ip: str, now: float | None = None) -> bool:
        entry = self._active.get(ip)
        if entry is None:
            return False
        if entry.expires <= (time.time() if now is None else now):
            del self._active[ip]
            return False
        return True

    def get(self, ip: str) -> BlockEntry | None:
        return self._active.get(ip) if self.is_blocked(ip) else None

    def active(self, now: float | None = None) -> list[BlockEntry]:
        now = time.time() if now is None else now
        return sorted((e for e in self._active.values() if e.expires > now), key=lambda e: e.created, reverse=True)

    def purge(self, now: float | None = None) -> list[BlockEntry]:
        """Remove expired bans and return them (so the SOC can be told)."""
        now = time.time() if now is None else now
        expired = [e for e in self._active.values() if e.expires <= now]
        for e in expired:
            del self._active[e.ip]
        return expired

    def __len__(self) -> int:
        return len(self.active())
