"""The response engine: from a detection to counter-measures (playbooks).

A playbook (configured in ``prevention.playbooks``) lists the actions for each
attack type, e.g. SQL injection -> drop the request, and ban the IP once it has
2 offenses in the last 5 minutes. Graduated responses limit the damage of false
positives: a single suspicious request is dropped, only repeated malicious
behaviour leads to a ban.

IDS mode vs IPS mode:
  * IPS: actions are ENFORCED (requests dropped, IPs banned ...).
  * IDS: nothing is enforced; the same actions are recorded as RECOMMENDED so
    the analyst sees what the IPS would have done.
"""
from __future__ import annotations

import time
from collections import deque

from aegis.core.models import ResponseAction
from aegis.prevention.accounts import AccountGuard
from aegis.prevention.blocklist import BlockList
from aegis.prevention.enforcers import Enforcer
from aegis.prevention.ratelimit import RateLimiter


class ResponseEngine:
    def __init__(self, cfg: dict, blocklist: BlockList, ratelimiter: RateLimiter, accounts: AccountGuard,
                 enforcer: Enforcer) -> None:
        self.cfg = cfg
        self.playbooks: dict[str, dict] = cfg.get("playbooks", {})
        self.offense_window = float(cfg.get("offense_window_s", 300))
        self.account_lock_s = float(cfg.get("account_lock_s", 300))
        rl = cfg.get("rate_limit", {})
        self.rl_rate, self.rl_burst, self.rl_ttl = float(rl.get("rate", 5)), float(rl.get("burst", 10)), float(rl.get("ttl_s", 300))
        self.blocklist = blocklist
        self.ratelimiter = ratelimiter
        self.accounts = accounts
        self.enforcer = enforcer
        self._offenses: dict[str, deque[float]] = {}
        self._recommended: dict[tuple[str, str], float] = {}

    def playbook(self, label: str) -> dict:
        return self.playbooks.get(label) or self.playbooks.get("anomaly") or {"actions": ["drop_request"], "block_after": 5}

    def offenses(self, ip: str, now: float | None = None) -> int:
        now = time.time() if now is None else now
        q = self._offenses.get(ip)
        if not q:
            return 0
        while q and now - q[0] > self.offense_window:
            q.popleft()
        return len(q)

    def _recommend_once(self, target: str, action: str, now: float) -> bool:
        """In IDS mode, record each recommendation only once per offense window."""
        key = (target, action)
        last = self._recommended.get(key)
        if last is not None and now - last < self.offense_window:
            return False
        self._recommended[key] = now
        return True

    def decide(self, *, src_ip: str, label: str, mode: str, plane: str = "http", username: str | None = None,
               alert_id: int | None = None, reason: str = "", now: float | None = None
               ) -> tuple[bool, str, list[ResponseAction], list[str]]:
        """Decide counter-measures for one malicious event.

        Returns ``(drop_current, header, new_actions, action_names)``:
          drop_current : refuse the current request (IPS + HTTP plane only)
          header       : value for the X-Aegis-Action response header ("dropped" / "blocked" / "")
          new_actions  : state-changing actions to persist and show in the SOC
          action_names : the playbook actions that apply (for the alert record)
        """
        now = time.time() if now is None else now
        enforce = mode == "ips"
        q = self._offenses.setdefault(src_ip, deque())
        q.append(now)
        count = self.offenses(src_ip, now)
        pb = self.playbook(label)
        why = reason or f"{label} detected"
        drop, header = False, ""
        new: list[ResponseAction] = []
        names: list[str] = []

        for act in pb.get("actions", []):
            if act == "drop_request" and plane == "http":
                names.append(act)
                if enforce:
                    drop, header = True, header or "dropped"

            elif act == "rate_limit":
                names.append(act)
                if enforce:
                    if not self.ratelimiter.is_limited(src_ip, now):
                        info = self.ratelimiter.limit(src_ip, rate=pb.get("rate", self.rl_rate),
                                                      burst=pb.get("burst", self.rl_burst),
                                                      ttl_s=pb.get("rate_limit_ttl_s", self.rl_ttl),
                                                      reason=why, alert_id=alert_id, now=now)
                        new.append(ResponseAction("rate_limit", src_ip, why, info["expires"] - now, alert_id, True,
                                                  mode, {"rate": info["rate"], "burst": info["burst"]}, now))
                elif self._recommend_once(src_ip, act, now):
                    new.append(ResponseAction("rate_limit", src_ip, why, self.rl_ttl, alert_id, False, mode,
                                              {"recommended": True}, now))

            elif act == "lock_account" and username:
                names.append(act)
                if enforce:
                    if not self.accounts.is_locked(username, now):
                        entry = self.accounts.lock(username, pb.get("lock_s", self.account_lock_s), why, alert_id, now)
                        new.append(ResponseAction("lock_account", username, why, entry["expires"] - now, alert_id,
                                                  True, mode, {"src_ip": src_ip}, now))
                elif self._recommend_once(username, act, now):
                    new.append(ResponseAction("lock_account", username, why, self.account_lock_s, alert_id, False,
                                              mode, {"recommended": True, "src_ip": src_ip}, now))

            elif act == "block_ip":
                names.append(act)
                if count < int(pb.get("block_after", 1)):
                    continue
                if enforce:
                    if not self.blocklist.is_blocked(src_ip, now):
                        entry = self.blocklist.block(src_ip, pb.get("block_ttl_s"), why, alert_id=alert_id, now=now)
                        if entry is None:                       # whitelisted or invalid
                            continue
                        details = self.enforcer.on_block(src_ip, entry.ttl_s)
                        details.update({"offense": entry.offense, "offenses_in_window": count})
                        new.append(ResponseAction("block_ip", src_ip, why, entry.ttl_s, alert_id, True, mode,
                                                  details, now))
                    if plane == "http":
                        drop, header = True, "blocked"
                elif self._recommend_once(src_ip, act, now):
                    cmd = self.enforcer.block_command(src_ip)
                    new.append(ResponseAction("block_ip", src_ip, why, pb.get("block_ttl_s") or self.blocklist.default_ttl,
                                              alert_id, False, mode,
                                              {"recommended": True, "offenses_in_window": count,
                                               "command": " ".join(cmd) if cmd else None}, now))
        return drop, header, new, names
