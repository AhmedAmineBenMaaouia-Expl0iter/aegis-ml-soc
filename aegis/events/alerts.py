"""Alert aggregation (fighting "alert fatigue").

During a flood the IDS may flag thousands of requests per minute. Showing one
alert per request would drown the analyst. Like Suricata's thresholding, AEGIS
groups hits with the same (source IP, attack type, plane) seen within
``window_s`` seconds into ONE alert whose ``count`` grows. Database updates of
growing alerts are batched (``flush``) to keep the hot path fast.
"""
from __future__ import annotations

import time

from aegis.core.models import Alert
from aegis.core.taxonomy import max_severity
from aegis.events.bus import EventBus
from aegis.events.store import EventStore


class AlertManager:
    def __init__(self, store: EventStore, bus: EventBus, window_s: float = 60.0) -> None:
        self.store = store
        self.bus = bus
        self.window_s = window_s
        self._open: dict[tuple[str, str, str], Alert] = {}
        self._dirty: dict[int, Alert] = {}
        self.created = 0

    def raise_alert(self, alert: Alert) -> tuple[Alert, bool]:
        """Record a hit. Returns ``(alert, is_new)``; the returned alert is the stored/aggregated one."""
        key = (alert.src_ip, alert.attack_type, alert.plane)
        current = self._open.get(key)
        if current is not None and current.status not in ("closed", "false_positive") \
                and alert.ts - current.last_seen <= self.window_s:
            current.count += 1
            current.last_seen = alert.ts
            current.confidence = max(current.confidence, alert.confidence)
            current.severity = max_severity(current.severity, alert.severity)
            for src in alert.sources:
                if src not in current.sources:
                    current.sources.append(src)
            for hit in alert.signature_hits:
                if hit.get("id") not in {h.get("id") for h in current.signature_hits}:
                    current.signature_hits.append(hit)
            if current.id is not None:
                self._dirty[current.id] = current
            return current, False
        self.store.insert_alert(alert)
        self._open[key] = alert
        self.created += 1
        self.bus.publish("alert", alert.to_dict())
        return alert, True

    def touch(self, alert: Alert) -> None:
        """Mark an alert as modified (e.g. new actions attached)."""
        if alert.id is not None:
            self._dirty[alert.id] = alert

    def flush(self) -> int:
        """Persist aggregated alerts and push their new state to the dashboard."""
        n = 0
        for alert in list(self._dirty.values()):
            self.store.update_alert(alert)
            self.bus.publish("alert_update", {"id": alert.id, "count": alert.count, "last_seen": alert.last_seen,
                                              "severity": alert.severity, "confidence": alert.confidence,
                                              "actions": alert.actions, "enforced": alert.enforced,
                                              "status": alert.status})
            n += 1
        self._dirty.clear()
        # forget aggregation keys that are too old to be extended
        now = time.time()
        for key in [k for k, a in self._open.items() if now - a.last_seen > self.window_s * 2]:
            del self._open[key]
        return n

    def set_status(self, alert_id: int, status: str, notes: str | None = None) -> dict | None:
        for alert in self._open.values():
            if alert.id == alert_id:
                alert.status = status
                if notes is not None:
                    alert.notes = notes
        data = self.store.set_alert_status(alert_id, status, notes)
        if data is not None:
            self.bus.publish("alert_update", {"id": alert_id, "status": status})
        return data
