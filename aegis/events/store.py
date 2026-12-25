"""Persistent event store: what a SIEM keeps for the SOC analysts.

* SQLite database (``data/aegis.db``): alerts, IPS actions and per-10-second
  traffic counters. Queried by the SOC dashboard and the AI assistant.
* JSON Lines files (``logs/alerts.jsonl``, ``logs/actions.jsonl``): one JSON
  document per line, the format log shippers (Filebeat, Wazuh, Splunk UF ...)
  ingest natively - the same idea as Suricata's ``eve.json``.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from aegis.core.models import Alert, ResponseAction

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    last_seen REAL NOT NULL,
    src_ip TEXT NOT NULL,
    attack_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence REAL NOT NULL,
    plane TEXT NOT NULL,
    count INTEGER NOT NULL,
    status TEXT NOT NULL,
    mode TEXT NOT NULL,
    enforced INTEGER NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts(src_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_type ON alerts(attack_type);
CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    alert_id INTEGER,
    enforced INTEGER NOT NULL,
    mode TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_actions_ts ON actions(ts);
CREATE INDEX IF NOT EXISTS idx_actions_target ON actions(target);
CREATE TABLE IF NOT EXISTS traffic (
    bucket REAL PRIMARY KEY,
    total INTEGER NOT NULL,
    forwarded INTEGER NOT NULL,
    denied INTEGER NOT NULL,
    attacks INTEGER NOT NULL,
    flows INTEGER NOT NULL,
    by_type TEXT NOT NULL
);
"""

SEVERITY_SQL_ORDER = "CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END"


class EventStore:
    def __init__(self, db_path: str | Path, alerts_jsonl: str | Path | None = None,
                 actions_jsonl: str | Path | None = None) -> None:
        self.db_path = Path(db_path)
        if str(db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        if str(db_path) != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(SCHEMA)
        self._alerts_fh = self._open_jsonl(alerts_jsonl)
        self._actions_fh = self._open_jsonl(actions_jsonl)

    @staticmethod
    def _open_jsonl(path: str | Path | None):
        if not path:
            return None
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        return open(p, "a", encoding="utf-8", newline="\n")

    # ------------------------------------------------------------------ alerts
    def insert_alert(self, alert: Alert) -> int:
        cur = self.conn.execute(
            "INSERT INTO alerts (ts, last_seen, src_ip, attack_type, severity, confidence, plane, count, status, mode, enforced, data)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,'{}')",
            (alert.ts, alert.last_seen, alert.src_ip, alert.attack_type, alert.severity, alert.confidence,
             alert.plane, alert.count, alert.status, alert.mode, int(alert.enforced)),
        )
        # the id only exists once SQLite has inserted the row: store the JSON document afterwards,
        # so get_alert()/list_alerts() never return "id": null
        alert.id = int(cur.lastrowid)
        self.conn.execute("UPDATE alerts SET data=? WHERE id=?", (json.dumps(alert.to_dict(), default=str), alert.id))
        if self._alerts_fh:
            doc = alert.to_dict()
            doc["@timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(alert.ts)) + "Z"
            doc["event"] = {"kind": "alert", "module": "aegis", "category": "intrusion_detection"}
            self._alerts_fh.write(json.dumps(doc, default=str) + "\n")
            self._alerts_fh.flush()
        return alert.id

    def update_alert(self, alert: Alert) -> None:
        if alert.id is None:
            return
        self.conn.execute(
            "UPDATE alerts SET last_seen=?, severity=?, confidence=?, count=?, status=?, enforced=?, data=? WHERE id=?",
            (alert.last_seen, alert.severity, alert.confidence, alert.count, alert.status, int(alert.enforced),
             json.dumps(alert.to_dict(), default=str), alert.id),
        )

    def get_alert(self, alert_id: int) -> dict | None:
        row = self.conn.execute("SELECT data FROM alerts WHERE id=?", (alert_id,)).fetchone()
        return json.loads(row["data"]) if row else None

    def list_alerts(self, limit: int = 100, *, since_id: int | None = None, since_ts: float | None = None,
                    severity: str | None = None, attack_type: str | None = None, status: str | None = None,
                    src_ip: str | None = None, plane: str | None = None, order: str = "recent") -> list[dict]:
        where, args = [], []
        if since_id is not None:
            where.append("id > ?"); args.append(since_id)
        if since_ts is not None:
            where.append("last_seen >= ?"); args.append(since_ts)
        if severity:
            where.append("severity = ?"); args.append(severity)
        if attack_type:
            where.append("attack_type = ?"); args.append(attack_type)
        if status:
            where.append("status = ?"); args.append(status)
        if src_ip:
            where.append("src_ip = ?"); args.append(src_ip)
        if plane:
            where.append("plane = ?"); args.append(plane)
        sql = "SELECT data FROM alerts"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += f" ORDER BY {SEVERITY_SQL_ORDER} DESC, last_seen DESC" if order == "severity" else " ORDER BY id DESC"
        sql += " LIMIT ?"
        args.append(int(limit))
        return [json.loads(r["data"]) for r in self.conn.execute(sql, args)]

    def set_alert_status(self, alert_id: int, status: str, notes: str | None = None) -> dict | None:
        data = self.get_alert(alert_id)
        if data is None:
            return None
        data["status"] = status
        if notes is not None:
            data["notes"] = notes
        self.conn.execute("UPDATE alerts SET status=?, data=? WHERE id=?", (status, json.dumps(data, default=str), alert_id))
        return data

    # ------------------------------------------------------------------ actions
    def insert_action(self, action: ResponseAction) -> int:
        cur = self.conn.execute(
            "INSERT INTO actions (ts, action, target, alert_id, enforced, mode, data) VALUES (?,?,?,?,?,?,?)",
            (action.ts, action.action, action.target, action.alert_id, int(action.enforced), action.mode,
             json.dumps(action.to_dict(), default=str)),
        )
        action.id = int(cur.lastrowid)
        if self._actions_fh:
            doc = action.to_dict()
            doc["@timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(action.ts)) + "Z"
            doc["event"] = {"kind": "event", "module": "aegis", "category": "intrusion_prevention"}
            self._actions_fh.write(json.dumps(doc, default=str) + "\n")
            self._actions_fh.flush()
        return action.id

    def list_actions(self, limit: int = 100, *, alert_id: int | None = None, target: str | None = None,
                     since_ts: float | None = None) -> list[dict]:
        where, args = [], []
        if alert_id is not None:
            where.append("alert_id = ?"); args.append(alert_id)
        if target:
            where.append("target = ?"); args.append(target)
        if since_ts is not None:
            where.append("ts >= ?"); args.append(since_ts)
        sql = "SELECT data FROM actions"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(int(limit))
        return [json.loads(r["data"]) for r in self.conn.execute(sql, args)]

    # ------------------------------------------------------------------ traffic
    def upsert_traffic(self, bucket: float, total: int, forwarded: int, denied: int, attacks: int, flows: int,
                       by_type: dict[str, int]) -> None:
        row = self.conn.execute("SELECT total, forwarded, denied, attacks, flows, by_type FROM traffic WHERE bucket=?",
                                (bucket,)).fetchone()
        if row:
            merged = json.loads(row["by_type"])
            for k, v in by_type.items():
                merged[k] = merged.get(k, 0) + v
            self.conn.execute(
                "UPDATE traffic SET total=?, forwarded=?, denied=?, attacks=?, flows=?, by_type=? WHERE bucket=?",
                (row["total"] + total, row["forwarded"] + forwarded, row["denied"] + denied, row["attacks"] + attacks,
                 row["flows"] + flows, json.dumps(merged), bucket))
        else:
            self.conn.execute("INSERT INTO traffic VALUES (?,?,?,?,?,?,?)",
                              (bucket, total, forwarded, denied, attacks, flows, json.dumps(by_type)))

    def timeline(self, since_ts: float, bucket_s: int = 10) -> list[dict[str, Any]]:
        out: dict[float, dict] = {}
        for r in self.conn.execute("SELECT * FROM traffic WHERE bucket >= ? ORDER BY bucket", (since_ts,)):
            b = (r["bucket"] // bucket_s) * bucket_s
            cur = out.setdefault(b, {"t": b, "total": 0, "forwarded": 0, "denied": 0, "attacks": 0, "flows": 0, "by_type": {}})
            for k in ("total", "forwarded", "denied", "attacks", "flows"):
                cur[k] += r[k]
            for k, v in json.loads(r["by_type"]).items():
                cur["by_type"][k] = cur["by_type"].get(k, 0) + v
        return list(out.values())

    # ------------------------------------------------------------------ summaries
    def summary(self, since_ts: float | None = None) -> dict[str, Any]:
        since = since_ts or 0.0
        q = self.conn.execute
        by_type = {r[0]: {"alerts": r[1], "hits": r[2]} for r in q(
            "SELECT attack_type, COUNT(*), SUM(count) FROM alerts WHERE last_seen >= ? GROUP BY attack_type", (since,))}
        by_sev = {r[0]: r[1] for r in q("SELECT severity, COUNT(*) FROM alerts WHERE last_seen >= ? GROUP BY severity", (since,))}
        by_status = {r[0]: r[1] for r in q("SELECT status, COUNT(*) FROM alerts WHERE last_seen >= ? GROUP BY status", (since,))}
        top_ips = [{"src_ip": r[0], "alerts": r[1], "hits": r[2], "types": (r[3] or "").split(","), "last_seen": r[4]}
                   for r in q("SELECT src_ip, COUNT(*), SUM(count), GROUP_CONCAT(DISTINCT attack_type), MAX(last_seen) "
                              "FROM alerts WHERE last_seen >= ? GROUP BY src_ip ORDER BY SUM(count) DESC LIMIT 10", (since,))]
        totals = q("SELECT COUNT(*), COALESCE(SUM(count),0) FROM alerts WHERE last_seen >= ?", (since,)).fetchone()
        n_actions = q("SELECT COUNT(*) FROM actions WHERE ts >= ?", (since,)).fetchone()[0]
        return {"alerts": totals[0], "hits": totals[1], "actions": n_actions, "by_type": by_type,
                "by_severity": by_sev, "by_status": by_status, "top_sources": top_ips}

    def close(self) -> None:
        for fh in (self._alerts_fh, self._actions_fh):
            if fh:
                fh.close()
        self.conn.close()
