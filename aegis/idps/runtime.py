"""AegisRuntime: the brain of the IDPS, shared by every sensor and the SOC.

    sensors (HTTP gateway, honeyports, flow sensor)
        -> features -> detection engine -> verdict
        -> alert manager (aggregation, store, live bus)
        -> response engine (playbooks: drop / block / rate-limit / lock)
        -> metrics (counters, latency, lab ground-truth scoring)

Everything runs on one asyncio event loop, so no locks are needed. The SOC
dashboard (``aegis.soc``) and the AI assistant read the same runtime object.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from collections import Counter, deque
from typing import Any

from aegis import __version__
from aegis.config import load_config, resolve_path
from aegis.core.models import Alert, FlowEvent, GatewayDecision, RequestEvent, ResponseAction, Verdict
from aegis.core.taxonomy import BENIGN, PORT_SCAN, info
from aegis.detection.engine import DetectionEngine
from aegis.detection.ml import PlaneDetector
from aegis.detection.signatures import SignatureEngine
from aegis.events.alerts import AlertManager
from aegis.events.bus import EventBus
from aegis.events.store import EventStore
from aegis.features.http import FeatureExtractor
from aegis.idps.capture import CaptureWriter
from aegis.prevention.accounts import AccountGuard
from aegis.prevention.blocklist import BlockList
from aegis.prevention.enforcers import make_enforcer
from aegis.prevention.ratelimit import RateLimiter
from aegis.prevention.response import ResponseEngine

log = logging.getLogger("aegis.runtime")


def _clip(text: str | None, n: int) -> str:
    text = text or ""
    return text if len(text) <= n else text[: n - 1] + "…"


def _pct(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    return float(s[min(len(s) - 1, int(round(q * (len(s) - 1))))])


class Metrics:
    """Live counters for the SOC + lab ground-truth scoring for the demo."""

    def __init__(self) -> None:
        self.counters: Counter = Counter()
        self.verdicts: Counter = Counter()
        self.latency_ms: deque[float] = deque(maxlen=5000)       # detection time (features + engine)
        self.upstream_ms: deque[float] = deque(maxlen=2000)
        self._per_second: deque[list] = deque(maxlen=120)         # [second, requests]
        self.bucket: dict[str, Any] = self._new_bucket()
        self.truth: dict[str, Counter] = {}                       # truth label -> counters
        self.campaigns: dict[str, dict] = {}                      # truth campaign -> timeline

    @staticmethod
    def _new_bucket() -> dict[str, Any]:
        return {"total": 0, "forwarded": 0, "denied": 0, "attacks": 0, "flows": 0, "by_type": Counter()}

    def tick(self, now: float) -> None:
        sec = int(now)
        if self._per_second and self._per_second[-1][0] == sec:
            self._per_second[-1][1] += 1
        else:
            self._per_second.append([sec, 1])

    def rps(self, window: int = 10, now: float | None = None) -> float:
        now = int(time.time() if now is None else now)
        return round(sum(n for s, n in self._per_second if now - window < s <= now) / window, 2)

    def latency(self) -> dict[str, float]:
        vals = list(self.latency_ms)
        return {"mean": round(sum(vals) / len(vals), 3) if vals else 0.0, "p50": round(_pct(vals, 0.5), 3),
                "p95": round(_pct(vals, 0.95), 3), "p99": round(_pct(vals, 0.99), 3), "n": len(vals)}

    def score_truth(self, event: RequestEvent, verdict: Verdict | None, denied: bool) -> None:
        """Compare the IDPS decision with the lab ground truth (never used for detection)."""
        label = event.truth_label
        if not label:
            return
        c = self.truth.setdefault(label, Counter())
        detected = bool(verdict and verdict.is_attack)
        c["total"] += 1
        c["inspected"] += int(verdict is not None)      # requests refused at the door (banned IP) are not inspected
        c["detected"] += int(detected)
        c["denied"] += int(denied)
        if event.truth_campaign:
            camp = self.campaigns.get(event.truth_campaign)
            if camp is None:
                camp = self.campaigns[event.truth_campaign] = {
                    "label": label, "variant": event.truth_variant, "first_ts": event.ts, "last_ts": event.ts,
                    "requests": 0, "detected": 0, "denied": 0, "first_detect_ts": None, "first_deny_ts": None,
                    "requests_before_detection": None, "src_ips": set()}
            camp["requests"] += 1
            camp["last_ts"] = event.ts
            camp["src_ips"].add(event.src_ip)
            if detected:
                camp["detected"] += 1
                if camp["first_detect_ts"] is None:
                    camp["first_detect_ts"] = event.ts
                    camp["requests_before_detection"] = camp["requests"] - 1
            if denied:
                camp["denied"] += 1
                if camp["first_deny_ts"] is None:
                    camp["first_deny_ts"] = event.ts

    def truth_report(self) -> dict[str, Any]:
        per_label = {}
        for label, c in self.truth.items():
            total = max(1, c["total"])
            inspected = max(1, c.get("inspected", c["total"]))
            key = "false_positive_rate" if label in (BENIGN, f"flow:{BENIGN}") else "detection_rate"
            per_label[label] = {"requests": c["total"], "inspected": c.get("inspected", c["total"]),
                                "detected": c["detected"], "denied": c["denied"],
                                key: round(c["detected"] / inspected, 4), "denied_rate": round(c["denied"] / total, 4)}
        campaigns = []
        for cid, camp in self.campaigns.items():
            if camp["label"] == BENIGN:
                continue
            ttd = None if camp["first_detect_ts"] is None else round(camp["first_detect_ts"] - camp["first_ts"], 3)
            ttb = None if camp["first_deny_ts"] is None else round(camp["first_deny_ts"] - camp["first_ts"], 3)
            campaigns.append({"campaign": cid, "label": camp["label"], "variant": camp["variant"],
                              "requests": camp["requests"], "detected": camp["detected"], "denied": camp["denied"],
                              "time_to_detect_s": ttd, "time_to_block_s": ttb,
                              "requests_before_detection": camp["requests_before_detection"],
                              "src_ips": len(camp["src_ips"])})
        return {"per_label": per_label, "campaigns": sorted(campaigns, key=lambda c: c["campaign"])}

    def snapshot(self) -> dict[str, Any]:
        return {"counters": dict(self.counters), "verdicts": dict(self.verdicts), "rps_10s": self.rps(10),
                "rps_60s": self.rps(60), "detection_latency_ms": self.latency(),
                "upstream_ms_p50": round(_pct(list(self.upstream_ms), 0.5), 3)}


class AegisRuntime:
    def __init__(self, config: dict | None = None, *, mode: str | None = None, load_models: bool = True,
                 capture_path: str | None = None, store: EventStore | None = None) -> None:
        self.config = config or load_config()
        cfg = self.config
        self.mode = (mode or cfg["idps"]["mode"]).lower()
        if self.mode not in ("ids", "ips"):
            raise ValueError("mode must be 'ids' or 'ips'")
        self.started_at = time.time()
        self.version = __version__

        st = cfg["store"]
        self.store = store or EventStore(resolve_path(st["db_path"]), resolve_path(st["alerts_jsonl"]),
                                         resolve_path(st["actions_jsonl"]))
        self.bus = EventBus()
        self.metrics = Metrics()
        self.extractor = FeatureExtractor()

        det = cfg["detection"]
        signatures = None
        if det.get("signatures_enabled", True):
            sig_path = resolve_path(det["signatures_path"])
            signatures = SignatureEngine.from_file(sig_path) if sig_path.exists() else None
        self.http_detector = PlaneDetector.from_config(cfg, "http") if load_models else None
        self.network_detector = PlaneDetector.from_config(cfg, "network") if load_models else None
        self.real_detector = PlaneDetector.from_config(cfg, "real") if load_models else None
        self.engine = DetectionEngine(signatures=signatures, http=self.http_detector, network=self.network_detector,
                                      real=self.real_detector,
                                      signatures_enabled=det.get("signatures_enabled", True),
                                      anomaly_enabled=det.get("anomaly_enabled", True),
                                      explain_top_k=det.get("explain_top_k", 5))

        pv = cfg["prevention"]
        self.blocklist = BlockList(pv["block_ttl_s"], pv["max_block_ttl_s"], pv["escalation_factor"], pv.get("whitelist"))
        rl = pv["rate_limit"]
        self.ratelimiter = RateLimiter(rl["rate"], rl["burst"], rl["ttl_s"])
        self.accounts = AccountGuard(pv["account_lock_s"])
        self.enforcer = make_enforcer(pv.get("firewall"))
        self.response = ResponseEngine(pv, self.blocklist, self.ratelimiter, self.accounts, self.enforcer)
        self.alerts = AlertManager(self.store, self.bus, cfg["alerts"]["aggregation_window_s"])

        self.recent: deque[dict] = deque(maxlen=int(cfg["idps"].get("recent_buffer", 5000)))
        self.recent_flows: deque[dict] = deque(maxlen=5000)       # real-traffic flows for the SOC
        self.ip_stats: dict[str, dict] = {}
        self._honeyport_hits: dict[str, deque] = {}
        self._ignore_initiators = {ip for ip in cfg.get("network", {}).get("ignore_initiators", [])}

        cap = cfg["idps"]["capture"]
        path = capture_path or (cap["path"] if cap.get("enabled") else None)
        self.capture = CaptureWriter(resolve_path(path), resolve_path(cap["network_path"]),
                                     cap.get("max_body_chars", 2048)) if path else None

        self.assistant = None            # set by the SOC server (aegis.soc)
        self.flow_sensor = None          # set by the service when the lab (loopback) flow sensor runs
        self.real_sensor = None          # set by the service when the real-traffic sensor runs
        self._last_bucket_flush = time.time()
        self._last_stats_publish = 0.0

    # ================================================================== HTTP plane
    def precheck(self, src_ip: str, now: float | None = None) -> GatewayDecision | None:
        """Cheap checks done BEFORE reading the request: banned or rate-limited source."""
        if self.mode != "ips":
            return None
        now = time.time() if now is None else now
        if self.blocklist.is_blocked(src_ip, now):
            return GatewayDecision(forward=False, status=403, reason="source IP blocked by AEGIS IPS",
                                   stage="blocked_ip", action_header="blocked")
        if not self.ratelimiter.allow(src_ip, now):
            return GatewayDecision(forward=False, status=429, reason="rate limited by AEGIS IPS",
                                   stage="rate_limited", action_header="rate_limited")
        return None

    def inspect_request(self, event: RequestEvent) -> GatewayDecision:
        """Full inspection of one request: features -> verdict -> alert -> response decision."""
        t0 = time.perf_counter()
        features = self.extractor.extract(event)
        verdict = self.engine.inspect_http(event, features)
        verdict.latency_ms = (time.perf_counter() - t0) * 1000.0     # detection time incl. feature extraction
        decision = GatewayDecision(forward=True, verdict=verdict, features=features, started=t0)

        if self.mode == "ips" and event.username and self.accounts.is_locked(event.username, event.ts):
            self.accounts.refuse(event.username)
            decision.forward, decision.status, decision.stage = False, 423, "account_locked"
            decision.reason, decision.action_header = f"account {event.username!r} temporarily locked", "account_locked"

        if verdict.is_attack:
            alert = self._raise_http_alert(event, verdict, features)
            drop, header, actions, names = self.response.decide(
                src_ip=event.src_ip, label=verdict.label, mode=self.mode, plane="http",
                username=event.username, alert_id=alert.id, reason=f"{verdict.label} from {event.src_ip}", now=event.ts)
            self._apply_actions(alert, actions, names)
            decision.alert_id = alert.id
            decision.actions = actions
            if drop and decision.forward:
                decision.forward, decision.status, decision.stage = False, 403, "inspect"
                decision.reason = f"{info(verdict.label)['name']} detected"
                decision.action_header = header or "dropped"
        return decision

    def complete_request(self, event: RequestEvent, decision: GatewayDecision | None, status: int,
                         resp_bytes: int = 0, upstream_ms: float = 0.0) -> None:
        """Called once the answer is known (forwarded or denied)."""
        now = time.time()
        denied = decision is not None and not decision.forward
        verdict = decision.verdict if decision else None
        if decision is not None and decision.features is not None:
            self.extractor.observe_response(event, status)
        m = self.metrics
        m.tick(now)
        m.counters["requests"] += 1
        m.bucket["total"] += 1
        if denied:
            m.counters[f"denied_{decision.stage}"] += 1
            m.counters["denied"] += 1
            m.bucket["denied"] += 1
        else:
            m.counters["forwarded"] += 1
            m.bucket["forwarded"] += 1
            if upstream_ms:
                m.upstream_ms.append(upstream_ms)
        if verdict is not None:
            m.latency_ms.append(verdict.latency_ms)
            m.verdicts[verdict.label] += 1
            if verdict.is_attack:
                m.bucket["attacks"] += 1
                m.bucket["by_type"][verdict.label] += 1
        m.score_truth(event, verdict, denied)

        st = self.ip_stats.get(event.src_ip)
        if st is None:
            if len(self.ip_stats) > 20000:
                self._prune_ip_stats(now)
            st = self.ip_stats[event.src_ip] = {"first_seen": event.ts, "requests": 0, "denied": 0,
                                                 "attacks": Counter(), "statuses": Counter(), "paths": Counter()}
        st["last_seen"] = event.ts
        st["requests"] += 1
        st["denied"] += int(denied)
        st["statuses"][status] += 1
        if len(st["paths"]) < 50 or event.path in st["paths"]:
            st["paths"][_clip(event.path, 80)] += 1
        if verdict is not None and verdict.is_attack:
            st["attacks"][verdict.label] += 1

        self.recent.append({
            "id": event.id, "ts": event.ts, "src_ip": event.src_ip, "method": event.method,
            "target": _clip(event.target, 160), "status": status, "denied": denied,
            "stage": decision.stage if denied else "", "label": verdict.label if verdict else "",
            "confidence": verdict.confidence if verdict else None,
            "latency_ms": round(verdict.latency_ms, 3) if verdict else None, "alert_id": decision.alert_id if decision else None,
        })
        if self.capture is not None and decision is not None and decision.features is not None:
            self.capture.write_request(event, decision.features, status, resp_bytes, upstream_ms)

    def _raise_http_alert(self, event: RequestEvent, verdict: Verdict, features: dict[str, float]) -> Alert:
        mitre = list(info(verdict.label)["mitre"])
        for hit in verdict.signature_hits:
            for t in hit.get("mitre", []):
                if t not in mitre:
                    mitre.append(t)
        alert = Alert(
            ts=event.ts, src_ip=event.src_ip, attack_type=verdict.label, severity=verdict.severity,
            confidence=verdict.confidence, plane="http", sources=list(verdict.sources), dst=_clip(event.path, 120),
            method=event.method, path=_clip(event.path, 300), query=_clip(event.query, 600), body=_clip(event.body, 600),
            user_agent=_clip(event.user_agent, 200), username=event.username, request_id=event.id,
            signature_hits=verdict.signature_hits, mitre=mitre, mode=self.mode, truth_label=event.truth_label,
            details=self._verdict_details(verdict, event.truth_campaign),
        )
        if not self._aggregates(alert):
            alert.explanation = self.engine.explain("http", features, verdict)
            verdict.explanation = alert.explanation
        stored, _ = self.alerts.raise_alert(alert)
        return stored

    @staticmethod
    def _verdict_details(verdict: Verdict, campaign: str | None = None) -> dict:
        top = sorted(verdict.ml_proba.items(), key=lambda kv: -kv[1])[:3]
        d = {"ml_label": verdict.ml_label, "ml_top3": top, "anomaly_score": verdict.anomaly_score,
             "anomaly_threshold": verdict.anomaly_threshold, "detection_ms": round(verdict.latency_ms, 3)}
        if campaign:
            d["truth_campaign"] = campaign
        return d

    def _aggregates(self, alert: Alert) -> bool:
        current = self.alerts._open.get((alert.src_ip, alert.attack_type, alert.plane))  # noqa: SLF001
        return bool(current and current.status not in ("closed", "false_positive")
                    and alert.ts - current.last_seen <= self.alerts.window_s)

    def _apply_actions(self, alert: Alert, actions: list[ResponseAction], names: list[str]) -> None:
        changed = False
        for name in names:
            if name not in alert.actions:
                alert.actions.append(name)
                changed = True
        if self.mode == "ips" and names and not alert.enforced:
            alert.enforced, changed = True, True
        for act in actions:
            act.alert_id = alert.id
            self.store.insert_action(act)
            self.metrics.counters[f"action_{act.action}"] += 1
            self.bus.publish("action", act.to_dict())
        if changed:
            self.alerts.touch(alert)

    # ================================================================== network plane
    def on_honeyport(self, src_ip: str, src_port: int, dst_port: int, now: float | None = None) -> bool:
        """A connection reached a decoy port.

        Returns True when the decoy may answer this connection (the source was not banned
        yet: answering once keeps the deception credible), False when it must be closed at
        once (IPS mode, source already banned). The ban decided here applies to the source's
        NEXT connections, on every port and on the HTTP gateway.
        """
        now = time.time() if now is None else now
        self.metrics.counters["honeyport_hits"] += 1
        if self.capture is not None:
            self.capture.write_network(src_ip, src_port, dst_port, "honeyport", now)
        if self.mode == "ips" and self.blocklist.is_blocked(src_ip, now):
            self.metrics.counters["denied_honeyport"] += 1
            return False
        hits = self._honeyport_hits.setdefault(src_ip, deque())
        hits.append((now, dst_port))
        while hits and now - hits[0][0] > 60:
            hits.popleft()
        ports = sorted({p for _, p in hits})
        conf = min(0.99, 0.9 + 0.03 * (len(ports) - 1))
        severity = "high" if len(ports) >= 3 else "medium"
        alert = Alert(ts=now, src_ip=src_ip, attack_type=PORT_SCAN, severity=severity, confidence=conf, plane="network",
                      sources=["honeyport"], dst=f"127.0.0.1:{dst_port}",
                      signature_hits=[{"id": "HONEYPORT", "msg": f"connection to decoy port {dst_port}",
                                       "label": PORT_SCAN, "severity": severity}],
                      mitre=list(info(PORT_SCAN)["mitre"]), mode=self.mode,
                      details={"decoy_ports_60s": ports})
        stored, _ = self.alerts.raise_alert(alert)
        if stored.details.get("decoy_ports_60s") != ports:
            stored.details["decoy_ports_60s"] = ports
            self.alerts.touch(stored)
        _, _, actions, names = self.response.decide(src_ip=src_ip, label=PORT_SCAN, mode=self.mode, plane="network",
                                                    alert_id=stored.id, reason=f"port scan (decoy ports {ports})", now=now)
        self._apply_actions(stored, actions, names)
        return True

    @staticmethod
    def flow_offender(flow: FlowEvent) -> str:
        """The IP to hold responsible for a malicious flow.

        Lab and inbound flows: the initiator (the attacker opened the connection).
        Real OUTBOUND flows: this PC opened the connection, so the suspect is the REMOTE
        server (e.g. a command-and-control server) - blocking our own address makes no sense.
        """
        if flow.meta.get("direction") == "outbound" and flow.meta.get("remote_ip"):
            return str(flow.meta["remote_ip"])
        return flow.src_ip

    def on_flow(self, flow: FlowEvent) -> Verdict | None:
        """A completed network flow (lab sensor, real-traffic sensor or dataset replay)."""
        if flow.src_ip in self._ignore_initiators:
            self.metrics.counters["flows_ignored"] += 1
            return None
        now = time.time()
        verdict = self.engine.inspect_flow(flow)
        m = self.metrics
        m.counters["flows"] += 1
        m.bucket["flows"] += 1
        if flow.source.startswith("real:"):
            m.counters["real_flows"] += 1
            self.recent_flows.append({
                "ts": now, "src": f"{flow.src_ip}:{flow.src_port}", "dst": f"{flow.dst_ip}:{flow.dst_port}",
                "protocol": flow.protocol, "process": flow.meta.get("process"),
                "server_name": flow.meta.get("server_name"), "direction": flow.meta.get("direction"),
                "packets": int(flow.features.get("Total Fwd Packet", 0) + flow.features.get("Total Bwd packets", 0)),
                "bytes": int(flow.features.get("Total Length of Fwd Packet", 0)
                             + flow.features.get("Total Length of Bwd Packet", 0)),
                "duration_ms": round(flow.features.get("Flow Duration", 0) / 1000, 1),
                # real traffic is never called benign: unflagged flows stay "unlabeled"
                "label": verdict.label if verdict.is_attack else "unlabeled",
                "confidence": verdict.confidence, "flagged": bool(verdict.is_attack),
                "anomaly_score": verdict.anomaly_score})
        if flow.truth_label:
            c = m.truth.setdefault(f"flow:{flow.truth_label}", Counter())
            c["total"] += 1
            c["inspected"] += 1
            c["detected"] += int(verdict.is_attack)
        if not verdict.is_attack:
            return verdict
        m.counters["flow_attacks"] += 1
        m.bucket["attacks"] += 1
        m.bucket["by_type"][verdict.label] += 1
        offender = self.flow_offender(flow)
        details = dict(self._verdict_details(verdict), protocol=flow.protocol, flow_source=flow.source,
                       flow_id=flow.id, flow=f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port}")
        details.update({k: v for k, v in flow.meta.items() if k in ("process", "pid", "server_name", "direction", "iface")})
        alert = Alert(ts=now, src_ip=offender, attack_type=verdict.label, severity=verdict.severity,
                      confidence=verdict.confidence, plane="network", sources=list(verdict.sources),
                      dst=f"{flow.dst_ip}:{flow.dst_port}", mitre=list(info(verdict.label)["mitre"]), mode=self.mode,
                      truth_label=flow.truth_label, details=details)
        if not self._aggregates(alert):
            alert.explanation = self.engine.explain("network", flow.features, verdict)
        stored, _ = self.alerts.raise_alert(alert)
        _, _, actions, names = self.response.decide(src_ip=offender, label=verdict.label, mode=self.mode,
                                                    plane="network", alert_id=stored.id,
                                                    reason=f"{verdict.label} flow involving {offender}", now=now)
        self._apply_actions(stored, actions, names)
        return verdict

    # ================================================================== analyst controls
    def set_mode(self, mode: str) -> str:
        mode = mode.lower()
        if mode not in ("ids", "ips"):
            raise ValueError("mode must be 'ids' or 'ips'")
        if mode != self.mode:
            self.mode = mode
            self.bus.publish("mode", {"mode": mode})
            log.warning("IDPS mode switched to %s", mode.upper())
        return self.mode

    def manual_block(self, ip: str, ttl_s: float | None = None, reason: str = "manual block by analyst",
                     source: str = "manual") -> dict | None:
        ipaddress.ip_address(ip)                                    # raises ValueError on bad input
        entry = self.blocklist.block(ip, ttl_s or self.blocklist.default_ttl, reason, source=source)
        if entry is None:
            return None
        details = self.enforcer.on_block(ip, entry.ttl_s)
        act = ResponseAction("block_ip", ip, reason, entry.ttl_s, None, True, self.mode, dict(details, source=source))
        self.store.insert_action(act)
        self.bus.publish("action", act.to_dict())
        return entry.to_dict()

    def manual_unblock(self, ip: str, reason: str = "unblocked by analyst") -> bool:
        removed = self.blocklist.unblock(ip)
        self.ratelimiter.unlimit(ip)
        if removed:
            details = self.enforcer.on_unblock(ip)
            act = ResponseAction("unblock_ip", ip, reason, None, None, True, self.mode, details)
            self.store.insert_action(act)
            self.bus.publish("action", act.to_dict())
        return removed

    def unlock_account(self, username: str) -> bool:
        ok = self.accounts.unlock(username)
        if ok:
            act = ResponseAction("unlock_account", username, "unlocked by analyst", None, None, True, self.mode, {})
            self.store.insert_action(act)
            self.bus.publish("action", act.to_dict())
        return ok

    def ip_activity(self, ip: str) -> dict:
        st = self.ip_stats.get(ip)
        out = {"ip": ip, "blocked": self.blocklist.get(ip).to_dict() if self.blocklist.get(ip) else None,
               "rate_limited": self.ratelimiter.is_limited(ip), "offenses_5min": self.response.offenses(ip)}
        if st:
            out.update({"first_seen": st["first_seen"], "last_seen": st.get("last_seen"), "requests": st["requests"],
                        "denied": st["denied"], "attacks": dict(st["attacks"]),
                        "statuses": {str(k): v for k, v in st["statuses"].items()},
                        "top_paths": st["paths"].most_common(10)})
        out["recent_requests"] = [r for r in list(self.recent)[-500:] if r["src_ip"] == ip][-20:]
        out["alerts"] = self.store.list_alerts(20, src_ip=ip)
        return out

    def _prune_ip_stats(self, now: float) -> None:
        for ip in [ip for ip, s in self.ip_stats.items() if now - s.get("last_seen", s["first_seen"]) > 3600]:
            del self.ip_stats[ip]

    # ================================================================== status & housekeeping
    def status(self) -> dict:
        now = time.time()
        return {
            "version": self.version, "mode": self.mode, "started_at": self.started_at,
            "uptime_s": round(now - self.started_at, 1), "metrics": self.metrics.snapshot(),
            "blocked_ips": len(self.blocklist.active(now)), "rate_limited_ips": len(self.ratelimiter.active(now)),
            "locked_accounts": len(self.accounts.active(now)), "detection": self.engine.describe(),
            "capture": {"enabled": self.capture is not None, "records": self.capture.records if self.capture else 0},
            "flow_sensor": self.flow_sensor.stats() if self.flow_sensor is not None else None,
            "real_sensor": self.real_sensor.stats() if self.real_sensor is not None else None,
            "enforcer": {"name": self.enforcer.name, "dry_run": self.enforcer.dry_run},
            "assistant": getattr(self.assistant, "provider", None),
            "alerts_created": self.alerts.created, "sse_clients": self.bus.subscribers,
        }

    def housekeeping(self, now: float | None = None) -> None:
        """Run about once per second by :meth:`run_periodic`."""
        now = time.time() if now is None else now
        self.alerts.flush()
        for entry in self.blocklist.purge(now):
            details = self.enforcer.on_unblock(entry.ip)
            act = ResponseAction("unblock_ip", entry.ip, "ban expired", None, entry.alert_id, True, self.mode,
                                 dict(details, expired=True))
            self.store.insert_action(act)
            self.bus.publish("action", act.to_dict())
        if now - self._last_bucket_flush >= 10:
            b = self.metrics.bucket
            if b["total"] or b["flows"]:
                bucket_ts = float(int(self._last_bucket_flush // 10) * 10)
                self.store.upsert_traffic(bucket_ts, b["total"], b["forwarded"], b["denied"], b["attacks"], b["flows"],
                                          dict(b["by_type"]))
            self.metrics.bucket = Metrics._new_bucket()
            self._last_bucket_flush = now
        if now - self._last_stats_publish >= 2:
            self._last_stats_publish = now
            snap = self.metrics.snapshot()
            snap.update({"mode": self.mode, "blocked_ips": len(self.blocklist.active(now))})
            self.bus.publish("stats", snap)
        if self.capture is not None:
            self.capture.flush()

    async def run_periodic(self, interval: float = 1.0) -> None:
        while True:
            try:
                self.housekeeping()
            except Exception:  # noqa: BLE001 - housekeeping must never die
                log.exception("housekeeping failed")
            await asyncio.sleep(interval)

    def close(self) -> None:
        try:
            self.housekeeping()
        finally:
            if self.capture is not None:
                self.capture.close()
            self.store.close()
