"""Data types exchanged between AEGIS components.

Flow of one HTTP request through the IDPS:

    RequestEvent --features--> Verdict --(attack?)--> Alert --(IPS)--> ResponseAction(s)
                                                                  \\-> GatewayDecision (forward / drop)
"""
from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

from aegis.core.textutil import extract_username


def new_id() -> str:
    return uuid.uuid4().hex[:16]


def _clip(text: str | None, n: int) -> str:
    text = text or ""
    return text if len(text) <= n else text[: n - 1] + "…"


@dataclass
class RequestEvent:
    """One HTTP request observed by the sensor (the IDPS gateway)."""

    src_ip: str
    method: str
    path: str
    query: str = ""
    body: str = ""
    headers: dict[str, str] = field(default_factory=dict)   # lower-case header names
    src_port: int = 0
    ts: float = field(default_factory=time.time)
    id: str = field(default_factory=new_id)
    username: str | None = None
    # Lab-only ground truth, sent by our own traffic generators in X-Lab-Truth-* headers.
    # Used to label the dataset and to score the demo. NEVER used as a detection feature.
    truth_label: str | None = None
    truth_campaign: str | None = None
    truth_variant: str | None = None

    def __post_init__(self) -> None:
        self.method = (self.method or "GET").upper()
        self.path = self.path or "/"
        if self.username is None:
            self.username = extract_username(self.method, self.path, self.content_type, self.body)

    @property
    def user_agent(self) -> str:
        return self.headers.get("user-agent", "")

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "")

    @property
    def target(self) -> str:
        return self.path + ("?" + self.query if self.query else "")

    def summary(self, max_len: int = 300) -> dict[str, Any]:
        """Short, display-safe description (payloads are truncated, never interpreted)."""
        return {
            "id": self.id,
            "ts": self.ts,
            "src_ip": self.src_ip,
            "method": self.method,
            "path": _clip(self.path, max_len),
            "query": _clip(self.query, max_len),
            "body": _clip(self.body, max_len),
            "user_agent": _clip(self.user_agent, 160),
            "username": self.username,
        }

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Verdict:
    """Result of the detection engine for one event."""

    is_attack: bool
    label: str                                   # "benign", an attack label or "anomaly"
    confidence: float                            # 0..1
    severity: str = "info"
    sources: list[str] = field(default_factory=list)          # e.g. ["ml", "signature:SIG-1001"]
    ml_label: str | None = None
    ml_proba: dict[str, float] = field(default_factory=dict)
    anomaly_score: float | None = None
    anomaly_threshold: float | None = None
    signature_hits: list[dict] = field(default_factory=list)
    explanation: list[dict] = field(default_factory=list)     # [{feature, value, contribution, description}]
    latency_ms: float = 0.0                      # detection time for this event

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Alert:
    """A security alert shown in the SOC. Repeated hits are aggregated into one alert."""

    ts: float                                    # first seen
    src_ip: str
    attack_type: str
    severity: str
    confidence: float
    plane: str = "http"                          # http | network
    sources: list[str] = field(default_factory=list)
    count: int = 1
    last_seen: float = 0.0
    dst: str = ""                                # e.g. "/login" or "10.0.0.5:22"
    method: str = ""
    path: str = ""
    query: str = ""
    body: str = ""
    user_agent: str = ""
    username: str | None = None
    request_id: str = ""
    explanation: list[dict] = field(default_factory=list)
    signature_hits: list[dict] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)          # actions taken / recommended
    enforced: bool = False                       # True when the IPS actually applied them
    mode: str = "ips"
    status: str = "new"                          # new | acknowledged | closed | false_positive
    notes: str = ""
    truth_label: str | None = None               # lab ground truth (demo scoring only)
    details: dict[str, Any] = field(default_factory=dict)     # ml probabilities, anomaly score, latency ...
    id: int | None = None

    def __post_init__(self) -> None:
        if not self.last_seen:
            self.last_seen = self.ts

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ResponseAction:
    """One prevention action decided by the IPS (enforced) or recommended (IDS mode)."""

    action: str                                  # block_ip | unblock_ip | drop_request | rate_limit | lock_account | firewall_rule
    target: str                                  # IP address or username
    reason: str = ""
    ttl_s: float | None = None
    alert_id: int | None = None
    enforced: bool = True
    mode: str = "ips"
    details: dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)
    id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GatewayDecision:
    """What the gateway must do with the current request."""

    forward: bool = True
    status: int = 200                            # HTTP status to return when not forwarded
    reason: str = ""
    verdict: Verdict | None = None
    alert_id: int | None = None
    actions: list[ResponseAction] = field(default_factory=list)
    stage: str = "inspect"                       # blocked_ip | rate_limited | account_locked | inspect
    action_header: str = ""                      # value of the X-Aegis-Action response header
    features: dict[str, float] | None = None     # features computed for this request (kept for capture)
    started: float = 0.0                         # perf_counter() when inspection started


@dataclass
class FlowEvent:
    """One network flow (CICFlowMeter-style) observed by the network sensor or replayed from a dataset."""

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    features: dict[str, float]
    ts: float = field(default_factory=time.time)
    id: str = field(default_factory=new_id)
    truth_label: str | None = None
    source: str = "live"                         # live | real:<iface> | replay:<dataset>
    # context for the SOC (never used as model features): process name/pid, server name (DNS/TLS SNI),
    # interface, direction (outbound/inbound) ...
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
