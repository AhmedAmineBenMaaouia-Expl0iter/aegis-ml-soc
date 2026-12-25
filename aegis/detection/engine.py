"""The detection engine: fuses three complementary detectors into one verdict.

HTTP plane, for every request:
  1. Signatures      - known malicious patterns (fast, precise, but only what is written).
  2. Supervised ML   - recognises the attack classes it was trained on, including
                       behavioural ones (brute force, floods, scans) and obfuscated payloads.
  3. Anomaly model   - consulted only when 1 and 2 say "benign": flags traffic that
                       does not look like normal traffic (possible zero-day).

When signatures and ML agree, confidence increases. The final label decides the
IPS playbook (what to block) and the severity shown in the SOC.

Network plane, for every flow: supervised flow classifier, then anomaly model.
"""
from __future__ import annotations

import math
import time

from aegis.core.models import FlowEvent, RequestEvent, Verdict
from aegis.core.taxonomy import ANOMALY, BENIGN, SEVERITY_ORDER, info, severity_rank
from aegis.detection.ml import PlaneDetector
from aegis.detection.signatures import SignatureEngine


def _anomaly_confidence(score: float, threshold: float) -> float:
    """Map how far above the threshold the anomaly score is to a 0.5-0.99 confidence."""
    scale = max(abs(threshold), 1e-6)
    return round(min(0.99, 0.5 + 0.5 * (1.0 - math.exp(-(score - threshold) / scale))), 4)


def _severity_for(label: str, confidence: float) -> str:
    sev = info(label)["severity"]
    if confidence < 0.6 and severity_rank(sev) > 1:            # weak evidence: one level lower
        sev = SEVERITY_ORDER[severity_rank(sev) - 1]
    return sev


class DetectionEngine:
    def __init__(self, *, signatures: SignatureEngine | None = None, http: PlaneDetector | None = None,
                 network: PlaneDetector | None = None, real: PlaneDetector | None = None,
                 signatures_enabled: bool = True, anomaly_enabled: bool = True, explain_top_k: int = 5) -> None:
        self.signatures = signatures
        self.http = http
        self.network = network
        self.real = real            # normality model of THIS PC (learnt from its real traffic)
        self.signatures_enabled = signatures_enabled and signatures is not None
        self.anomaly_enabled = anomaly_enabled
        self.explain_top_k = explain_top_k

    # ------------------------------------------------------------------ HTTP
    def inspect_http(self, event: RequestEvent, features: dict[str, float]) -> Verdict:
        t0 = time.perf_counter()
        hits = self.signatures.match(event) if self.signatures_enabled else []
        ml_label, ml_conf, proba = None, 0.0, {}
        if self.http is not None and self.http.available:
            ml_label, ml_conf, proba = self.http.predict(features)

        label, conf, sources = BENIGN, 0.0, []
        if ml_label and ml_label != BENIGN:
            label, conf = ml_label, ml_conf
            sources.append("ml")
        if hits:
            top = max(hits, key=lambda h: (severity_rank(h["severity"]), h["confidence"]))
            sources.extend(f"signature:{h['id']}" for h in hits)
            if label == BENIGN:
                label, conf = top["label"], float(top["confidence"])
            elif top["label"] == label:                              # two independent detectors agree
                conf = min(0.999, 1.0 - (1.0 - conf) * (1.0 - float(top["confidence"])))

        anomaly_score = anomaly_thr = None
        if label == BENIGN and self.anomaly_enabled and self.http is not None and self.http.anomaly_available:
            anomaly_score, anomaly_thr, is_anom = self.http.anomaly(features)
            if is_anom:
                label, conf = ANOMALY, _anomaly_confidence(anomaly_score, anomaly_thr)
                sources.append("anomaly")

        is_attack = label != BENIGN
        return Verdict(
            is_attack=is_attack, label=label, confidence=round(float(conf if is_attack else (ml_conf or 1.0)), 4),
            severity=_severity_for(label, conf) if is_attack else "info", sources=sources,
            ml_label=ml_label, ml_proba={k: round(v, 4) for k, v in proba.items()},
            anomaly_score=None if anomaly_score is None else round(anomaly_score, 5),
            anomaly_threshold=None if anomaly_thr is None else round(anomaly_thr, 5),
            signature_hits=hits, latency_ms=(time.perf_counter() - t0) * 1000.0,
        )

    # ------------------------------------------------------------------ network
    def inspect_flow(self, flow: FlowEvent) -> Verdict:
        t0 = time.perf_counter()
        label, conf, proba, ml_label = BENIGN, 0.0, {}, None
        sources: list[str] = []
        if self.network is not None and self.network.available:
            ml_label, conf, proba = self.network.predict(flow.features)
            if ml_label != BENIGN:
                label = ml_label
                sources.append("ml")
        anomaly_score = anomaly_thr = None
        # real flows of this PC are compared with THIS PC's normal behaviour when that model exists
        det = self.real if (flow.source.startswith("real:") and self.real is not None
                            and self.real.anomaly_available) else self.network
        if label == BENIGN and self.anomaly_enabled and det is not None and det.anomaly_available:
            anomaly_score, anomaly_thr, is_anom = det.anomaly(flow.features)
            if is_anom:
                label, conf = ANOMALY, _anomaly_confidence(anomaly_score, anomaly_thr)
                sources.append("anomaly:pc-baseline" if det is self.real else "anomaly")
        is_attack = label != BENIGN
        return Verdict(
            is_attack=is_attack, label=label, confidence=round(float(conf if is_attack else (conf or 1.0)), 4),
            severity=_severity_for(label, conf) if is_attack else "info", sources=sources, ml_label=ml_label,
            ml_proba={k: round(v, 4) for k, v in proba.items()},
            anomaly_score=None if anomaly_score is None else round(anomaly_score, 5),
            anomaly_threshold=None if anomaly_thr is None else round(anomaly_thr, 5),
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )

    # ------------------------------------------------------------------ explanations
    def explain(self, plane: str, features: dict[str, float], verdict: Verdict) -> list[dict]:
        if "anomaly:pc-baseline" in verdict.sources:
            plane = "real"
        detector = {"http": self.http, "network": self.network, "real": self.real}.get(plane)
        if detector is None or not ({"ml", "anomaly", "anomaly:pc-baseline"} & set(verdict.sources)):
            return []
        return detector.explain(features, verdict.label, self.explain_top_k)

    def describe(self) -> dict:
        return {
            "signatures": len(self.signatures) if self.signatures_enabled and self.signatures else 0,
            "anomaly_enabled": self.anomaly_enabled,
            "http": self.http.describe() if self.http else None,
            "network": self.network.describe() if self.network else None,
            "real": self.real.describe() if self.real else None,
        }
