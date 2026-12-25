"""Loading the trained models into the IDPS and using them on live traffic.

The training engine (:mod:`aegis.ml`) exports, for each plane (``http`` and
``network``), in ``models/<plane>/``:

* ``best_model.joblib``    - the selected SUPERVISED classifier (knows the attack classes)
* ``anomaly_model.joblib`` - the selected UNSUPERVISED novelty detector, trained on
  normal traffic only (flags behaviour that does not look normal: zero-day candidates)
* ``model_card.json``      - metrics, thresholds and the SHA-256 of both files

Integrity: model files are Python pickles, which can execute code when loaded. Before
unpickling, :func:`aegis.ml.export.load_plane` checks each file's SHA-256 against the
model card - a tampered model file is refused.

Decision rule (same as in training, see :mod:`aegis.ml.export`):
  P(attack) = 1 - P(benign); the request/flow is an attack when P(attack) >= threshold
  (threshold tuned on validation data to respect the false-positive budget), and the
  attack type is then the most probable attack class.

Explaining by occlusion: each feature is in turn replaced by its normal (benign median)
value and the model is asked again; the features whose "normalisation" lowers P(attack)
the most are the ones that made the model raise the alert. Works with any model.
"""
from __future__ import annotations

import copy
import logging
from typing import Any

from aegis.config import resolve_path
from aegis.core.taxonomy import BENIGN
from aegis.features.flow_schema import model_ready
from aegis.features.http import FEATURE_DESCRIPTIONS

log = logging.getLogger("aegis.detection.ml")


def _flow_descriptions() -> dict[str, str]:
    try:
        from aegis.datasets.cic import FLOW_FEATURE_DESCRIPTIONS
        return FLOW_FEATURE_DESCRIPTIONS
    except Exception:  # noqa: BLE001
        return {}


class PlaneDetector:
    """The supervised + anomaly models of one plane (``http`` or ``network``)."""

    def __init__(self, plane: str, supervised: dict | None, anomaly: dict | None, card: dict | None = None) -> None:
        self.plane = plane
        self.supervised = supervised
        self.anomaly_model = anomaly
        self.card = card or {}
        self._flow_desc: dict[str, str] | None = None

    # ------------------------------------------------------------------ loading
    @classmethod
    def from_config(cls, config: dict, plane: str) -> "PlaneDetector":
        det = config["detection"]
        root = resolve_path(det.get("models_dir", "models"))
        sup = ano = card = None
        try:
            from aegis.ml.export import load_plane
            loaded = load_plane(plane, models_root=root, verify=True)
            sup, ano, card = loaded["supervised"], loaded["anomaly"], loaded["card"]
        except Exception as exc:  # noqa: BLE001 - a broken/tampered model must not kill the IDPS
            log.error("could not load the %s models from %s: %s", plane, root / plane, exc)
        if not det.get("ml_enabled", True):
            sup = None
        if not det.get("anomaly_enabled", True):
            ano = None
        if sup is not None and det.get("ml_threshold") is not None:
            sup = dict(sup, threshold=float(det["ml_threshold"]))
        if ano is not None and det.get("anomaly_threshold") is not None:
            ano = dict(ano, threshold=float(det["anomaly_threshold"]))
        return cls(plane, sup, ano, card)

    @property
    def available(self) -> bool:
        return self.supervised is not None

    @property
    def anomaly_available(self) -> bool:
        return self.anomaly_model is not None

    def _prepare(self, features: dict[str, float]) -> dict[str, float]:
        return model_ready(features) if self.plane in ("network", "real") else features

    # ------------------------------------------------------------------ inference
    def predict(self, features: dict[str, float]) -> tuple[str, float, dict[str, float]]:
        """Return (label, confidence, class probabilities)."""
        from aegis.ml.export import classify
        r = classify(self.supervised, [self._prepare(features)])[0]
        return str(r["label"]), float(r["confidence"]), {k: float(v) for k, v in r["proba"].items()}

    def anomaly(self, features: dict[str, float]) -> tuple[float, float, bool]:
        """Return (anomaly score, threshold, is_anomalous). Higher score = more unusual."""
        from aegis.ml.export import anomaly_score
        score = float(anomaly_score(self.anomaly_model, [self._prepare(features)])[0])
        thr = float(self.anomaly_model["threshold"])
        return score, thr, score >= thr

    def explain(self, features: dict[str, float], label: str, top_k: int = 5) -> list[dict]:
        from aegis.ml.export import explain
        art = self.anomaly_model if label == "anomaly" else self.supervised
        if art is None:
            return []
        try:
            items = explain(art, self._prepare(features), top_k=top_k)
        except Exception as exc:  # noqa: BLE001
            log.debug("explanation failed: %s", exc)
            return []
        out = []
        for it in items:
            name = it["feature"]
            if self.plane == "http":
                en, fr = FEATURE_DESCRIPTIONS.get(name, (name, name))
            else:
                if self._flow_desc is None:
                    self._flow_desc = _flow_descriptions()
                en = fr = self._flow_desc.get(name, name)
            out.append({"feature": name, "value": round(float(it["value"]), 4),
                        "baseline": round(float(it["baseline"]), 4),
                        "contribution": round(float(it["contribution"]), 4),
                        "description": en, "description_fr": fr})
        return out

    # ------------------------------------------------------------------ description
    @staticmethod
    def _summary(art: dict | None) -> dict | None:
        if art is None:
            return None
        return {"name": art.get("name"), "display_name": art.get("display_name", art.get("name")),
                "kind": art.get("kind"), "plane": art.get("plane"), "threshold": art.get("threshold"),
                "n_features": len(art.get("feature_names", [])), "classes": art.get("classes"),
                "trained_at": art.get("trained_at"), "dataset": art.get("dataset"),
                "metrics": copy.deepcopy(art.get("metrics", {}))}

    def describe(self) -> dict[str, Any]:
        return {"plane": self.plane, "supervised": self._summary(self.supervised),
                "anomaly": self._summary(self.anomaly_model)}


__all__ = ["PlaneDetector", "BENIGN"]
