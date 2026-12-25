"""Export of the selected models for the IDPS, and helpers to use them.

Files written for a plane (``http``, ``network`` or ``benchmark``)::

    models/<plane>/best_model.joblib     supervised classifier artifact
    models/<plane>/anomaly_model.joblib  anomaly (zero-day) detector artifact
    models/<plane>/model_card.json       JSON summary for the SOC dashboard

An *artifact* is a plain dict (``format = "aegis-model/1"``)::

    kind            "supervised" | "anomaly"
    plane, name, display_name
    estimator       CPU-ready fitted model (XGBoost switched to device="cpu",
                    PyTorch models already folded into numpy, n_jobs=1)
    feature_names   exact feature order expected by the estimator
    classes         supervised only: class names, index-aligned with predict_proba columns
    threshold       supervised: minimum P(attack); anomaly: minimum anomaly score
    threshold_info  how the threshold was obtained
    baseline        {feature: median over benign training rows} - reference values used
                    to explain alerts by occlusion (see :func:`explain`)
    metrics         test metrics of this model
    dataset, trained_at, versions, hardware

Security note: joblib/pickle files can execute code when loaded. Only load
artifacts produced by this project; :func:`load_artifact` can verify the SHA-256
recorded in ``model_card.json`` before unpickling.

Typical IDPS usage::

    from aegis.ml.export import load_artifact, classify, anomaly_score, explain
    art = load_artifact("models/http/best_model.joblib")
    verdicts = classify(art, [features_dict])          # list of dicts
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

import numpy as np

from aegis.ml.common import get_logger, json_safe, now_iso, write_json
from aegis.ml.evaluate import BENIGN_INDEX, anomaly_scores, attack_probability, decide, predict_proba_aligned
from aegis.ml.runtime import set_n_jobs, to_cpu

ARTIFACT_FORMAT = "aegis-model/1"
SUPERVISED_FILE = "best_model.joblib"
ANOMALY_FILE = "anomaly_model.joblib"
CARD_FILE = "model_card.json"

log = get_logger("export")


def default_models_root() -> Path:
    from aegis.config import PROJECT_ROOT

    return PROJECT_ROOT / "models"


# ---------------------------------------------------------------------------
# Building / saving / loading
# ---------------------------------------------------------------------------
def compute_baseline(X_benign: np.ndarray, feature_names: Sequence[str], max_rows: int = 200_000,
                     seed: int = 0) -> dict[str, float]:
    """Median of every feature over benign training rows (random subsample of ``max_rows`` rows)."""
    if len(X_benign) == 0:
        return {f: 0.0 for f in feature_names}
    if len(X_benign) > max_rows:
        idx = np.random.default_rng(seed).choice(len(X_benign), max_rows, replace=False)
        X_benign = X_benign[np.sort(idx)]
    med = np.median(X_benign, axis=0)
    return {f: float(v) for f, v in zip(feature_names, med)}


def build_artifact(*, kind: str, plane: str, name: str, display_name: str, estimator: Any,
                   feature_names: Sequence[str], threshold: float, baseline: Mapping[str, float],
                   classes: Sequence[str] | None = None, threshold_info: Mapping[str, Any] | None = None,
                   metrics: Mapping[str, Any] | None = None, dataset: Mapping[str, Any] | None = None,
                   hardware: Mapping[str, Any] | None = None, versions: Mapping[str, Any] | None = None,
                   extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Assemble a deployable artifact (the estimator is converted to CPU, ``n_jobs=1``)."""
    if kind not in ("supervised", "anomaly"):
        raise ValueError("kind must be 'supervised' or 'anomaly'")
    if kind == "supervised" and (not classes or classes[0] != "benign"):
        raise ValueError("supervised artifacts need classes starting with 'benign'")
    from aegis.ml.hardware import library_versions

    est = to_cpu(estimator)
    set_n_jobs(est, 1)                       # the gateway scores one request at a time
    artifact: dict[str, Any] = {
        "format": ARTIFACT_FORMAT,
        "kind": kind,
        "plane": plane,
        "name": name,
        "display_name": display_name,
        "estimator": est,
        "feature_names": list(feature_names),
        "classes": [str(c) for c in classes] if classes is not None else None,
        "threshold": float(threshold),
        # every metadata field goes through json_safe: plain Python types only, so loading the
        # artifact never needs an optional library (e.g. torch version objects)
        "threshold_info": json_safe(dict(threshold_info or {})),
        "baseline": {str(f): float(baseline.get(f, 0.0)) for f in feature_names},
        "metrics": json_safe(dict(metrics or {})),
        "dataset": json_safe(dict(dataset or {})),
        "trained_at": now_iso(),
        "versions": json_safe(dict(versions or library_versions())),
        "hardware": json_safe(dict(hardware or {})),
        "score_convention": ("P(attack) = 1 - P(benign); attack if P(attack) >= threshold" if kind == "supervised"
                             else "anomaly_score = -estimator.score_samples(X); anomaly if score >= threshold"),
    }
    if extra:
        artifact.update(json_safe(dict(extra)))
    artifact["feature_names"] = [str(f) for f in artifact["feature_names"]]
    return artifact


def sha256_file(path: str | os.PathLike) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def save_artifact(artifact: Mapping[str, Any], path: str | os.PathLike, compress: int = 3) -> dict[str, Any]:
    """Write an artifact with joblib. Returns ``{"path", "bytes", "sha256"}``."""
    import joblib

    if artifact.get("format") != ARTIFACT_FORMAT:
        raise ValueError("not an AEGIS artifact")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    joblib.dump(dict(artifact), tmp, compress=compress)
    os.replace(tmp, path)                     # atomic: the IDPS never sees a half-written file
    return {"path": str(path), "bytes": path.stat().st_size, "sha256": sha256_file(path)}


def load_artifact(path: str | os.PathLike, expected_sha256: str | None = None) -> dict[str, Any]:
    """Load an artifact (CPU only, works without GPU and without PyTorch).

    ``expected_sha256``: when given (e.g. from ``model_card.json``), the file hash is
    checked *before* unpickling and a mismatch raises ``ValueError``.
    """
    import joblib

    path = Path(path)
    if expected_sha256 is not None:
        actual = sha256_file(path)
        if actual.lower() != expected_sha256.lower():
            raise ValueError(f"{path}: SHA-256 mismatch (expected {expected_sha256[:12]}..., got {actual[:12]}...)")
    artifact = joblib.load(path)
    if not isinstance(artifact, dict) or artifact.get("format") != ARTIFACT_FORMAT:
        raise ValueError(f"{path} is not an AEGIS model artifact ({ARTIFACT_FORMAT})")
    to_cpu(artifact["estimator"])
    return artifact


def load_plane(plane: str, models_root: str | os.PathLike | None = None,
               verify: bool = True) -> dict[str, dict[str, Any] | None]:
    """Load ``{"supervised": ..., "anomaly": ..., "card": ...}`` for a plane (missing files -> None)."""
    root = Path(models_root) if models_root else default_models_root()
    folder = root / plane
    card_path = folder / CARD_FILE
    card = None
    if card_path.exists():
        import json

        card = json.loads(card_path.read_text(encoding="utf-8"))
    out: dict[str, dict[str, Any] | None] = {"card": card, "supervised": None, "anomaly": None}
    for key, filename in (("supervised", SUPERVISED_FILE), ("anomaly", ANOMALY_FILE)):
        file = folder / filename
        if file.exists():
            expected = (card or {}).get("files", {}).get(key, {}).get("sha256") if verify else None
            out[key] = load_artifact(file, expected_sha256=expected)
    return out


# ---------------------------------------------------------------------------
# Inference helpers
# ---------------------------------------------------------------------------
def vectorize(artifact: Mapping[str, Any], rows: Any, fill: str = "baseline") -> np.ndarray:
    """Build the float32 matrix in the artifact's feature order.

    ``rows`` can be: a numpy array (already in the right order), a pandas DataFrame
    (columns matched by name), one mapping ``{feature: value}`` or a list of mappings.
    Missing features take the benign baseline value (``fill="baseline"``) or 0
    (``fill="zero"``). Non-finite values become 0, the training convention.
    """
    names = list(artifact["feature_names"])
    baseline = artifact.get("baseline") or {}
    default = (lambda f: float(baseline.get(f, 0.0))) if fill == "baseline" else (lambda f: 0.0)
    if isinstance(rows, np.ndarray):
        X = np.asarray(rows, dtype=np.float32)
        if X.ndim == 1:
            X = X.reshape(1, -1)
        if X.shape[1] != len(names):
            raise ValueError(f"expected {len(names)} features, got {X.shape[1]}")
        X = np.array(X, dtype=np.float32, copy=True)
    elif hasattr(rows, "columns") and hasattr(rows, "to_numpy"):           # pandas DataFrame
        X = np.empty((len(rows), len(names)), dtype=np.float32)
        for j, f in enumerate(names):
            X[:, j] = rows[f].to_numpy(dtype=np.float32) if f in rows.columns else default(f)
    else:
        items: Iterable[Mapping[str, Any]] = [rows] if isinstance(rows, Mapping) else rows
        items = list(items)
        X = np.empty((len(items), len(names)), dtype=np.float32)
        for i, item in enumerate(items):
            for j, f in enumerate(names):
                value = item.get(f)
                X[i, j] = default(f) if value is None else float(value)
    X[~np.isfinite(X)] = 0.0
    return X


def predict_proba(artifact: Mapping[str, Any], rows: Any) -> np.ndarray:
    """Class probabilities, columns aligned with ``artifact["classes"]``."""
    _require(artifact, "supervised")
    X = vectorize(artifact, rows)
    return predict_proba_aligned(artifact["estimator"], X, len(artifact["classes"]))


def predict(artifact: Mapping[str, Any], rows: Any) -> list[str]:
    """Predicted class names with the artifact's decision threshold."""
    proba = predict_proba(artifact, rows)
    classes = artifact["classes"]
    return [classes[int(c)] for c in decide(proba, artifact["threshold"])]


def classify(artifact: Mapping[str, Any], rows: Any) -> list[dict[str, Any]]:
    """Full verdicts: label, is_attack, confidence, P(attack) and all class probabilities."""
    proba = predict_proba(artifact, rows)
    classes = artifact["classes"]
    codes = decide(proba, artifact["threshold"])
    p_attack = attack_probability(proba)
    out = []
    for i, code in enumerate(codes):
        is_attack = int(code) != BENIGN_INDEX
        out.append({
            "label": classes[int(code)],
            "is_attack": is_attack,
            "confidence": float(p_attack[i] if is_attack else 1.0 - p_attack[i]),
            "p_attack": float(p_attack[i]),
            "class_probability": float(proba[i, int(code)]),
            "proba": {c: float(proba[i, j]) for j, c in enumerate(classes)},
        })
    return out


def anomaly_score(artifact: Mapping[str, Any], rows: Any) -> np.ndarray:
    """Anomaly scores (higher = more anomalous)."""
    _require(artifact, "anomaly")
    return anomaly_scores(artifact["estimator"], vectorize(artifact, rows))


def is_anomaly(artifact: Mapping[str, Any], rows: Any) -> np.ndarray:
    """Boolean anomaly flags with the artifact's calibrated threshold."""
    return anomaly_score(artifact, rows) >= artifact["threshold"]


def explain(artifact: Mapping[str, Any], row: Any, top_k: int = 5) -> list[dict[str, Any]]:
    """Explain one decision by occlusion: replace each feature by its benign baseline value.

    contribution(feature) = score(original row) - score(row with that feature set to the
    benign median). Score = P(attack) for supervised artifacts, the anomaly score for
    anomaly artifacts. A large positive contribution means "this feature value is what
    makes the request look malicious". Costs one batched prediction of ``d`` rows.
    """
    x = vectorize(artifact, row)[:1]
    names = list(artifact["feature_names"])
    base = np.array([artifact["baseline"].get(f, 0.0) for f in names], dtype=np.float32)
    variants = np.repeat(x, len(names), axis=0)
    variants[np.arange(len(names)), np.arange(len(names))] = base
    if artifact["kind"] == "supervised":
        n_classes = len(artifact["classes"])
        score0 = attack_probability(predict_proba_aligned(artifact["estimator"], x, n_classes))[0]
        scores = attack_probability(predict_proba_aligned(artifact["estimator"], variants, n_classes))
    else:
        score0 = anomaly_scores(artifact["estimator"], x)[0]
        scores = anomaly_scores(artifact["estimator"], variants)
    contrib = score0 - scores
    order = np.argsort(-contrib)[:top_k]
    return [{"feature": names[j], "value": float(x[0, j]), "baseline": float(base[j]),
             "contribution": float(contrib[j])} for j in order if contrib[j] > 0]


def _require(artifact: Mapping[str, Any], kind: str) -> None:
    if artifact.get("kind") != kind:
        raise ValueError(f"expected a {kind} artifact, got {artifact.get('kind')!r}")


# ---------------------------------------------------------------------------
# Plane export
# ---------------------------------------------------------------------------
def export_plane(plane: str, supervised: Mapping[str, Any] | None, anomaly: Mapping[str, Any] | None,
                 card: Mapping[str, Any], models_root: str | os.PathLike | None = None) -> dict[str, Any]:
    """Write ``best_model.joblib`` / ``anomaly_model.joblib`` / ``model_card.json`` for a plane.

    The card receives a ``files`` section with the size and SHA-256 of each artifact.
    """
    root = Path(models_root) if models_root else default_models_root()
    folder = root / plane
    folder.mkdir(parents=True, exist_ok=True)
    files: dict[str, Any] = {}
    if supervised is not None:
        files["supervised"] = save_artifact(supervised, folder / SUPERVISED_FILE)
    if anomaly is not None:
        files["anomaly"] = save_artifact(anomaly, folder / ANOMALY_FILE)
    card_out = dict(card)
    card_out["files"] = {k: {"file": Path(v["path"]).name, "bytes": v["bytes"], "sha256": v["sha256"]}
                         for k, v in files.items()}
    card_out.setdefault("exported_at", now_iso())
    write_json(folder / CARD_FILE, card_out)
    log.info("exported plane %r to %s (%s)", plane, folder, ", ".join(files) or "card only")
    return {"folder": str(folder), "files": files, "card": str(folder / CARD_FILE)}
