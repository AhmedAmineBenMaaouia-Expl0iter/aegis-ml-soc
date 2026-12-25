"""AEGIS machine-learning engine: model zoo, evaluation, tuning, selection, export.

Modules
-------
hardware    what the machine offers (GPU via CUDA for XGBoost/PyTorch, CPU cores)
data        memory-aware loading of prepared datasets into numpy arrays
estimators  custom models: PyTorch MLP & auto-encoder, k-means / DBSCAN novelty, scaler
zoo         registry of every algorithm (defaults, search spaces, scaling limits, fitting)
evaluate    metrics (multi-class + binary detection view), thresholds, detection time
tuning      Optuna hyper-parameter search
selection   cyber-aware model selection (FPR and latency constraints)
export      deployable artifacts for the IDPS (models/<plane>/) + prediction helpers
plots       figures of the study
study       ``run_study``: the full pipeline on one dataset
cross       ``cross_evaluate``: train on dataset A, test on dataset B
runtime     helpers acting on fitted models (threads, devices, CPU conversion)

Command line: ``python -m aegis.ml --help``.

Attributes are imported lazily so that ``import aegis.ml.export`` (used by the IDPS
at run time) stays light: it never imports PyTorch, Optuna or matplotlib.
"""
from __future__ import annotations

from typing import Any

_LAZY = {
    "run_study": ("aegis.ml.study", "run_study"),
    "PROFILES": ("aegis.ml.study", "PROFILES"),
    "cross_evaluate": ("aegis.ml.cross", "cross_evaluate"),
    "load_artifact": ("aegis.ml.export", "load_artifact"),
    "load_plane": ("aegis.ml.export", "load_plane"),
    "classify": ("aegis.ml.export", "classify"),
    "predict": ("aegis.ml.export", "predict"),
    "predict_proba": ("aegis.ml.export", "predict_proba"),
    "anomaly_score": ("aegis.ml.export", "anomaly_score"),
    "is_anomaly": ("aegis.ml.export", "is_anomaly"),
    "explain": ("aegis.ml.export", "explain"),
    "detect_hardware": ("aegis.ml.hardware", "detect_hardware"),
    "MODELS": ("aegis.ml.zoo", "MODELS"),
    "SUPERVISED_MODELS": ("aegis.ml.zoo", "SUPERVISED_MODELS"),
    "ANOMALY_MODELS": ("aegis.ml.zoo", "ANOMALY_MODELS"),
}

__all__ = sorted(_LAZY)


def __getattr__(name: str) -> Any:
    if name in _LAZY:
        import importlib

        module, attr = _LAZY[name]
        return getattr(importlib.import_module(module), attr)
    raise AttributeError(f"module 'aegis.ml' has no attribute {name!r}")
