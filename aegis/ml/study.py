"""Orchestration of a complete ML study (cahier des charges sections 4.4 - 4.5).

``run_study("nsl_kdd", profile="standard")`` performs, for one prepared dataset:

1. load the splits (train / val / test + optional zeroday / evasion / cross_test);
2. for every supervised model: hyper-parameter search on train/val (Optuna),
   final training on the full training set (GPU when useful), decision threshold
   tuned on validation, evaluation on test and on the extra splits, timing
   (training time, batch throughput on GPU and CPU, single-request latency on CPU),
   model size;
3. for every anomaly detector: training on benign traffic only, threshold
   calibrated on benign validation traffic, evaluation on test attacks and zero-day
   attacks;
4. cyber-aware selection (see :mod:`aegis.ml.selection`), hybrid detection
   (supervised OR anomaly), feature importance;
5. optional export of the selected models for the IDPS (``models/<plane>/``);
6. outputs in ``reports/ml/<dataset>/``: ``results.json``, ``metrics_supervised.csv``,
   ``metrics_unsupervised.csv``, ``report.md``, ``figures/*.png``,
   ``hpo/<model>_trials.csv`` and ``study.log``.

A model that fails is logged, recorded with its error, and the study goes on.

Profiles
--------
quick     minutes - small stratified subsamples, 2 HPO trials (tests, smoke runs)
standard  full data for scalable models, 15 trials / 5 min HPO budget per model
full      largest data and HPO budgets (50 trials / 30 min per model), longest runs
"""
from __future__ import annotations

import gc
import json
import logging
import shutil
import sys
import time
import traceback
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

from aegis.ml import plots
from aegis.ml.common import (
    LOG_DATEFMT,
    LOG_FORMAT,
    format_seconds,
    get_logger,
    json_safe,
    now_iso,
    set_seeds,
    stratified_subsample,
    write_json,
)
from aegis.ml.data import MAIN_SPLITS, DatasetArrays, SplitData, load_dataset_arrays
from aegis.ml.evaluate import (
    anomaly_scores,
    builtin_importance,
    calibrate_anomaly_threshold,
    decide,
    evaluate_anomaly,
    evaluate_supervised,
    measure_single_latency,
    measure_throughput,
    permutation_importance,
    predict_proba_aligned,
    summarize_flags,
    top_features,
    tune_attack_threshold,
)
from aegis.ml.hardware import detect_hardware, hardware_summary, library_versions
from aegis.ml.runtime import dump_model, inference_devices, restore_device, set_inference_device, to_cpu
from aegis.ml.selection import select_anomaly, select_supervised, weighted_scores
from aegis.ml.tuning import tune_model
from aegis.ml.zoo import ANOMALY_MODELS, SUPERVISED_MODELS, ModelContext, fit_anomaly, fit_supervised, get_spec

log = get_logger("study")

PROFILES: dict[str, dict[str, Any]] = {
    "quick": {
        "max_train_rows": 20_000, "max_val_rows": 10_000, "max_test_rows": 20_000, "max_extra_rows": 10_000,
        "hpo_trials": 2, "hpo_timeout_s": 60, "hpo_val_rows": 3_000,
        "latency_calls": 300, "throughput_rows": 2_000, "perm_rows": 1_000, "perm_repeats": 2, "hist_rows": 3_000,
        "class_weight_cap": 100.0, "val_fpr_margin": 0.8, "threshold_min_retained": 0.9,
    },
    "standard": {
        "max_train_rows": None, "max_val_rows": None, "max_test_rows": None, "max_extra_rows": None,
        "hpo_trials": 15, "hpo_timeout_s": 300, "hpo_val_rows": 100_000,
        "latency_calls": 500, "throughput_rows": 50_000, "perm_rows": 5_000, "perm_repeats": 3, "hist_rows": 20_000,
        "class_weight_cap": 100.0, "val_fpr_margin": 0.8, "threshold_min_retained": 0.9,
    },
    "full": {
        "max_train_rows": None, "max_val_rows": None, "max_test_rows": None, "max_extra_rows": None,
        "hpo_trials": 50, "hpo_timeout_s": 1800, "hpo_val_rows": 200_000,
        "latency_calls": 1000, "throughput_rows": 100_000, "perm_rows": 10_000, "perm_repeats": 5, "hist_rows": 50_000,
        "class_weight_cap": 100.0, "val_fpr_margin": 0.8, "threshold_min_retained": 0.9,
    },
}

SUPERVISED_CSV_COLUMNS = [
    "name", "display_name", "family", "status", "device", "train_rows", "train_subsampled", "eval_rows",
    "eval_subsampled", "threshold", "macro_f1_attacks", "detection_rate", "fpr", "precision", "f1_attack", "roc_auc",
    "pr_auc", "accuracy", "balanced_accuracy", "precision_macro", "recall_macro", "f1_macro", "f1_weighted", "mcc",
    "val_macro_f1_attacks", "val_detection_rate", "val_fpr", "zeroday_flagged_rate", "zeroday_category_accuracy", "evasion_detection_rate", "evasion_macro_f1_attacks",
    "cross_test_detection_rate", "cross_test_macro_f1_attacks",
    "fit_seconds", "hpo_seconds", "hpo_trials", "throughput_device", "throughput_device_us", "throughput_cpu_us",
    "latency_p50_ms", "latency_p95_ms", "latency_p99_ms", "size_kb", "error",
]
ANOMALY_CSV_COLUMNS = [
    "name", "display_name", "family", "status", "device", "train_rows", "eval_rows", "eval_subsampled", "threshold",
    "test_detection_rate", "test_fpr", "test_precision", "test_f1", "test_roc_auc", "test_pr_auc",
    "zeroday_detection_rate", "evasion_detection_rate", "cross_test_detection_rate", "fit_seconds",
    "throughput_device", "throughput_device_us", "throughput_cpu_us", "latency_p50_ms", "latency_p95_ms",
    "latency_p99_ms", "size_kb", "error",
]


# ---------------------------------------------------------------------------
# Study state
# ---------------------------------------------------------------------------
@dataclass
class _Study:
    dataset: str
    profile: str
    cfg: dict[str, Any]
    seed: int
    target_fpr: float
    max_latency_ms: float
    data: DatasetArrays
    train: SplitData
    val: SplitData
    test: SplitData
    extras: dict[str, SplitData]
    ctx: ModelContext
    out: Path
    cache: Path
    curves: dict[str, dict[str, Any]] = field(default_factory=lambda: {"supervised": {}, "anomaly": {}})
    confusions: dict[str, tuple[str, list]] = field(default_factory=dict)
    hists: dict[str, dict[str, Any]] = field(default_factory=dict)
    histories: dict[str, tuple[str, list]] = field(default_factory=dict)
    test_flags: dict[str, tuple[np.ndarray | None, np.ndarray]] = field(default_factory=dict)
    extra_flags: dict[str, dict[str, tuple[np.ndarray | None, np.ndarray]]] = field(default_factory=dict)
    errors: list[dict[str, Any]] = field(default_factory=list)
    fixed_params: dict[str, dict[str, Any]] = field(default_factory=dict)
    params_source: str | None = None
    _eval_idx: dict[tuple[str, int], np.ndarray] = field(default_factory=dict)
    _benign_train: np.ndarray | None = None
    _benign_val: np.ndarray | None = None

    @property
    def classes(self) -> list[str]:
        return self.data.classes

    @property
    def features(self) -> list[str]:
        return self.data.feature_names

    def rows(self, split: SplitData, cap: int | None) -> tuple[np.ndarray | None, SplitData]:
        """Rows used to evaluate a model on ``split``: all of them, or a cached stratified subsample."""
        if cap is None or split.n <= cap:
            return None, split
        key = (split.name, int(cap))
        if key not in self._eval_idx:
            self._eval_idx[key] = stratified_subsample(split.label_codes, cap, seed=self.seed + 7)
        idx = self._eval_idx[key]
        return idx, split.subset(idx)

    @property
    def benign_train(self) -> np.ndarray:
        if self._benign_train is None:
            self._benign_train = self.train.X[self.train.y == 0]
        return self._benign_train

    @property
    def benign_val(self) -> np.ndarray:
        if self._benign_val is None:
            self._benign_val = self.val.X[self.val.y == 0]
        return self._benign_val


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
def _attach_log_file(path: Path) -> logging.Handler:
    logger = get_logger()
    if logger.level == logging.NOTSET or logger.level > logging.INFO:
        logger.setLevel(logging.INFO)
    handler = logging.FileHandler(path, mode="w", encoding="utf-8")
    handler.setFormatter(logging.Formatter(LOG_FORMAT, LOG_DATEFMT))
    logger.addHandler(handler)
    return handler


def _cleanup_memory() -> None:
    gc.collect()
    torch = sys.modules.get("torch")
    if torch is not None:
        try:
            if torch.cuda.is_available():
                torch.cuda.empty_cache()
        except Exception:  # noqa: BLE001
            pass


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _cap_split(split: SplitData, cap: int | None, seed: int) -> SplitData:
    if cap is None or split.n <= cap:
        return split
    return split.subset(stratified_subsample(split.label_codes, cap, seed=seed))


def _resolve_models(requested: list[str] | None, default: list[str], kind: str) -> list[str]:
    if requested is None:
        return list(default)
    names = [m.strip() for m in requested if m and m.strip()]
    for name in names:
        spec = get_spec(name)
        if spec.kind != kind:
            raise ValueError(f"{name!r} is a {spec.kind} model, not a {kind} one")
    return names


def _flat_supervised_metrics(ev: dict[str, Any]) -> dict[str, Any]:
    b = ev.get("binary", {})
    m = ev.get("multiclass", {})
    return {
        "macro_f1_attacks": m.get("macro_f1_attacks"), "detection_rate": b.get("detection_rate"), "fpr": b.get("fpr"),
        "precision": b.get("precision"), "f1_attack": b.get("f1"), "roc_auc": b.get("roc_auc"),
        "pr_auc": b.get("pr_auc"), "accuracy": m.get("accuracy"), "balanced_accuracy": m.get("balanced_accuracy"),
        "precision_macro": m.get("precision_macro"), "recall_macro": m.get("recall_macro"),
        "f1_macro": m.get("f1_macro"), "f1_weighted": m.get("f1_weighted"), "mcc": m.get("mcc"),
    }


def _compact(ev: dict[str, Any]) -> dict[str, Any]:
    b = ev.get("binary", {})
    m = ev.get("multiclass", {})
    return {"n": ev.get("n"), "macro_f1_attacks": m.get("macro_f1_attacks"), "accuracy": m.get("accuracy"),
            "detection_rate": b.get("detection_rate"), "fpr": b.get("fpr"), "precision": b.get("precision"),
            "roc_auc": b.get("roc_auc")}


def _timing(study: _Study, est: Any, X: np.ndarray, method: str, device: str) -> dict[str, Any]:
    """Throughput on the training device and on the CPU, then single-sample CPU latency."""
    out: dict[str, Any] = {}
    rows = study.cfg["throughput_rows"]
    fn = getattr(est, method)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        if device.startswith("cuda") and "cuda" in inference_devices(est):
            previous = set_inference_device(est, "cuda")
            try:
                out["throughput_device"] = {**measure_throughput(fn, X, rows), "device": "cuda"}
            finally:
                restore_device(previous)
        to_cpu(est)
        out["throughput_cpu"] = {**measure_throughput(fn, X, rows), "device": "cpu"}
        if "throughput_device" not in out:
            out["throughput_device"] = dict(out["throughput_cpu"])
        out["latency"] = measure_single_latency(est, X, method, n_calls=study.cfg["latency_calls"], seed=study.seed)
    return out


def _flat_timing(timing: dict[str, Any]) -> dict[str, Any]:
    lat = timing.get("latency", {})
    return {
        "throughput_device": timing.get("throughput_device", {}).get("device"),
        "throughput_device_us": timing.get("throughput_device", {}).get("us_per_sample"),
        "throughput_cpu_us": timing.get("throughput_cpu", {}).get("us_per_sample"),
        "latency_p50_ms": lat.get("p50_ms"), "latency_p95_ms": lat.get("p95_ms"), "latency_p99_ms": lat.get("p99_ms"),
        "latency_mean_ms": lat.get("mean_ms"),
    }


def _write_trials(path: Path, trials: list[dict[str, Any]]) -> None:
    import pandas as pd

    path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(json_safe(trials)).to_csv(path, index=False, encoding="utf-8")


def _sample(values: np.ndarray, n: int, seed: int) -> np.ndarray:
    values = np.asarray(values)
    if len(values) <= n:
        return values.copy()
    return values[np.random.default_rng(seed).choice(len(values), n, replace=False)]


def _inner_history(est: Any) -> list | None:
    for obj in (est, getattr(est, "estimator", None)):
        hist = getattr(obj, "history_", None)
        if hist:
            return hist
    return None


# ---------------------------------------------------------------------------
# Per-model runs
# ---------------------------------------------------------------------------
def _run_supervised(study: _Study, name: str, position: str, hpo: bool) -> dict[str, Any]:
    spec = get_spec(name)
    prof = study.profile
    cfg = study.cfg
    k = len(study.classes)
    row: dict[str, Any] = {"name": name, "display_name": spec.display_name, "family": spec.family,
                           "kind": "supervised", "status": "ok", "error": None}
    details: dict[str, Any] = {"summary": spec.summary}
    log.info("%s supervised model %s", position, spec.display_name)
    est = None
    try:
        params = spec.default_params(prof)
        row["hpo_seconds"] = 0.0
        if name in study.fixed_params:
            # re-fit with the hyper-parameters an earlier study already tuned (same data, same seed)
            params = {**params, **study.fixed_params[name]}
            details["params_source"] = study.params_source
            log.info("  hyper-parameters reused from %s (no new search)", study.params_source)
        elif hpo and spec.space is not None and cfg["hpo_trials"] > 0:
            log.info("  hyper-parameter search: up to %d trials, budget %s", cfg["hpo_trials"],
                     format_seconds(cfg["hpo_timeout_s"]))
            tuning = tune_model(spec, study.train.X, study.train.y, study.val.X, study.val.y, study.ctx,
                                n_trials=cfg["hpo_trials"], timeout_s=cfg["hpo_timeout_s"],
                                target_fpr=study.target_fpr, max_val_rows=cfg["hpo_val_rows"], seed=study.seed)
            params = tuning.best_params
            details["hpo"] = tuning.summary()
            _write_trials(study.out / "hpo" / f"{name}_trials.csv", tuning.trials)
            row.update(hpo_seconds=tuning.seconds, hpo_trials=tuning.n_trials, hpo_best_value=tuning.best_value)
            log.info("  HPO done in %s: best objective %s on %d train rows", format_seconds(tuning.seconds),
                     "n/a" if tuning.best_value is None else f"{tuning.best_value:.4f}", tuning.train_rows)
        details["params"] = params

        cap = spec.cap("train", prof)
        idx = stratified_subsample(study.train.y, cap, seed=study.seed)
        subsampled = len(idx) < study.train.n
        X_fit = study.train.X[idx] if subsampled else study.train.X
        y_fit = study.train.y[idx] if subsampled else study.train.y
        fit = fit_supervised(spec, params, X_fit, y_fit, study.val.X, study.val.y, study.ctx)
        del X_fit, y_fit
        est = fit.estimator
        row.update(device=fit.device, train_rows=fit.train_rows, train_subsampled=subsampled, fit_seconds=fit.seconds)
        details["fit_info"] = fit.info
        log.info("  trained in %s on %s (%s training rows%s)", format_seconds(fit.seconds), fit.device,
                 f"{fit.train_rows:,}", f", stratified subsample of {study.train.n:,}" if subsampled else "")

        eval_cap = spec.cap("eval", prof)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            _, val = study.rows(study.val, eval_cap)
            p_val = predict_proba_aligned(est, val.X, k)
            thr_info = tune_attack_threshold(p_val, val.y, study.target_fpr, margin=cfg["val_fpr_margin"],
                                             min_retained=cfg["threshold_min_retained"])
            threshold = thr_info["threshold"]
            details["threshold"] = thr_info
            details["val"] = _compact(evaluate_supervised(p_val, val.y, val.is_attack, None, study.classes, threshold))
            del p_val

            t_idx, test = study.rows(study.test, eval_cap)
            t0 = time.perf_counter()
            p_test = predict_proba_aligned(est, test.X, k)
            details["test_predict_seconds"] = time.perf_counter() - t0
            ev = evaluate_supervised(p_test, test.y, test.is_attack, None, study.classes, threshold, curves=True)
        curves = ev.pop("curves", None)
        study.curves["supervised"][name] = {"display": spec.display_name, "curves": curves,
                                            "auc": ev["binary"].get("roc_auc")}
        if "multiclass" in ev:
            study.confusions[name] = (spec.display_name, ev["multiclass"]["confusion_matrix"])
        study.test_flags[name] = (t_idx, decide(p_test, threshold) != 0)
        del p_test
        details["test"] = ev
        row.update(eval_rows=test.n, eval_subsampled=t_idx is not None, threshold=threshold,
                   **_flat_supervised_metrics(ev))
        val_m = details.get("val") or {}                      # model SELECTION uses validation, never test
        row.update(val_macro_f1_attacks=val_m.get("macro_f1_attacks"), val_detection_rate=val_m.get("detection_rate"),
                   val_fpr=val_m.get("fpr"))

        for split_name, split in study.extras.items():
            e_idx, ex = study.rows(split, eval_cap)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                p = predict_proba_aligned(est, ex.X, k)
            flags = decide(p, threshold) != 0
            study.extra_flags.setdefault(split_name, {})[name] = (e_idx, flags)
            # binary view + multi-class view on rows whose label is a training class (e.g. NSL-KDD
            # zero-day rows keep their category) + per-family breakdown on the raw labels
            full = evaluate_supervised(p, ex.y, ex.is_attack, ex.labels, study.classes, threshold)
            full["summary"] = summarize_flags(flags, ex.is_attack, ex.labels, ex.raw_labels)
            details[split_name] = full
            if split_name == "zeroday":
                row["zeroday_flagged_rate"] = full["summary"]["detection_rate"]
                if "multiclass" in full:
                    row["zeroday_category_accuracy"] = full["multiclass"].get("accuracy")
            else:
                row[f"{split_name}_detection_rate"] = full["binary"].get("detection_rate")
                if "multiclass" in full:
                    row[f"{split_name}_macro_f1_attacks"] = full["multiclass"].get("macro_f1_attacks")
            del p

        timing = _timing(study, est, test.X, "predict_proba", fit.device)
        details["timing"] = timing
        row.update(_flat_timing(timing))
        row["size_kb"] = dump_model(est, study.cache / f"{name}.joblib") / 1024
        imp, method = builtin_importance(est, len(study.features))
        if imp is not None:
            details["feature_importance"] = {"method": method, "top": top_features(imp, study.features, 20)}
        history = _inner_history(est)
        if history:
            study.histories[name] = (spec.display_name, history)
        log.info("  test: macro-F1(attacks) %s | detection rate %s | FPR %s | p99 latency %s ms | threshold %.3f",
                 _f4(row.get("macro_f1_attacks")), _pct(row.get("detection_rate")), _pct(row.get("fpr")),
                 _f3(row.get("latency_p99_ms")), threshold)
    except Exception as exc:  # noqa: BLE001 - one failing model must not kill the study
        row["status"] = "error"
        row["error"] = f"{type(exc).__name__}: {exc}"[:500]
        details["traceback"] = traceback.format_exc()[-4000:]
        study.errors.append({"model": name, "error": row["error"]})
        log.error("  %s FAILED: %s", name, row["error"])
    finally:
        del est
        _cleanup_memory()
    row["details"] = details
    return row


def _run_anomaly(study: _Study, name: str, position: str) -> dict[str, Any]:
    spec = get_spec(name)
    prof = study.profile
    cfg = study.cfg
    row: dict[str, Any] = {"name": name, "display_name": spec.display_name, "family": spec.family,
                           "kind": "anomaly", "status": "ok", "error": None}
    details: dict[str, Any] = {"summary": spec.summary}
    log.info("%s anomaly detector %s", position, spec.display_name)
    est = None
    try:
        params = spec.default_params(prof)
        details["params"] = params
        X_benign = study.benign_train
        if len(X_benign) == 0:
            raise ValueError("no benign rows in the training split")
        cap = spec.cap("train", prof)
        if cap is not None and len(X_benign) > cap:
            idx = np.sort(np.random.default_rng(study.seed).choice(len(X_benign), cap, replace=False))
            X_fit = X_benign[idx]
        else:
            X_fit = X_benign
        fit = fit_anomaly(spec, params, X_fit, study.benign_val, study.ctx)
        del X_fit
        est = fit.estimator
        row.update(device=fit.device, train_rows=fit.train_rows, fit_seconds=fit.seconds,
                   train_subsampled=fit.train_rows < len(X_benign))
        details["fit_info"] = fit.info
        log.info("  trained in %s on %s (%s benign rows%s)", format_seconds(fit.seconds), fit.device,
                 f"{fit.train_rows:,}", f" of {len(X_benign):,}" if fit.train_rows < len(X_benign) else "")

        eval_cap = spec.cap("eval", prof)
        X_val_b = study.benign_val
        if eval_cap is not None and len(X_val_b) > eval_cap:
            X_val_b = X_val_b[np.sort(np.random.default_rng(study.seed + 3).choice(len(X_val_b), eval_cap,
                                                                                    replace=False))]
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            s_val = anomaly_scores(est, X_val_b)
            calibration = calibrate_anomaly_threshold(s_val, study.target_fpr)
            threshold = calibration["threshold"]
            details["threshold"] = calibration
            t_idx, test = study.rows(study.test, eval_cap)
            s_test = anomaly_scores(est, test.X)
        ev = evaluate_anomaly(s_test, test.is_attack, test.labels, threshold, curves=True)
        curves = ev.pop("curves", None)
        study.curves["anomaly"][name] = {"display": spec.display_name, "curves": curves,
                                         "auc": ev["binary"].get("roc_auc")}
        study.test_flags[name] = (t_idx, s_test >= threshold)
        details["test"] = ev
        b = ev["binary"]
        row.update(eval_rows=test.n, eval_subsampled=t_idx is not None, threshold=threshold,
                   test_detection_rate=b.get("detection_rate"), test_fpr=b.get("fpr"), test_precision=b.get("precision"),
                   test_f1=b.get("f1"), test_roc_auc=b.get("roc_auc"), test_pr_auc=b.get("pr_auc"))
        hist = {"display": spec.display_name, "threshold": threshold,
                "benign": _sample(s_test[~test.is_attack], cfg["hist_rows"], study.seed),
                "attack": _sample(s_test[test.is_attack], cfg["hist_rows"], study.seed), "zeroday": None}
        del s_test, s_val

        for split_name, split in study.extras.items():
            e_idx, ex = study.rows(split, eval_cap)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                s = anomaly_scores(est, ex.X)
            flags = s >= threshold
            study.extra_flags.setdefault(split_name, {})[name] = (e_idx, flags)
            summary = summarize_flags(flags, ex.is_attack, ex.labels, ex.raw_labels)
            details[split_name] = summary
            row[f"{split_name}_detection_rate"] = summary["detection_rate"]
            if split_name == "zeroday":
                hist["zeroday"] = _sample(s[ex.is_attack], cfg["hist_rows"], study.seed)
        study.hists[name] = hist

        timing = _timing(study, est, test.X, "score_samples", fit.device)
        details["timing"] = timing
        row.update(_flat_timing(timing))
        row["size_kb"] = dump_model(est, study.cache / f"{name}.joblib") / 1024
        history = _inner_history(est)
        if history:
            study.histories[name] = (spec.display_name, history)
        log.info("  test: detection rate %s | FPR %s | ROC-AUC %s | zero-day DR %s | p99 latency %s ms",
                 _pct(row.get("test_detection_rate")), _pct(row.get("test_fpr")), _f4(row.get("test_roc_auc")),
                 _pct(row.get("zeroday_detection_rate")), _f3(row.get("latency_p99_ms")))
    except Exception as exc:  # noqa: BLE001
        row["status"] = "error"
        row["error"] = f"{type(exc).__name__}: {exc}"[:500]
        details["traceback"] = traceback.format_exc()[-4000:]
        study.errors.append({"model": name, "error": row["error"]})
        log.error("  %s FAILED: %s", name, row["error"])
    finally:
        del est
        _cleanup_memory()
    row["details"] = details
    return row


# ---------------------------------------------------------------------------
# Post-processing
# ---------------------------------------------------------------------------
def _align(a: tuple[np.ndarray | None, np.ndarray], b: tuple[np.ndarray | None, np.ndarray],
           n: int) -> tuple[np.ndarray | None, np.ndarray, np.ndarray]:
    (ia, fa), (ib, fb) = a, b
    if ia is None and ib is None:
        return None, fa, fb
    ia_full = np.arange(n) if ia is None else ia
    ib_full = np.arange(n) if ib is None else ib
    common = np.intersect1d(ia_full, ib_full)
    return common, fa[np.searchsorted(ia_full, common)], fb[np.searchsorted(ib_full, common)]


def _hybrid(study: _Study, supervised: str | None, anomaly: str | None) -> dict[str, Any] | None:
    """Supervised OR anomaly: catches known attacks precisely AND unknown ones approximately."""
    if not supervised or not anomaly or supervised not in study.test_flags or anomaly not in study.test_flags:
        return None
    out: dict[str, Any] = {"supervised": supervised, "anomaly": anomaly,
                           "rule": "alert when the supervised model predicts an attack OR the anomaly score "
                                   "reaches its threshold"}
    splits = [("test", study.test, study.test_flags)]
    splits += [(name, split, study.extra_flags.get(name, {})) for name, split in study.extras.items()]
    for split_name, split, flags in splits:
        if supervised not in flags or anomaly not in flags:
            continue
        idx, fs, fa = _align(flags[supervised], flags[anomaly], split.n)
        is_attack = split.is_attack if idx is None else split.is_attack[idx]
        labels = split.labels if idx is None else split.labels[idx]
        raw = split.raw_labels if split_name != "test" else None
        if raw is not None and idx is not None:
            raw = raw[idx]
        out[split_name] = {"supervised": summarize_flags(fs, is_attack, labels, raw),
                           "anomaly": summarize_flags(fa, is_attack, labels, raw),
                           "hybrid": summarize_flags(fs | fa, is_attack, labels, raw)}
    return out


def _load_cached(study: _Study, name: str) -> Any:
    import joblib

    return joblib.load(study.cache / f"{name}.joblib")


def _feature_importance(study: _Study, supervised: str | None, sup_threshold: float | None,
                        anomaly: str | None) -> dict[str, Any]:
    from sklearn.metrics import f1_score, roc_auc_score

    out: dict[str, Any] = {}
    cfg = study.cfg
    k = len(study.classes)
    if supervised:
        try:
            est = _load_cached(study, supervised)
            imp, method = builtin_importance(est, len(study.features))
            std = None
            if imp is None:
                idx = stratified_subsample(study.val.y, cfg["perm_rows"], seed=study.seed)
                Xp, yp = study.val.X[idx].copy(), study.val.y[idx]
                thr = sup_threshold if sup_threshold is not None else 0.5

                def score_fn(X: np.ndarray) -> float:
                    pred = decide(predict_proba_aligned(est, X, k), thr)
                    return float(f1_score(yp, pred, average="macro", zero_division=0))

                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    imp, std, _ = permutation_importance(score_fn, Xp, n_repeats=cfg["perm_repeats"], seed=study.seed)
                method = (f"permutation importance on {len(yp):,} validation rows "
                          f"(drop of macro-F1, {cfg['perm_repeats']} repeats)")
            out["supervised"] = {"model": supervised, "method": method,
                                 "top": top_features(imp, study.features, 20, std)}
            del est
        except Exception as exc:  # noqa: BLE001
            log.warning("feature importance (supervised) failed: %s", exc)
    if anomaly:
        try:
            est = _load_cached(study, anomaly)
            idx = stratified_subsample(study.val.label_codes, cfg["perm_rows"], seed=study.seed)
            Xp, yp = study.val.X[idx].copy(), study.val.is_attack[idx]
            if yp.any() and (~yp).any():
                def auc_fn(X: np.ndarray) -> float:
                    return float(roc_auc_score(yp, anomaly_scores(est, X)))

                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    imp, std, base = permutation_importance(auc_fn, Xp, n_repeats=cfg["perm_repeats"], seed=study.seed)
                out["anomaly"] = {"model": anomaly, "method": (f"permutation importance on {len(yp):,} validation rows "
                                                              f"(drop of ROC-AUC attack vs benign, base {base:.4f})"),
                                  "top": top_features(imp, study.features, 20, std)}
            del est
        except Exception as exc:  # noqa: BLE001
            log.warning("feature importance (anomaly) failed: %s", exc)
    return out


def _model_card(study: _Study, plane: str, sup_row: dict[str, Any] | None, ano_row: dict[str, Any] | None,
                selection: dict[str, Any], hybrid: dict[str, Any] | None, flat_sup: list[dict], flat_ano: list[dict],
                importance: dict[str, Any], hardware: dict[str, Any], versions: dict[str, Any]) -> dict[str, Any]:
    def model_part(row: dict[str, Any] | None, kind: str) -> dict[str, Any] | None:
        if row is None:
            return None
        d = row["details"]
        test = d.get("test", {})
        part = {
            "name": row["name"], "display_name": row["display_name"], "family": row["family"], "kind": kind,
            "threshold": row.get("threshold"), "threshold_info": d.get("threshold"), "params": d.get("params"),
            "device_trained_on": row.get("device"), "train_rows": row.get("train_rows"),
            "fit_seconds": row.get("fit_seconds"), "hpo": d.get("hpo"),
            "metrics": {"binary": test.get("binary"), "validation": d.get("val")},
            "latency": d.get("timing", {}).get("latency"), "throughput": {
                "device": d.get("timing", {}).get("throughput_device"), "cpu": d.get("timing", {}).get("throughput_cpu")},
            "size_kb": row.get("size_kb"),
        }
        if kind == "supervised":
            mc = test.get("multiclass", {})
            part["classes"] = list(study.classes)
            part["metrics"]["multiclass"] = {k: v for k, v in mc.items() if k not in ("confusion_matrix",)}
            part["metrics"]["confusion_matrix"] = mc.get("confusion_matrix")
        for extra in study.extras:
            if extra in d:
                part.setdefault("extra_splits", {})[extra] = {k: v for k, v in d[extra].items() if k != "curves"}
        return part

    def strip(rows: list[dict]) -> list[dict]:
        return [{k: v for k, v in r.items() if k != "details"} for r in rows]

    return {
        "format": "aegis-model-card/1",
        "plane": plane,
        "dataset": study.data.card_summary(),
        "profile": study.profile,
        "trained_at": now_iso(),
        "seed": study.seed,
        "supervised": model_part(sup_row, "supervised"),
        "anomaly": model_part(ano_row, "anomaly"),
        "selection": {"supervised": {k: v for k, v in selection["supervised"].items() if k != "ranking"},
                      "anomaly": {k: v for k, v in selection["anomaly"].items() if k != "ranking"},
                      "supervised_ranking": selection["supervised"].get("ranking"),
                      "anomaly_ranking": selection["anomaly"].get("ranking"),
                      "weighted_scores": selection.get("weighted_scores")},
        "hybrid": hybrid,
        "comparison": {"supervised": strip(flat_sup), "anomaly": strip(flat_ano)},
        "feature_importance": importance,
        "training_times": {r["name"]: {"fit_seconds": r.get("fit_seconds"), "hpo_seconds": r.get("hpo_seconds")}
                           for r in flat_sup + flat_ano},
        "hardware": hardware,
        "versions": versions,
        "report": _display_path(study.out / "report.md"),
    }


def _display_path(path: Path) -> str:
    """Path relative to the project root when possible (portable in the model card)."""
    from aegis.config import PROJECT_ROOT

    try:
        return Path(path).resolve().relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        return str(path)


def _export(study: _Study, plane: str, sup_row: dict[str, Any] | None, ano_row: dict[str, Any] | None,
            card: dict[str, Any], hardware: dict[str, Any], versions: dict[str, Any],
            models_root: Path | None) -> dict[str, Any]:
    from aegis.ml.export import build_artifact, compute_baseline, export_plane

    baseline = compute_baseline(study.benign_train, study.features, seed=study.seed)
    dataset = study.data.card_summary()
    artifacts: dict[str, Any] = {}
    for kind, row in (("supervised", sup_row), ("anomaly", ano_row)):
        if row is None:
            continue
        est = _load_cached(study, row["name"])
        metrics = {k: v for k, v in row.items() if k != "details"}
        artifacts[kind] = build_artifact(
            kind=kind, plane=plane, name=row["name"], display_name=row["display_name"], estimator=est,
            feature_names=study.features, classes=study.classes if kind == "supervised" else None,
            threshold=row["threshold"], threshold_info=row["details"].get("threshold"), baseline=baseline,
            metrics=metrics, dataset=dataset, hardware=hardware, versions=versions,
            extra={"params": row["details"].get("params"), "profile": study.profile},
        )
    return export_plane(plane, artifacts.get("supervised"), artifacts.get("anomaly"), card, models_root=models_root)


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------
def load_tuned_params(results_path: str | Path, dataset: str) -> dict[str, dict[str, Any]]:
    """Hyper-parameters of every successfully trained supervised model of an earlier study.

    Refuses a study made on another dataset: tuned values only make sense on the data they were tuned on.
    """
    path = Path(results_path)
    if path.is_dir():
        path = path / "results.json"
    if not path.exists():
        raise FileNotFoundError(f"earlier study results not found: {path}")
    results = json.loads(path.read_text(encoding="utf-8"))
    source = (results.get("dataset") or {}).get("name")
    if source != dataset:
        raise ValueError(f"{path} is a study of dataset {source!r}, not {dataset!r}")
    params = {r["name"]: dict((r.get("details") or {}).get("params") or {})
              for r in results.get("supervised") or [] if r.get("status") == "ok"}
    return {name: p for name, p in params.items() if p}


def run_study(dataset: str, *, profile: str = "standard", models: list[str] | None = None,
              unsupervised: list[str] | None = None, hpo: bool = True, export_plane: str | None = None,
              out_dir: str | Path | None = None, seed: int = 42, data_root: str | Path | None = None,
              models_root: str | Path | None = None, target_fpr: float = 0.01, max_latency_ms: float = 5.0,
              keep_models: bool = False, params_from: str | Path | None = None) -> dict[str, Any]:
    """Run a complete study on a prepared dataset and write every output (see module docstring).

    Parameters
    ----------
    dataset       name of a prepared dataset (``aegis.datasets.list_prepared()``)
    profile       ``"quick"`` | ``"standard"`` | ``"full"``
    models        supervised models to compare (default: all of :data:`aegis.ml.zoo.SUPERVISED_MODELS`)
    unsupervised  anomaly detectors (default: all; ``[]`` = none)
    hpo           run the Optuna hyper-parameter search (else defaults)
    export_plane  ``"http"`` | ``"network"`` | ``"benchmark"``: export the selected models as the deployable
                  models of that plane (``models/<plane>/``); None = no export
    out_dir       output folder (default ``reports/ml/<dataset>``)
    data_root     prepared-datasets root (default ``data/prepared``), mainly for tests
    models_root   export root (default ``models``), mainly for tests
    target_fpr    FPR target/constraint (default 1 %)
    max_latency_ms  p99 single-sample latency constraint (default 5 ms)
    keep_models   keep every trained model in ``<out_dir>/_models`` (default: deleted at the end)
    params_from   ``results.json`` of an earlier study on the SAME dataset: its tuned hyper-parameters are
                  reused (no new search) - e.g. to re-fit and export the model a corrected selection picked

    Returns the results dictionary (also written to ``results.json``).
    """
    from aegis.config import PROJECT_ROOT
    from aegis.datasets import PREPARED_ROOT

    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r} (quick | standard | full)")
    card_path = (Path(data_root) if data_root else PREPARED_ROOT) / dataset / "card.json"
    if not card_path.exists():
        raise FileNotFoundError(f"prepared dataset {dataset!r} not found ({card_path} is missing)")
    sup_names = _resolve_models(models, SUPERVISED_MODELS, "supervised")
    ano_names = _resolve_models(unsupervised, ANOMALY_MODELS, "anomaly")
    fixed_params = load_tuned_params(params_from, dataset) if params_from else {}
    cfg = dict(PROFILES[profile])
    out = Path(out_dir) if out_dir else PROJECT_ROOT / "reports" / "ml" / dataset
    out.mkdir(parents=True, exist_ok=True)
    figdir = out / "figures"
    cache = out / "_models"
    cache.mkdir(parents=True, exist_ok=True)
    handler = _attach_log_file(out / "study.log")
    started_at = now_iso()
    t_start = time.perf_counter()
    try:
        set_seeds(seed)
        log.info("=== AEGIS ML study: dataset=%s profile=%s seed=%d ===", dataset, profile, seed)
        hardware = detect_hardware()
        versions = library_versions()
        for line in hardware_summary(hardware).splitlines():
            log.info("  %s", line)
        data = load_dataset_arrays(dataset, root=data_root)
        log.info("dataset %s (%s plane): %d features, classes %s, splits %s", data.name, data.plane,
                 len(data.feature_names), data.classes, {s: d.n for s, d in data.splits.items()})

        train = data.splits["train"]
        unknown = train.y < 0
        if unknown.any():
            log.warning("train split: %d rows with labels outside the class list are ignored", int(unknown.sum()))
            train = train.subset(np.flatnonzero(~unknown))
        train = _cap_split(train, cfg["max_train_rows"], seed)
        val = _cap_split(data.splits["val"], cfg["max_val_rows"], seed + 1)
        test = _cap_split(data.splits["test"], cfg["max_test_rows"], seed + 2)
        extras = {name: _cap_split(split, cfg["max_extra_rows"], seed + 3)
                  for name, split in data.splits.items() if name not in MAIN_SPLITS}
        ctx = ModelContext.create(len(data.feature_names), len(data.classes), profile=profile, seed=seed,
                                  n_train=train.n, class_weight_cap=cfg["class_weight_cap"])
        study = _Study(dataset=dataset, profile=profile, cfg=cfg, seed=seed, target_fpr=target_fpr,
                       max_latency_ms=max_latency_ms, data=data, train=train, val=val, test=test, extras=extras,
                       ctx=ctx, out=out, cache=cache, fixed_params=fixed_params,
                       params_source=str(params_from) if params_from else None)
        used_rows = {"train": train.n, "val": val.n, "test": test.n, **{k: v.n for k, v in extras.items()}}
        log.info("rows used: %s | torch device %s | xgboost device %s", used_rows, ctx.torch_device, ctx.xgb_device)

        sup_results = []
        for i, name in enumerate(sup_names, 1):
            sup_results.append(_run_supervised(study, name, f"[{i}/{len(sup_names)}]", hpo))
        ano_results = []
        for i, name in enumerate(ano_names, 1):
            ano_results.append(_run_anomaly(study, name, f"[{i}/{len(ano_names)}]"))

        flat_sup = [{k: v for k, v in r.items() if k != "details"} for r in sup_results]
        flat_ano = [{k: v for k, v in r.items() if k != "details"} for r in ano_results]
        sel_sup = select_supervised(flat_sup, max_fpr=target_fpr, max_latency_ms=max_latency_ms)
        sel_ano = select_anomaly(flat_ano, max_fpr=max(2 * target_fpr, target_fpr + 0.01))
        selection = {"supervised": sel_sup, "anomaly": sel_ano, "weighted_scores": weighted_scores(flat_sup)}
        log.info("selection (supervised): %s", sel_sup["justification"])
        log.info("selection (anomaly): %s", sel_ano["justification"])
        sup_row = next((r for r in sup_results if r["name"] == sel_sup.get("selected")), None)
        ano_row = next((r for r in ano_results if r["name"] == sel_ano.get("selected")), None)
        hybrid = _hybrid(study, sel_sup.get("selected"), sel_ano.get("selected"))
        if hybrid is not None and sup_row is not None and ano_row is not None:
            # the IDPS runs both models on every request: their latencies add up
            hybrid["latency_p99_ms_upper_bound"] = (sup_row.get("latency_p99_ms") or 0.0) + \
                (ano_row.get("latency_p99_ms") or 0.0)
        importance = _feature_importance(study, sel_sup.get("selected"),
                                         sup_row.get("threshold") if sup_row else None, sel_ano.get("selected"))

        export_info = None
        card = _model_card(study, export_plane or data.plane, sup_row, ano_row, selection, hybrid, flat_sup,
                           flat_ano, importance, hardware, versions)
        if export_plane:
            try:
                export_info = _export(study, export_plane, sup_row, ano_row, card, hardware, versions,
                                      Path(models_root) if models_root else None)
            except Exception as exc:  # noqa: BLE001
                log.error("export failed: %s", exc)
                study.errors.append({"model": "export", "error": f"{type(exc).__name__}: {exc}"})

        figures = _make_figures(study, figdir, flat_sup, flat_ano, sel_sup, sel_ano, sup_row, importance)
        duration = time.perf_counter() - t_start
        results = {
            "format": "aegis-ml-study/1",
            "dataset": data.card_summary(),
            "profile": profile,
            "config": {**cfg, "seed": seed, "hpo": hpo, "params_from": str(params_from) if params_from else None,
                       "target_fpr": target_fpr, "max_latency_ms": max_latency_ms,
                       "supervised_models": sup_names, "unsupervised_models": ano_names,
                       "export_plane": export_plane, "rows_used": used_rows},
            "started_at": started_at,
            "finished_at": now_iso(),
            "duration_s": duration,
            "hardware": hardware,
            "versions": versions,
            "supervised": sup_results,
            "unsupervised": ano_results,
            "selection": selection,
            "hybrid": hybrid,
            "feature_importance": importance,
            "curves": {kind: {n: {"display": c["display"], "auc": c["auc"], "curves": c["curves"]}
                              for n, c in group.items()} for kind, group in study.curves.items()},
            "export": export_info,
            "figures": figures,
            "errors": study.errors,
            "outputs": {"results": "results.json", "supervised_csv": "metrics_supervised.csv",
                        "unsupervised_csv": "metrics_unsupervised.csv", "report": "report.md", "log": "study.log"},
        }
        write_json(out / "results.json", results)
        _write_csv(out / "metrics_supervised.csv", flat_sup, SUPERVISED_CSV_COLUMNS)
        _write_csv(out / "metrics_unsupervised.csv", flat_ano, ANOMALY_CSV_COLUMNS)
        (out / "report.md").write_text(_report(results, study), encoding="utf-8")
        log.info("=== study finished in %s - outputs in %s ===", format_seconds(duration), out)
        return json_safe(results)
    finally:
        if not keep_models:
            shutil.rmtree(cache, ignore_errors=True)
        get_logger().removeHandler(handler)
        handler.close()
        _cleanup_memory()


def _write_csv(path: Path, rows: list[dict[str, Any]], columns: list[str]) -> None:
    import pandas as pd

    frame = pd.DataFrame([{c: json_safe(r.get(c)) for c in columns} for r in rows], columns=columns)
    frame.to_csv(path, index=False, encoding="utf-8")


# ---------------------------------------------------------------------------
# Figures
# ---------------------------------------------------------------------------
def _make_figures(study: _Study, figdir: Path, flat_sup: list[dict], flat_ano: list[dict], sel_sup: dict[str, Any],
                  sel_ano: dict[str, Any], sup_row: dict[str, Any] | None,
                  importance: dict[str, Any]) -> dict[str, str]:
    figures: dict[str, str] = {}

    def make(name: str, fn: Any, *args: Any, **kwargs: Any) -> None:
        try:
            path = fn(*args, path=figdir / f"{name}.png", **kwargs)
            if path:
                figures[name] = f"figures/{name}.png"
        except Exception as exc:  # noqa: BLE001
            log.warning("figure %s failed: %s", name, exc)
            study.errors.append({"model": f"figure:{name}", "error": f"{type(exc).__name__}: {exc}"})

    make("class_distribution", plots.plot_class_distribution, study.data.class_counts(),
         title=f"{study.dataset}: rows per class and split (full dataset)")
    make("supervised_metrics", plots.plot_supervised_metrics, flat_sup, selected=sel_sup.get("selected"),
         max_fpr=study.target_fpr)
    make("dr_vs_fpr", plots.plot_dr_vs_fpr, flat_sup, flat_ano, max_fpr=study.target_fpr)
    make("latency", plots.plot_latency, flat_sup + flat_ano, max_latency_ms=study.max_latency_ms)
    if sup_row is not None and sup_row["name"] in study.confusions:
        disp, cm = study.confusions[sup_row["name"]]
        make("confusion_best", plots.plot_confusion, cm, study.classes,
             title=f"{disp} - test confusion matrix (threshold {sup_row.get('threshold', 0.5):.3f})")
    make("confusion_all", plots.plot_confusion_grid, study.confusions, study.classes)
    make("roc_supervised", plots.plot_curves, study.curves["supervised"], "roc", fpr_budget=study.target_fpr)
    make("pr_supervised", plots.plot_curves, study.curves["supervised"], "pr")
    if flat_ano:
        make("unsupervised_metrics", plots.plot_unsupervised_metrics, flat_ano, selected=sel_ano.get("selected"),
             target_fpr=study.target_fpr)
        make("roc_anomaly", plots.plot_curves, study.curves["anomaly"], "roc", fpr_budget=study.target_fpr,
             title="ROC curves of the anomaly detectors (dashed: FPR target; grey: other detectors)")
        make("anomaly_scores", plots.plot_anomaly_histograms, study.hists)
        selected = sel_ano.get("selected")
        if selected in study.hists:
            make("anomaly_scores_selected", plots.plot_anomaly_histograms, {selected: study.hists[selected]},
                 title=f"{study.hists[selected]['display']}: anomaly scores vs calibrated threshold")
    if importance.get("supervised"):
        sup = importance["supervised"]
        make("feature_importance", plots.plot_feature_importance, sup["top"],
             title=f"Top features - {get_spec(sup['model']).display_name} ({sup['method'].split(' (')[0]})")
    if importance.get("anomaly"):
        ano = importance["anomaly"]
        make("feature_importance_anomaly", plots.plot_feature_importance, ano["top"],
             title=f"Top features - {get_spec(ano['model']).display_name} (permutation, ROC-AUC drop)")
    make("training_curves", plots.plot_training_curves, study.histories)
    return figures


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------
def _pct(v: Any, digits: int = 2) -> str:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return "-"
    return "-" if not np.isfinite(f) else f"{100 * f:.{digits}f} %"


def _f4(v: Any) -> str:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return "-"
    return "-" if not np.isfinite(f) else f"{f:.4f}"


def _f3(v: Any) -> str:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return "-"
    return "-" if not np.isfinite(f) else f"{f:.3f}"


def _int(v: Any) -> str:
    try:
        return f"{int(v):,}"
    except (TypeError, ValueError):
        return "-"


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for r in rows:
        lines.append("| " + " | ".join(str(c).replace("|", "/") for c in r) + " |")
    return "\n".join(lines)


def _fig(results: dict[str, Any], name: str, caption: str) -> str:
    path = results.get("figures", {}).get(name)
    return f"![{caption}]({path})\n\n*{caption}*\n" if path else ""


def _report(results: dict[str, Any], study: _Study) -> str:
    """English markdown report: tables, figures, selection justification, limitations."""
    ds = results["dataset"]
    cfg = results["config"]
    hw = results["hardware"]
    sel = results["selection"]
    sup = [r for r in results["supervised"]]
    ano = [r for r in results["unsupervised"]]
    ok_sup = [r for r in sup if r["status"] == "ok"]
    ok_ano = [r for r in ano if r["status"] == "ok"]
    selected_sup = next((r for r in sup if r["name"] == sel["supervised"].get("selected")), None)
    selected_ano = next((r for r in ano if r["name"] == sel["anomaly"].get("selected")), None)
    target = cfg["target_fpr"]
    lines: list[str] = []
    add = lines.append

    add(f"# AEGIS ML study - `{ds['name']}` ({ds['plane']} plane)\n")
    add(f"Generated {results['finished_at']} - profile **{results['profile']}** - duration "
        f"{format_seconds(results['duration_s'])} - seed {cfg['seed']}\n")
    if results["profile"] == "quick":
        add("> **Quick profile**: small subsamples and only 2 HPO trials per model. Use these numbers to check the "
            "pipeline, not to compare algorithms; run the `standard` or `full` profile for the real study.\n")

    # 1. Summary
    add("## 1. Summary\n")
    if selected_sup:
        add(f"- **Deployable supervised model: {selected_sup['display_name']}** - macro-F1 over attack classes "
            f"{_f4(selected_sup.get('macro_f1_attacks'))}, detection rate {_pct(selected_sup.get('detection_rate'))}, "
            f"false-positive rate {_pct(selected_sup.get('fpr'))}, p99 detection time "
            f"{_f3(selected_sup.get('latency_p99_ms'))} ms (test split).")
        add(f"  - Why: {sel['supervised']['justification']}")
    else:
        add("- No supervised model could be selected (see errors).")
    if selected_ano:
        add(f"- **Zero-day / anomaly detector: {selected_ano['display_name']}** - {sel['anomaly']['justification']}")
    hybrid = results.get("hybrid")
    if hybrid and hybrid.get("test"):
        h = hybrid["test"]["hybrid"]
        line = (f"- **Hybrid detection** (supervised OR anomaly): test detection rate {_pct(h.get('detection_rate'))}, "
                f"test FPR {_pct(h.get('fpr'))}")
        if hybrid.get("zeroday"):
            z = hybrid["zeroday"]
            line += (f"; zero-day detection rate {_pct(z['hybrid'].get('detection_rate'))} (supervised alone "
                     f"{_pct(z['supervised'].get('detection_rate'))}, anomaly alone "
                     f"{_pct(z['anomaly'].get('detection_rate'))})")
        if hybrid.get("latency_p99_ms_upper_bound") is not None:
            line += f"; both models per request: p99 <= {_f3(hybrid['latency_p99_ms_upper_bound'])} ms"
        add(line + ".")
    gpu = hw.get("gpu", {}).get("name") or "no GPU"
    add(f"- Hardware: {hw.get('cpu')} ({hw.get('physical_cores')} cores / {hw.get('cpu_threads')} threads), "
        f"{hw.get('ram', {}).get('total_gb')} GiB RAM, {gpu}; devices used: "
        + ", ".join(f"{k}={v}" for k, v in hw.get("devices", {}).items()) + ".")
    if results["errors"]:
        add(f"- {len(results['errors'])} problem(s) recorded - see section 11.")
    add("")

    # 2. Dataset
    add("## 2. Dataset\n")
    add(f"`{ds['name']}` - plane **{ds['plane']}**, {ds['n_features']} features, classes: "
        + ", ".join(f"`{c}`" for c in ds["classes"]) + ".\n")
    counts = ds.get("counts", {})
    split_names = list(counts)
    labels: list[str] = []
    for s in split_names:
        for lab in counts[s]:
            if lab not in labels:
                labels.append(lab)
    rows = [[f"`{lab}`"] + [_int(counts[s].get(lab, 0)) if counts[s].get(lab) else "" for s in split_names]
            for lab in labels]
    rows.append(["**total**"] + [_int(sum(counts[s].values())) for s in split_names])
    add(_table(["label"] + split_names, rows) + "\n")
    used = cfg.get("rows_used", {})
    add("Rows actually used by this study (after profile caps): " + ", ".join(f"{k} {v:,}" for k, v in used.items())
        + ".")
    nonfinite = {k: v for k, v in ds.get("nonfinite_values_replaced", {}).items() if v}
    if nonfinite:
        add(f"Non-finite feature values replaced by 0: {nonfinite}.")
    add("")
    add(_fig(results, "class_distribution", "Rows per class and split (log scale)."))

    # 3. Method
    add("## 3. Method - how to read this report\n")
    add("- **Splits**: models learn on `train`; hyper-parameters, early stopping and decision thresholds use `val`; "
        "every number in this report comes from `test` (never seen during training or tuning), plus the optional "
        "`zeroday` (attack families absent from training), `evasion` (obfuscated known attacks) and `cross_test` "
        "(another environment) splits. Rows of one group (campaign/session) never cross splits (no leakage).")
    add(f"- **Class imbalance**: balanced class weights (inverse class frequency, ratio capped at "
        f"{cfg.get('class_weight_cap')}) for every model that supports weights; KNN uses a stratified subsample "
        "that keeps every class.")
    add("- **Pre-processing**: tree models use raw features; distance-based, linear and neural models use "
        "`sign(x)*log(1+|x|)` -> standardisation -> clipping to [-10, 10] (heavy-tailed traffic features).")
    add(f"- **Hyper-parameter search**: Optuna TPE, {cfg['hpo_trials']} trials / "
        f"{format_seconds(cfg['hpo_timeout_s'])} per model (defaults = first trial); objective on validation = "
        f"macro-F1 over attack classes - 10 x max(0, FPR - {_pct(target, 1)}); then refit on the full training set.")
    add(f"- **Decision threshold** (supervised): attack when P(attack) = 1 - P(benign) >= threshold (never below "
        f"0.5). On validation, the threshold is raised until FPR <= {cfg['val_fpr_margin']:.0%} of the "
        f"{_pct(target, 1)} target (then the target itself) *if* the model keeps >= "
        f"{cfg['threshold_min_retained']:.0%} of its macro-F1; otherwise it stays at 0.5 and the FPR constraint "
        "below excludes the model (a model must not be reported at a meaningless operating point). "
        f"**Anomaly detectors**: threshold = score of the top {_pct(target, 1)} benign validation rows.")
    add("- **Metrics**: multi-class (accuracy, balanced accuracy, macro/weighted precision-recall-F1, MCC) and binary "
        "detection (attack = any non-benign class): detection rate = recall on attacks, FPR = benign rows flagged, "
        "precision, F1, ROC-AUC and PR-AUC.")
    add(f"- **Detection time**: p50/p95/p99 over {cfg['latency_calls']} single-row predictions on the CPU with one "
        "thread (how the IDPS gateway scores each request), plus batch throughput on the training device and on "
        "the CPU.")
    add(f"- **Cyber-aware selection** (on the VALIDATION split; test only reports the chosen model): hard "
        f"constraints FPR <= {_pct(target, 1)} and p99 latency <= {cfg['max_latency_ms']:g} ms; then best macro-F1 "
        "over attack classes; ties -> detection rate, latency.\n")

    # 4. Supervised results
    add("## 4. Supervised models (test split)\n")
    rows = []
    for r in sorted(sup, key=lambda r: -(r.get("macro_f1_attacks") or -1)):
        if r["status"] != "ok":
            rows.append([r["display_name"], "**failed**", "", "", "", "", "", "", "", "", ""])
            continue
        rows.append([r["display_name"] + (" **(selected)**" if selected_sup and r["name"] == selected_sup["name"] else ""),
                     _f4(r.get("macro_f1_attacks")), _pct(r.get("detection_rate")), _pct(r.get("fpr"), 3),
                     _pct(r.get("precision")), _f4(r.get("roc_auc")), _f4(r.get("pr_auc")), _pct(r.get("accuracy")),
                     _f4(r.get("mcc")), _f3(r.get("threshold")),
                     _int(r.get("train_rows")) + (" (sub)" if r.get("train_subsampled") else "")])
    add(_table(["model", "macro-F1 attacks", "detection rate", "FPR", "precision", "ROC-AUC", "PR-AUC", "accuracy",
                "MCC", "threshold", "train rows"], rows) + "\n")
    sub_eval = [r["display_name"] for r in ok_sup if r.get("eval_subsampled")]
    if sub_eval:
        add(f"Evaluated on a stratified test subsample (slow predictors): {', '.join(sub_eval)}.\n")
    add(_fig(results, "supervised_metrics", "Detection quality and false positives of every supervised model."))
    add(_fig(results, "dr_vs_fpr", "Detection rate vs false-positive rate of every model (top-left is best)."))
    add(_fig(results, "roc_supervised", "ROC curves (log FPR axis): behaviour at the low FPR an IDS needs."))
    add(_fig(results, "pr_supervised", "Precision-recall curves."))
    add(_fig(results, "confusion_all", "Row-normalised confusion matrices of every supervised model."))

    # 5. Selection
    add("## 5. Cyber-aware model selection\n")
    add(f"Constraints: test FPR <= {_pct(target, 1)} and p99 single-sample CPU latency <= {cfg['max_latency_ms']:g} ms.\n")
    add(f"**Decision**: {sel['supervised'].get('justification')}\n")
    rows = [[item["rank_by_macro_f1"], item["display_name"], "yes" if item["eligible"] else "no",
             _f4(item.get("macro_f1_attacks")), _pct(item.get("detection_rate")), _pct(item.get("fpr"), 3),
             _f3(item.get("latency_p99_ms")), "; ".join(item.get("violations", [])) or "-"]
            for item in sel["supervised"].get("ranking", [])]
    if rows:
        add(_table(["rank (macro-F1)", "model", "eligible", "macro-F1 attacks", "detection rate", "FPR", "p99 ms",
                    "violated constraints"], rows) + "\n")
    ws = sel.get("weighted_scores") or []
    if ws:
        add("Weighted multi-criteria score (for discussion only - each criterion min-max normalised across models; "
            "weights: detection rate 0.35, 1-FPR 0.25, macro-F1 0.30, latency 0.10):\n")
        add(_table(["rank", "model", "score", "detection rate", "FPR", "macro-F1", "p99 ms"],
                   [[w["rank"], w["display_name"], _f3(w["score"]), _pct(w.get("detection_rate")),
                     _pct(w.get("fpr"), 3), _f4(w.get("macro_f1_attacks")), _f3(w.get("latency_p99_ms"))]
                    for w in ws]) + "\n")
    if selected_sup:
        per_class = selected_sup["details"].get("test", {}).get("multiclass", {}).get("per_class", {})
        if per_class:
            add(f"Per-class report of {selected_sup['display_name']} (test):\n")
            add(_table(["class", "precision", "recall", "F1", "support", "predicted"],
                       [[f"`{c}`", _f4(v.get("precision")), _f4(v.get("recall")), _f4(v.get("f1")),
                         _int(v.get("support")), _int(v.get("predicted"))] for c, v in per_class.items()]) + "\n")
        add(_fig(results, "confusion_best", f"Confusion matrix of the selected model ({selected_sup['display_name']})."))

    # 6. Unsupervised
    add("## 6. Unsupervised / zero-day detection\n")
    if ano:
        add("Anomaly detectors learn **only benign traffic**; anything unusual is flagged. They are weaker on known "
            "attacks than supervised models but are the only defence against attack families never seen in training.\n")
        rows = []
        for r in ano:
            if r["status"] != "ok":
                rows.append([r["display_name"], "**failed**", "", "", "", "", "", "", ""])
                continue
            rows.append([r["display_name"] + (" **(selected)**" if selected_ano and r["name"] == selected_ano["name"]
                                              else ""),
                         _pct(r.get("test_detection_rate")), _pct(r.get("test_fpr"), 3), _f4(r.get("test_roc_auc")),
                         _f4(r.get("test_pr_auc")), _pct(r.get("zeroday_detection_rate")),
                         _pct(r.get("evasion_detection_rate")), _int(r.get("train_rows")), _f3(r.get("latency_p99_ms"))])
        add(_table(["detector", "DR test attacks", "FPR test", "ROC-AUC", "PR-AUC", "DR zero-day", "DR evasion",
                    "benign train rows", "p99 ms"], rows) + "\n")
        add(f"**Decision**: {sel['anomaly'].get('justification')}\n")
        add(_fig(results, "unsupervised_metrics", "Anomaly detectors: detection rates and false positives."))
        add(_fig(results, "anomaly_scores", "Anomaly-score distributions with the calibrated thresholds."))
        add(_fig(results, "roc_anomaly", "ROC curves of the anomaly detectors."))
    else:
        add("No anomaly detector was requested.\n")

    # 7. Zero-day / evasion / hybrid
    add("## 7. Zero-day, evasion and hybrid detection\n")
    if hybrid:
        add(f"Rule: {hybrid['rule']}.\n")
        rows = []
        for split_name in ["test"] + list(study.extras):
            part = hybrid.get(split_name)
            if not part:
                continue
            rows.append([split_name, _pct(part["supervised"].get("detection_rate")),
                         _pct(part["anomaly"].get("detection_rate")), _pct(part["hybrid"].get("detection_rate")),
                         _pct(part["hybrid"].get("fpr"), 3)])
        add(_table(["split", f"DR {hybrid['supervised']}", f"DR {hybrid['anomaly']}", "DR hybrid", "FPR hybrid"], rows)
            + "\n")
        zd = hybrid.get("zeroday")
        key = "per_raw_label" if zd and zd["hybrid"].get("per_raw_label") else "per_label"
        if zd and zd["hybrid"].get(key):
            add("Zero-day detection per family" + (" (original attack names, `label_raw`)" if key == "per_raw_label"
                                                   else "") + ":\n")
            fam_rows = []
            for lab, v in zd["hybrid"][key].items():
                fam_rows.append([f"`{lab}`", _int(v["n"]), _pct(zd["supervised"][key][lab]["flagged_rate"]),
                                 _pct(zd["anomaly"][key][lab]["flagged_rate"]), _pct(v["flagged_rate"])])
            add(_table(["family", "rows", "supervised", "anomaly", "hybrid"], fam_rows) + "\n")
        add("Note: OR-ing two detectors adds their false positives (hybrid FPR is at most the sum of both).\n")
    else:
        add("Hybrid evaluation needs both a selected supervised model and a selected anomaly detector.\n")
    ev_rows = [[r["display_name"], _pct(r.get("evasion_detection_rate")), _f4(r.get("evasion_macro_f1_attacks"))]
               for r in ok_sup if r.get("evasion_detection_rate") is not None]
    if ev_rows:
        add("Evasion split (obfuscated variants of known attacks):\n")
        add(_table(["model", "detection rate", "macro-F1 attacks"], ev_rows) + "\n")
    zd_rows = [[r["display_name"], _pct(r.get("zeroday_flagged_rate")), _pct(r.get("zeroday_category_accuracy"))]
               for r in ok_sup if r.get("zeroday_flagged_rate") is not None]
    if zd_rows:
        add("Share of zero-day attacks flagged as *some* attack by each supervised model (they cannot know the new "
            "attack, but may still raise an alert). *Category accuracy* is only available when zero-day rows keep a "
            "known category label (e.g. NSL-KDD: a new DoS tool still labelled `dos`):\n")
        add(_table(["model", "zero-day flagged", "category accuracy"], zd_rows) + "\n")
    ct_rows = [[r["display_name"], _pct(r.get("cross_test_detection_rate")), _f4(r.get("cross_test_macro_f1_attacks"))]
               for r in ok_sup if r.get("cross_test_detection_rate") is not None]
    if ct_rows:
        add("Cross-environment test split (`cross_test`):\n")
        add(_table(["model", "detection rate", "macro-F1 attacks"], ct_rows) + "\n")

    # 8. Timing
    add("## 8. Detection time and resources\n")
    rows = []
    for r in ok_sup + ok_ano:
        rows.append([r["display_name"], r.get("device", "-"), format_seconds(r.get("fit_seconds")),
                     format_seconds(r.get("hpo_seconds")) if r.get("hpo_seconds") else "-",
                     f"{_f3(r.get('throughput_device_us'))} ({r.get('throughput_device', '-')})",
                     _f3(r.get("throughput_cpu_us")), _f3(r.get("latency_p50_ms")), _f3(r.get("latency_p95_ms")),
                     _f3(r.get("latency_p99_ms")), f"{(r.get('size_kb') or 0) / 1024:.2f}"])
    add(_table(["model", "trained on", "training time", "HPO time", "batch us/sample (device)", "batch us/sample (CPU)",
                "p50 ms", "p95 ms", "p99 ms", "size MB"], rows) + "\n")
    add(_fig(results, "latency", "Single-request detection time (CPU, 1 thread) and batch throughput."))
    add(_fig(results, "training_curves", "Learning curves of the neural networks (early stopping)."))

    # 9. Feature importance
    add("## 9. Feature importance\n")
    fi = results.get("feature_importance") or {}
    for key, title in (("supervised", "selected supervised model"), ("anomaly", "selected anomaly detector")):
        part = fi.get(key)
        if not part:
            continue
        add(f"**{title}** ({get_spec(part['model']).display_name}) - method: {part['method']}.\n")
        add(_table(["rank", "feature", "importance"],
                   [[i, f"`{t['feature']}`", f"{t['importance']:.4f}" + (f" +- {t['std']:.4f}" if "std" in t else "")]
                    for i, t in enumerate(part["top"][:10], 1)]) + "\n")
    add(_fig(results, "feature_importance", "Most important features of the selected supervised model."))
    add(_fig(results, "feature_importance_anomaly", "Features whose shuffling hurts the anomaly detector most."))

    # 10. HPO
    add("## 10. Hyper-parameter optimisation\n")
    rows = []
    for r in sup:
        h = r["details"].get("hpo")
        if not h:
            continue
        best = h.get("best_trial") or {}
        params = ", ".join(f"{k}={v:.4g}" if isinstance(v, float) else f"{k}={v}" for k, v in (best.get("params") or {}).items())
        rows.append([r["display_name"], h.get("n_trials"), h.get("n_complete"), _f4(h.get("best_value")),
                     format_seconds(h.get("seconds")), _int(h.get("train_rows")), params or "-",
                     f"[trials](hpo/{r['name']}_trials.csv)"])
    if rows:
        add(_table(["model", "trials", "completed", "best objective", "time", "tuning rows", "best parameters", "table"],
                   rows) + "\n")
    else:
        add("Hyper-parameter search disabled (defaults used).\n")

    # 11. Limitations
    add("## 11. Limitations and caveats\n")
    caveats = []
    for r in ok_sup + ok_ano:
        if r.get("train_subsampled"):
            caveats.append(f"{r['display_name']} was trained on a subsample ({_int(r.get('train_rows'))} rows) because "
                           "its cost grows too fast with the number of rows.")
        if r.get("eval_subsampled"):
            caveats.append(f"{r['display_name']} was evaluated on a stratified test subsample "
                           f"({_int(r.get('eval_rows'))} rows).")
    for err in results["errors"]:
        caveats.append(f"`{err['model']}` failed: {err['error']}")
    if sel["supervised"].get("flagged") and sel["supervised"].get("selected"):
        caveats.append("No supervised model met every constraint: the selected model is flagged.")
    if sel["anomaly"].get("flagged") and sel["anomaly"].get("selected"):
        caveats.append("The selected anomaly detector is flagged (test FPR above the tolerance).")
    caveats.append("Latency and throughput were measured on this machine, with other processes running; they are "
                   "indicative, compare models relative to each other.")
    caveats.append("Thresholds are calibrated on validation data: if live traffic drifts away from the training "
                   "environment, false-positive rates change - re-calibrate on fresh benign traffic.")
    if ds.get("plane") == "http":
        caveats.append("The HTTP dataset is generated in the lab: real users and real attackers are more diverse.")
    if "zeroday" not in study.extras:
        caveats.append("No zero-day split: the anomaly detector was selected on known test attacks.")
    for c in caveats:
        add(f"- {c}")
    add("")

    # 12. Reproducibility
    add("## 12. Reproducibility\n")
    cmd = f"python -m aegis.ml study --dataset {ds['name']} --profile {results['profile']}"
    if not cfg.get("hpo"):
        cmd += " --no-hpo"
    if list(cfg.get("supervised_models") or []) != list(SUPERVISED_MODELS):
        cmd += " --models " + (",".join(cfg.get("supervised_models") or []) or "none")
    if list(cfg.get("unsupervised_models") or []) != list(ANOMALY_MODELS):
        cmd += " --unsupervised " + (",".join(cfg.get("unsupervised_models") or []) or "none")
    if cfg.get("params_from"):
        cmd += f" --params-from {cfg['params_from']}"
    if cfg.get("export_plane"):
        cmd += f" --export-plane {cfg['export_plane']}"
    add(f"```\n{cmd}\n```\n")
    add("Library versions: " + ", ".join(f"{k} {v}" for k, v in results["versions"].items() if v) + ".\n")
    add("Files: `results.json` (everything), `metrics_supervised.csv`, `metrics_unsupervised.csv`, `study.log`, "
        "`hpo/*_trials.csv`, `figures/*.png`.")
    if results.get("export"):
        add(f"\nExported deployable models: `{results['export']['folder']}`.")
    return "\n".join(lines) + "\n"
