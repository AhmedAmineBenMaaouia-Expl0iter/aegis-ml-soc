"""Hyper-parameter optimisation (HPO) with Optuna.

Hyper-parameters are the settings chosen *before* training (tree depth, learning
rate, number of neighbours ...). Bad values can cost several F1 points, so each
model gets a small automatic search:

* **Sampler**: TPE (Tree-structured Parzen Estimator). After a few random trials,
  TPE models which regions of the search space gave good scores and samples there
  more often - much more efficient than a grid search. Seeded: reproducible.
* **First trial = the defaults**, so the search can only improve on them.
* **Objective** (higher is better), computed on the VALIDATION split, never on test:

      macro-F1 over attack classes  -  penalty_weight * max(0, FPR - target_FPR)

  i.e. find every attack family, but a model that floods the SOC with false
  positives is pushed down (penalty 0.1 per extra FPR point with the default weight 10).
* **Budget**: ``n_trials`` and a time budget per model (``timeout_s``).
* **Big data**: trials run on a stratified subsample of train (the size depends on
  the model and the profile); the best parameters are then refitted on the full
  training set by the study. For early-stopping models (XGBoost, LightGBM, MLP) the
  validation subsample is split in two halves: one drives early stopping, the other
  scores the trial (no optimistic bias from scoring on the early-stopping data).
"""
from __future__ import annotations

import math
import time
import warnings
from dataclasses import dataclass, field
from typing import Any

import numpy as np

from aegis.ml.common import get_logger, stratified_subsample
from aegis.ml.evaluate import BENIGN_INDEX, decide, macro_f1_attacks, predict_proba_aligned
from aegis.ml.zoo import ModelContext, ModelSpec, fit_supervised

log = get_logger("tuning")


@dataclass
class TuningResult:
    """Outcome of :func:`tune_model`."""

    model: str
    best_params: dict[str, Any]
    best_value: float | None
    n_trials: int
    n_complete: int
    seconds: float
    train_rows: int
    val_rows: int
    trials: list[dict[str, Any]] = field(default_factory=list)
    best_trial: dict[str, Any] | None = None
    notes: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        """JSON-friendly summary (without the trial list)."""
        return {"model": self.model, "best_value": self.best_value, "best_params": self.best_params,
                "n_trials": self.n_trials, "n_complete": self.n_complete, "seconds": round(self.seconds, 2),
                "train_rows": self.train_rows, "val_rows": self.val_rows, "best_trial": self.best_trial,
                "notes": self.notes}


def objective_score(y_true: np.ndarray, y_pred: np.ndarray, target_fpr: float = 0.01,
                    penalty_weight: float = 10.0) -> tuple[float, float, float]:
    """HPO objective: (score, macro-F1 over attack classes, binary FPR)."""
    y_true = np.asarray(y_true).astype(np.int64)
    y_pred = np.asarray(y_pred).astype(np.int64)
    n_classes = int(max(y_true.max(initial=0), y_pred.max(initial=0))) + 1
    f1 = macro_f1_attacks(y_true, y_pred, n_classes)
    benign = y_true == BENIGN_INDEX
    fpr = float(np.mean(y_pred[benign] != BENIGN_INDEX)) if benign.any() else 0.0
    return f1 - penalty_weight * max(0.0, fpr - target_fpr), f1, fpr


def _predict_codes(est: Any, X: np.ndarray, n_classes: int) -> np.ndarray:
    """Class codes with the default decision rule (threshold 0.5 on P(attack)); falls back to ``predict``."""
    if hasattr(est, "predict_proba"):
        return decide(predict_proba_aligned(est, X, n_classes), 0.5)
    return np.asarray(est.predict(X)).astype(np.int64)


def _half_split(y: np.ndarray, seed: int) -> tuple[np.ndarray, np.ndarray]:
    """Stratified 50/50 split of indices."""
    rng = np.random.default_rng(seed)
    first, second = [], []
    for c in np.unique(y):
        members = rng.permutation(np.flatnonzero(y == c))
        half = len(members) // 2
        first.append(members[:half])
        second.append(members[half:])
    return np.sort(np.concatenate(first)), np.sort(np.concatenate(second))


def tune_model(spec: ModelSpec, X_train: np.ndarray, y_train: np.ndarray, X_val: np.ndarray, y_val: np.ndarray,
               ctx: ModelContext, *, n_trials: int = 20, timeout_s: float | None = 600.0, target_fpr: float = 0.01,
               penalty_weight: float = 10.0, max_train_rows: int | None = None, max_val_rows: int | None = None,
               seed: int = 42) -> TuningResult:
    """Search the hyper-parameters of one supervised model (see module docstring)."""
    import optuna

    optuna.logging.set_verbosity(optuna.logging.ERROR)     # we log trials ourselves (with timestamps)
    profile = ctx.profile
    defaults = spec.default_params(profile)
    if spec.space is None or n_trials <= 0:
        return TuningResult(spec.name, defaults, None, 0, 0, 0.0, 0, 0, notes=["no search space - defaults used"])

    caps = [c for c in (spec.cap("hpo", profile), max_train_rows) if c]
    tr_idx = stratified_subsample(y_train, min(caps) if caps else None, seed=seed)
    va_idx = stratified_subsample(y_val, max_val_rows, seed=seed + 1)
    Xt, yt = X_train[tr_idx], y_train[tr_idx]
    Xv, yv = X_val[va_idx], y_val[va_idx]
    if spec.early_stopping and len(yv) >= 4:
        es_idx, obj_idx = _half_split(yv, seed)
        X_es, y_es, X_obj, y_obj = Xv[es_idx], yv[es_idx], Xv[obj_idx], yv[obj_idx]
    else:
        X_es, y_es, X_obj, y_obj = Xv, yv, Xv, yv
    trial_ctx = ctx.replace(tuning=True)
    n_classes = ctx.n_classes

    def objective(trial: Any) -> float:
        try:
            params = dict(defaults)
            params.update(spec.space(trial, profile, trial_ctx))
            fit = fit_supervised(spec, params, Xt, yt, X_es, y_es, trial_ctx)
            pred = _predict_codes(fit.estimator, X_obj, n_classes)
        except Exception as exc:                       # recorded in the trials table, then Optuna marks FAIL
            trial.set_user_attr("error", f"{type(exc).__name__}: {exc}"[:300])
            raise
        score, f1, fpr = objective_score(y_obj, pred, target_fpr, penalty_weight)
        trial.set_user_attr("macro_f1_attacks", f1)
        trial.set_user_attr("fpr", fpr)
        trial.set_user_attr("fit_seconds", fit.seconds)
        for key in ("n_trees", "best_epoch"):
            if key in fit.info and fit.info[key] is not None:
                trial.set_user_attr(key, fit.info[key])
        del fit
        return score

    def progress(study: Any, trial: Any) -> None:
        if trial.state == optuna.trial.TrialState.COMPLETE:
            log.info("    HPO %s trial %d: score %.4f (macro-F1 attacks %.4f, FPR %.3f%%) in %.1f s", spec.name,
                     trial.number, trial.value, trial.user_attrs.get("macro_f1_attacks", float("nan")),
                     100 * trial.user_attrs.get("fpr", float("nan")), trial.user_attrs.get("fit_seconds", 0.0))
        else:
            log.warning("    HPO %s trial %d %s: %s", spec.name, trial.number, trial.state.name,
                        str(trial.user_attrs.get("error", ""))[:200])

    sampler = optuna.samplers.TPESampler(seed=seed, n_startup_trials=max(2, min(10, n_trials // 3)))
    study = optuna.create_study(direction="maximize", sampler=sampler, study_name=f"aegis-{spec.name}")
    study.enqueue_trial({k: v for k, v in defaults.items()}, skip_if_exists=True)
    start = time.perf_counter()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        study.optimize(objective, n_trials=n_trials, timeout=timeout_s, catch=(Exception,), gc_after_trial=True,
                       callbacks=[progress])
    seconds = time.perf_counter() - start

    trials = []
    for t in study.trials:
        row: dict[str, Any] = {
            "number": t.number, "state": t.state.name, "value": t.value,
            "duration_s": t.duration.total_seconds() if t.duration else None,
        }
        row.update({f"param_{k}": v for k, v in t.params.items()})
        row.update({f"attr_{k}": v for k, v in t.user_attrs.items()})
        trials.append(row)
    complete = [t for t in study.trials if t.state == optuna.trial.TrialState.COMPLETE]
    notes = []
    if not complete:
        notes.append("every trial failed - defaults used")
        return TuningResult(spec.name, defaults, None, len(study.trials), 0, seconds, len(yt), len(yv), trials,
                            notes=notes)
    best = study.best_trial
    best_params = dict(defaults)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        best_params.update(spec.space(optuna.trial.FixedTrial(best.params), profile, trial_ctx))
    if timeout_s and seconds >= timeout_s and len(study.trials) < n_trials:
        notes.append(f"time budget reached after {len(study.trials)} of {n_trials} trials")
    best_trial = {"number": best.number, "value": best.value, "params": best.params,
                  "macro_f1_attacks": best.user_attrs.get("macro_f1_attacks"), "fpr": best.user_attrs.get("fpr")}
    value = float(best.value) if best.value is not None and math.isfinite(best.value) else None
    return TuningResult(spec.name, best_params, value, len(study.trials), len(complete), seconds, len(yt), len(yv),
                        trials, best_trial, notes)
