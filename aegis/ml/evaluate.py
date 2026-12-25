"""Evaluation: metrics, decision thresholds, detection time and feature importance.

Two complementary views of every model
--------------------------------------
* **Multi-class view** ("which attack is it?"): accuracy, balanced accuracy,
  macro/weighted precision, recall and F1, Matthews correlation coefficient,
  per-class report and confusion matrix. *Macro* averages give every class the
  same importance: a model that ignores the rare ``infiltration`` class is
  punished, while *accuracy* would barely move (benign traffic dominates).
  The headline metric is **macro-F1 over the attack classes**.
* **Binary detection view** ("is it an attack?", what an IDS operator cares about):
  attack = any non-benign class.

  - detection rate (DR) = recall on attacks = TP / (TP + FN)
  - false-positive rate (FPR) = benign flagged as attack = FP / (FP + TN).
    In a SOC every false positive is an alert a human must triage: 1 % of
    1 million benign flows per day is 10 000 useless alerts.
  - precision, F1, ROC-AUC and PR-AUC computed from a continuous score:
    P(attack) = 1 - P(benign) for supervised models, the anomaly score for
    unsupervised ones. PR-AUC is more informative than ROC-AUC when attacks
    are rare.

Decision rule (supervised models)
---------------------------------
A row is an attack when ``P(attack) >= threshold``; its attack type is then the
most probable attack class. The threshold is tuned on the VALIDATION split so
that the validation FPR stays below the target (default 1 %), and never goes
below 0.5: the FPR budget is a ceiling, not something to spend.

Anomaly detectors: ``anomaly_score >= threshold`` where the threshold is the
``(1 - target_fpr)`` quantile of the anomaly scores of benign VALIDATION rows.

Detection time
--------------
* batch throughput: microseconds per sample when scoring a large batch;
* single-sample latency p50/p95/p99 on the CPU with one thread, one row per
  call - exactly how the IDPS gateway scores a request. This is the "detection
  time" of the cahier des charges.
"""
from __future__ import annotations

import math
import time
import warnings
from typing import Any, Callable

import numpy as np

from aegis.ml.common import chunks
from aegis.ml.runtime import iter_components, single_thread_inference

BENIGN_INDEX = 0


# ---------------------------------------------------------------------------
# Scoring helpers
# ---------------------------------------------------------------------------
def predict_proba_aligned(est: Any, X: np.ndarray, n_classes: int, block: int = 262_144) -> np.ndarray:
    """``predict_proba`` with one column per dataset class (``classes_`` holds class codes).

    Columns of classes the model never saw stay at 0. Computed by blocks of rows
    to bound memory with big test sets.
    """
    classes = np.asarray(est.classes_).astype(np.int64)
    n = X.shape[0]
    out = np.zeros((n, n_classes), dtype=np.float32)
    identity = len(classes) == n_classes and np.array_equal(classes, np.arange(n_classes))
    for sl in chunks(n, block):
        proba = np.asarray(est.predict_proba(X[sl]), dtype=np.float32)
        if identity:
            out[sl] = proba
        else:
            out[sl][:, classes] = proba
    return out


def anomaly_scores(est: Any, X: np.ndarray, block: int = 262_144) -> np.ndarray:
    """Anomaly score = ``-score_samples(X)`` (higher = more anomalous), float64."""
    out = np.empty(X.shape[0], dtype=np.float64)
    for sl in chunks(X.shape[0], block):
        out[sl] = -np.asarray(est.score_samples(X[sl]), dtype=np.float64)
    return out


def attack_probability(proba: np.ndarray) -> np.ndarray:
    """P(attack) = 1 - P(benign) (column 0 is always ``benign``)."""
    return 1.0 - proba[:, BENIGN_INDEX].astype(np.float64)


def decide(proba: np.ndarray, threshold: float = 0.5) -> np.ndarray:
    """Apply the AEGIS decision rule and return class codes (0 = benign)."""
    if proba.shape[1] <= 1:
        return np.zeros(proba.shape[0], dtype=np.int16)
    attack_class = 1 + np.argmax(proba[:, 1:], axis=1)
    return np.where(attack_probability(proba) >= threshold, attack_class, 0).astype(np.int16)


# ---------------------------------------------------------------------------
# Thresholds
# ---------------------------------------------------------------------------
def threshold_for_fpr(benign_scores: np.ndarray, target_fpr: float) -> float:
    """Smallest threshold ``t`` such that ``mean(benign_scores >= t) <= target_fpr``.

    Order statistics instead of interpolated quantiles: with ``n`` benign rows at most
    ``floor(target_fpr * n)`` of them can reach the threshold, ties included, so the
    target is respected exactly on the calibration data.
    """
    scores = np.sort(np.asarray(benign_scores, dtype=np.float64))[::-1]
    n = len(scores)
    if n == 0:
        return float("nan")
    k = int(math.floor(target_fpr * n + 1e-9))
    if k >= n:
        return float(scores[-1])
    return float(np.nextafter(scores[k], np.inf))


def macro_f1_attacks(y_true: np.ndarray, y_pred: np.ndarray, n_classes: int) -> float:
    """Macro-F1 over the attack classes (fast, confusion-matrix based).

    Same definition as ``sklearn.metrics.f1_score(average="macro", zero_division=0)`` restricted
    to the attack labels present in ``y_true`` or ``y_pred``: F1 = 2 TP / (support + predicted).
    """
    y_true = np.asarray(y_true, dtype=np.int64)
    y_pred = np.asarray(y_pred, dtype=np.int64)
    k = int(n_classes)
    cm = np.bincount(y_true * k + y_pred, minlength=k * k).reshape(k, k)
    tp, support, predicted = np.diag(cm), cm.sum(axis=1), cm.sum(axis=0)
    labels = [c for c in range(k) if c != BENIGN_INDEX and (support[c] or predicted[c])]
    if not labels:
        return 0.0
    return float(np.mean([2.0 * tp[c] / (support[c] + predicted[c]) for c in labels]))


def tune_attack_threshold(proba_val: np.ndarray, y_val: np.ndarray, target_fpr: float = 0.01,
                          min_threshold: float = 0.5, margin: float = 0.8, min_retained: float = 0.9) -> dict[str, Any]:
    """Decision threshold on P(attack) for a supervised model, tuned on the VALIDATION split.

    Rule (simple to explain, cyber-aware):

    1. try the smallest threshold (>= 0.5) whose validation FPR is <= ``margin x target``
       (e.g. 0.8 % for a 1 % target: a safety margin for the validation/test fluctuation),
       then the smallest one meeting the target itself;
    2. accept it only if the model keeps at least ``min_retained`` (90 %) of the macro-F1
       over attack classes it has at the default threshold 0.5;
    3. otherwise keep 0.5: the model cannot meet the FPR budget without losing its detection
       ability (typically a few benign rows get P(attack) ~ 1.0). It is then evaluated at
       its natural operating point and the FPR constraint of the selection excludes it -
       instead of reporting a meaningless "2 % detection rate" model.

    ``y_val``: class codes of the validation rows (-1 = unknown label, counted as attack).
    """
    proba_val = np.asarray(proba_val)
    y_val = np.asarray(y_val)
    k = proba_val.shape[1]
    p = attack_probability(proba_val)
    benign = y_val == BENIGN_INDEX
    known = y_val >= 0
    p_benign = p[benign]

    def evaluate(threshold: float) -> dict[str, Any]:
        pred = decide(proba_val, threshold)
        attack = ~benign
        return {"threshold": float(threshold),
                "val_fpr": float(np.mean(p_benign >= threshold)) if benign.any() else None,
                "val_detection_rate": float(np.mean(pred[attack] != BENIGN_INDEX)) if attack.any() else None,
                "val_macro_f1_attacks": macro_f1_attacks(y_val[known], pred[known], k) if known.any() else 0.0}

    default = evaluate(min_threshold)
    candidates = []
    chosen = None
    for goal in (target_fpr * margin, target_fpr):
        t = threshold_for_fpr(p_benign, goal) if benign.any() else min_threshold
        t = min(max(min_threshold, t), 1.0) if math.isfinite(t) else min_threshold
        cand = evaluate(t)
        cand["goal_fpr"] = float(goal)
        base = default["val_macro_f1_attacks"]
        cand["retained"] = float(cand["val_macro_f1_attacks"] / base) if base > 0 else 1.0
        cand["accepted"] = bool((cand["val_fpr"] is None or cand["val_fpr"] <= goal + 1e-12)
                                and cand["retained"] >= min_retained)
        candidates.append(cand)
        if cand["accepted"]:
            chosen = cand
            break
    if chosen is None:
        chosen = dict(default)
        strategy = (f"default 0.5 kept: meeting the FPR target on validation would cost more than "
                    f"{100 * (1 - min_retained):.0f} % of the macro-F1 (target not reachable without losing detection)")
    elif chosen["threshold"] > min_threshold:
        strategy = f"raised to meet validation FPR <= {100 * chosen['goal_fpr']:.2f} %"
    else:
        strategy = "default 0.5 already meets the FPR target on validation"
    return {
        "threshold": chosen["threshold"],
        "target_fpr": float(target_fpr),
        "effective_target_fpr": float(target_fpr * margin),
        "val_fpr": chosen["val_fpr"],
        "val_detection_rate": chosen["val_detection_rate"],
        "val_macro_f1_attacks": chosen["val_macro_f1_attacks"],
        "default_threshold_metrics": default,
        "fpr_target_met_on_val": bool(chosen["val_fpr"] is not None and chosen["val_fpr"] <= target_fpr + 1e-12),
        "raised_above_default": bool(chosen["threshold"] > min_threshold),
        "strategy": strategy,
        "candidates": candidates,
        "n_benign_val": int(benign.sum()),
        "rule": "attack if P(attack) = 1 - P(benign) >= threshold, then type = most probable attack class",
    }


def calibrate_anomaly_threshold(benign_scores: np.ndarray, target_fpr: float = 0.01) -> dict[str, Any]:
    """Threshold on the anomaly score so that ``target_fpr`` of benign VALIDATION rows are flagged."""
    s = np.asarray(benign_scores, dtype=np.float64)
    threshold = threshold_for_fpr(s, target_fpr)
    return {
        "threshold": float(threshold),
        "target_fpr": float(target_fpr),
        "val_fpr": float(np.mean(s >= threshold)) if len(s) else None,
        "n_benign_val": int(len(s)),
        "rule": "anomaly if anomaly_score = -score_samples(x) >= threshold",
    }


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------
def _ratio(num: float, den: float) -> float | None:
    return float(num) / float(den) if den else None


def binary_metrics(y_true: np.ndarray, y_pred: np.ndarray, score: np.ndarray | None = None) -> dict[str, Any]:
    """Detection metrics with attack as the positive class."""
    from sklearn.metrics import average_precision_score, roc_auc_score

    t = np.asarray(y_true, dtype=bool)
    p = np.asarray(y_pred, dtype=bool)
    tp = int(np.sum(t & p))
    fp = int(np.sum(~t & p))
    fn = int(np.sum(t & ~p))
    tn = int(np.sum(~t & ~p))
    dr = _ratio(tp, tp + fn)
    precision = _ratio(tp, tp + fp)
    f1 = None
    if dr is not None and precision is not None:
        f1 = 0.0 if precision + dr == 0 else 2 * precision * dr / (precision + dr)
    out: dict[str, Any] = {
        "n": int(len(t)), "n_attack": int(t.sum()), "n_benign": int((~t).sum()),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "detection_rate": dr, "fpr": _ratio(fp, fp + tn), "precision": precision, "f1": f1,
        "accuracy": _ratio(tp + tn, len(t)), "roc_auc": None, "pr_auc": None,
    }
    if score is not None and t.any() and (~t).any():
        s = np.nan_to_num(np.asarray(score, dtype=np.float64), nan=0.0, posinf=1e300, neginf=-1e300)
        try:
            out["roc_auc"] = float(roc_auc_score(t, s))
            out["pr_auc"] = float(average_precision_score(t, s))
        except ValueError:
            pass
    return out


def binary_curves(y_true: np.ndarray, score: np.ndarray, max_points: int = 200) -> dict[str, list[float]] | None:
    """Down-sampled ROC and precision-recall curves (for plots)."""
    from sklearn.metrics import precision_recall_curve, roc_curve

    t = np.asarray(y_true, dtype=bool)
    if not (t.any() and (~t).any()):
        return None
    s = np.nan_to_num(np.asarray(score, dtype=np.float64), nan=0.0, posinf=1e300, neginf=-1e300)
    fpr, tpr, _ = roc_curve(t, s, drop_intermediate=True)
    precision, recall, _ = precision_recall_curve(t, s)

    def thin(*arrays: np.ndarray) -> list[list[float]]:
        n = len(arrays[0])
        if n <= max_points:
            idx = np.arange(n)
        else:
            idx = np.unique(np.concatenate([np.linspace(0, n - 1, max_points).astype(int), [0, n - 1]]))
        return [np.round(a[idx].astype(float), 6).tolist() for a in arrays]

    fpr_l, tpr_l = thin(fpr, tpr)
    prec_l, rec_l = thin(precision, recall)
    return {"fpr": fpr_l, "tpr": tpr_l, "precision": prec_l, "recall": rec_l,
            "attack_share": float(t.mean())}


def multiclass_metrics(y_true: np.ndarray, y_pred: np.ndarray, classes: list[str]) -> dict[str, Any]:
    """Multi-class metrics on class codes (rows whose true label is a known class)."""
    from sklearn.metrics import (
        accuracy_score,
        balanced_accuracy_score,
        confusion_matrix,
        f1_score,
        matthews_corrcoef,
        precision_recall_fscore_support,
    )

    y_true = np.asarray(y_true).astype(np.int64)
    y_pred = np.asarray(y_pred).astype(np.int64)
    k = len(classes)
    labels_eval = sorted(set(np.unique(y_true).tolist()) | set(np.unique(y_pred).tolist()))
    attack_labels = [c for c in labels_eval if c != BENIGN_INDEX]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        p_m, r_m, f_m, _ = precision_recall_fscore_support(y_true, y_pred, labels=labels_eval, average="macro",
                                                           zero_division=0)
        p_w, r_w, f_w, _ = precision_recall_fscore_support(y_true, y_pred, labels=labels_eval, average="weighted",
                                                           zero_division=0)
        f1_attacks = (float(f1_score(y_true, y_pred, labels=attack_labels, average="macro", zero_division=0))
                      if attack_labels else None)
        p_c, r_c, f_c, s_c = precision_recall_fscore_support(y_true, y_pred, labels=list(range(k)), average=None,
                                                             zero_division=0)
        cm = confusion_matrix(y_true, y_pred, labels=list(range(k)))
        out = {
            "n": int(len(y_true)),
            "accuracy": float(accuracy_score(y_true, y_pred)),
            "balanced_accuracy": float(balanced_accuracy_score(y_true, y_pred)),
            "precision_macro": float(p_m), "recall_macro": float(r_m), "f1_macro": float(f_m),
            "precision_weighted": float(p_w), "recall_weighted": float(r_w), "f1_weighted": float(f_w),
            "macro_f1_attacks": f1_attacks,
            "mcc": float(matthews_corrcoef(y_true, y_pred)),
        }
    predicted = cm.sum(axis=0)
    out["per_class"] = {
        classes[i]: {
            "precision": float(p_c[i]) if predicted[i] else None,
            "recall": float(r_c[i]) if s_c[i] else None,
            "f1": float(f_c[i]) if (s_c[i] or predicted[i]) else None,
            "support": int(s_c[i]),
            "predicted": int(predicted[i]),
        }
        for i in range(k)
    }
    out["confusion_matrix"] = cm.astype(int).tolist()
    return out


def per_label_rates(flags: np.ndarray, labels: np.ndarray) -> dict[str, dict[str, Any]]:
    """Share of rows flagged as attack/anomaly for each label string."""
    flags = np.asarray(flags, dtype=bool)
    labels = np.asarray(labels, dtype=object)
    out: dict[str, dict[str, Any]] = {}
    for lab in sorted(set(labels.tolist())):
        mask = labels == lab
        out[str(lab)] = {"n": int(mask.sum()), "flagged_rate": float(flags[mask].mean()) if mask.any() else None}
    return out


def evaluate_supervised(proba: np.ndarray, y: np.ndarray, is_attack: np.ndarray, labels: np.ndarray | None,
                        classes: list[str], threshold: float, curves: bool = False) -> dict[str, Any]:
    """Full evaluation of supervised predictions on one split.

    ``y``: class codes (-1 = label unknown to the model, e.g. zero-day family or a class
    of another dataset); unknown labels only count in the binary view.
    """
    y = np.asarray(y)
    pred = decide(proba, threshold)
    p_attack = attack_probability(proba)
    out: dict[str, Any] = {"n": int(len(y)), "threshold": float(threshold)}
    out["binary"] = binary_metrics(is_attack, pred != BENIGN_INDEX, p_attack)
    known = y >= 0
    out["n_unknown_label"] = int((~known).sum())
    if known.any():
        out["multiclass"] = multiclass_metrics(y[known], pred[known], classes)
    if labels is not None and (~known).any():
        out["unknown_labels"] = per_label_rates(pred[~known] != BENIGN_INDEX, np.asarray(labels)[~known])
    if labels is not None:
        out["per_label_flagged"] = per_label_rates(pred != BENIGN_INDEX, labels)
    if curves:
        out["curves"] = binary_curves(is_attack, p_attack)
    return out


def evaluate_anomaly(scores: np.ndarray, is_attack: np.ndarray, labels: np.ndarray | None, threshold: float,
                     curves: bool = False) -> dict[str, Any]:
    """Binary evaluation of anomaly scores (+ detection rate per label)."""
    flags = np.asarray(scores) >= threshold
    out: dict[str, Any] = {"n": int(len(flags)), "threshold": float(threshold),
                           "binary": binary_metrics(is_attack, flags, scores)}
    if labels is not None:
        out["per_label_flagged"] = per_label_rates(flags, labels)
    if curves:
        out["curves"] = binary_curves(is_attack, scores)
    return out


def summarize_flags(flags: np.ndarray, is_attack: np.ndarray, labels: np.ndarray | None,
                    raw_labels: np.ndarray | None = None, max_raw: int = 40) -> dict[str, Any]:
    """Detection summary for an extra split (zero-day / evasion): DR on attacks, FPR on benign, per family.

    ``raw_labels`` (the dataset's original label, e.g. the exact attack tool/name) gives a finer
    per-family breakdown - for NSL-KDD the zero-day rows keep known *categories* as ``label``
    while ``label_raw`` holds the attack names never seen in training. Only the ``max_raw`` most
    frequent raw labels are listed.
    """
    flags = np.asarray(flags, dtype=bool)
    is_attack = np.asarray(is_attack, dtype=bool)
    out: dict[str, Any] = {
        "n": int(len(flags)), "n_attack": int(is_attack.sum()), "n_benign": int((~is_attack).sum()),
        "detection_rate": float(flags[is_attack].mean()) if is_attack.any() else None,
        "fpr": float(flags[~is_attack].mean()) if (~is_attack).any() else None,
    }
    if labels is not None:
        out["per_label"] = per_label_rates(flags, labels)
    if raw_labels is not None:
        rates = per_label_rates(flags, raw_labels)
        top = sorted(rates.items(), key=lambda kv: -kv[1]["n"])[:max_raw]
        if labels is None or len(rates) != len(out.get("per_label", {})) or set(rates) != set(out.get("per_label", {})):
            out["per_raw_label"] = dict(top)
    return out


# ---------------------------------------------------------------------------
# Timing
# ---------------------------------------------------------------------------
def measure_latency(predict_fn: Callable[[np.ndarray], Any], X: np.ndarray, n_calls: int = 500, warmup: int = 20,
                    seed: int = 0) -> dict[str, Any]:
    """Single-sample latency: ``n_calls`` calls with ONE row each (random rows of ``X``).

    Returns percentiles in milliseconds. p99 = 99 % of requests are scored faster
    than this; it is the number that matters for an inline IPS, because the
    slowest requests are the ones users notice (and attackers can trigger).
    """
    if len(X) == 0:
        return {"n_calls": 0}
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(X), size=n_calls + warmup)
    rows = [np.ascontiguousarray(X[i:i + 1]) for i in idx]
    for row in rows[:warmup]:
        predict_fn(row)
    times = np.empty(n_calls, dtype=np.float64)
    perf = time.perf_counter_ns
    for j, row in enumerate(rows[warmup:]):
        t0 = perf()
        predict_fn(row)
        times[j] = perf() - t0
    ms = times / 1e6
    return {
        "n_calls": int(n_calls),
        "p50_ms": float(np.percentile(ms, 50)),
        "p95_ms": float(np.percentile(ms, 95)),
        "p99_ms": float(np.percentile(ms, 99)),
        "mean_ms": float(ms.mean()),
        "max_ms": float(ms.max()),
    }


def measure_single_latency(est: Any, X: np.ndarray, method: str = "predict_proba", n_calls: int = 500,
                           warmup: int = 20, seed: int = 0) -> dict[str, Any]:
    """:func:`measure_latency` of ``est.<method>`` on the CPU with ``n_jobs=1`` and single-threaded BLAS."""
    fn = getattr(est, method)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with single_thread_inference(est):
            result = measure_latency(fn, X, n_calls=n_calls, warmup=warmup, seed=seed)
    result.update(method=method, threads=1)
    return result


def measure_throughput(predict_fn: Callable[[np.ndarray], Any], X: np.ndarray, max_rows: int = 50_000) -> dict[str, Any]:
    """Batch scoring speed in microseconds per sample (one warm-up call on 64 rows first)."""
    Xs = X[:max_rows]
    if len(Xs) == 0:
        return {"rows": 0}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        predict_fn(Xs[:64])
        t0 = time.perf_counter()
        predict_fn(Xs)
        seconds = time.perf_counter() - t0
    return {"rows": int(len(Xs)), "seconds": float(seconds), "us_per_sample": float(seconds * 1e6 / len(Xs))}


# ---------------------------------------------------------------------------
# Feature importance
# ---------------------------------------------------------------------------
def builtin_importance(est: Any, n_features: int) -> tuple[np.ndarray | None, str | None]:
    """Importance computed by the model itself (normalised to sum 1), when available.

    Trees/boosting: total impurity decrease or gain brought by each feature.
    Linear models: mean absolute coefficient (features are standardised, so comparable).
    """
    for comp in iter_components(est):
        imp = getattr(comp, "feature_importances_", None) if hasattr(comp, "fit") else None
        if imp is not None:
            imp = np.asarray(imp, dtype=np.float64).ravel()
            if imp.shape[0] == n_features and np.isfinite(imp).all() and imp.sum() > 0:
                return imp / imp.sum(), "built-in (impurity decrease / gain)"
        coef = getattr(comp, "coef_", None)
        if coef is not None:
            coef = np.atleast_2d(np.asarray(coef, dtype=np.float64))
            if coef.shape[-1] == n_features:
                imp = np.abs(coef).mean(axis=0)
                if imp.sum() > 0:
                    return imp / imp.sum(), "mean |coefficient| on standardised features"
    return None, None


def permutation_importance(score_fn: Callable[[np.ndarray], float], X: np.ndarray, n_repeats: int = 3,
                           seed: int = 0) -> tuple[np.ndarray, np.ndarray, float]:
    """Model-agnostic importance: how much the score drops when one feature column is shuffled.

    Shuffling a column breaks its link with the label while keeping its distribution.
    A big drop = the model relies on that feature. ``X`` is modified in place during
    the computation and restored afterwards. Returns (mean drop, std drop, base score).
    """
    rng = np.random.default_rng(seed)
    base = float(score_fn(X))
    d = X.shape[1]
    drops = np.zeros((d, n_repeats), dtype=np.float64)
    for j in range(d):
        original = X[:, j].copy()
        for r in range(n_repeats):
            X[:, j] = original[rng.permutation(len(original))]
            drops[j, r] = base - float(score_fn(X))
        X[:, j] = original
    return drops.mean(axis=1), drops.std(axis=1), base


def top_features(importance: np.ndarray, feature_names: list[str], k: int = 20,
                 std: np.ndarray | None = None) -> list[dict[str, Any]]:
    order = np.argsort(-importance)[:k]
    out = []
    for i in order:
        item = {"feature": feature_names[i], "importance": float(importance[i])}
        if std is not None:
            item["std"] = float(std[i])
        out.append(item)
    return out
