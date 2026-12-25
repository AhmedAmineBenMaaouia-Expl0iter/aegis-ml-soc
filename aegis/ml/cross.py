"""Cross-dataset reliability tests: train on dataset A, test on dataset B.

A model that scores 99.9 % on its own test split may collapse on traffic from
another network: different users, services, operating systems, capture tools.
This is the most common reason why "great" academic IDS models fail in
production. ``cross_evaluate("cicids2017", "csecicids2018", ...)`` measures it:

* the model is trained on A's ``train`` split, its threshold tuned on A's ``val``;
* it is evaluated on A's ``test`` (in-domain) and on B's ``test`` (cross-domain);
* only the features present in both datasets are used (same names);
* multi-class metrics use B rows whose class also exists in A (class
  intersection); B rows of classes unknown to A still count as attacks in the
  binary view (detected if flagged as *any* attack);
* degradation = cross-domain metric - in-domain metric (negative = worse).

Outputs go to ``reports/ml/cross/``: ``<A>__<B>.json``, ``<A>__<B>.csv``, a degradation
heatmap, and ``cross_summary.csv`` + ``cross_matrix.png`` aggregating every run.
"""
from __future__ import annotations

import time
import traceback
import warnings
from pathlib import Path
from typing import Any

import numpy as np

from aegis.ml import plots
from aegis.ml.common import format_seconds, get_logger, json_safe, now_iso, read_json, set_seeds, stratified_subsample, write_json
from aegis.ml.data import SplitData, load_dataset_arrays, recode_labels, select_features
from aegis.ml.evaluate import (
    anomaly_scores,
    calibrate_anomaly_threshold,
    evaluate_anomaly,
    evaluate_supervised,
    predict_proba_aligned,
    tune_attack_threshold,
)
from aegis.ml.hardware import detect_hardware, library_versions
from aegis.ml.tuning import tune_model
from aegis.ml.zoo import ModelContext, fit_anomaly, fit_supervised, get_spec

log = get_logger("cross")

DEFAULT_CROSS_MODELS = ["random_forest", "xgboost", "lightgbm", "mlp"]
DEFAULT_CROSS_ANOMALY = ["isolation_forest", "autoencoder"]
METRICS = [("macro_f1_attacks", "macro-F1 (shared classes)"), ("detection_rate", "detection rate"),
           ("one_minus_fpr", "1 - FPR"), ("precision", "precision"), ("roc_auc", "ROC-AUC")]


def _cap(split: SplitData, cap: int | None, seed: int) -> SplitData:
    if cap is None or split.n <= cap:
        return split
    return split.subset(stratified_subsample(split.label_codes, cap, seed=seed))


def _metrics_from(ev: dict[str, Any]) -> dict[str, Any]:
    b = ev.get("binary", {})
    m = ev.get("multiclass", {})
    fpr = b.get("fpr")
    return {"macro_f1_attacks": m.get("macro_f1_attacks"), "detection_rate": b.get("detection_rate"), "fpr": fpr,
            "one_minus_fpr": None if fpr is None else 1.0 - fpr, "precision": b.get("precision"),
            "roc_auc": b.get("roc_auc"), "n": ev.get("n")}


def _delta(a: Any, b: Any) -> float | None:
    if a is None or b is None:
        return None
    return float(b) - float(a)


def cross_evaluate(train: str, test: str, models: list[str] | None = None, profile: str = "standard", *,
                   unsupervised: list[str] | None = None, hpo: bool = False, data_root: str | Path | None = None,
                   out_dir: str | Path | None = None, seed: int = 42, target_fpr: float = 0.01,
                   test_split: str = "test") -> dict[str, Any]:
    """Train on dataset ``train`` and evaluate on dataset ``test`` (see module docstring).

    ``models``: supervised models (default :data:`DEFAULT_CROSS_MODELS`); ``unsupervised``: anomaly
    detectors (default :data:`DEFAULT_CROSS_ANOMALY`, ``[]`` = none). Returns the result dict.
    """
    from aegis.config import PROJECT_ROOT
    from aegis.ml.study import PROFILES

    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}")
    cfg = PROFILES[profile]
    sup_names = list(DEFAULT_CROSS_MODELS if models is None else models)
    ano_names = list(DEFAULT_CROSS_ANOMALY if unsupervised is None else unsupervised)
    for name in sup_names + ano_names:
        get_spec(name)
    from aegis.datasets import PREPARED_ROOT

    root = Path(data_root) if data_root else PREPARED_ROOT
    cards = {}
    for name in (train, test):
        card_file = root / name / "card.json"
        if not card_file.exists():
            raise FileNotFoundError(f"prepared dataset {name!r} not found ({card_file} is missing)")
        cards[name] = read_json(card_file)
    if not set(cards[train]["feature_names"]) & set(cards[test]["feature_names"]):     # check before loading GBs
        raise ValueError(f"{train!r} and {test!r} share no feature (planes {cards[train].get('plane')!r} vs "
                         f"{cards[test].get('plane')!r}) - a cross-dataset test needs the same feature schema")
    out = Path(out_dir) if out_dir else PROJECT_ROOT / "reports" / "ml" / "cross"
    out.mkdir(parents=True, exist_ok=True)
    set_seeds(seed)
    start = time.perf_counter()
    log.info("=== cross-dataset test: train on %s, test on %s/%s (profile %s) ===", train, test, test_split, profile)
    A = load_dataset_arrays(train, root=data_root)
    B = load_dataset_arrays(test, root=data_root, splits=[test_split])
    shared = [f for f in A.feature_names if f in set(B.feature_names)]
    if len(shared) < len(A.feature_names):
        log.warning("only %d of %d features are shared - models use the shared ones", len(shared), len(A.feature_names))
    idx_a = np.array([A.feature_names.index(f) for f in shared])
    idx_b = np.array([B.feature_names.index(f) for f in shared])
    same_a = len(shared) == len(A.feature_names) and np.array_equal(idx_a, np.arange(len(shared)))
    a_train = A.splits["train"] if same_a else select_features(A.splits["train"], idx_a)
    a_val = A.splits["val"] if same_a else select_features(A.splits["val"], idx_a)
    a_test = A.splits["test"] if same_a else select_features(A.splits["test"], idx_a)
    b_test = recode_labels(select_features(B.splits[test_split], idx_b), A.classes)
    a_train = a_train.subset(np.flatnonzero(a_train.y >= 0)) if (a_train.y < 0).any() else a_train
    a_train = _cap(a_train, cfg["max_train_rows"], seed)
    a_val = _cap(a_val, cfg["max_val_rows"], seed + 1)
    a_test = _cap(a_test, cfg["max_test_rows"], seed + 2)
    b_test = _cap(b_test, cfg["max_test_rows"], seed + 3)
    classes = A.classes
    shared_classes = [c for c in classes if c in set(b_test.label_vocab)]
    unknown_b = sorted(set(b_test.label_vocab) - set(classes))
    log.info("shared features %d | A classes %s | B classes %s | shared %s | unknown to A %s", len(shared), classes,
             b_test.label_vocab, shared_classes, unknown_b)
    ctx = ModelContext.create(len(shared), len(classes), profile=profile, seed=seed, n_train=a_train.n,
                              class_weight_cap=cfg["class_weight_cap"])
    k = len(classes)
    rows: list[dict[str, Any]] = []

    for name in sup_names:
        spec = get_spec(name)
        row: dict[str, Any] = {"name": name, "display_name": spec.display_name, "kind": "supervised", "status": "ok"}
        try:
            params = spec.default_params(profile)
            if hpo and spec.space is not None:
                params = tune_model(spec, a_train.X, a_train.y, a_val.X, a_val.y, ctx, n_trials=cfg["hpo_trials"],
                                    timeout_s=cfg["hpo_timeout_s"], target_fpr=target_fpr,
                                    max_val_rows=cfg["hpo_val_rows"], seed=seed).best_params
            sub = stratified_subsample(a_train.y, spec.cap("train", profile), seed=seed)
            Xf, yf = (a_train.X, a_train.y) if len(sub) == a_train.n else (a_train.X[sub], a_train.y[sub])
            fit = fit_supervised(spec, params, Xf, yf, a_val.X, a_val.y, ctx)
            est = fit.estimator
            eval_cap = spec.cap("eval", profile)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                va = _cap(a_val, eval_cap, seed + 4)
                p_val = predict_proba_aligned(est, va.X, k)
                thr = tune_attack_threshold(p_val, va.y, target_fpr, margin=cfg["val_fpr_margin"],
                                            min_retained=cfg["threshold_min_retained"])["threshold"]
                at = _cap(a_test, eval_cap, seed + 5)
                bt = _cap(b_test, eval_cap, seed + 6)
                ev_in = evaluate_supervised(predict_proba_aligned(est, at.X, k), at.y, at.is_attack, at.labels, classes,
                                            thr)
                ev_out = evaluate_supervised(predict_proba_aligned(est, bt.X, k), bt.y, bt.is_attack, bt.labels,
                                             classes, thr)
            row.update(threshold=thr, fit_seconds=fit.seconds, device=fit.device, train_rows=fit.train_rows,
                       in_domain=_metrics_from(ev_in), cross_domain=_metrics_from(ev_out),
                       cross_per_label=ev_out.get("per_label_flagged"),
                       cross_per_class=ev_out.get("multiclass", {}).get("per_class"))
            log.info("  %s: in-domain DR %.4f FPR %.4f | cross DR %s FPR %s", spec.display_name,
                     row["in_domain"]["detection_rate"] or 0, row["in_domain"]["fpr"] or 0,
                     row["cross_domain"]["detection_rate"], row["cross_domain"]["fpr"])
            del est
        except Exception as exc:  # noqa: BLE001
            row.update(status="error", error=f"{type(exc).__name__}: {exc}", traceback=traceback.format_exc()[-3000:])
            log.error("  %s FAILED: %s", name, row["error"])
        rows.append(row)

    for name in ano_names:
        spec = get_spec(name)
        row = {"name": name, "display_name": spec.display_name, "kind": "anomaly", "status": "ok"}
        try:
            Xb = a_train.X[a_train.y == 0]
            cap = spec.cap("train", profile)
            if cap is not None and len(Xb) > cap:
                Xb = Xb[np.sort(np.random.default_rng(seed).choice(len(Xb), cap, replace=False))]
            Xvb = a_val.X[a_val.y == 0]
            fit = fit_anomaly(spec, spec.default_params(profile), Xb, Xvb, ctx)
            est = fit.estimator
            eval_cap = spec.cap("eval", profile)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                thr = calibrate_anomaly_threshold(anomaly_scores(est, Xvb[:eval_cap] if eval_cap else Xvb),
                                                  target_fpr)["threshold"]
                at = _cap(a_test, eval_cap, seed + 5)
                bt = _cap(b_test, eval_cap, seed + 6)
                ev_in = evaluate_anomaly(anomaly_scores(est, at.X), at.is_attack, at.labels, thr)
                ev_out = evaluate_anomaly(anomaly_scores(est, bt.X), bt.is_attack, bt.labels, thr)
            row.update(threshold=thr, fit_seconds=fit.seconds, device=fit.device, train_rows=fit.train_rows,
                       in_domain=_metrics_from(ev_in), cross_domain=_metrics_from(ev_out),
                       cross_per_label=ev_out.get("per_label_flagged"))
            log.info("  %s: in-domain DR %.4f FPR %.4f | cross DR %s FPR %s", spec.display_name,
                     row["in_domain"]["detection_rate"] or 0, row["in_domain"]["fpr"] or 0,
                     row["cross_domain"]["detection_rate"], row["cross_domain"]["fpr"])
            del est
        except Exception as exc:  # noqa: BLE001
            row.update(status="error", error=f"{type(exc).__name__}: {exc}", traceback=traceback.format_exc()[-3000:])
            log.error("  %s FAILED: %s", name, row["error"])
        rows.append(row)

    for row in rows:
        if row["status"] == "ok":
            row["degradation"] = {key: _delta(row["in_domain"].get(key), row["cross_domain"].get(key))
                                  for key, _ in METRICS}

    stem = f"{train}__{test}" + ("" if test_split == "test" else f"__{test_split}")
    figure = None
    ok = [r for r in rows if r["status"] == "ok"]
    if ok:
        deltas = np.array([[np.nan if r["degradation"].get(key) is None else r["degradation"][key]
                            for key, _ in METRICS] for r in ok], dtype=float)
        try:
            path = plots.plot_cross_heatmap([r["display_name"] for r in ok], [label for _, label in METRICS], deltas,
                                            path=out / f"{stem}_degradation.png",
                                            title=f"Trained on {train}, tested on {test}: change vs in-domain test")
            figure = path.name if path else None
        except Exception as exc:  # noqa: BLE001
            log.warning("cross heatmap failed: %s", exc)

    result = {
        "format": "aegis-ml-cross/1",
        "train_dataset": train, "test_dataset": test, "test_split": test_split, "profile": profile, "seed": seed,
        "hpo": hpo, "target_fpr": target_fpr, "created_at": now_iso(),
        "duration_s": time.perf_counter() - start,
        "shared_features": shared, "n_shared_features": len(shared),
        "train_classes": classes, "test_labels": b_test.label_vocab, "shared_classes": shared_classes,
        "unknown_test_labels": unknown_b,
        "rows_used": {"train": a_train.n, "val": a_val.n, "in_domain_test": a_test.n, "cross_test": b_test.n},
        "models": rows, "figure": figure,
        "hardware": detect_hardware(), "versions": library_versions(),
    }
    write_json(out / f"{stem}.json", result)
    _write_run_csv(out / f"{stem}.csv", rows)
    summarize_cross(out)
    log.info("=== cross-dataset test done in %s - %s ===", format_seconds(result["duration_s"]), out / f"{stem}.json")
    return json_safe(result)


def _write_run_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    import pandas as pd

    flat = []
    for r in rows:
        item = {"model": r["name"], "kind": r["kind"], "status": r["status"], "error": r.get("error")}
        for scope in ("in_domain", "cross_domain", "degradation"):
            for key, value in (r.get(scope) or {}).items():
                item[f"{scope}_{key}"] = value
        flat.append(item)
    pd.DataFrame(json_safe(flat)).to_csv(path, index=False, encoding="utf-8")


def summarize_cross(out_dir: str | Path) -> dict[str, Any]:
    """Aggregate every ``<A>__<B>.json`` of ``out_dir`` into ``cross_summary.csv`` and ``cross_matrix.png``.

    The matrix shows, for each (train, test) pair, the best detection rate reached by a
    supervised model at the in-domain-tuned threshold.
    """
    import pandas as pd

    out = Path(out_dir)
    runs = []
    for file in sorted(out.glob("*__*.json")):
        try:
            data = read_json(file)
        except Exception:  # noqa: BLE001
            continue
        if data.get("format") != "aegis-ml-cross/1":
            continue
        runs.append(data)
    flat = []
    for run in runs:
        for r in run.get("models", []):
            if r.get("status") != "ok":
                continue
            flat.append({"train": run["train_dataset"], "test": run["test_dataset"], "model": r["name"],
                         "kind": r["kind"],
                         **{f"in_{k}": v for k, v in r["in_domain"].items()},
                         **{f"cross_{k}": v for k, v in r["cross_domain"].items()}})
    if flat:
        pd.DataFrame(json_safe(flat)).to_csv(out / "cross_summary.csv", index=False, encoding="utf-8")
    trains = sorted({f["train"] for f in flat})
    tests = sorted({f["test"] for f in flat} | set(trains))
    matrix = np.full((len(trains), len(tests)), np.nan)
    for f in flat:
        if f["kind"] != "supervised":
            continue
        i, j = trains.index(f["train"]), tests.index(f["test"])
        for key in ("cross_detection_rate",):
            v = f.get(key)
            if v is not None and (np.isnan(matrix[i, j]) or v > matrix[i, j]):
                matrix[i, j] = v
        if f["train"] in tests:
            jj = tests.index(f["train"])
            v = f.get("in_detection_rate")
            if v is not None and (np.isnan(matrix[i, jj]) or v > matrix[i, jj]):
                matrix[i, jj] = v
    if flat and len(trains):
        try:
            plots.plot_cross_matrix(trains, tests, matrix, path=out / "cross_matrix.png",
                                    title="Best supervised detection rate: trained on (rows), tested on (columns)",
                                    label="detection rate")
        except Exception as exc:  # noqa: BLE001
            log.warning("cross matrix figure failed: %s", exc)
    return {"runs": len(runs), "rows": len(flat)}
