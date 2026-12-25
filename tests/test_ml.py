"""Tests of the machine-learning engine (aegis.ml) on small synthetic prepared datasets.

Everything runs with the "quick" profile and a few thousand rows, so the whole file
takes about a minute. GPU models use CUDA when available and the CPU otherwise.
"""
from __future__ import annotations

import dataclasses
import json
import os
import pickle
import subprocess
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from aegis.datasets import PreparedDataset, save_prepared
from aegis.ml import hardware
from aegis.ml.common import capped_balanced_weights, json_safe, stratified_subsample
from aegis.ml.data import load_dataset_arrays
from aegis.ml.estimators import FastIsolationForest, FastTreeEnsemble, TorchMLPClassifier
from aegis.ml.evaluate import (
    anomaly_scores,
    attack_probability,
    calibrate_anomaly_threshold,
    decide,
    evaluate_supervised,
    measure_latency,
    measure_single_latency,
    predict_proba_aligned,
    threshold_for_fpr,
    tune_attack_threshold,
)
from aegis.ml.selection import select_anomaly, select_supervised, weighted_scores
from aegis.ml.zoo import ANOMALY_MODELS, MODELS, SUPERVISED_MODELS, ModelContext, fit_anomaly, fit_supervised

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CLASSES = ["benign", "dos", "sqli", "xss"]
GPU_MODELS = {"xgboost", "mlp", "autoencoder"}


# ---------------------------------------------------------------------------
# Synthetic data
# ---------------------------------------------------------------------------
def _make_arrays(n: int, n_features: int = 10, seed: int = 0, shift: float = 0.0) -> tuple[np.ndarray, np.ndarray]:
    from sklearn.datasets import make_classification

    X, y = make_classification(n_samples=n, n_features=n_features, n_informative=6, n_redundant=2,
                               n_classes=len(CLASSES), weights=[0.7, 0.15, 0.1, 0.05], class_sep=1.5,
                               random_state=seed)
    X = (X + shift).astype(np.float32)
    X[:, 0] = np.abs(X[:, 0]) * 1000.0                    # a heavy-tailed feature, like bytes/s
    return X, y


def _frame(X: np.ndarray, labels: np.ndarray, features: list[str], group_offset: int) -> pd.DataFrame:
    df = pd.DataFrame(X, columns=features)
    df["label"] = labels
    df["label_raw"] = labels
    df["group"] = [f"g{group_offset + i // 25}" for i in range(len(labels))]
    df["source"] = "synthetic"
    return df


def make_prepared(root: Path, name: str, n: int = 4000, seed: int = 0, shift: float = 0.0,
                  extras: bool = True, plane: str = "http") -> Path:
    """Write a synthetic PreparedDataset (train/val/test + zeroday/evasion) under ``root``."""
    X, y = _make_arrays(n, seed=seed, shift=shift)
    features = [f"feat_{i}" for i in range(X.shape[1])]
    labels = np.array(CLASSES)[y]
    rng = np.random.default_rng(seed)
    idx = rng.permutation(n)
    tr, va, te = idx[: int(0.6 * n)], idx[int(0.6 * n): int(0.8 * n)], idx[int(0.8 * n):]
    frames = {"train": _frame(X[tr], labels[tr], features, 0), "val": _frame(X[va], labels[va], features, 10_000),
              "test": _frame(X[te], labels[te], features, 20_000)}
    if extras:
        zd = rng.normal(loc=4.0, scale=1.0, size=(200, X.shape[1])).astype(np.float32)
        zd_labels = np.where(rng.random(200) < 0.5, "path_traversal", "cmd_injection")
        frames["zeroday"] = _frame(zd, zd_labels, features, 30_000)
        attacks = te[labels[te] != "benign"][:150]
        ev = X[attacks] + rng.normal(scale=0.3, size=(len(attacks), X.shape[1])).astype(np.float32)
        frames["evasion"] = _frame(ev, labels[attacks], features, 40_000)
    ds = PreparedDataset(name=name, plane=plane, feature_names=features, classes=list(CLASSES), frames=frames,
                         card={"description": "synthetic dataset for tests"})
    return save_prepared(ds, root)


@pytest.fixture(scope="module")
def data() -> dict:
    X, y = _make_arrays(2400, seed=1)
    return {"X_train": X[:1500], "y_train": y[:1500], "X_val": X[1500:1950], "y_val": y[1500:1950],
            "X_test": X[1950:], "y_test": y[1950:]}


@pytest.fixture(scope="module")
def ctx(data: dict) -> ModelContext:
    return ModelContext.create(data["X_train"].shape[1], len(CLASSES), profile="quick", seed=0,
                               n_train=len(data["y_train"]))


@pytest.fixture(scope="module")
def prepared_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("prepared")
    make_prepared(root, "synth_a", seed=0)
    make_prepared(root, "synth_b", seed=0, shift=0.4, extras=False)
    return root


# ---------------------------------------------------------------------------
# Hardware & helpers
# ---------------------------------------------------------------------------
def test_hardware_detection() -> None:
    hw = hardware.detect_hardware()
    assert hw["cpu_threads"] >= 1 and hw["physical_cores"] >= 1
    assert hw["devices"]["torch"] in ("cuda", "cpu")
    assert hw["devices"]["xgboost"] in ("cuda", "cpu")
    if hw["torch"].get("cuda_available"):
        assert hw["gpu"]["name"] and hw["gpu"]["vram_gb"] > 0
    assert "Devices used" in hardware.hardware_summary(hw)
    json.dumps(json_safe(hw))                                    # JSON-safe


def test_stratified_subsample_keeps_rare_classes() -> None:
    y = np.array([0] * 9000 + [1] * 900 + [2] * 90 + [3] * 10)
    idx = stratified_subsample(y, 1000, seed=0)
    assert len(idx) == 1000 and len(np.unique(idx)) == 1000
    counts = np.bincount(y[idx], minlength=4)
    assert counts[3] == 10 and counts[2] >= 25                  # rare classes survive
    assert counts[0] > counts[1] > counts[2]                     # proportions roughly kept
    assert np.array_equal(stratified_subsample(y, None), np.arange(len(y)))


def test_capped_balanced_weights() -> None:
    y = np.array([0] * 10_000 + [1] * 100 + [2] * 3)
    w, per_class = capped_balanced_weights(y, cap=100.0)
    assert w.dtype == np.float32 and abs(float(w.mean()) - 1.0) < 1e-4
    assert per_class[2] / per_class[0] <= 100.0 + 1e-6
    assert per_class[1] > per_class[0]


# ---------------------------------------------------------------------------
# Model zoo
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("name", SUPERVISED_MODELS)
def test_supervised_model_trains_and_predicts(name: str, data: dict, ctx: ModelContext) -> None:
    spec = MODELS[name]
    fit = fit_supervised(spec, spec.default_params("quick"), data["X_train"], data["y_train"], data["X_val"],
                         data["y_val"], ctx)
    proba = predict_proba_aligned(fit.estimator, data["X_test"], len(CLASSES))
    assert proba.shape == (len(data["X_test"]), len(CLASSES))
    assert np.isfinite(proba).all()
    assert np.allclose(proba.sum(axis=1), 1.0, atol=1e-4)
    from sklearn.metrics import balanced_accuracy_score

    pred = decide(proba, 0.5)
    assert pred.shape == (len(data["X_test"]),) and set(np.unique(pred)) <= set(range(len(CLASSES)))
    assert balanced_accuracy_score(data["y_test"], pred) > 0.4  # clearly better than chance (0.25)
    if name in GPU_MODELS:
        expected = hardware.xgboost_device() if name == "xgboost" else hardware.torch_device()
        assert fit.device.startswith(expected)


@pytest.mark.parametrize("name", ANOMALY_MODELS)
def test_anomaly_model_trains_and_scores(name: str, data: dict, ctx: ModelContext) -> None:
    from sklearn.metrics import roc_auc_score

    spec = MODELS[name]
    benign_train = data["X_train"][data["y_train"] == 0]
    benign_val = data["X_val"][data["y_val"] == 0]
    fit = fit_anomaly(spec, spec.default_params("quick"), benign_train, benign_val, ctx)
    normality = fit.estimator.score_samples(data["X_test"])
    assert normality.shape == (len(data["X_test"]),) and np.isfinite(normality).all()
    scores = anomaly_scores(fit.estimator, data["X_test"])
    assert np.allclose(scores, -normality)
    assert roc_auc_score(data["y_test"] != 0, scores) > 0.5      # attacks look less normal than benign
    if name in GPU_MODELS:
        assert fit.device.startswith(hardware.torch_device())


def test_fast_tree_wrappers_are_exact(data: dict) -> None:
    from sklearn.ensemble import ExtraTreesClassifier, IsolationForest, RandomForestClassifier

    X, y, Xt = data["X_train"], data["y_train"], data["X_test"]
    for forest in (RandomForestClassifier(n_estimators=40, max_samples=0.6, random_state=0).fit(X, y),
                   ExtraTreesClassifier(n_estimators=40, random_state=0).fit(X, y)):
        fast = FastTreeEnsemble(forest)
        assert np.abs(fast.predict_proba(Xt[:100]) - forest.predict_proba(Xt[:100])).max() < 1e-6
        clone = pickle.loads(pickle.dumps(fast))
        assert "_compiled_cache" not in clone.__dict__
        assert np.abs(clone.predict_proba(Xt[:3]) - forest.predict_proba(Xt[:3])).max() < 1e-6
    for kwargs in ({}, {"max_features": 0.5}):
        iso = IsolationForest(n_estimators=50, random_state=0, **kwargs).fit(X[y == 0])
        assert np.abs(FastIsolationForest(iso).score_samples(Xt[:100]) - iso.score_samples(Xt[:100])).max() < 1e-9


def test_torch_mlp_pickles_as_numpy(data: dict) -> None:
    mlp = TorchMLPClassifier(hidden_layers=(32, 16), max_epochs=3, batch_size=256, random_state=0)
    mlp.fit(data["X_train"], data["y_train"], X_val=data["X_val"], y_val=data["y_val"])
    blob = pickle.dumps(mlp)
    assert b"torch" not in blob                                  # weights stored as numpy arrays
    clone = pickle.loads(blob)
    X = data["X_test"]
    assert np.allclose(clone.predict_proba(X), mlp.predict_proba(X), atol=1e-6)
    # the folded numpy network (BatchNorm merged into Linear) == the original PyTorch module
    import torch

    from aegis.ml.estimators import apply_standardizer, softmax

    module = clone.to_torch()
    Z = apply_standardizer(X, clone.mean_, clone.scale_, clone.log_transform, clone.clip)
    with torch.no_grad():
        logits = module(torch.from_numpy(Z)).numpy()
    assert np.allclose(softmax(logits), clone.predict_proba(X), atol=1e-4)


# ---------------------------------------------------------------------------
# Thresholds, metrics, timing
# ---------------------------------------------------------------------------
def test_anomaly_threshold_hits_target_fpr() -> None:
    rng = np.random.default_rng(0)
    benign_val = rng.normal(size=20_000)
    cal = calibrate_anomaly_threshold(benign_val, target_fpr=0.01)
    assert 0.009 <= cal["val_fpr"] <= 0.01                       # exact on the calibration data
    fresh = rng.normal(size=200_000)
    assert abs(float(np.mean(fresh >= cal["threshold"])) - 0.01) < 0.002   # and generalises
    ties = np.repeat([0.1, 0.5, 0.9], 1000)                     # heavily tied scores: never exceed the target
    assert np.mean(ties >= threshold_for_fpr(ties, 0.01)) <= 0.01


def _binary_proba(p_attack: np.ndarray) -> np.ndarray:
    return np.column_stack([1.0 - p_attack, p_attack]).astype(np.float32)


def test_attack_threshold_respects_target_and_floor() -> None:
    rng = np.random.default_rng(1)
    y = np.r_[np.zeros(10_000, dtype=int), np.ones(3_000, dtype=int)]
    # ~1.6 % of benign rows have P(attack) >= 0.5: the threshold must be raised to meet 0.8 %
    noisy = np.r_[rng.beta(1, 6, size=10_000), rng.beta(8, 1, size=3_000)]
    info = tune_attack_threshold(_binary_proba(noisy), y, target_fpr=0.01, margin=0.8)
    assert info["threshold"] > 0.5 and info["val_fpr"] <= 0.008 + 1e-12 and info["fpr_target_met_on_val"]
    assert info["val_detection_rate"] > 0.95
    # already far below the target: keep the natural threshold 0.5
    clean = np.r_[rng.uniform(0, 0.2, size=10_000), rng.uniform(0.8, 1.0, size=3_000)]
    assert tune_attack_threshold(_binary_proba(clean), y, 0.01)["threshold"] == 0.5
    # 2 % of benign rows are confidently wrong (P(attack) = 1): meeting the target would destroy
    # detection, so the model stays at 0.5 and is reported as not meeting the FPR target
    stuck = np.r_[np.where(rng.random(10_000) < 0.02, 1.0, 0.05), np.full(3_000, 0.9)]
    info = tune_attack_threshold(_binary_proba(stuck), y, 0.01)
    assert info["threshold"] == 0.5 and not info["fpr_target_met_on_val"]
    assert info["val_detection_rate"] == 1.0 and "kept" in info["strategy"]


def test_evaluate_supervised_binary_and_multiclass() -> None:
    proba = np.array([[0.9, 0.05, 0.05], [0.2, 0.7, 0.1], [0.4, 0.3, 0.3], [0.6, 0.2, 0.2]], dtype=np.float32)
    y = np.array([0, 1, 2, -1])                                   # last row: label unknown to the model
    labels = np.array(["benign", "dos", "sqli", "zero_day_x"], dtype=object)
    ev = evaluate_supervised(proba, y, labels != "benign", labels, ["benign", "dos", "sqli"], threshold=0.5)
    b = ev["binary"]
    assert (b["tp"], b["fp"], b["fn"], b["tn"]) == (2, 0, 1, 1)  # row 3 (P(attack) 0.4) is missed
    assert ev["n_unknown_label"] == 1 and ev["multiclass"]["n"] == 3
    assert ev["multiclass"]["confusion_matrix"][1][1] == 1
    assert np.allclose(attack_probability(proba), [0.1, 0.8, 0.6, 0.4])
    assert decide(proba, 0.5).tolist() == [0, 1, 1, 0]          # P(attack) 0.6 -> most probable attack class


def test_latency_measurement_is_sane(data: dict) -> None:
    from sklearn.tree import DecisionTreeClassifier

    slow = measure_latency(lambda row: time.sleep(0.002), data["X_test"], n_calls=30, warmup=2)
    assert 1.5 <= slow["p50_ms"] <= slow["p95_ms"] <= slow["p99_ms"] <= slow["max_ms"] < 500
    tree = DecisionTreeClassifier(max_depth=8, random_state=0).fit(data["X_train"], data["y_train"])
    fast = measure_single_latency(tree, data["X_test"], n_calls=300)
    assert fast["n_calls"] == 300 and 0 < fast["p50_ms"] <= fast["p99_ms"] < 50


# ---------------------------------------------------------------------------
# Selection
# ---------------------------------------------------------------------------
def _row(name: str, f1: float, dr: float, fpr: float, p99: float, status: str = "ok") -> dict:
    return {"name": name, "display_name": name.upper(), "status": status, "macro_f1_attacks": f1,
            "detection_rate": dr, "fpr": fpr, "latency_p99_ms": p99}


def test_selection_respects_constraints() -> None:
    rows = [
        _row("accurate_but_noisy", 0.99, 0.99, 0.020, 1.0),      # violates FPR
        _row("accurate_but_slow", 0.98, 0.98, 0.005, 9.0),       # violates latency
        _row("good", 0.95, 0.96, 0.004, 2.0),
        _row("good_twin_lower_dr", 0.95, 0.94, 0.003, 0.5),      # same F1, lower detection rate
        _row("weak", 0.80, 0.85, 0.001, 0.2),
        _row("broken", 0.0, 0.0, 0.0, 0.0, status="error"),
    ]
    sel = select_supervised(rows, max_fpr=0.01, max_latency_ms=5.0)
    assert sel["selected"] == "good" and sel["constraints_met"] and not sel["flagged"]
    ranking = {r["name"]: r for r in sel["ranking"]}
    assert not ranking["accurate_but_noisy"]["eligible"] and not ranking["accurate_but_slow"]["eligible"]
    assert "broken" not in ranking
    assert "rejected" in sel["justification"]
    tie = select_supervised([_row("a", 0.9, 0.9, 0.001, 3.0), _row("b", 0.9, 0.9, 0.001, 1.0)])
    assert tie["selected"] == "b"                                 # final tie-breaker: latency
    none_ok = select_supervised([_row("x", 0.9, 0.9, 0.05, 1.0), _row("y", 0.8, 0.9, 0.02, 9.0)])
    assert none_ok["selected"] == "x" and none_ok["flagged"] and not none_ok["constraints_met"]
    assert none_ok["selection_split"] == "test"                   # old rows: no validation metrics


def test_selection_uses_validation_not_test() -> None:
    """The test split only REPORTS the chosen model; choosing on it would inflate the reported score."""
    a = dict(_row("best_on_test", 0.99, 0.99, 0.001, 1.0), val_macro_f1_attacks=0.90, val_detection_rate=0.9,
             val_fpr=0.001)
    b = dict(_row("best_on_val", 0.95, 0.95, 0.001, 1.0), val_macro_f1_attacks=0.97, val_detection_rate=0.97,
             val_fpr=0.001)
    c = dict(_row("noisy_on_val", 0.98, 0.98, 0.001, 1.0), val_macro_f1_attacks=0.99, val_detection_rate=0.99,
             val_fpr=0.05)                                         # violates the FPR budget on validation
    sel = select_supervised([a, b, c], max_fpr=0.01, max_latency_ms=5.0)
    assert sel["selection_split"] == "validation"
    assert sel["selected"] == "best_on_val"
    assert "validation" in sel["justification"] and "test split" in sel["justification"]
    assert {r["name"]: r for r in sel["ranking"]}["noisy_on_val"]["eligible"] is False


def test_weighted_scores_and_anomaly_selection() -> None:
    rows = [_row("a", 0.9, 0.95, 0.002, 0.3), _row("b", 0.7, 0.6, 0.02, 8.0)]
    table = weighted_scores(rows)
    assert [t["name"] for t in table] == ["a", "b"] and table[0]["score"] > table[1]["score"]
    ano = [{"name": "ae", "status": "ok", "test_fpr": 0.011, "test_detection_rate": 0.5,
            "zeroday_detection_rate": 0.9, "latency_p99_ms": 0.1},
           {"name": "if", "status": "ok", "test_fpr": 0.009, "test_detection_rate": 0.7,
            "zeroday_detection_rate": 0.6, "latency_p99_ms": 0.1},
           {"name": "drifted", "status": "ok", "test_fpr": 0.2, "test_detection_rate": 0.99,
            "zeroday_detection_rate": 0.99, "latency_p99_ms": 0.1}]
    sel = select_anomaly(ano, max_fpr=0.02)
    assert sel["selected"] == "ae" and sel["criterion"] == "zeroday_detection_rate"


# ---------------------------------------------------------------------------
# Data loading, export
# ---------------------------------------------------------------------------
def test_load_dataset_arrays(prepared_root: Path, tmp_path: Path) -> None:
    arrays = load_dataset_arrays("synth_a", root=prepared_root)
    assert set(arrays.splits) == {"train", "val", "test", "zeroday", "evasion"}
    train = arrays.splits["train"]
    assert train.X.dtype == np.float32 and train.X.flags.c_contiguous
    assert (train.y >= 0).all() and set(np.unique(train.y)) == {0, 1, 2, 3}
    zd = arrays.splits["zeroday"]
    assert (zd.y == -1).all() and zd.is_attack.all()           # zero-day families are unknown classes
    # non-finite values are replaced by 0 and counted
    X = np.ones((30, 3), dtype=np.float32)
    X[0, 0], X[1, 1] = np.nan, np.inf
    frame = _frame(X, np.array(["benign"] * 30), ["a", "b", "c"], 0)
    save_prepared(PreparedDataset("tiny", "http", ["a", "b", "c"], ["benign", "x"],
                                  {"train": frame, "val": frame, "test": frame}), tmp_path)
    tiny = load_dataset_arrays("tiny", root=tmp_path)
    assert tiny.nonfinite_fixed["train"] == 2 and np.isfinite(tiny.splits["train"].X).all()


def test_export_load_predict_on_cpu(data: dict, ctx: ModelContext, tmp_path: Path) -> None:
    from aegis.ml import export

    features = [f"feat_{i}" for i in range(data["X_train"].shape[1])]
    sup = fit_supervised(MODELS["xgboost"], MODELS["xgboost"].default_params("quick"), data["X_train"],
                         data["y_train"], data["X_val"], data["y_val"], ctx).estimator
    ano = fit_anomaly(MODELS["autoencoder"], MODELS["autoencoder"].default_params("quick"),
                      data["X_train"][data["y_train"] == 0], data["X_val"][data["y_val"] == 0], ctx).estimator
    baseline = export.compute_baseline(data["X_train"][data["y_train"] == 0], features)
    art_sup = export.build_artifact(kind="supervised", plane="http", name="xgboost", display_name="XGBoost",
                                    estimator=sup, feature_names=features, classes=CLASSES, threshold=0.6,
                                    baseline=baseline, metrics={"fpr": 0.001})
    art_ano = export.build_artifact(kind="anomaly", plane="http", name="autoencoder", display_name="AE",
                                    estimator=ano, feature_names=features, threshold=1.5, baseline=baseline)
    info = export.export_plane("http", art_sup, art_ano, {"plane": "http", "note": "test"}, models_root=tmp_path)
    card = json.loads((tmp_path / "http" / "model_card.json").read_text(encoding="utf-8"))
    assert card["files"]["supervised"]["sha256"] == info["files"]["supervised"]["sha256"]

    loaded = export.load_plane("http", models_root=tmp_path)            # verifies the SHA-256 of both files
    sup_art, ano_art = loaded["supervised"], loaded["anomaly"]
    assert sup_art["format"] == "aegis-model/1" and sup_art["classes"] == CLASSES
    assert sup_art["feature_names"] == features and set(sup_art["baseline"]) == set(features)
    assert sup_art["estimator"].get_params()["device"] == "cpu"
    assert ano_art["estimator"].inference_device == "cpu"
    # stored feature order is used: a shuffled DataFrame gives the same predictions as the array
    X = data["X_test"][:20]
    df = pd.DataFrame(X, columns=features)[features[::-1]]
    p_array = export.predict_proba(sup_art, X)
    assert p_array.shape == (20, len(CLASSES))
    assert np.allclose(export.predict_proba(sup_art, df), p_array)
    rows = df.to_dict(orient="records")
    verdicts = export.classify(sup_art, rows)
    assert len(verdicts) == 20 and set(verdicts[0]) >= {"label", "is_attack", "confidence", "p_attack", "proba"}
    assert [v["label"] for v in verdicts] == export.predict(sup_art, X)
    assert export.anomaly_score(ano_art, X).shape == (20,) and export.is_anomaly(ano_art, X).dtype == bool
    explanation = export.explain(sup_art, rows[0], top_k=3)
    assert len(explanation) <= 3 and all(e["feature"] in features for e in explanation)
    with pytest.raises(ValueError):
        export.load_artifact(tmp_path / "http" / "best_model.joblib", expected_sha256="0" * 64)
    assert "(2, 4) (2,) False" in _use_plane_without_torch_and_gpu(tmp_path, "http")


def _use_plane_without_torch_and_gpu(models_root: Path, plane: str) -> str:
    """Load + predict with an exported plane in a fresh process where PyTorch cannot be imported
    and no GPU is visible - the situation of a PC that only runs the IDPS. Returns its stdout."""
    script = (
        "import sys, importlib.abc\n"
        "class NoTorch(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, name, path, target=None):\n"
        "        if name == 'torch' or name.startswith('torch.'):\n"
        "            raise ImportError('PyTorch is not installed on this machine')\n"
        "sys.meta_path.insert(0, NoTorch())\n"
        "import numpy as np\n"
        "from aegis.ml.export import load_plane, predict_proba, anomaly_score\n"
        f"p = load_plane({plane!r}, models_root=r'{models_root}')\n"
        "X = np.zeros((2, len(p['supervised']['feature_names'])), dtype=np.float32)\n"
        "print(predict_proba(p['supervised'], X).shape, anomaly_score(p['anomaly'], X).shape, 'torch' in sys.modules)\n"
    )
    env = dict(os.environ, CUDA_VISIBLE_DEVICES="", AEGIS_ML_FORCE_CPU="1")
    out = subprocess.run([sys.executable, "-c", script], cwd=PROJECT_ROOT, env=env, capture_output=True, text=True,
                         timeout=180)
    assert out.returncode == 0, out.stderr[-2000:]
    return out.stdout


# ---------------------------------------------------------------------------
# Full study and cross-dataset test
# ---------------------------------------------------------------------------
def test_run_study_writes_outputs(prepared_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from aegis.ml import zoo
    from aegis.ml.export import load_plane
    from aegis.ml.study import run_study

    def broken_build(params: dict, ctx: ModelContext) -> None:
        raise RuntimeError("simulated failure")

    monkeypatch.setitem(zoo.MODELS, "knn", dataclasses.replace(zoo.MODELS["knn"], build=broken_build))
    out = tmp_path / "report"
    res = run_study("synth_a", profile="quick", models=["decision_tree", "random_forest", "xgboost", "mlp", "knn"],
                    unsupervised=["isolation_forest", "kmeans", "autoencoder"], hpo=True, export_plane="http",
                    out_dir=out, data_root=prepared_root, models_root=tmp_path / "models", seed=3)
    for name in ("results.json", "metrics_supervised.csv", "metrics_unsupervised.csv", "report.md", "study.log"):
        assert (out / name).exists(), name
    assert not (out / "_models").exists()                       # model cache cleaned up
    for fig in ("supervised_metrics", "dr_vs_fpr", "latency", "confusion_best", "roc_supervised",
                "anomaly_scores", "feature_importance", "class_distribution"):
        assert (out / "figures" / f"{fig}.png").exists(), fig
    assert (out / "hpo" / "xgboost_trials.csv").exists()

    status = {r["name"]: r["status"] for r in res["supervised"]}
    assert status["knn"] == "error" and status["xgboost"] == "ok" and status["mlp"] == "ok"
    assert any(e["model"] == "knn" for e in res["errors"])
    ok_rows = [r for r in res["supervised"] if r["status"] == "ok"]
    for r in ok_rows:
        assert 0 <= r["fpr"] <= 1 and 0 <= r["detection_rate"] <= 1 and r["latency_p99_ms"] > 0
        assert r["details"]["hpo"]["n_trials"] >= 1
    sel = res["selection"]["supervised"]
    assert sel["selected"] in {r["name"] for r in ok_rows}
    assert res["selection"]["anomaly"]["selected"] in {"isolation_forest", "kmeans", "autoencoder"}
    assert res["hybrid"]["zeroday"]["hybrid"]["detection_rate"] >= res["hybrid"]["zeroday"]["anomaly"]["detection_rate"]

    csv = pd.read_csv(out / "metrics_supervised.csv")
    assert set(csv["name"]) == {"decision_tree", "random_forest", "xgboost", "mlp", "knn"}
    report = (out / "report.md").read_text(encoding="utf-8")
    assert "Cyber-aware model selection" in report and "figures/supervised_metrics.png" in report
    saved = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert saved["selection"]["supervised"]["selected"] == sel["selected"]

    plane = load_plane("http", models_root=tmp_path / "models")
    assert plane["supervised"]["name"] == sel["selected"]
    assert plane["card"]["supervised"]["name"] == sel["selected"]
    assert plane["supervised"]["hardware"]["cpu_threads"] >= 1          # metadata travels with the model
    X = np.zeros((3, len(plane["supervised"]["feature_names"])), dtype=np.float32)
    from aegis.ml.export import classify

    assert len(classify(plane["supervised"], X)) == 3
    assert "False" in _use_plane_without_torch_and_gpu(tmp_path / "models", "http")


def test_params_from_reuses_tuned_hyperparameters(prepared_root: Path, tmp_path: Path) -> None:
    from aegis.ml.study import load_tuned_params, run_study

    first = run_study("synth_a", profile="quick", models=["decision_tree"], unsupervised=[], hpo=True,
                      out_dir=tmp_path / "first", data_root=prepared_root, seed=5)
    tuned = first["supervised"][0]["details"]["params"]
    assert first["supervised"][0]["details"]["hpo"]["n_trials"] >= 1

    again = run_study("synth_a", profile="quick", models=["decision_tree"], unsupervised=[], hpo=True,
                      out_dir=tmp_path / "again", data_root=prepared_root, seed=5,
                      params_from=tmp_path / "first")
    row = again["supervised"][0]
    assert "hpo" not in row["details"] and row["hpo_seconds"] == 0.0      # no new search
    assert row["details"]["params"] == tuned
    assert row["details"]["params_source"].endswith("first")
    assert row["macro_f1_attacks"] == pytest.approx(first["supervised"][0]["macro_f1_attacks"])
    assert "--params-from" in (tmp_path / "again" / "report.md").read_text(encoding="utf-8")

    with pytest.raises(ValueError, match="synth_a"):                       # tuned on another dataset
        load_tuned_params(tmp_path / "first", "synth_b")
    with pytest.raises(FileNotFoundError):
        load_tuned_params(tmp_path / "missing", "synth_a")


def test_cross_evaluate(prepared_root: Path, tmp_path: Path) -> None:
    from aegis.ml.cross import cross_evaluate

    res = cross_evaluate("synth_a", "synth_b", models=["lightgbm"], unsupervised=["kmeans"], profile="quick",
                         data_root=prepared_root, out_dir=tmp_path)
    assert res["n_shared_features"] == 10 and res["shared_classes"] == CLASSES
    by_name = {r["name"]: r for r in res["models"]}
    assert by_name["lightgbm"]["status"] == "ok" and by_name["kmeans"]["status"] == "ok"
    deg = by_name["lightgbm"]["degradation"]
    assert set(deg) == {"macro_f1_attacks", "detection_rate", "one_minus_fpr", "precision", "roc_auc"}
    assert (tmp_path / "synth_a__synth_b.json").exists() and (tmp_path / "synth_a__synth_b.csv").exists()
    assert (tmp_path / "synth_a__synth_b_degradation.png").exists() and (tmp_path / "cross_summary.csv").exists()


def test_cli_hardware_and_list(capsys: pytest.CaptureFixture[str]) -> None:
    from aegis.ml.__main__ import main

    assert main(["hardware"]) == 0
    assert "CPU" in capsys.readouterr().out
    assert main(["list"]) == 0
    out = capsys.readouterr().out
    assert "xgboost" in out and "autoencoder" in out
