"""Model zoo: every algorithm compared by AEGIS, with defaults, search spaces and scaling limits.

Supervised classifiers (they learn from labelled attacks - the cahier des charges list + extras):

=====================  ============================================================  ========
name                   what it is                                                    device
=====================  ============================================================  ========
decision_tree          one CART tree: readable if/else rules                         CPU
random_forest          many trees on bootstrap samples, majority vote (bagging)      CPU x16
extra_trees            like random forest with random split thresholds              CPU x16
knn                    label of the k most similar training flows                    CPU x16
svm                    RBF-kernel support vector machine (on a stratified subsample)  CPU
linear_svm             linear SVM + probability calibration (scales to millions)      CPU
logistic_regression    linear model with softmax probabilities                        CPU
xgboost                gradient-boosted trees, histogram algorithm                    GPU
lightgbm               gradient-boosted trees, leaf-wise growth                       CPU x8
mlp                    deep neural network (PyTorch, mixed precision)                 GPU
=====================  ============================================================  ========

Unsupervised / novelty detectors (trained on BENIGN traffic only, they flag what
does not look normal - the only way to catch attacks never seen in training):
isolation_forest, ocsvm (one-class SVM), lof (local outlier factor), kmeans,
dbscan, autoencoder (PyTorch, GPU).

Class imbalance: every supervised model that accepts sample weights is trained
with *balanced class weights* (inverse class frequency, capped - see
:func:`aegis.ml.common.capped_balanced_weights`); the MLP applies the same weights
inside its loss. KNN cannot use weights: it is trained on a stratified subsample
that keeps every rare class.

Scale: algorithms whose cost explodes with the number of rows (KNN, kernel SVM,
LOF, one-class SVM, DBSCAN) are trained on a stratified subsample whose size
depends on the profile; the size actually used is always recorded in the results.
"""
from __future__ import annotations

import dataclasses
import inspect
import time
import warnings
from dataclasses import dataclass, field
from typing import Any, Callable

import numpy as np

from aegis.ml.common import capped_balanced_weights, get_logger
from aegis.ml.estimators import (
    DBSCANNovelty,
    FastIsolationForest,
    FastTreeEnsemble,
    KMeansAnomaly,
    LogStandardScaler,
    RemappedClassifier,
    TorchAutoencoderAnomaly,
    TorchMLPClassifier,
)

# Warnings that are known noise (version mismatch between scikit-learn 1.6 and SciPy >= 1.15).
_IGNORED_WARNINGS = ("Unknown solver options: iprint",)
# Models wrapped after training for low-latency single-request inference (same predictions).
_FAST_TREES = {"random_forest", "extra_trees"}

log = get_logger("zoo")

PROFILES = ("quick", "standard", "full")
SUPERVISED = "supervised"
ANOMALY = "anomaly"

# Early-stopping patience (boosting rounds) and caps applied while tuning (to keep trials short).
ES_ROUNDS = {"quick": 10, "standard": 50, "full": 100}
TUNING_BOOST_CAP = {"quick": 100, "standard": 800, "full": 1500}
TUNING_EPOCH_CAP = {"quick": 5, "standard": 20, "full": 30}
TUNING_NN_SECONDS = {"quick": 30, "standard": 300, "full": 600}
NN_SECONDS = {"quick": 90, "standard": 1800, "full": 3600}
FOREST_ROWS_PER_TREE = {"quick": 20_000, "standard": 400_000, "full": 1_000_000}


def per_profile(quick: Any, standard: Any, full: Any) -> dict[str, Any]:
    return {"quick": quick, "standard": standard, "full": full}


NO_CAP = per_profile(None, None, None)


@dataclass
class ModelContext:
    """Everything a model builder needs to know about the data and the machine."""

    n_features: int
    n_classes: int
    n_train: int = 0
    min_class_count: int = 0
    profile: str = "standard"
    seed: int = 42
    torch_device: str = "cpu"
    xgb_device: str = "cpu"
    n_jobs: int = -1
    lgbm_threads: int = 4
    class_weight_cap: float | None = 100.0
    tuning: bool = False

    @classmethod
    def create(cls, n_features: int, n_classes: int, *, profile: str = "standard", seed: int = 42,
               n_train: int = 0, class_weight_cap: float | None = 100.0) -> "ModelContext":
        """Context with devices auto-detected (GPU when usable, all CPU threads)."""
        from aegis.ml import hardware

        return cls(n_features=n_features, n_classes=n_classes, n_train=n_train, profile=profile, seed=seed,
                   torch_device=hardware.torch_device(), xgb_device=hardware.xgboost_device(), n_jobs=-1,
                   lgbm_threads=hardware.physical_cores(), class_weight_cap=class_weight_cap)

    def replace(self, **changes: Any) -> "ModelContext":
        return dataclasses.replace(self, **changes)


@dataclass(frozen=True)
class ModelSpec:
    """Registry entry describing one algorithm."""

    name: str
    display_name: str
    kind: str                                           # "supervised" | "anomaly"
    family: str
    summary: str
    build: Callable[[dict[str, Any], ModelContext], Any]
    defaults: Callable[[str], dict[str, Any]]
    space: Callable[[Any, str, ModelContext], dict[str, Any]] | None = None
    train_cap: dict[str, int | None] = field(default_factory=lambda: dict(NO_CAP))
    hpo_cap: dict[str, int | None] = field(default_factory=lambda: dict(NO_CAP))
    eval_cap: dict[str, int | None] = field(default_factory=lambda: dict(NO_CAP))
    uses_gpu: bool = False
    early_stopping: bool = False
    sample_weight: str | None = "sample_weight"         # fit() argument receiving class weights
    scale_sensitive: bool = False

    def default_params(self, profile: str) -> dict[str, Any]:
        return dict(self.defaults(profile))

    def cap(self, which: str, profile: str) -> int | None:
        return {"train": self.train_cap, "hpo": self.hpo_cap, "eval": self.eval_cap}[which].get(profile)


@dataclass
class FitResult:
    """A fitted estimator plus how it was trained."""

    estimator: Any
    seconds: float
    train_rows: int
    device: str
    info: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _max_features(value: Any) -> Any:
    """Optuna categorical values are strings: "none" -> None, "0.5" -> 0.5, "sqrt" stays."""
    if value is None or value == "none":
        return None
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return value
    return value


def _arch(value: Any) -> tuple[int, ...]:
    """``"256-128-64"`` -> ``(256, 128, 64)``."""
    if isinstance(value, str):
        return tuple(int(v) for v in value.split("-") if v)
    return tuple(int(v) for v in value)


def _pipeline(clf: Any) -> Any:
    from sklearn.pipeline import Pipeline

    return Pipeline([("scale", LogStandardScaler()), ("clf", clf)])


# ---------------------------------------------------------------------------
# Supervised builders
# ---------------------------------------------------------------------------
def _dt_build(p: dict, ctx: ModelContext) -> Any:
    from sklearn.tree import DecisionTreeClassifier

    return DecisionTreeClassifier(criterion=p["criterion"], max_depth=p["max_depth"],
                                  min_samples_leaf=p["min_samples_leaf"], max_features=_max_features(p["max_features"]),
                                  random_state=ctx.seed)


def _dt_defaults(profile: str) -> dict:
    return {"criterion": "gini", "max_depth": 20 if profile == "quick" else 30, "min_samples_leaf": 2,
            "max_features": "none"}


def _dt_space(trial: Any, profile: str, ctx: ModelContext) -> dict:
    return {
        "criterion": trial.suggest_categorical("criterion", ["gini", "entropy"]),
        "max_depth": trial.suggest_int("max_depth", 4, 40),
        "min_samples_leaf": trial.suggest_int("min_samples_leaf", 1, 50, log=True),
        "max_features": trial.suggest_categorical("max_features", ["none", "sqrt", "0.5"]),
    }


def _forest_build(cls_name: str) -> Callable[[dict, ModelContext], Any]:
    def build(p: dict, ctx: ModelContext) -> Any:
        from sklearn import ensemble

        cls = getattr(ensemble, cls_name)
        rows_per_tree = FOREST_ROWS_PER_TREE[ctx.profile]
        big = ctx.n_train > rows_per_tree
        # Bagging on a bounded bootstrap sample keeps training time and model size under
        # control on millions of rows (each tree sees at most `rows_per_tree` rows).
        kwargs: dict[str, Any] = {}
        if cls_name == "RandomForestClassifier" or big:
            kwargs["bootstrap"] = True
            kwargs["max_samples"] = (rows_per_tree / ctx.n_train) if big else None
        return cls(n_estimators=p["n_estimators"], max_depth=p["max_depth"], min_samples_leaf=p["min_samples_leaf"],
                   max_features=_max_features(p["max_features"]), n_jobs=ctx.n_jobs, random_state=ctx.seed, **kwargs)

    return build


def _forest_defaults(profile: str) -> dict:
    return {"n_estimators": {"quick": 50, "standard": 150, "full": 300}[profile],
            "max_depth": 25 if profile == "quick" else 30, "min_samples_leaf": 1, "max_features": "sqrt"}


def _forest_space(trial: Any, profile: str, ctx: ModelContext) -> dict:
    return {
        "n_estimators": trial.suggest_int("n_estimators", 50, 300 if profile != "full" else 500, step=50),
        "max_depth": trial.suggest_int("max_depth", 8, 40),
        "min_samples_leaf": trial.suggest_int("min_samples_leaf", 1, 10, log=True),
        "max_features": trial.suggest_categorical("max_features", ["sqrt", "log2", "0.3"]),
    }


def _knn_build(p: dict, ctx: ModelContext) -> Any:
    from sklearn.neighbors import KNeighborsClassifier

    return _pipeline(KNeighborsClassifier(n_neighbors=int(p["n_neighbors"]), weights=p["weights"], p=int(p["p"]),
                                          n_jobs=ctx.n_jobs))


def _knn_defaults(profile: str) -> dict:
    return {"n_neighbors": 7, "weights": "distance", "p": 2}


def _knn_space(trial: Any, profile: str, ctx: ModelContext) -> dict:
    return {"n_neighbors": trial.suggest_int("n_neighbors", 1, 31),
            "weights": trial.suggest_categorical("weights", ["uniform", "distance"]),
            "p": trial.suggest_categorical("p", [1, 2])}


def _svm_build(p: dict, ctx: ModelContext) -> Any:
    from sklearn.svm import SVC

    # gamma relative to 1/n_features: on standardised data this is scikit-learn's "scale" heuristic x gamma_scale.
    gamma = float(p["gamma_scale"]) / max(ctx.n_features, 1)
    return _pipeline(SVC(C=float(p["C"]), kernel="rbf", gamma=gamma, probability=not ctx.tuning, cache_size=1000,
                         random_state=ctx.seed))


def _svm_defaults(profile: str) -> dict:
    return {"C": 10.0, "gamma_scale": 1.0}


def _svm_space(trial: Any, profile: str, ctx: ModelContext) -> dict:
    return {"C": trial.suggest_float("C", 0.1, 1000.0, log=True),
            "gamma_scale": trial.suggest_float("gamma_scale", 0.05, 20.0, log=True)}


def _lsvm_build(p: dict, ctx: ModelContext) -> Any:
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.svm import LinearSVC

    folds = int(max(2, min(3, ctx.min_class_count or 3)))
    base = LinearSVC(C=float(p["C"]), dual="auto", max_iter=int(p.get("max_iter", 2000)), random_state=ctx.seed)
    # LinearSVC only outputs distances to the hyperplane; Platt scaling (sigmoid) on held-out
    # folds turns them into calibrated probabilities, needed for thresholds and ROC curves.
    return _pipeline(CalibratedClassifierCV(estimator=base, method="sigmoid", cv=folds))


def _lsvm_defaults(profile: str) -> dict:
    return {"C": 1.0, "max_iter": 1000 if profile == "quick" else 2000}


def _lsvm_space(trial: Any, profile: str, ctx: ModelContext) -> dict:
    return {"C": trial.suggest_float("C", 1e-3, 10.0, log=True)}


def _lr_build(p: dict, ctx: ModelContext) -> Any:
    from sklearn.linear_model import LogisticRegression

    return _pipeline(LogisticRegression(C=float(p["C"]), max_iter=int(p["max_iter"]), solver="lbfgs", tol=1e-4))


def _lr_defaults(profile: str) -> dict:
    return {"C": 1.0, "max_iter": 200 if profile == "quick" else 500}


def _lr_space(trial: Any, profile: str, ctx: ModelContext) -> dict:
    return {"C": trial.suggest_float("C", 1e-3, 100.0, log=True)}


def _xgb_build(p: dict, ctx: ModelContext) -> Any:
    from xgboost import XGBClassifier

    n_estimators = int(p["n_estimators"])
    if ctx.tuning:
        n_estimators = min(n_estimators, TUNING_BOOST_CAP[ctx.profile])
    multi = ctx.n_classes > 2
    return XGBClassifier(
        n_estimators=n_estimators, learning_rate=float(p["learning_rate"]), max_depth=int(p["max_depth"]),
        min_child_weight=float(p["min_child_weight"]), subsample=float(p["subsample"]),
        colsample_bytree=float(p["colsample_bytree"]), reg_lambda=float(p["reg_lambda"]),
        reg_alpha=float(p["reg_alpha"]), gamma=float(p["gamma"]), max_bin=int(p.get("max_bin", 256)),
        tree_method="hist", device=ctx.xgb_device, early_stopping_rounds=ES_ROUNDS[ctx.profile],
        objective="multi:softprob" if multi else "binary:logistic", eval_metric="mlogloss" if multi else "logloss",
        n_jobs=ctx.n_jobs, random_state=ctx.seed, verbosity=0,
    )


def _xgb_defaults(profile: str) -> dict:
    return {"n_estimators": {"quick": 150, "standard": 3000, "full": 5000}[profile],
            "learning_rate": 0.1 if profile == "quick" else 0.05, "max_depth": 8, "min_child_weight": 1.0,
            "subsample": 0.9, "colsample_bytree": 0.8, "reg_lambda": 1.0, "reg_alpha": 1e-4, "gamma": 0.0,
            "max_bin": 256}


def _xgb_space(trial: Any, profile: str, ctx: ModelContext) -> dict:
    return {
        "n_estimators": _xgb_defaults(profile)["n_estimators"],
        "learning_rate": trial.suggest_float("learning_rate", 0.02, 0.3, log=True),
        "max_depth": trial.suggest_int("max_depth", 3, 12),
        "min_child_weight": trial.suggest_float("min_child_weight", 0.5, 20.0, log=True),
        "subsample": trial.suggest_float("subsample", 0.6, 1.0),
        "colsample_bytree": trial.suggest_float("colsample_bytree", 0.5, 1.0),
        "reg_lambda": trial.suggest_float("reg_lambda", 1e-3, 20.0, log=True),
        "reg_alpha": trial.suggest_float("reg_alpha", 1e-4, 5.0, log=True),
        "gamma": trial.suggest_float("gamma", 0.0, 2.0),
        "max_bin": 256,
    }


def _lgbm_build(p: dict, ctx: ModelContext) -> Any:
    from lightgbm import LGBMClassifier

    n_estimators = int(p["n_estimators"])
    if ctx.tuning:
        n_estimators = min(n_estimators, TUNING_BOOST_CAP[ctx.profile])
    return LGBMClassifier(
        n_estimators=n_estimators, learning_rate=float(p["learning_rate"]), num_leaves=int(p["num_leaves"]),
        max_depth=-1, min_child_samples=int(p["min_child_samples"]), subsample=float(p["subsample"]),
        subsample_freq=1, colsample_bytree=float(p["colsample_bytree"]), reg_lambda=float(p["reg_lambda"]),
        reg_alpha=float(p["reg_alpha"]), n_jobs=ctx.lgbm_threads, random_state=ctx.seed, verbose=-1,
        importance_type="gain",
    )


def _lgbm_defaults(profile: str) -> dict:
    return {"n_estimators": {"quick": 150, "standard": 3000, "full": 5000}[profile],
            "learning_rate": 0.1 if profile == "quick" else 0.05, "num_leaves": 63, "min_child_samples": 20,
            "subsample": 0.8, "colsample_bytree": 0.8, "reg_lambda": 1.0, "reg_alpha": 1e-4}


def _lgbm_space(trial: Any, profile: str, ctx: ModelContext) -> dict:
    return {
        "n_estimators": _lgbm_defaults(profile)["n_estimators"],
        "learning_rate": trial.suggest_float("learning_rate", 0.02, 0.3, log=True),
        "num_leaves": trial.suggest_int("num_leaves", 15, 255, log=True),
        "min_child_samples": trial.suggest_int("min_child_samples", 5, 200, log=True),
        "subsample": trial.suggest_float("subsample", 0.6, 1.0),
        "colsample_bytree": trial.suggest_float("colsample_bytree", 0.5, 1.0),
        "reg_lambda": trial.suggest_float("reg_lambda", 1e-3, 20.0, log=True),
        "reg_alpha": trial.suggest_float("reg_alpha", 1e-4, 5.0, log=True),
    }


def _mlp_build(p: dict, ctx: ModelContext) -> Any:
    epochs = int(p["max_epochs"])
    seconds = NN_SECONDS[ctx.profile]
    if ctx.tuning:
        epochs = min(epochs, TUNING_EPOCH_CAP[ctx.profile])
        seconds = TUNING_NN_SECONDS[ctx.profile]
    return TorchMLPClassifier(hidden_layers=_arch(p["arch"]), dropout=float(p["dropout"]), lr=float(p["lr"]),
                              weight_decay=float(p["weight_decay"]), batch_size=int(p["batch_size"]),
                              max_epochs=epochs, patience=int(p["patience"]), class_weight="balanced",
                              class_weight_cap=ctx.class_weight_cap, device=ctx.torch_device,
                              max_seconds=seconds, random_state=ctx.seed,
                              verbose=ctx.profile != "quick" and not ctx.tuning)


def _mlp_defaults(profile: str) -> dict:
    return {
        "quick": {"arch": "128-64", "dropout": 0.1, "lr": 2e-3, "weight_decay": 1e-4, "batch_size": 512,
                  "max_epochs": 12, "patience": 3},
        "standard": {"arch": "256-128-64", "dropout": 0.15, "lr": 1e-3, "weight_decay": 1e-4, "batch_size": 2048,
                     "max_epochs": 60, "patience": 8},
        "full": {"arch": "512-256-128", "dropout": 0.15, "lr": 1e-3, "weight_decay": 1e-4, "batch_size": 2048,
                 "max_epochs": 150, "patience": 12},
    }[profile]


def _mlp_space(trial: Any, profile: str, ctx: ModelContext) -> dict:
    base = _mlp_defaults(profile)
    return {
        "arch": trial.suggest_categorical("arch", ["128-64", "256-128-64", "512-256-128", "256-256-128-64"]),
        "dropout": trial.suggest_float("dropout", 0.0, 0.4),
        "lr": trial.suggest_float("lr", 3e-4, 5e-3, log=True),
        "weight_decay": trial.suggest_float("weight_decay", 1e-6, 1e-2, log=True),
        "batch_size": trial.suggest_categorical("batch_size", [512, 1024, 2048, 4096]),
        "max_epochs": base["max_epochs"],
        "patience": base["patience"],
    }


# ---------------------------------------------------------------------------
# Anomaly builders
# ---------------------------------------------------------------------------
def _if_build(p: dict, ctx: ModelContext) -> Any:
    from sklearn.ensemble import IsolationForest

    return IsolationForest(n_estimators=int(p["n_estimators"]), max_samples=p["max_samples"],
                           max_features=float(p["max_features"]), n_jobs=ctx.n_jobs, random_state=ctx.seed)


def _if_defaults(profile: str) -> dict:
    return {"n_estimators": {"quick": 100, "standard": 200, "full": 300}[profile],
            "max_samples": {"quick": 256, "standard": 512, "full": 1024}[profile], "max_features": 1.0}


def _ocsvm_build(p: dict, ctx: ModelContext) -> Any:
    from sklearn.svm import OneClassSVM

    return _pipeline(OneClassSVM(kernel="rbf", nu=float(p["nu"]), gamma=float(p["gamma_scale"]) / max(ctx.n_features, 1),
                                 cache_size=1000))


def _ocsvm_defaults(profile: str) -> dict:
    return {"nu": 0.01, "gamma_scale": 1.0}


def _lof_build(p: dict, ctx: ModelContext) -> Any:
    from sklearn.neighbors import LocalOutlierFactor

    return _pipeline(LocalOutlierFactor(n_neighbors=int(p["n_neighbors"]), novelty=True, n_jobs=ctx.n_jobs))


def _lof_defaults(profile: str) -> dict:
    return {"n_neighbors": 20 if profile == "quick" else 35}


def _kmeans_build(p: dict, ctx: ModelContext) -> Any:
    return KMeansAnomaly(n_clusters=int(p["n_clusters"]), random_state=ctx.seed)


def _kmeans_defaults(profile: str) -> dict:
    return {"n_clusters": {"quick": 8, "standard": 24, "full": 32}[profile]}


def _dbscan_build(p: dict, ctx: ModelContext) -> Any:
    return DBSCANNovelty(min_samples=int(p["min_samples"]), eps_quantile=float(p["eps_quantile"]), n_jobs=ctx.n_jobs,
                         random_state=ctx.seed)


def _dbscan_defaults(profile: str) -> dict:
    return {"min_samples": 10, "eps_quantile": 0.95}


def _ae_build(p: dict, ctx: ModelContext) -> Any:
    bottleneck = int(min(int(p["bottleneck"]), max(2, ctx.n_features // 2)))
    return TorchAutoencoderAnomaly(hidden_layers=_arch(p["arch"]), bottleneck=bottleneck, lr=float(p["lr"]),
                                   weight_decay=float(p["weight_decay"]), batch_size=int(p["batch_size"]),
                                   max_epochs=int(p["max_epochs"]), patience=int(p["patience"]),
                                   noise_std=float(p["noise_std"]), device=ctx.torch_device,
                                   max_seconds=NN_SECONDS[ctx.profile], random_state=ctx.seed,
                                   verbose=ctx.profile != "quick")


def _ae_defaults(profile: str) -> dict:
    return {
        "quick": {"arch": "32-16", "bottleneck": 6, "lr": 2e-3, "weight_decay": 1e-5, "batch_size": 512,
                  "max_epochs": 15, "patience": 4, "noise_std": 0.0},
        "standard": {"arch": "64-32", "bottleneck": 8, "lr": 1e-3, "weight_decay": 1e-5, "batch_size": 2048,
                     "max_epochs": 80, "patience": 8, "noise_std": 0.05},
        "full": {"arch": "128-64-32", "bottleneck": 10, "lr": 1e-3, "weight_decay": 1e-5, "batch_size": 2048,
                 "max_epochs": 150, "patience": 12, "noise_std": 0.05},
    }[profile]


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------
_PIPE_WEIGHT = "clf__sample_weight"

MODELS: dict[str, ModelSpec] = {spec.name: spec for spec in [
    ModelSpec("decision_tree", "Decision Tree", SUPERVISED, "tree",
              "A single CART tree: a sequence of if/else tests on features. Fast and explainable, but unstable.",
              _dt_build, _dt_defaults, _dt_space, hpo_cap=per_profile(3_000, 200_000, 500_000)),
    ModelSpec("random_forest", "Random Forest", SUPERVISED, "ensemble",
              "Bagging of decorrelated trees (bootstrap rows + random feature subsets), probabilities averaged.",
              _forest_build("RandomForestClassifier"), _forest_defaults, _forest_space,
              hpo_cap=per_profile(3_000, 150_000, 400_000)),
    ModelSpec("extra_trees", "Extra Trees", SUPERVISED, "ensemble",
              "Extremely randomised trees: random split thresholds, more variance reduction, faster training.",
              _forest_build("ExtraTreesClassifier"), _forest_defaults, _forest_space,
              hpo_cap=per_profile(3_000, 150_000, 400_000)),
    ModelSpec("knn", "k-Nearest Neighbours", SUPERVISED, "neighbors",
              "Votes of the k most similar training samples (log-standardised Euclidean/Manhattan distance).",
              _knn_build, _knn_defaults, _knn_space, train_cap=per_profile(5_000, 100_000, 250_000),
              hpo_cap=per_profile(2_000, 30_000, 60_000), eval_cap=per_profile(None, 200_000, 400_000),
              sample_weight=None, scale_sensitive=True),
    ModelSpec("svm", "SVM (RBF kernel)", SUPERVISED, "kernel",
              "Maximum-margin classifier with a Gaussian kernel; cost grows ~quadratically with rows, so it is "
              "trained on a stratified subsample.",
              _svm_build, _svm_defaults, _svm_space, train_cap=per_profile(3_000, 40_000, 100_000),
              hpo_cap=per_profile(1_500, 8_000, 20_000), eval_cap=per_profile(None, 200_000, 400_000),
              sample_weight=_PIPE_WEIGHT, scale_sensitive=True),
    ModelSpec("linear_svm", "Linear SVM (calibrated)", SUPERVISED, "linear",
              "Linear maximum-margin classifier (scales to millions of rows) + sigmoid probability calibration.",
              _lsvm_build, _lsvm_defaults, _lsvm_space, train_cap=per_profile(None, 1_000_000, 2_000_000),
              hpo_cap=per_profile(3_000, 100_000, 300_000), sample_weight=_PIPE_WEIGHT, scale_sensitive=True),
    ModelSpec("logistic_regression", "Logistic Regression", SUPERVISED, "linear",
              "Linear model with softmax output: a strong, interpretable baseline.",
              _lr_build, _lr_defaults, _lr_space, train_cap=per_profile(None, 1_000_000, 2_000_000),
              hpo_cap=per_profile(3_000, 100_000, 300_000), sample_weight=_PIPE_WEIGHT, scale_sensitive=True),
    ModelSpec("xgboost", "XGBoost", SUPERVISED, "boosting",
              "Gradient-boosted trees (histogram algorithm, GPU): each new tree corrects the errors of the "
              "previous ones; early stopping on the validation set.",
              _xgb_build, _xgb_defaults, _xgb_space, hpo_cap=per_profile(3_000, 300_000, 1_000_000),
              uses_gpu=True, early_stopping=True),
    ModelSpec("lightgbm", "LightGBM", SUPERVISED, "boosting",
              "Gradient-boosted trees with leaf-wise growth and histogram binning (very fast on CPU).",
              _lgbm_build, _lgbm_defaults, _lgbm_space, hpo_cap=per_profile(3_000, 300_000, 1_000_000),
              early_stopping=True),
    ModelSpec("mlp", "MLP (PyTorch)", SUPERVISED, "neural",
              "Deep neural network (Linear-BatchNorm-ReLU-Dropout blocks), class-weighted loss, mixed precision "
              "on GPU, early stopping.",
              _mlp_build, _mlp_defaults, _mlp_space, hpo_cap=per_profile(3_000, 200_000, 600_000),
              uses_gpu=True, early_stopping=True, sample_weight=None, scale_sensitive=True),
    # ---- anomaly / novelty detection (benign training rows only) ----
    ModelSpec("isolation_forest", "Isolation Forest", ANOMALY, "isolation",
              "Random trees isolate points; anomalies are isolated in fewer splits (shorter paths).",
              _if_build, _if_defaults, train_cap=per_profile(None, 500_000, 1_000_000)),
    ModelSpec("ocsvm", "One-Class SVM", ANOMALY, "kernel",
              "Encloses benign traffic in a smooth RBF-kernel boundary; trained on a benign subsample.",
              _ocsvm_build, _ocsvm_defaults, train_cap=per_profile(2_000, 20_000, 20_000),
              eval_cap=per_profile(None, 300_000, 500_000), scale_sensitive=True),
    ModelSpec("lof", "Local Outlier Factor", ANOMALY, "density",
              "Compares the local density of a point with that of its neighbours (novelty mode).",
              _lof_build, _lof_defaults, train_cap=per_profile(3_000, 50_000, 100_000),
              eval_cap=per_profile(None, 200_000, 400_000), scale_sensitive=True),
    ModelSpec("kmeans", "k-Means distance", ANOMALY, "clustering",
              "Distance to the nearest centroid of benign traffic, normalised by the cluster spread.",
              _kmeans_build, _kmeans_defaults, train_cap=per_profile(None, 500_000, 1_000_000), scale_sensitive=True),
    ModelSpec("dbscan", "DBSCAN novelty", ANOMALY, "density",
              "Distance to the nearest DBSCAN core sample of benign traffic (dense normal regions).",
              _dbscan_build, _dbscan_defaults, train_cap=per_profile(2_000, 20_000, 30_000),
              eval_cap=per_profile(None, 300_000, 500_000), scale_sensitive=True),
    ModelSpec("autoencoder", "Autoencoder (PyTorch)", ANOMALY, "neural",
              "Neural network trained to reconstruct benign traffic; high reconstruction error = anomaly.",
              _ae_build, _ae_defaults, uses_gpu=True, early_stopping=True, scale_sensitive=True),
]}

SUPERVISED_MODELS = [n for n, s in MODELS.items() if s.kind == SUPERVISED]
ANOMALY_MODELS = [n for n, s in MODELS.items() if s.kind == ANOMALY]


def get_spec(name: str) -> ModelSpec:
    try:
        return MODELS[name]
    except KeyError:
        raise KeyError(f"unknown model {name!r}; available: {', '.join(MODELS)}") from None


def list_models(kind: str | None = None) -> list[str]:
    return [n for n, s in MODELS.items() if kind is None or s.kind == kind]


# ---------------------------------------------------------------------------
# Fitting
# ---------------------------------------------------------------------------
def estimator_device(est: Any) -> str:
    """Device a fitted estimator was trained on (``cuda``/``cpu``)."""
    inner = getattr(est, "estimator", est)
    if hasattr(inner, "device_"):
        return str(inner.device_)
    try:
        params = inner.get_params(deep=False)
    except Exception:  # noqa: BLE001
        return "cpu"
    dev = params.get("device")
    return str(dev) if dev else "cpu"


def _collect_warnings(caught: list[warnings.WarningMessage]) -> list[str]:
    out: list[str] = []
    for w in caught:
        message = str(w.message).splitlines()[0][:200] if str(w.message) else ""
        if any(noise in message for noise in _IGNORED_WARNINGS):
            continue
        text = f"{w.category.__name__}: {message}"
        if text not in out:
            out.append(text)
    return out[:5]


def _fit_xgboost(est: Any, X: np.ndarray, y: np.ndarray, w: np.ndarray | None, Xv: np.ndarray | None,
                 yv: np.ndarray | None, wv: np.ndarray | None, info: dict[str, Any]) -> None:
    from xgboost.core import XGBoostError

    has_val = Xv is not None and len(Xv) > 0 and len(np.unique(yv)) > 0
    if not has_val:
        est.set_params(early_stopping_rounds=None)
    kwargs: dict[str, Any] = {"sample_weight": w, "verbose": False}
    if has_val:
        kwargs["eval_set"] = [(Xv, yv)]
        if wv is not None:
            kwargs["sample_weight_eval_set"] = [wv]
    try:
        est.fit(X, y, **kwargs)
    except XGBoostError as exc:
        if str(est.get_params().get("device", "cpu")).startswith("cuda"):
            # Most likely the GPU ran out of its 4 GB: same model on the CPU (slower, no RAM limit issue).
            log.warning("XGBoost on GPU failed (%s) - retrying on CPU", str(exc).splitlines()[0][:160])
            info["gpu_fallback"] = str(exc).splitlines()[0][:300]
            est.set_params(device="cpu")
            est.fit(X, y, **kwargs)
        else:
            raise
    best = getattr(est, "best_iteration", None)
    info["best_iteration"] = None if best is None else int(best)
    info["n_trees"] = None if best is None else int(best) + 1


def _fit_lightgbm(est: Any, X: np.ndarray, y: np.ndarray, w: np.ndarray | None, Xv: np.ndarray | None,
                  yv: np.ndarray | None, wv: np.ndarray | None, rounds: int, info: dict[str, Any]) -> None:
    import lightgbm as lgb

    kwargs: dict[str, Any] = {"sample_weight": w}
    if Xv is not None and len(Xv) > 0:
        if "eval_X" in inspect.signature(est.fit).parameters:        # LightGBM >= 4.7
            kwargs.update(eval_X=Xv, eval_y=yv)
        else:
            kwargs["eval_set"] = [(Xv, yv)]
        if wv is not None:
            kwargs["eval_sample_weight"] = [wv]
        kwargs["callbacks"] = [lgb.early_stopping(rounds, first_metric_only=True, verbose=False)]
    est.fit(X, y, **kwargs)
    best = getattr(est, "best_iteration_", None)
    info["best_iteration"] = int(best) if best else None
    info["n_trees"] = int(best) if best else int(est.n_estimators)


def fit_supervised(spec: ModelSpec, params: dict[str, Any], X: np.ndarray, y: np.ndarray,
                   X_val: np.ndarray | None, y_val: np.ndarray | None, ctx: ModelContext) -> FitResult:
    """Train one supervised model.

    ``y`` holds integer class codes (index in the dataset's class list). Class codes
    absent from ``y`` are handled by renumbering + :class:`RemappedClassifier`, so the
    returned estimator's ``classes_`` always contains real class codes.
    Validation rows whose class is absent from training are ignored for early stopping.
    """
    start = time.perf_counter()
    y = np.asarray(y)
    present = np.unique(y)
    remap = not np.array_equal(present, np.arange(len(present)))
    y_fit = np.searchsorted(present, y) if remap else y
    counts = np.bincount(y_fit)
    local_ctx = ctx.replace(n_train=int(len(y)), n_classes=int(len(present)), min_class_count=int(counts.min()))
    est = spec.build(params, local_ctx)

    sample_w, class_w = (capped_balanced_weights(y_fit, ctx.class_weight_cap)
                         if spec.sample_weight or spec.early_stopping else (None, {}))
    Xv = yv = wv = None
    if spec.early_stopping and X_val is not None and y_val is not None and len(y_val):
        keep = np.isin(y_val, present)
        Xv = X_val[keep]
        yv = np.searchsorted(present, y_val[keep]) if remap else np.asarray(y_val)[keep]
        wv = np.array([class_w.get(int(c), 1.0) for c in range(len(present))], dtype=np.float32)[yv]

    info: dict[str, Any] = {"remapped_classes": bool(remap), "n_classes_trained": int(len(present))}
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        if spec.name == "xgboost":
            _fit_xgboost(est, X, y_fit, sample_w, Xv, yv, wv, info)
        elif spec.name == "lightgbm":
            _fit_lightgbm(est, X, y_fit, sample_w, Xv, yv, wv, ES_ROUNDS[ctx.profile], info)
        elif spec.name == "mlp":
            est.fit(X, y_fit, X_val=Xv, y_val=yv)
            info.update(epochs=est.n_epochs_, best_epoch=est.best_epoch_, stop_reason=est.stop_reason_,
                        data_on_gpu=est.data_on_gpu_)
        elif spec.sample_weight:
            # scikit-learn's Cython code (e.g. sigmoid calibration) requires float64 weights.
            est.fit(X, y_fit, **{spec.sample_weight: sample_w.astype(np.float64)})
        else:
            est.fit(X, y_fit)
    found = _collect_warnings(caught)
    if found:
        info["warnings"] = found
    if spec.sample_weight or spec.early_stopping:
        info["class_weights"] = {str(int(present[k])): round(v, 4) for k, v in class_w.items()}
    if spec.name in _FAST_TREES:
        est = FastTreeEnsemble(estimator=est)
        info["fast_inference"] = "vectorised tree traversal for <= 256 rows (FastTreeEnsemble)"
    if remap:
        est = RemappedClassifier(estimator=est, classes=present)
    return FitResult(est, time.perf_counter() - start, int(len(y)), estimator_device(est), info)


def fit_anomaly(spec: ModelSpec, params: dict[str, Any], X: np.ndarray, X_val: np.ndarray | None,
                ctx: ModelContext) -> FitResult:
    """Train one anomaly detector on benign rows ``X`` (``X_val``: benign validation rows, early stopping)."""
    start = time.perf_counter()
    est = spec.build(params, ctx.replace(n_train=int(len(X))))
    info: dict[str, Any] = {}
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        if spec.name == "autoencoder":
            est.fit(X, X_val=X_val if X_val is not None and len(X_val) else None)
            info.update(epochs=est.n_epochs_, best_epoch=est.best_epoch_, stop_reason=est.stop_reason_,
                        data_on_gpu=est.data_on_gpu_)
        else:
            est.fit(X)
    if spec.name == "isolation_forest":
        est = FastIsolationForest(estimator=est)
        info["fast_inference"] = "vectorised tree traversal for <= 256 rows (FastIsolationForest)"
    if spec.name == "dbscan":
        info.update(eps=est.eps_, n_clusters=est.n_clusters_, noise_fraction=est.noise_fraction_,
                    core_samples=int(len(est.core_samples_)), core_fallback=est.core_fallback_)
    found = _collect_warnings(caught)
    if found:
        info["warnings"] = found
    return FitResult(est, time.perf_counter() - start, int(len(X)), estimator_device(est), info)
