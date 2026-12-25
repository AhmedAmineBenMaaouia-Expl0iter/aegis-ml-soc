"""Custom estimators of the AEGIS model zoo (scikit-learn compatible).

Every class here follows the scikit-learn conventions (``fit`` / ``predict_proba`` /
``score_samples``, hyper-parameters in ``__init__``, learned attributes ending
with ``_``) so they plug into the same evaluation, tuning and export code as the
built-in models. They live in this module because exported artifacts are pickled
with joblib: the IDPS must be able to ``import aegis.ml.estimators`` to load them.

Classes
-------
LogStandardScaler
    Pre-processing for scale-sensitive models: ``sign(x)*log(1+|x|)`` then
    standardisation then clipping.
TorchMLPClassifier
    Multi-layer perceptron trained with PyTorch on the GPU (mixed precision,
    class-weighted loss, early stopping). Inference is done in **pure numpy**,
    so a deployed model needs neither a GPU nor PyTorch.
TorchAutoencoderAnomaly
    Auto-encoder trained on benign traffic only; anomaly = high reconstruction error.
KMeansAnomaly
    Distance to the nearest "normal traffic" centroid.
DBSCANNovelty
    Distance to the nearest DBSCAN *core sample* of benign traffic.
RemappedClassifier
    Adapter used when a classifier had to be trained on re-numbered labels.

Anomaly-detector convention (same as scikit-learn): ``score_samples(X)`` returns
a *normality* score - **higher = more normal**. The anomaly score used by AEGIS
is simply ``-score_samples(X)``.
"""
from __future__ import annotations

import math
import time
from typing import Any

import numpy as np
from sklearn.base import BaseEstimator, ClassifierMixin, TransformerMixin

from aegis.ml.common import capped_balanced_weights, chunks, get_logger

log = get_logger("estimators")

PREDICT_BLOCK = 65_536          # rows per block for numpy inference (bounded memory)


# ---------------------------------------------------------------------------
# Pre-processing
# ---------------------------------------------------------------------------
def as_float32(X: Any) -> np.ndarray:
    """2-D C-contiguous float32 view/copy of ``X`` (numpy array or DataFrame)."""
    arr = np.asarray(X, dtype=np.float32)
    if arr.ndim == 1:
        arr = arr.reshape(1, -1)
    return np.ascontiguousarray(arr)


def signed_log1p(X: np.ndarray) -> np.ndarray:
    """``sign(x) * log(1 + |x|)`` as a new float32 array.

    Compresses heavy-tailed values (0 ... 10^9 bytes/s becomes 0 ... 20.7) while
    keeping the sign (some features use -1 as "not applicable") and the order.
    """
    Z = np.log1p(np.abs(X, dtype=np.float32))
    np.copysign(Z, X, out=Z)
    return Z


def fit_standardizer(X: np.ndarray, log_transform: bool = True, block: int = 262_144) -> tuple[np.ndarray, np.ndarray]:
    """Mean and standard deviation of (optionally log-compressed) features, computed by blocks.

    Uses Chan's parallel algorithm to merge block statistics in float64 (numerically
    stable, never materialises a float64 copy of the whole matrix).
    """
    d = X.shape[1]
    n_total = 0
    mean = np.zeros(d, dtype=np.float64)
    m2 = np.zeros(d, dtype=np.float64)
    for sl in chunks(X.shape[0], block):
        Z = (signed_log1p(X[sl]) if log_transform else X[sl]).astype(np.float64)
        n_b = Z.shape[0]
        if n_b == 0:
            continue
        mean_b = Z.mean(axis=0)
        m2_b = ((Z - mean_b) ** 2).sum(axis=0)
        delta = mean_b - mean
        n_new = n_total + n_b
        mean = mean + delta * (n_b / n_new)
        m2 = m2 + m2_b + delta**2 * (n_total * n_b / n_new)
        n_total = n_new
    std = np.sqrt(m2 / max(n_total, 1))
    std[~np.isfinite(std) | (std < 1e-6)] = 1.0          # constant feature: only centre it
    return mean.astype(np.float32), std.astype(np.float32)


def apply_standardizer(X: np.ndarray, mean: np.ndarray, scale: np.ndarray, log_transform: bool,
                       clip: float | None) -> np.ndarray:
    """Apply :func:`fit_standardizer` statistics: log -> (x - mean) / std -> clip. Returns float32."""
    Z = signed_log1p(X) if log_transform else np.array(X, dtype=np.float32, copy=True)
    Z -= mean
    Z /= scale
    if clip:
        np.clip(Z, -clip, clip, out=Z)
    return Z


class LogStandardScaler(TransformerMixin, BaseEstimator):
    """``sign(x)*log(1+|x|)`` -> standardisation -> clipping to ``[-clip, clip]``.

    Why: traffic features are heavy-tailed and live on very different scales
    (a flag count is 0-10, ``Flow Bytes/s`` can reach 10^9). Distance-based models
    (KNN, SVM, LOF, k-means, DBSCAN), linear models and neural networks would only
    "see" the largest features. The log compresses magnitudes, standardisation
    gives every feature mean 0 / std 1, clipping bounds the influence of extreme
    values never seen in training. Tree models do not need any of this: they only
    compare one feature with a threshold, which is invariant to monotonic changes.
    """

    def __init__(self, log: bool = True, clip: float | None = 10.0) -> None:
        self.log = log
        self.clip = clip

    def fit(self, X: Any, y: Any = None) -> "LogStandardScaler":
        X = as_float32(X)
        self.mean_, self.scale_ = fit_standardizer(X, self.log)
        self.n_features_in_ = X.shape[1]
        return self

    def transform(self, X: Any) -> np.ndarray:
        return apply_standardizer(as_float32(X), self.mean_, self.scale_, self.log, self.clip)


# ---------------------------------------------------------------------------
# Small numpy neural-network runtime (used for CPU inference of the torch models)
# ---------------------------------------------------------------------------
def _activate(Z: np.ndarray, act: str | None) -> np.ndarray:
    if act == "relu":
        np.maximum(Z, 0.0, out=Z)
    elif act == "silu":
        with np.errstate(over="ignore"):
            Z = Z / (1.0 + np.exp(-Z))
    elif act == "tanh":
        np.tanh(Z, out=Z)
    return Z


def numpy_forward(Z: np.ndarray, layers: list[dict[str, Any]]) -> np.ndarray:
    """Forward pass of a folded MLP: ``Z <- act(Z @ W^T + b)`` for each layer."""
    for layer in layers:
        Z = Z @ layer["WT"]
        Z += layer["b"]
        Z = _activate(Z, layer["act"])
    return Z


def softmax(logits: np.ndarray) -> np.ndarray:
    """Row-wise softmax (numerically stable)."""
    z = logits - logits.max(axis=1, keepdims=True)
    np.exp(z, out=z)
    z /= z.sum(axis=1, keepdims=True)
    return z


def _fold_sequential(seq: Any) -> list[dict[str, Any]]:
    """Convert a trained ``torch.nn.Sequential`` into numpy layers, folding BatchNorm into Linear.

    At inference BatchNorm is a fixed affine map ``y = g * (x - mu) / sqrt(var + eps) + beta``
    applied after ``x = W h + b``; it can be merged into ``W`` and ``b`` so the
    deployed network is just a few matrix products.
    """
    import torch.nn as nn

    layers: list[dict[str, Any]] = []
    for module in seq:
        if isinstance(module, nn.Linear):
            W = module.weight.detach().float().cpu().numpy().astype(np.float64)
            b = (module.bias.detach().float().cpu().numpy().astype(np.float64) if module.bias is not None
                 else np.zeros(W.shape[0]))
            layers.append({"W": W, "b": b, "act": None})
        elif isinstance(module, nn.BatchNorm1d):
            layer = layers[-1]
            gamma = module.weight.detach().float().cpu().numpy().astype(np.float64)
            beta = module.bias.detach().float().cpu().numpy().astype(np.float64)
            mu = module.running_mean.detach().float().cpu().numpy().astype(np.float64)
            var = module.running_var.detach().float().cpu().numpy().astype(np.float64)
            s = gamma / np.sqrt(var + module.eps)
            layer["W"] = layer["W"] * s[:, None]
            layer["b"] = (layer["b"] - mu) * s + beta
        elif isinstance(module, nn.ReLU):
            layers[-1]["act"] = "relu"
        elif isinstance(module, nn.SiLU):
            layers[-1]["act"] = "silu"
        elif isinstance(module, nn.Tanh):
            layers[-1]["act"] = "tanh"
        # Dropout: identity at inference time
    return [{"WT": np.ascontiguousarray(layer["W"].T.astype(np.float32)), "b": layer["b"].astype(np.float32),
             "act": layer["act"]} for layer in layers]


def _torch_forward(Z: np.ndarray, layers: list[dict[str, Any]], device: str, block: int = 262_144) -> np.ndarray:
    """Same as :func:`numpy_forward` but on a torch device (used to measure GPU throughput)."""
    import torch

    weights = [(torch.from_numpy(layer["WT"]).to(device), torch.from_numpy(layer["b"]).to(device), layer["act"])
               for layer in layers]
    out = []
    with torch.inference_mode():
        for sl in chunks(Z.shape[0], block):
            z = torch.from_numpy(np.ascontiguousarray(Z[sl])).to(device)
            for W, b, act in weights:
                z = z @ W + b
                if act == "relu":
                    z = torch.relu(z)
                elif act == "silu":
                    z = torch.nn.functional.silu(z)
                elif act == "tanh":
                    z = torch.tanh(z)
            out.append(z.float().cpu().numpy())
    return np.concatenate(out) if out else np.zeros((0, layers[-1]["WT"].shape[1]), np.float32)


def _numpy_state_dict(module: Any) -> dict[str, np.ndarray]:
    """The module's ``state_dict`` as plain numpy arrays (pickles without PyTorch)."""
    return {k: v.detach().cpu().numpy().copy() for k, v in module.state_dict().items()}


def _load_module(module: Any, state: dict[str, np.ndarray]) -> Any:
    import torch

    module.load_state_dict({k: torch.from_numpy(np.asarray(v).copy()) for k, v in state.items()})
    return module.eval()


def _make_activation(name: str) -> Any:
    import torch.nn as nn

    return {"relu": nn.ReLU, "silu": nn.SiLU, "tanh": nn.Tanh}[name]()


def resolve_device(device: str | None) -> str:
    """``"auto"`` -> best available device; a CUDA request without a usable GPU falls back to CPU."""
    from aegis.ml.hardware import torch_cuda_available

    if device in (None, "auto"):
        return "cuda" if torch_cuda_available() else "cpu"
    if str(device).startswith("cuda") and not torch_cuda_available():
        log.warning("CUDA requested but not available - training on CPU")
        return "cpu"
    return str(device)


def _split_validation(n: int, y: np.ndarray | None, fraction: float, seed: int) -> tuple[np.ndarray, np.ndarray]:
    """Random (stratified when labels are given) train/validation index split."""
    rng = np.random.default_rng(seed)
    if y is None:
        perm = rng.permutation(n)
        n_val = max(1, int(round(n * fraction)))
        return np.sort(perm[n_val:]), np.sort(perm[:n_val])
    val_parts, train_parts = [], []
    for c in np.unique(y):
        members = rng.permutation(np.flatnonzero(y == c))
        n_val = int(round(len(members) * fraction)) if len(members) > 2 else 0
        val_parts.append(members[:n_val])
        train_parts.append(members[n_val:])
    return np.sort(np.concatenate(train_parts)), np.sort(np.concatenate(val_parts))


def _train_torch(module: Any, X: np.ndarray, target: np.ndarray | None, X_val: np.ndarray | None,
                 target_val: np.ndarray | None, *, task: str, mean: np.ndarray, scale: np.ndarray,
                 log_transform: bool, clip: float | None, class_weights: np.ndarray | None, lr: float,
                 weight_decay: float, batch_size: int, max_epochs: int, patience: int, device: str, amp: bool,
                 seed: int, max_seconds: float | None, label_smoothing: float = 0.0, noise_std: float = 0.0,
                 verbose: bool = False) -> dict[str, Any]:
    """Generic mini-batch training loop shared by the MLP classifier (``task="ce"``) and the auto-encoder (``"mse"``).

    * Data stays raw (float32) in RAM - or in GPU memory when it fits in ~40 % of
      the free VRAM - and the log/standardise/clip transform is applied per batch
      *on the device* (no second copy of a multi-GB matrix).
    * Mixed precision (float16 autocast + GradScaler) on CUDA: ~2x faster and half
      the memory on an RTX 3050, with float32 master weights for stability.
    * AdamW optimiser, learning rate halved when the validation loss plateaus,
      gradient-norm clipping, early stopping on the validation loss (the best
      weights are restored at the end).
    """
    import torch
    import torch.nn as nn

    from aegis.ml.hardware import gpu_free_memory_bytes

    torch.manual_seed(seed)
    if device.startswith("cuda"):
        torch.cuda.manual_seed_all(seed)
    gen = torch.Generator().manual_seed(seed)
    use_amp = bool(amp) and device.startswith("cuda")
    module.to(device)

    n = X.shape[0]
    X_cpu = torch.from_numpy(X)
    T_cpu = torch.from_numpy(target) if target is not None else None
    on_device = False
    if device.startswith("cuda"):
        free = gpu_free_memory_bytes() or 0
        on_device = X.nbytes + (target.nbytes if target is not None else 0) < 0.4 * free
    X_store = X_cpu.to(device) if on_device else X_cpu
    T_store = (T_cpu.to(device) if on_device else T_cpu) if T_cpu is not None else None

    mean_t = torch.from_numpy(mean).to(device)
    scale_t = torch.from_numpy(scale).to(device)

    def prep(xb: torch.Tensor) -> torch.Tensor:
        z = torch.sign(xb) * torch.log1p(torch.abs(xb)) if log_transform else xb
        z = (z - mean_t) / scale_t
        return z.clamp(-clip, clip) if clip else z

    if task == "ce":
        w_t = torch.from_numpy(class_weights.astype(np.float32)).to(device) if class_weights is not None else None
        loss_fn = nn.CrossEntropyLoss(weight=w_t, label_smoothing=label_smoothing)
        val_loss_fn = nn.CrossEntropyLoss(weight=w_t, reduction="none")
    else:
        w_t = None
        loss_fn = val_loss_fn = None

    optimizer = torch.optim.AdamW(module.parameters(), lr=lr, weight_decay=weight_decay)
    scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(optimizer, mode="min", factor=0.5,
                                                           patience=max(1, patience // 3))
    grad_scaler = torch.amp.GradScaler("cuda", enabled=use_amp)

    def val_loss() -> float:
        if X_val is None or len(X_val) == 0:
            return float("nan")
        module.eval()
        total, weight_sum = 0.0, 0.0
        with torch.inference_mode():
            for sl in chunks(len(X_val), 16_384):
                xb = prep(torch.from_numpy(X_val[sl]).to(device))
                with torch.autocast(device_type="cuda" if device.startswith("cuda") else "cpu",
                                    dtype=torch.float16, enabled=use_amp):
                    out = module(xb)
                out = out.float()
                if task == "ce":
                    yb = torch.from_numpy(target_val[sl]).to(device)
                    losses = val_loss_fn(out, yb)
                    total += float(losses.sum())
                    weight_sum += float(w_t[yb].sum()) if w_t is not None else float(len(yb))
                else:
                    total += float(((out - xb) ** 2).mean(dim=1).sum())
                    weight_sum += float(xb.shape[0])
        return total / max(weight_sum, 1e-12)

    history: list[dict[str, float]] = []
    best_loss, best_state, best_epoch, bad_epochs = math.inf, None, 0, 0
    start = time.perf_counter()
    stop_reason = "max_epochs"
    for epoch in range(1, max_epochs + 1):
        module.train()
        perm = torch.randperm(n, generator=gen)
        running, seen = 0.0, 0
        for sl in chunks(n, batch_size):
            idx = perm[sl]
            if len(idx) < 2:                      # BatchNorm cannot normalise a single row
                continue
            if on_device:
                idx_d = idx.to(device)
                xb = X_store[idx_d]
                tb = T_store[idx_d] if T_store is not None else None
            else:
                xb = X_store[idx].to(device, non_blocking=True)
                tb = T_store[idx].to(device, non_blocking=True) if T_store is not None else None
            zb = prep(xb)
            with torch.autocast(device_type="cuda" if device.startswith("cuda") else "cpu",
                                dtype=torch.float16, enabled=use_amp):
                if task == "ce":
                    out = module(zb)
                    loss = loss_fn(out.float(), tb)
                else:
                    noisy = zb + noise_std * torch.randn_like(zb) if noise_std > 0 else zb
                    out = module(noisy)
                    loss = ((out.float() - zb) ** 2).mean()
            optimizer.zero_grad(set_to_none=True)
            grad_scaler.scale(loss).backward()
            grad_scaler.unscale_(optimizer)
            torch.nn.utils.clip_grad_norm_(module.parameters(), max_norm=5.0)
            grad_scaler.step(optimizer)
            grad_scaler.update()
            running += float(loss.detach()) * len(idx)
            seen += len(idx)
        train_loss = running / max(seen, 1)
        current = val_loss()
        monitor = current if math.isfinite(current) else train_loss
        history.append({"epoch": epoch, "train_loss": train_loss, "val_loss": current,
                        "lr": optimizer.param_groups[0]["lr"], "seconds": time.perf_counter() - start})
        if verbose and (epoch == 1 or epoch % 5 == 0):
            log.info("    epoch %3d  train loss %.5f  val loss %.5f  lr %.2e  (%.0f s)", epoch, train_loss, current,
                     optimizer.param_groups[0]["lr"], time.perf_counter() - start)
        if not math.isfinite(monitor):
            stop_reason = "non_finite_loss"
            break
        if monitor < best_loss - 1e-6 * max(1.0, abs(best_loss) if math.isfinite(best_loss) else 1.0):
            best_loss, best_epoch, bad_epochs = monitor, epoch, 0
            best_state = {k: v.detach().clone().cpu() for k, v in module.state_dict().items()}
        else:
            bad_epochs += 1
            if bad_epochs >= patience:
                stop_reason = "early_stopping"
                break
        scheduler.step(monitor)
        if max_seconds and time.perf_counter() - start > max_seconds:
            stop_reason = "time_budget"
            break
    if best_state is not None:
        module.load_state_dict(best_state)
    module.eval()
    module.to("cpu")
    del X_store, T_store
    if device.startswith("cuda"):
        torch.cuda.empty_cache()
    return {"history": history, "best_epoch": best_epoch, "best_val_loss": best_loss, "epochs": len(history),
            "stop_reason": stop_reason, "data_on_gpu": on_device, "seconds": time.perf_counter() - start}


# ---------------------------------------------------------------------------
# Supervised: MLP classifier
# ---------------------------------------------------------------------------
class TorchMLPClassifier(ClassifierMixin, BaseEstimator):
    """Multi-layer perceptron (deep neural network) classifier trained with PyTorch.

    Architecture: for each hidden size ``h``: Linear -> BatchNorm -> ReLU -> Dropout,
    then a Linear output layer with one logit per class (softmax probabilities).

    * **Standardisation inside**: inputs go through the same log/standardise/clip
      transform as :class:`LogStandardScaler`; its statistics are stored in the model.
    * **Class imbalance**: ``class_weight="balanced"`` weights the cross-entropy loss
      by inverse class frequency (capped by ``class_weight_cap``).
    * **Regularisation**: dropout, weight decay (AdamW) and early stopping on the
      validation loss (``patience`` epochs without improvement).
    * **Speed**: CUDA + mixed precision when a GPU is available (``device="auto"``).
    * **Deployment**: after training the network is folded into plain numpy
      matrices (``layers_``) - prediction runs on the CPU without PyTorch and the
      model pickles as ordinary numpy arrays. The raw weights are also kept as numpy
      (``state_dict_``); :meth:`to_torch` rebuilds the PyTorch module from them.
      Set ``inference_device = "cuda"`` on a fitted model to run batch predictions on
      the GPU instead.
    """

    def __init__(self, hidden_layers: tuple[int, ...] = (256, 128, 64), dropout: float = 0.15,
                 batchnorm: bool = True, activation: str = "relu", lr: float = 1e-3, weight_decay: float = 1e-4,
                 batch_size: int = 1024, max_epochs: int = 60, patience: int = 8,
                 class_weight: str | dict | None = "balanced", class_weight_cap: float | None = 100.0,
                 label_smoothing: float = 0.0, log_transform: bool = True, clip: float | None = 10.0,
                 device: str = "auto", amp: bool = True, val_fraction: float = 0.1,
                 max_seconds: float | None = None, random_state: int = 42, verbose: bool = False) -> None:
        self.hidden_layers = hidden_layers
        self.dropout = dropout
        self.batchnorm = batchnorm
        self.activation = activation
        self.lr = lr
        self.weight_decay = weight_decay
        self.batch_size = batch_size
        self.max_epochs = max_epochs
        self.patience = patience
        self.class_weight = class_weight
        self.class_weight_cap = class_weight_cap
        self.label_smoothing = label_smoothing
        self.log_transform = log_transform
        self.clip = clip
        self.device = device
        self.amp = amp
        self.val_fraction = val_fraction
        self.max_seconds = max_seconds
        self.random_state = random_state
        self.verbose = verbose

    def _build(self, n_in: int, n_out: int) -> Any:
        import torch.nn as nn

        layers: list[Any] = []
        prev = n_in
        for width in self.hidden_layers:
            layers.append(nn.Linear(prev, int(width)))
            if self.batchnorm:
                layers.append(nn.BatchNorm1d(int(width)))
            layers.append(_make_activation(self.activation))
            if self.dropout and self.dropout > 0:
                layers.append(nn.Dropout(float(self.dropout)))
            prev = int(width)
        layers.append(nn.Linear(prev, n_out))
        return nn.Sequential(*layers)

    def _class_weight_vector(self, y_idx: np.ndarray, n_classes: int) -> np.ndarray | None:
        if self.class_weight is None:
            return None
        if self.class_weight == "balanced":
            _, mapping = capped_balanced_weights(y_idx, self.class_weight_cap)
            return np.array([mapping.get(k, 1.0) for k in range(n_classes)], dtype=np.float32)
        if isinstance(self.class_weight, dict):
            return np.array([float(self.class_weight.get(c, 1.0)) for c in self.classes_], dtype=np.float32)
        raise ValueError(f"unsupported class_weight {self.class_weight!r}")

    def fit(self, X: Any, y: Any, X_val: Any = None, y_val: Any = None) -> "TorchMLPClassifier":
        """Train. ``X_val``/``y_val`` drive early stopping (a stratified split of X is used if omitted)."""
        import torch  # noqa: F401 - fail early with a clear ImportError if PyTorch is missing

        start = time.perf_counter()
        X = as_float32(X)
        y = np.asarray(y)
        self.classes_, y_idx = np.unique(y, return_inverse=True)
        n_classes = len(self.classes_)
        if X_val is None:
            tr, va = _split_validation(len(X), y_idx, self.val_fraction, self.random_state)
            X_tr, y_tr, X_va, y_va = X[tr], y_idx[tr], X[va], y_idx[va]
        else:
            X_va_all, y_va_all = as_float32(X_val), np.asarray(y_val)
            keep = np.isin(y_va_all, self.classes_)
            X_tr, y_tr = X, y_idx
            X_va = X_va_all[keep]
            y_va = np.searchsorted(self.classes_, y_va_all[keep])
        self.n_features_in_ = X.shape[1]
        self.mean_, self.scale_ = fit_standardizer(X_tr, self.log_transform)
        weights = self._class_weight_vector(y_tr, n_classes)
        self.class_weights_ = None if weights is None else weights.tolist()
        self.device_ = resolve_device(self.device)
        module = self._build(X.shape[1], n_classes)
        info = _train_torch(
            module, X_tr, y_tr.astype(np.int64), X_va, y_va.astype(np.int64), task="ce", mean=self.mean_,
            scale=self.scale_, log_transform=self.log_transform, clip=self.clip, class_weights=weights,
            lr=self.lr, weight_decay=self.weight_decay, batch_size=int(self.batch_size),
            max_epochs=int(self.max_epochs), patience=int(self.patience), device=self.device_, amp=self.amp,
            seed=int(self.random_state), max_seconds=self.max_seconds, label_smoothing=self.label_smoothing,
            verbose=self.verbose,
        )
        self.layers_ = _fold_sequential(module)
        self.state_dict_ = _numpy_state_dict(module)
        self.history_ = info["history"]
        self.best_epoch_ = info["best_epoch"]
        self.n_epochs_ = info["epochs"]
        self.stop_reason_ = info["stop_reason"]
        self.data_on_gpu_ = info["data_on_gpu"]
        self.fit_seconds_ = time.perf_counter() - start
        self.inference_device = "cpu"
        return self

    def to_torch(self) -> Any:
        """Rebuild the trained ``torch.nn.Sequential`` (CPU, eval mode) from ``state_dict_`` (needs PyTorch)."""
        return _load_module(self._build(self.n_features_in_, len(self.classes_)), self.state_dict_)

    def _logits(self, X: np.ndarray) -> np.ndarray:
        device = getattr(self, "inference_device", "cpu") or "cpu"
        Z = apply_standardizer(X, self.mean_, self.scale_, self.log_transform, self.clip)
        if device != "cpu":
            return _torch_forward(Z, self.layers_, device)
        return numpy_forward(Z, self.layers_)

    def predict_proba(self, X: Any) -> np.ndarray:
        """Class probabilities (columns follow ``classes_``)."""
        X = as_float32(X)
        out = np.empty((X.shape[0], len(self.classes_)), dtype=np.float32)
        for sl in chunks(X.shape[0], PREDICT_BLOCK if self._on_cpu() else 1_048_576):
            out[sl] = softmax(self._logits(X[sl]))
        return out

    def _on_cpu(self) -> bool:
        return (getattr(self, "inference_device", "cpu") or "cpu") == "cpu"

    def predict(self, X: Any) -> np.ndarray:
        return self.classes_[np.argmax(self.predict_proba(X), axis=1)]


# ---------------------------------------------------------------------------
# Anomaly detectors
# ---------------------------------------------------------------------------
class TorchAutoencoderAnomaly(BaseEstimator):
    """Auto-encoder novelty detector (PyTorch, GPU when available).

    An auto-encoder is a neural network trained to reproduce its input through a
    narrow "bottleneck" layer. Trained on **benign traffic only**, it learns to
    compress and rebuild what normal traffic looks like; an attack - even one never
    seen before (zero-day) - is usually rebuilt badly. The anomaly score is the
    mean squared reconstruction error in the standardised feature space.

    ``score_samples`` returns ``-error`` (higher = more normal, scikit-learn convention).
    Like the MLP, the trained network is folded into numpy matrices for CPU inference.
    """

    def __init__(self, hidden_layers: tuple[int, ...] = (64, 32), bottleneck: int = 8, dropout: float = 0.0,
                 activation: str = "relu", lr: float = 1e-3, weight_decay: float = 1e-5, batch_size: int = 1024,
                 max_epochs: int = 80, patience: int = 8, noise_std: float = 0.0, log_transform: bool = True,
                 clip: float | None = 10.0, device: str = "auto", amp: bool = True, val_fraction: float = 0.1,
                 max_seconds: float | None = None, random_state: int = 42, verbose: bool = False) -> None:
        self.hidden_layers = hidden_layers
        self.bottleneck = bottleneck
        self.dropout = dropout
        self.activation = activation
        self.lr = lr
        self.weight_decay = weight_decay
        self.batch_size = batch_size
        self.max_epochs = max_epochs
        self.patience = patience
        self.noise_std = noise_std
        self.log_transform = log_transform
        self.clip = clip
        self.device = device
        self.amp = amp
        self.val_fraction = val_fraction
        self.max_seconds = max_seconds
        self.random_state = random_state
        self.verbose = verbose

    def _build(self, n_in: int) -> Any:
        import torch.nn as nn

        layers: list[Any] = []
        sizes = [n_in, *[int(h) for h in self.hidden_layers]]
        for a, b in zip(sizes[:-1], sizes[1:]):                       # encoder
            layers += [nn.Linear(a, b), _make_activation(self.activation)]
            if self.dropout:
                layers.append(nn.Dropout(float(self.dropout)))
        layers.append(nn.Linear(sizes[-1], int(self.bottleneck)))     # linear bottleneck (the "code")
        rev = [int(self.bottleneck), *[int(h) for h in reversed(self.hidden_layers)]]
        for a, b in zip(rev[:-1], rev[1:]):                           # decoder
            layers += [nn.Linear(a, b), _make_activation(self.activation)]
        layers.append(nn.Linear(rev[-1], n_in))                       # linear reconstruction
        return nn.Sequential(*layers)

    def fit(self, X: Any, y: Any = None, X_val: Any = None) -> "TorchAutoencoderAnomaly":
        """Train on (benign) rows ``X``; ``X_val`` (benign too) drives early stopping."""
        import torch  # noqa: F401

        start = time.perf_counter()
        X = as_float32(X)
        if X_val is None:
            tr, va = _split_validation(len(X), None, self.val_fraction, self.random_state)
            X_tr, X_va = X[tr], X[va]
        else:
            X_tr, X_va = X, as_float32(X_val)
        self.n_features_in_ = X.shape[1]
        self.mean_, self.scale_ = fit_standardizer(X_tr, self.log_transform)
        self.device_ = resolve_device(self.device)
        module = self._build(X.shape[1])
        info = _train_torch(
            module, X_tr, None, X_va, None, task="mse", mean=self.mean_, scale=self.scale_,
            log_transform=self.log_transform, clip=self.clip, class_weights=None, lr=self.lr,
            weight_decay=self.weight_decay, batch_size=int(self.batch_size), max_epochs=int(self.max_epochs),
            patience=int(self.patience), device=self.device_, amp=self.amp, seed=int(self.random_state),
            max_seconds=self.max_seconds, noise_std=self.noise_std, verbose=self.verbose,
        )
        self.layers_ = _fold_sequential(module)
        self.state_dict_ = _numpy_state_dict(module)
        self.history_ = info["history"]
        self.best_epoch_ = info["best_epoch"]
        self.n_epochs_ = info["epochs"]
        self.stop_reason_ = info["stop_reason"]
        self.data_on_gpu_ = info["data_on_gpu"]
        self.fit_seconds_ = time.perf_counter() - start
        self.inference_device = "cpu"
        return self

    def to_torch(self) -> Any:
        """Rebuild the trained ``torch.nn.Sequential`` (CPU, eval mode) from ``state_dict_`` (needs PyTorch)."""
        return _load_module(self._build(self.n_features_in_), self.state_dict_)

    def reconstruction_errors(self, X: Any) -> np.ndarray:
        """Squared reconstruction error per feature, shape (n, d) - shows *which* features look abnormal."""
        X = as_float32(X)
        out = np.empty(X.shape, dtype=np.float32)
        device = getattr(self, "inference_device", "cpu") or "cpu"
        for sl in chunks(X.shape[0], PREDICT_BLOCK if device == "cpu" else 1_048_576):
            Z = apply_standardizer(X[sl], self.mean_, self.scale_, self.log_transform, self.clip)
            R = numpy_forward(Z, self.layers_) if device == "cpu" else _torch_forward(Z, self.layers_, device)
            out[sl] = (R - Z) ** 2
        return out

    def score_samples(self, X: Any) -> np.ndarray:
        """Normality score = minus the mean squared reconstruction error (higher = more normal)."""
        return -self.reconstruction_errors(X).mean(axis=1, dtype=np.float64)


def _sq_distances(Z: np.ndarray, centers: np.ndarray, centers_sq: np.ndarray) -> np.ndarray:
    """Squared Euclidean distances between rows of ``Z`` and ``centers`` (n, k), using ||a-b||^2 = a^2 - 2ab + b^2."""
    d = (Z.astype(np.float64) ** 2).sum(axis=1, keepdims=True) - 2.0 * (Z @ centers.T) + centers_sq[None, :]
    np.maximum(d, 0.0, out=d)
    return d


class KMeansAnomaly(BaseEstimator):
    """k-means "distance to normal" detector.

    k-means groups benign traffic into ``n_clusters`` prototypes (centroids): e.g.
    "small web page view", "static file download", "login" ... A new sample is
    scored by its distance to the nearest centroid, divided by the typical
    (median) distance of that cluster's own members, so tight and loose clusters
    are judged fairly. Far from every prototype = anomalous.
    """

    def __init__(self, n_clusters: int = 16, log_transform: bool = True, clip: float | None = 10.0,
                 max_iter: int = 300, minibatch_threshold: int = 200_000, random_state: int = 42) -> None:
        self.n_clusters = n_clusters
        self.log_transform = log_transform
        self.clip = clip
        self.max_iter = max_iter
        self.minibatch_threshold = minibatch_threshold
        self.random_state = random_state

    def fit(self, X: Any, y: Any = None) -> "KMeansAnomaly":
        from sklearn.cluster import KMeans, MiniBatchKMeans

        X = as_float32(X)
        self.scaler_ = LogStandardScaler(self.log_transform, self.clip).fit(X)
        Z = self.scaler_.transform(X)
        k = int(max(1, min(self.n_clusters, len(Z))))
        if len(Z) > self.minibatch_threshold:
            km = MiniBatchKMeans(n_clusters=k, batch_size=4096, n_init=3, max_iter=self.max_iter,
                                 random_state=self.random_state)
        else:
            km = KMeans(n_clusters=k, n_init="auto", max_iter=self.max_iter, random_state=self.random_state)
        km.fit(Z)
        self.cluster_centers_ = km.cluster_centers_.astype(np.float32)
        self._centers_sq = (self.cluster_centers_.astype(np.float64) ** 2).sum(axis=1)
        assign = np.empty(len(Z), dtype=np.int64)
        dist = np.empty(len(Z), dtype=np.float64)
        for sl in chunks(len(Z), PREDICT_BLOCK):
            d2 = _sq_distances(Z[sl], self.cluster_centers_, self._centers_sq)
            assign[sl] = d2.argmin(axis=1)
            dist[sl] = np.sqrt(d2[np.arange(d2.shape[0]), assign[sl]])
        scale = np.ones(k, dtype=np.float64)
        sizes = np.bincount(assign, minlength=k)
        for c in range(k):
            if sizes[c]:
                scale[c] = max(float(np.median(dist[assign == c])), 1e-3)
        self.cluster_scale_ = scale.astype(np.float32)
        self.cluster_sizes_ = sizes
        self.inertia_ = float(km.inertia_)
        self.n_features_in_ = X.shape[1]
        return self

    def score_samples(self, X: Any) -> np.ndarray:
        """Minus the normalised distance to the nearest centroid (higher = more normal)."""
        X = as_float32(X)
        centers_sq = getattr(self, "_centers_sq", None)
        if centers_sq is None:
            centers_sq = (self.cluster_centers_.astype(np.float64) ** 2).sum(axis=1)
        out = np.empty(X.shape[0], dtype=np.float64)
        for sl in chunks(X.shape[0], PREDICT_BLOCK):
            Z = self.scaler_.transform(X[sl])
            d = np.sqrt(_sq_distances(Z, self.cluster_centers_, centers_sq)) / self.cluster_scale_[None, :]
            out[sl] = -d.min(axis=1)
        return out


class DBSCANNovelty(BaseEstimator):
    """DBSCAN-based novelty detector.

    DBSCAN finds dense regions: a *core sample* has at least ``min_samples``
    neighbours within radius ``eps``. Fitted on benign traffic, the core samples
    describe where normal traffic is dense. DBSCAN itself cannot score new points,
    so we use the natural extension: the anomaly score of a new sample is its
    distance to the nearest core sample, divided by ``eps`` (a value <= 1 means
    "inside a normal dense region").

    ``eps=None`` picks eps automatically as the ``eps_quantile`` quantile of the
    distance of each benign sample to its ``min_samples``-th neighbour (the classic
    "k-distance" heuristic).
    """

    def __init__(self, eps: float | None = None, min_samples: int = 10, eps_quantile: float = 0.95,
                 log_transform: bool = True, clip: float | None = 10.0, max_core_samples: int = 20_000,
                 n_jobs: int | None = -1, random_state: int = 42) -> None:
        self.eps = eps
        self.min_samples = min_samples
        self.eps_quantile = eps_quantile
        self.log_transform = log_transform
        self.clip = clip
        self.max_core_samples = max_core_samples
        self.n_jobs = n_jobs
        self.random_state = random_state

    def fit(self, X: Any, y: Any = None) -> "DBSCANNovelty":
        from sklearn.cluster import DBSCAN
        from sklearn.neighbors import NearestNeighbors

        X = as_float32(X)
        self.scaler_ = LogStandardScaler(self.log_transform, self.clip).fit(X)
        Z = self.scaler_.transform(X)
        min_samples = int(max(2, min(self.min_samples, len(Z) - 1)))
        if self.eps is None:
            knn = NearestNeighbors(n_neighbors=min_samples, n_jobs=self.n_jobs).fit(Z)
            kdist = knn.kneighbors(Z, return_distance=True)[0][:, -1]
            eps = float(np.quantile(kdist, self.eps_quantile))
        else:
            eps = float(self.eps)
        eps = max(eps, 1e-6)
        db = DBSCAN(eps=eps, min_samples=min_samples, n_jobs=self.n_jobs).fit(Z)
        core = db.core_sample_indices_
        self.core_fallback_ = len(core) == 0
        if self.core_fallback_:                       # eps too small: every benign point becomes a prototype
            core = np.arange(len(Z))
        if len(core) > self.max_core_samples:
            rng = np.random.default_rng(self.random_state)
            core = np.sort(rng.choice(core, self.max_core_samples, replace=False))
        self.core_samples_ = Z[core].astype(np.float32)
        labels = db.labels_
        self.n_clusters_ = int(len(set(labels.tolist()) - {-1}))
        self.noise_fraction_ = float(np.mean(labels == -1))
        self.eps_ = eps
        self.min_samples_ = min_samples
        self.nn_ = NearestNeighbors(n_neighbors=1).fit(self.core_samples_)
        self.n_features_in_ = X.shape[1]
        return self

    def score_samples(self, X: Any) -> np.ndarray:
        """Minus (distance to the nearest benign core sample / eps) (higher = more normal)."""
        X = as_float32(X)
        self.nn_.n_jobs = self.n_jobs
        out = np.empty(X.shape[0], dtype=np.float64)
        for sl in chunks(X.shape[0], PREDICT_BLOCK):
            Z = self.scaler_.transform(X[sl])
            dist = self.nn_.kneighbors(Z, n_neighbors=1, return_distance=True)[0][:, 0]
            out[sl] = -dist / self.eps_
        return out


# ---------------------------------------------------------------------------
# Low-latency inference for tree ensembles
# ---------------------------------------------------------------------------
def _compile_trees(trees: list[Any], feature_maps: list[np.ndarray] | None = None) -> dict[str, Any]:
    """Concatenate the node arrays of many fitted scikit-learn trees into flat numpy arrays.

    Leaves point to themselves (left = right = own index, threshold = +inf) so a
    traversal can simply run ``max_depth`` steps for every tree at once.
    """
    lefts, rights, feats, thrs, roots = [], [], [], [], []
    total = 0
    max_depth = 0
    for t, tree in enumerate(trees):
        n = int(tree.node_count)
        left = np.asarray(tree.children_left, dtype=np.int64)
        right = np.asarray(tree.children_right, dtype=np.int64)
        leaf = left == -1
        own = np.arange(n, dtype=np.int64)
        feat = np.where(leaf, 0, np.asarray(tree.feature, dtype=np.int64))
        if feature_maps is not None:
            feat = np.where(leaf, 0, np.asarray(feature_maps[t], dtype=np.int64)[feat])
        lefts.append(np.where(leaf, own, left) + total)
        rights.append(np.where(leaf, own, right) + total)
        feats.append(feat)
        thrs.append(np.where(leaf, np.inf, np.asarray(tree.threshold, dtype=np.float64)))
        roots.append(total)
        total += n
        max_depth = max(max_depth, int(tree.max_depth))
    return {"left": np.concatenate(lefts), "right": np.concatenate(rights), "feature": np.concatenate(feats),
            "threshold": np.concatenate(thrs), "roots": np.asarray(roots, dtype=np.int64), "max_depth": max_depth}


def _traverse(comp: dict[str, Any], X: np.ndarray) -> np.ndarray:
    """Leaf reached by every row in every tree, shape (n_rows, n_trees) - all trees advance together.

    Same comparison as scikit-learn (float32 feature value promoted to float64,
    ``x <= threshold`` goes left), so the leaves are exactly the same.
    """
    n = X.shape[0]
    nodes = np.repeat(comp["roots"][None, :], n, axis=0)
    rows = np.arange(n)[:, None]
    left, right, feature, threshold = comp["left"], comp["right"], comp["feature"], comp["threshold"]
    for step in range(comp["max_depth"]):
        go_left = X[rows, feature[nodes]] <= threshold[nodes]
        nodes = np.where(go_left, left[nodes], right[nodes])
        if step % 4 == 3 and np.array_equal(left[nodes], nodes):      # every row sits on a leaf
            break
    return nodes


class _FastWrapper(BaseEstimator):
    """Common pickling logic: the compiled arrays are a cache, rebuilt after loading (smaller files)."""

    _cache_key = "_compiled_cache"

    def __getstate__(self) -> dict[str, Any]:
        state = dict(super().__getstate__())        # copy: never drop the cache of the live object
        state.pop(self._cache_key, None)
        return state

    def _cached(self) -> dict[str, Any]:
        comp = self.__dict__.get(self._cache_key)
        if comp is None:
            comp = self._compile()
            self.__dict__[self._cache_key] = comp
        return comp

    def _compile(self) -> dict[str, Any]:  # pragma: no cover - abstract
        raise NotImplementedError

    @property
    def feature_importances_(self) -> np.ndarray:
        return self.estimator.feature_importances_


class FastTreeEnsemble(ClassifierMixin, _FastWrapper):
    """Low-latency ``predict_proba`` for a fitted RandomForest / ExtraTrees / DecisionTree classifier.

    scikit-learn calls every tree separately from Python (plus thread-pool overhead):
    with 150 trees one single request takes ~10 ms - too slow for an inline IPS.
    For small batches (the IDPS scores one request at a time) this wrapper walks all
    trees *simultaneously* with a few vectorised numpy operations per tree level
    (~0.2-0.5 ms). Large batches are delegated to scikit-learn (multi-threaded).
    The probabilities are the same as scikit-learn's (average of the normalised
    leaf class distributions of the trees).
    """

    def __init__(self, estimator: Any = None, max_fast_rows: int = 256) -> None:
        self.estimator = estimator
        self.max_fast_rows = max_fast_rows

    @property
    def classes_(self) -> np.ndarray:
        return self.estimator.classes_

    @property
    def n_features_in_(self) -> int:
        return self.estimator.n_features_in_

    def fit(self, X: Any, y: Any, **fit_params: Any) -> "FastTreeEnsemble":
        self.estimator.fit(X, y, **fit_params)
        self.__dict__.pop(self._cache_key, None)
        return self

    def _compile(self) -> dict[str, Any]:
        est = self.estimator
        members = list(est.estimators_) if hasattr(est, "estimators_") else [est]
        trees = [m.tree_ for m in members]
        comp = _compile_trees(trees)
        leaf_values = []
        for tree in trees:
            v = np.asarray(tree.value[:, 0, :], dtype=np.float64)
            s = v.sum(axis=1, keepdims=True)
            s[s == 0] = 1.0
            leaf_values.append((v / s).astype(np.float32))
        comp["value"] = np.concatenate(leaf_values)
        return comp

    def predict_proba(self, X: Any) -> np.ndarray:
        X = as_float32(X)
        if X.shape[0] > self.max_fast_rows:
            return self.estimator.predict_proba(X)
        comp = self._cached()
        nodes = _traverse(comp, X)
        return comp["value"][nodes].mean(axis=1, dtype=np.float64)

    def predict(self, X: Any) -> np.ndarray:
        return self.classes_[np.argmax(self.predict_proba(X), axis=1)]


def _average_path_length(n: np.ndarray) -> np.ndarray:
    """Expected path length of an unsuccessful search in a binary search tree of ``n`` points (iForest c(n))."""
    n = np.asarray(n, dtype=np.float64)
    out = np.zeros_like(n)
    out[n == 2] = 1.0
    big = n > 2
    out[big] = 2.0 * (np.log(n[big] - 1.0) + np.euler_gamma) - 2.0 * (n[big] - 1.0) / n[big]
    return out


class FastIsolationForest(_FastWrapper):
    """Low-latency ``score_samples`` for a fitted scikit-learn IsolationForest (same scores).

    Isolation Forest score: ``-2^(-E[h(x)] / c(max_samples))`` where ``h(x)`` is the
    path length of ``x`` in one random tree (+ the expected remaining length
    ``c(n_leaf)`` when the leaf still holds several training points). Short paths =
    easy to isolate = anomalous. This wrapper computes all path lengths with
    vectorised numpy for small batches; large batches use scikit-learn.
    """

    def __init__(self, estimator: Any = None, max_fast_rows: int = 256) -> None:
        self.estimator = estimator
        self.max_fast_rows = max_fast_rows

    @property
    def n_features_in_(self) -> int:
        return self.estimator.n_features_in_

    def fit(self, X: Any, y: Any = None) -> "FastIsolationForest":
        self.estimator.fit(X)
        self.__dict__.pop(self._cache_key, None)
        return self

    def _compile(self) -> dict[str, Any]:
        forest = self.estimator
        n_features = int(forest.n_features_in_)
        subsample = int(getattr(forest, "_max_features", n_features)) != n_features
        maps = [np.asarray(f) for f in forest.estimators_features_] if subsample else None
        trees = [e.tree_ for e in forest.estimators_]
        comp = _compile_trees(trees, maps)
        path_lengths = []
        for tree in trees:
            left = np.asarray(tree.children_left)
            right = np.asarray(tree.children_right)
            depth = np.zeros(tree.node_count, dtype=np.float64)           # root depth 0
            for node in range(tree.node_count):                           # children always have larger ids
                if left[node] != -1:
                    depth[left[node]] = depth[node] + 1.0
                    depth[right[node]] = depth[node] + 1.0
            path_lengths.append(depth + _average_path_length(np.asarray(tree.n_node_samples)))
        comp["path"] = np.concatenate(path_lengths)
        max_samples = getattr(forest, "_max_samples", None) or forest.max_samples_
        comp["denominator"] = len(trees) * float(_average_path_length(np.array([max_samples]))[0])
        return comp

    def score_samples(self, X: Any) -> np.ndarray:
        """Same as ``IsolationForest.score_samples``: higher = more normal (values in [-1, 0])."""
        X = as_float32(X)
        if X.shape[0] > self.max_fast_rows:
            return self.estimator.score_samples(X)
        comp = self._cached()
        depths = comp["path"][_traverse(comp, X)].sum(axis=1)
        den = comp["denominator"]
        ratio = depths / den if den != 0 else np.ones_like(depths)
        return -(2.0 ** (-ratio))

    def decision_function(self, X: Any) -> np.ndarray:
        return self.score_samples(X) - self.estimator.offset_


# ---------------------------------------------------------------------------
# Adapters
# ---------------------------------------------------------------------------
class RemappedClassifier(ClassifierMixin, BaseEstimator):
    """Wrap a classifier trained on labels ``0..m-1`` that stand for the real class codes ``classes``.

    Some libraries (XGBoost) require consecutive labels 0..m-1. When a class is
    absent from the training data we renumber the labels for training and use this
    adapter so that ``classes_`` still reports the real class codes.
    """

    def __init__(self, estimator: Any = None, classes: Any = None) -> None:
        self.estimator = estimator
        self.classes = classes

    @property
    def classes_(self) -> np.ndarray:
        return np.asarray(self.classes)

    def fit(self, X: Any, y: Any, **fit_params: Any) -> "RemappedClassifier":
        y = np.asarray(y)
        mapping = {c: i for i, c in enumerate(np.asarray(self.classes).tolist())}
        self.estimator.fit(X, np.array([mapping[v] for v in y.tolist()]), **fit_params)
        return self

    def predict_proba(self, X: Any) -> np.ndarray:
        return self.estimator.predict_proba(X)

    def predict(self, X: Any) -> np.ndarray:
        return self.classes_[np.argmax(self.predict_proba(X), axis=1)]

    @property
    def feature_importances_(self) -> np.ndarray:
        return self.estimator.feature_importances_
