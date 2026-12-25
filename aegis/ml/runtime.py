"""Runtime helpers that operate on *any* fitted estimator (nested pipelines included).

* :func:`iter_components` walks through wrappers (Pipeline steps, calibrated
  classifiers, :class:`~aegis.ml.estimators.RemappedClassifier`).
* :func:`set_n_jobs` / :func:`single_thread_inference` reproduce the IDPS
  deployment situation for latency measurements: one request at a time, one
  thread (spawning 16 threads to score one row costs more than the scoring itself).
* :func:`set_inference_device` / :func:`to_cpu` move inference between GPU and CPU.
  Exported models are always CPU models: the IDPS must run on any PC.
"""
from __future__ import annotations

import os
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


def iter_components(est: Any) -> Iterator[Any]:
    """Yield ``est`` and every estimator nested inside it (depth-first, each object once)."""
    seen: set[int] = set()
    stack = [est]
    while stack:
        current = stack.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        yield current
        for _, step in getattr(current, "steps", []) or []:
            if step is not None and step != "passthrough":
                stack.append(step)
        inner = getattr(current, "estimator", None)
        if inner is not None and hasattr(inner, "fit"):
            stack.append(inner)
        for calibrated in getattr(current, "calibrated_classifiers_", []) or []:
            stack.append(getattr(calibrated, "estimator", None))


def _is_xgboost(obj: Any) -> bool:
    module = type(obj).__module__ or ""
    return module.startswith("xgboost") and hasattr(obj, "get_booster")


def set_n_jobs(est: Any, n_jobs: int | None) -> dict[str, Any]:
    """Set every ``n_jobs`` parameter (nested ones included). Returns the previous values (for restoring)."""
    if not hasattr(est, "get_params"):
        return {}
    try:
        params = est.get_params(deep=True)
    except Exception:  # noqa: BLE001
        return {}
    keys = [k for k in params if k == "n_jobs" or k.endswith("__n_jobs")]
    previous = {k: params[k] for k in keys}
    if keys:
        est.set_params(**{k: n_jobs for k in keys})
    return previous


def restore_params(est: Any, previous: dict[str, Any]) -> None:
    if previous:
        est.set_params(**previous)


@contextmanager
def single_thread_inference(est: Any) -> Iterator[None]:
    """Inside the block: ``n_jobs=1`` everywhere and BLAS/OpenMP pools limited to one thread."""
    previous = set_n_jobs(est, 1)
    limiter = None
    try:
        from threadpoolctl import threadpool_limits

        limiter = threadpool_limits(limits=1)
    except Exception:  # noqa: BLE001 - threadpoolctl is optional
        limiter = None
    torch = sys.modules.get("torch")
    torch_threads = torch.get_num_threads() if torch is not None else None
    if torch is not None:
        torch.set_num_threads(1)
    try:
        yield
    finally:
        if torch is not None and torch_threads:
            torch.set_num_threads(torch_threads)
        if limiter is not None:
            limiter.restore_original_limits()
        restore_params(est, previous)


def inference_devices(est: Any) -> set[str]:
    """Devices this estimator can run inference on (always ``cpu``; ``cuda`` for GPU-capable models)."""
    from aegis.ml import hardware

    devices = {"cpu"}
    for comp in iter_components(est):
        if _is_xgboost(comp) and hardware.xgboost_device() == "cuda":
            devices.add("cuda")
        if hasattr(comp, "layers_") and hasattr(comp, "inference_device") and hardware.torch_cuda_available():
            devices.add("cuda")
    return devices


def set_inference_device(est: Any, device: str) -> dict[int, Any]:
    """Run inference of GPU-capable components on ``device``. Returns previous settings for :func:`restore_device`."""
    previous: dict[int, Any] = {}
    for comp in iter_components(est):
        if _is_xgboost(comp):
            previous[id(comp)] = ("xgb", comp, comp.get_params().get("device"))
            comp.set_params(device=device)
        elif hasattr(comp, "layers_") and hasattr(comp, "inference_device"):
            previous[id(comp)] = ("torch", comp, comp.inference_device)
            comp.inference_device = device
    return previous


def restore_device(previous: dict[int, Any]) -> None:
    for kind, comp, value in previous.values():
        if kind == "xgb":
            comp.set_params(device=value or "cpu")
        else:
            comp.inference_device = value or "cpu"


def to_cpu(est: Any) -> Any:
    """Make every component predict on the CPU (in place) and return ``est``.

    XGBoost boosters trained with ``device="cuda"`` are switched to ``device="cpu"``
    (the trees are the same; only where the prediction runs changes). Torch-based
    AEGIS models already store numpy weights; their ``inference_device`` is reset.
    """
    for comp in iter_components(est):
        if _is_xgboost(comp):
            comp.set_params(device="cpu")
        elif hasattr(comp, "inference_device"):
            comp.inference_device = "cpu"
    return est


def dump_model(est: Any, path: str | os.PathLike, compress: int = 3) -> int:
    """Save with joblib (zlib level ``compress``) and return the file size in bytes."""
    import joblib

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(est, path, compress=compress)
    return path.stat().st_size


def model_size_bytes(est: Any, compress: int = 3) -> int:
    """Size on disk of the estimator once saved like an exported artifact."""
    with tempfile.TemporaryDirectory(prefix="aegis_size_") as tmp:
        return dump_model(est, Path(tmp) / "model.joblib", compress=compress)
