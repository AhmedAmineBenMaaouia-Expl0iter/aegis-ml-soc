"""Hardware detection: which GPU/CPU resources can the ML engine use?

Training an IDS model on millions of network flows is compute-heavy. AEGIS uses:

* the **GPU** (NVIDIA, CUDA) for XGBoost (``device="cuda"``) and for the PyTorch
  neural networks (MLP classifier, auto-encoder). A GPU runs thousands of simple
  arithmetic operations in parallel, which is exactly what gradient boosting
  histograms and neural-network matrix products need;
* **all CPU cores** for scikit-learn (``n_jobs=-1``) and LightGBM.

Every GPU path has a clean CPU fallback: if CUDA is missing (another PC, a
driver problem, or ``AEGIS_ML_FORCE_CPU=1`` in the environment) the same code
runs on the CPU, only slower. Exported models are always converted to CPU
models, so the IDPS never needs a GPU.

Run ``python -m aegis.ml hardware`` to see what was detected.
"""
from __future__ import annotations

import functools
import importlib.metadata
import json
import os
import platform
import sys
import warnings
from typing import Any

FORCE_CPU_ENV = "AEGIS_ML_FORCE_CPU"

_DISTRIBUTIONS = {
    "python": None,
    "numpy": "numpy",
    "pandas": "pandas",
    "scipy": "scipy",
    "scikit-learn": "scikit-learn",
    "xgboost": "xgboost",
    "lightgbm": "lightgbm",
    "optuna": "optuna",
    "torch": "torch",
    "matplotlib": "matplotlib",
    "joblib": "joblib",
    "pyarrow": "pyarrow",
}


def force_cpu() -> bool:
    """True when the user asked to ignore the GPU (environment variable ``AEGIS_ML_FORCE_CPU=1``)."""
    return os.environ.get(FORCE_CPU_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def cpu_threads() -> int:
    """Number of logical CPU threads (16 on a Ryzen 7 5800H: 8 cores x 2 hyper-threads)."""
    return os.cpu_count() or 1


def physical_cores() -> int:
    """Number of physical CPU cores (LightGBM is fastest with one thread per physical core)."""
    try:
        import psutil

        n = psutil.cpu_count(logical=False)
    except Exception:  # noqa: BLE001
        n = None
    return int(n) if n else max(1, cpu_threads() // 2)


def ram_info() -> dict[str, float]:
    """Total and currently available RAM in GiB."""
    try:
        import psutil

        vm = psutil.virtual_memory()
        return {"total_gb": round(vm.total / 1024**3, 2), "available_gb": round(vm.available / 1024**3, 2)}
    except Exception:  # noqa: BLE001
        return {"total_gb": float("nan"), "available_gb": float("nan")}


@functools.lru_cache(maxsize=1)
def torch_info() -> dict[str, Any]:
    """PyTorch / CUDA information (cached). Never raises: a missing torch is reported, not fatal."""
    try:
        import torch
    except Exception as exc:  # noqa: BLE001 - torch is optional
        return {"installed": False, "cuda_available": False, "error": f"{type(exc).__name__}: {exc}"}
    info: dict[str, Any] = {
        "installed": True,
        "version": str(torch.__version__),          # plain str (TorchVersion would pickle a torch class)
        "cuda_build": None if torch.version.cuda is None else str(torch.version.cuda),
        "cuda_available": False,
    }
    try:
        if torch.cuda.is_available():
            props = torch.cuda.get_device_properties(0)
            info.update(
                cuda_available=True,
                device_count=int(torch.cuda.device_count()),
                device_name=str(props.name),
                vram_gb=round(props.total_memory / 1024**3, 2),
                compute_capability=f"{props.major}.{props.minor}",
                cudnn=int(torch.backends.cudnn.version()) if torch.backends.cudnn.is_available() else None,
            )
    except Exception as exc:  # noqa: BLE001
        info["error"] = f"{type(exc).__name__}: {exc}"
    return info


def torch_cuda_available() -> bool:
    """True when PyTorch can train on the GPU (and the user did not force the CPU)."""
    return (not force_cpu()) and bool(torch_info().get("cuda_available"))


def torch_device(prefer_gpu: bool = True) -> str:
    """``"cuda"`` when a usable GPU is present, else ``"cpu"``."""
    return "cuda" if prefer_gpu and torch_cuda_available() else "cpu"


@functools.lru_cache(maxsize=1)
def xgboost_info() -> dict[str, Any]:
    """XGBoost build information and a *functional* GPU probe (cached).

    ``built_with_cuda`` only says the library was compiled with CUDA. We also
    train a 2-tree model on 64 random rows with ``device="cuda"`` and read back
    the device the booster really used: when no GPU is visible XGBoost silently
    falls back to the CPU, so this is the only reliable test.
    """
    try:
        import xgboost
    except Exception as exc:  # noqa: BLE001
        return {"installed": False, "built_with_cuda": False, "cuda_usable": False,
                "error": f"{type(exc).__name__}: {exc}"}
    try:
        build = xgboost.build_info()
    except Exception:  # noqa: BLE001
        build = {}
    info: dict[str, Any] = {
        "installed": True,
        "version": xgboost.__version__,
        "built_with_cuda": bool(build.get("USE_CUDA")),
        "cuda_version": ".".join(str(v) for v in build.get("CUDA_VERSION", []) or []) or None,
        "cuda_usable": False,
    }
    if info["built_with_cuda"] and not force_cpu():
        try:
            import numpy as np

            rng = np.random.default_rng(0)
            x = rng.normal(size=(64, 4)).astype("float32")
            dtrain = xgboost.DMatrix(x, label=(x[:, 0] > 0).astype("float32"))
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                booster = xgboost.train({"device": "cuda", "tree_method": "hist", "objective": "binary:logistic",
                                         "verbosity": 0}, dtrain, num_boost_round=2)
            config = json.loads(booster.save_config())
            used = str(config["learner"]["generic_param"].get("device", "cpu"))
            info["cuda_usable"] = used.startswith("cuda")
        except Exception as exc:  # noqa: BLE001
            info["error"] = f"{type(exc).__name__}: {exc}"
    return info


def xgboost_device() -> str:
    """Device string for XGBoost: ``"cuda"`` when the GPU probe succeeded, else ``"cpu"``."""
    return "cuda" if (not force_cpu()) and xgboost_info().get("cuda_usable") else "cpu"


def gpu_free_memory_bytes() -> int | None:
    """Free GPU memory in bytes (``None`` without CUDA). Used to decide whether data fits in VRAM."""
    if not torch_cuda_available():
        return None
    try:
        import torch

        free, _total = torch.cuda.mem_get_info()
        return int(free)
    except Exception:  # noqa: BLE001
        return None


def library_versions() -> dict[str, str | None]:
    """Installed versions of the libraries used by the ML engine (read from package metadata, no import)."""
    out: dict[str, str | None] = {}
    for key, dist in _DISTRIBUTIONS.items():
        if dist is None:
            out[key] = platform.python_version()
            continue
        try:
            out[key] = importlib.metadata.version(dist)
        except importlib.metadata.PackageNotFoundError:
            out[key] = None
    return out


def detect_hardware(probe_gpu: bool = True) -> dict[str, Any]:
    """Full hardware report (JSON-safe dict) stored in every study and model card."""
    torch_part = torch_info() if probe_gpu else {"installed": None, "cuda_available": None}
    xgb_part = xgboost_info() if probe_gpu else {"cuda_usable": None}
    gpu_name = torch_part.get("device_name") if torch_part.get("cuda_available") else None
    return {
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "cpu": platform.processor() or platform.machine(),
        "cpu_threads": cpu_threads(),
        "physical_cores": physical_cores(),
        "ram": ram_info(),
        "gpu": {
            "name": gpu_name,
            "vram_gb": torch_part.get("vram_gb"),
            "compute_capability": torch_part.get("compute_capability"),
        },
        "torch": torch_part,
        "xgboost": xgb_part,
        "force_cpu": force_cpu(),
        "devices": {
            "torch": torch_device() if probe_gpu else "cpu",
            "xgboost": xgboost_device() if probe_gpu else "cpu",
            "sklearn": f"cpu ({cpu_threads()} threads)",
            "lightgbm": f"cpu ({physical_cores()} threads)",
        },
    }


def hardware_summary(hw: dict[str, Any] | None = None) -> str:
    """Human-readable multi-line summary of :func:`detect_hardware`."""
    hw = hw or detect_hardware()
    gpu = hw.get("gpu", {})
    lines = [
        f"Platform      : {hw.get('platform')}",
        f"Python        : {hw.get('python')}",
        f"CPU           : {hw.get('cpu')} - {hw.get('physical_cores')} cores / {hw.get('cpu_threads')} threads",
        f"RAM           : {hw.get('ram', {}).get('total_gb')} GiB total, "
        f"{hw.get('ram', {}).get('available_gb')} GiB available",
        f"GPU           : {gpu.get('name') or 'none detected'}"
        + (f" ({gpu.get('vram_gb')} GiB VRAM, compute {gpu.get('compute_capability')})" if gpu.get("name") else ""),
        f"PyTorch       : {hw.get('torch', {}).get('version', 'not installed')} "
        f"(CUDA {'yes' if hw.get('torch', {}).get('cuda_available') else 'no'})",
        f"XGBoost       : {hw.get('xgboost', {}).get('version', '?')} "
        f"(built with CUDA: {hw.get('xgboost', {}).get('built_with_cuda')}, "
        f"GPU usable: {hw.get('xgboost', {}).get('cuda_usable')})",
        "Devices used  : " + ", ".join(f"{k}={v}" for k, v in hw.get("devices", {}).items()),
    ]
    if hw.get("force_cpu"):
        lines.append(f"NOTE          : {FORCE_CPU_ENV}=1 -> every model runs on the CPU")
    return "\n".join(lines)
