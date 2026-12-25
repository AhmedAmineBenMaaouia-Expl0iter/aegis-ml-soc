"""Small helpers shared by the whole ML engine (logging, JSON, seeds, sampling, class weights).

Nothing in here is specific to one algorithm. The two functions that matter most
for the *quality* of the models are:

* :func:`stratified_subsample` - when an algorithm cannot scale to millions of
  rows (KNN, SVM, LOF ...) we train it on a subsample. A purely random
  subsample could lose the rarest attack classes entirely, so we sample *per
  class* and guarantee every class a minimum number of rows.
* :func:`capped_balanced_weights` - intrusion datasets are extremely
  imbalanced (millions of benign flows, a few dozen "infiltration" flows).
  A model that minimises the plain average error can ignore the rare classes
  and still get 99.9 % accuracy. "Balanced" class weights make every class
  count as much as the others in the loss. We cap the ratio between the
  largest and the smallest weight, because a weight of 10 000 on 30 samples
  makes the model memorise those 30 samples (over-fitting, unstable training).
"""
from __future__ import annotations

import dataclasses
import json
import logging
import math
import os
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import numpy as np

LOGGER_NAME = "aegis.ml"
LOG_FORMAT = "%(asctime)s | %(levelname)-7s | %(message)s"
LOG_DATEFMT = "%Y-%m-%d %H:%M:%S"


def get_logger(name: str | None = None) -> logging.Logger:
    """Return the ``aegis.ml`` logger (or a child logger)."""
    return logging.getLogger(LOGGER_NAME if not name else f"{LOGGER_NAME}.{name}")


def ensure_console_logging(level: int = logging.INFO) -> None:
    """Attach a timestamped console handler to ``aegis.ml`` if nothing would print its messages."""
    logger = get_logger()
    if logger.level == logging.NOTSET or logger.level > level:
        logger.setLevel(level)
    if logger.handlers or logging.getLogger().handlers:
        return
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter(LOG_FORMAT, LOG_DATEFMT))
    logger.addHandler(handler)


def now_iso() -> str:
    """Current local time as an ISO-8601 string with timezone (e.g. ``2026-12-11T01:30:00+01:00``)."""
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


class Timer:
    """Context manager measuring wall-clock time: ``with Timer() as t: ...; t.seconds``."""

    def __enter__(self) -> "Timer":
        self._start = time.perf_counter()
        self.seconds = 0.0
        return self

    def __exit__(self, *exc: Any) -> None:
        self.seconds = time.perf_counter() - self._start


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------
def json_safe(obj: Any) -> Any:
    """Convert numpy types, NaN/inf, paths, dataclasses ... into plain JSON-compatible values.

    NaN and infinities become ``None`` (``null``): the JSON standard has no NaN and
    browsers (the SOC dashboard) refuse files that contain it.
    """
    if obj is None or isinstance(obj, bool):
        return obj
    if isinstance(obj, str):
        # plain str: subclasses such as torch's TorchVersion would make pickles depend on torch
        return obj if type(obj) is str else str(obj)
    if isinstance(obj, (int, np.integer)):
        return int(obj)
    if isinstance(obj, (float, np.floating)):
        value = float(obj)
        return value if math.isfinite(value) else None
    if isinstance(obj, np.bool_):
        return bool(obj)
    if isinstance(obj, dict):
        return {str(k): json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [json_safe(v) for v in obj]
    if isinstance(obj, (set, frozenset)):
        return [json_safe(v) for v in sorted(obj, key=str)]
    if isinstance(obj, np.ndarray):
        return json_safe(obj.tolist())
    if isinstance(obj, Path):
        return str(obj)
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return json_safe(dataclasses.asdict(obj))
    if hasattr(obj, "item") and callable(obj.item):          # other numpy scalars
        try:
            return json_safe(obj.item())
        except Exception:  # noqa: BLE001
            pass
    return str(obj)


def write_json(path: str | os.PathLike, obj: Any) -> Path:
    """Write ``obj`` as pretty UTF-8 JSON (after :func:`json_safe`)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(json_safe(obj), indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def read_json(path: str | os.PathLike) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Reproducibility
# ---------------------------------------------------------------------------
def set_seeds(seed: int) -> None:
    """Seed every random generator we use (Python, numpy legacy global RNG, torch if loaded).

    Each model also receives ``random_state=seed`` explicitly; this function only
    covers libraries that silently use a global generator.
    """
    random.seed(seed)
    np.random.seed(seed % (2**32))
    torch = sys.modules.get("torch")
    if torch is not None:
        torch.manual_seed(seed)
        if torch.cuda.is_available():
            torch.cuda.manual_seed_all(seed)


# ---------------------------------------------------------------------------
# Sampling
# ---------------------------------------------------------------------------
def _water_fill(counts: np.ndarray, total: int) -> np.ndarray:
    """Give each class ``min(count, t)`` rows with the largest ``t`` such that the sum fits in ``total``."""
    counts = counts.astype(np.int64)
    if counts.sum() <= total:
        return counts.copy()
    lo, hi = 0, int(counts.max())
    while lo < hi:                                   # binary search for the level t
        mid = (lo + hi + 1) // 2
        if np.minimum(counts, mid).sum() <= total:
            lo = mid
        else:
            hi = mid - 1
    alloc = np.minimum(counts, lo)
    leftover = int(total - alloc.sum())
    for i in np.argsort(-counts):                    # hand the remaining rows to the biggest classes
        if leftover <= 0:
            break
        if alloc[i] < counts[i]:
            alloc[i] += 1
            leftover -= 1
    return alloc


def stratified_subsample(y: np.ndarray, max_rows: int | None, seed: int = 0,
                         min_per_class: int | None = None) -> np.ndarray:
    """Indices of a class-stratified subsample of at most ``max_rows`` rows (sorted).

    Allocation: every class first gets ``min(count, min_per_class)`` rows (so rare
    attack classes survive), the remaining budget is shared proportionally to
    class frequency (so the benign/attack ratio - which drives the false-positive
    rate - stays realistic). Returns ``arange(n)`` when no subsampling is needed.
    """
    y = np.asarray(y)
    n = len(y)
    if max_rows is None or n <= max_rows:
        return np.arange(n)
    max_rows = int(max_rows)
    rng = np.random.default_rng(seed)
    classes, inverse, counts = np.unique(y, return_inverse=True, return_counts=True)
    k = len(classes)
    if min_per_class is None:
        min_per_class = max(20, max_rows // (10 * max(k, 1)))
    floor = np.minimum(counts, min_per_class)
    if floor.sum() >= max_rows:
        alloc = _water_fill(counts, max_rows)
    else:
        remaining = max_rows - int(floor.sum())
        room = counts - floor
        extra = np.floor(remaining * room / max(room.sum(), 1)).astype(np.int64)
        extra = np.minimum(extra, room)
        alloc = floor + extra
        leftover = max_rows - int(alloc.sum())
        for i in np.argsort(-room):
            if leftover <= 0:
                break
            add = min(leftover, int(counts[i] - alloc[i]))
            alloc[i] += add
            leftover -= add
    parts = []
    for c in range(k):
        if alloc[c] <= 0:
            continue
        members = np.flatnonzero(inverse == c)
        parts.append(members if alloc[c] >= len(members) else rng.choice(members, int(alloc[c]), replace=False))
    return np.sort(np.concatenate(parts)) if parts else np.arange(0)


def chunks(n: int, size: int) -> Iterator[slice]:
    """Yield slices covering ``range(n)`` in blocks of ``size`` rows (memory-friendly processing)."""
    size = max(1, int(size))
    for start in range(0, n, size):
        yield slice(start, min(n, start + size))


# ---------------------------------------------------------------------------
# Class imbalance
# ---------------------------------------------------------------------------
def capped_balanced_weights(y: np.ndarray, cap: float | None = 100.0) -> tuple[np.ndarray, dict[int, float]]:
    """Per-sample weights implementing *balanced* class weights with a cap.

    balanced weight of class c = n_samples / (n_classes * n_c)  (scikit-learn's definition):
    every class then contributes the same total weight to the loss.
    The cap limits ``w_max / w_min`` to ``cap`` (None = no cap). Weights are finally
    rescaled so that their mean is 1 (the loss keeps the same order of magnitude,
    so learning rates and regularisation strengths stay comparable).

    Returns ``(sample_weight float32 (n,), {class_code: weight})``.
    """
    y = np.asarray(y)
    classes, inverse, counts = np.unique(y, return_inverse=True, return_counts=True)
    n, k = len(y), len(classes)
    w = n / (k * counts.astype(np.float64))
    if cap is not None and cap > 0:
        w = np.minimum(w, w.min() * float(cap))
    w *= n / float((w * counts).sum())               # mean sample weight = 1
    sample_weight = w[inverse].astype(np.float32)
    return sample_weight, {c: float(wc) for c, wc in zip(classes.tolist(), w)}


def format_seconds(seconds: float | None) -> str:
    """Human-readable duration (``1 h 02 min``, ``3.4 s``)."""
    if seconds is None or not math.isfinite(seconds):
        return "-"
    if seconds < 60:
        return f"{seconds:.1f} s"
    minutes, sec = divmod(int(round(seconds)), 60)
    if minutes < 60:
        return f"{minutes} min {sec:02d} s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes:02d} min"
