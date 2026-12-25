"""Memory-aware loading of prepared datasets into numpy arrays.

The prepared datasets (see :mod:`aegis.datasets.base`) are pandas DataFrames
stored as parquet. Models want a dense ``float32`` matrix ``X`` and an integer
label vector ``y``. With several million rows x 73 features, one copy of ``X``
is already ~1-2 GB, so this module:

* loads **one split at a time** through :func:`aegis.datasets.load_prepared`
  and releases the DataFrame as soon as the arrays are extracted;
* stores labels as small integer codes (``int16``) instead of millions of
  Python strings;
* replaces non-finite values (NaN, +-inf, e.g. ``Flow Bytes/s`` of a 0-second
  flow) by 0 *in place*, chunk by chunk, and counts them (no silent cleaning).

Label encoding: ``y[i]`` is the index of the row's label in ``classes`` (the
training vocabulary, ``classes[0] == "benign"``), or ``-1`` when the label is
not a training class (zero-day families, unknown classes of another dataset).
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

from aegis.ml.common import chunks, get_logger

MAIN_SPLITS = ("train", "val", "test")
log = get_logger("data")


@dataclass
class SplitData:
    """One split as arrays. ``label_codes`` index ``label_vocab`` (the split's own label strings)."""

    name: str
    X: np.ndarray                       # (n, d) float32
    y: np.ndarray                       # (n,) int16: index in the training classes, -1 = unknown label
    label_codes: np.ndarray             # (n,) int32 index into label_vocab
    label_vocab: list[str]
    raw_codes: np.ndarray | None = None  # (n,) int32 index into raw_vocab (original dataset label, "label_raw")
    raw_vocab: list[str] | None = None

    @property
    def n(self) -> int:
        return int(self.X.shape[0])

    @property
    def labels(self) -> np.ndarray:
        """String label of every row (object array, built on demand)."""
        return np.asarray(self.label_vocab, dtype=object)[self.label_codes]

    @property
    def raw_labels(self) -> np.ndarray | None:
        """Original (dataset-specific) label of every row, e.g. the exact attack name; None if unavailable."""
        if self.raw_codes is None or self.raw_vocab is None:
            return None
        return np.asarray(self.raw_vocab, dtype=object)[self.raw_codes]

    @property
    def is_attack(self) -> np.ndarray:
        """Binary ground truth: True for every row whose label is not ``benign``."""
        attack_vocab = np.array([lab != "benign" for lab in self.label_vocab], dtype=bool)
        return attack_vocab[self.label_codes] if len(attack_vocab) else np.zeros(self.n, dtype=bool)

    def subset(self, idx: np.ndarray, name: str | None = None) -> "SplitData":
        """Rows ``idx`` of this split (copies the selected rows)."""
        raw = self.raw_codes[idx] if self.raw_codes is not None else None
        return SplitData(name or self.name, self.X[idx], self.y[idx], self.label_codes[idx], list(self.label_vocab),
                         raw, list(self.raw_vocab) if self.raw_vocab is not None else None)

    def counts(self) -> dict[str, int]:
        """Number of rows per label string."""
        values, cnt = np.unique(self.label_codes, return_counts=True)
        return {self.label_vocab[int(v)]: int(c) for v, c in zip(values, cnt)}


@dataclass
class DatasetArrays:
    """A whole prepared dataset as arrays (+ its card)."""

    name: str
    plane: str
    feature_names: list[str]
    classes: list[str]
    card: dict[str, Any]
    splits: dict[str, SplitData] = field(default_factory=dict)
    nonfinite_fixed: dict[str, int] = field(default_factory=dict)

    def get(self, split: str) -> SplitData | None:
        return self.splits.get(split)

    @property
    def extra_splits(self) -> list[str]:
        return [s for s in self.splits if s not in MAIN_SPLITS]

    def class_counts(self) -> dict[str, dict[str, int]]:
        return {name: sp.counts() for name, sp in self.splits.items()}

    def card_summary(self) -> dict[str, Any]:
        """JSON-friendly dataset summary used in reports and model cards."""
        keep = ("name", "plane", "description", "source", "sources", "version", "created_at", "preprocessing",
                "notes", "license", "citation")
        summary = {k: self.card[k] for k in keep if k in self.card}
        summary.update({
            "name": self.name,
            "plane": self.plane,
            "n_features": len(self.feature_names),
            "classes": list(self.classes),
            "splits": {name: sp.n for name, sp in self.splits.items()},
            "counts": self.class_counts(),
            "nonfinite_values_replaced": dict(self.nonfinite_fixed),
        })
        return summary


def _fix_nonfinite(X: np.ndarray, block: int = 262_144) -> int:
    """Replace NaN/+-inf by 0 in place (chunked to avoid a huge boolean mask). Returns the count."""
    fixed = 0
    for sl in chunks(X.shape[0], block):
        part = X[sl]
        bad = ~np.isfinite(part)
        n_bad = int(bad.sum())
        if n_bad:
            part[bad] = 0.0
            fixed += n_bad
    return fixed


def split_from_frame(df: Any, split: str, feature_names: list[str], classes: list[str]) -> tuple[SplitData, int]:
    """Convert one split DataFrame into a :class:`SplitData` (+ number of non-finite values fixed)."""
    import pandas as pd

    # Column by column into one preallocated matrix: peak memory = DataFrame + X
    # (df[feature_names].to_numpy() would build an intermediate copy first).
    X = np.empty((len(df), len(feature_names)), dtype=np.float32)
    for j, feature in enumerate(feature_names):
        X[:, j] = df[feature].to_numpy(dtype=np.float32, na_value=np.nan)
    fixed = _fix_nonfinite(X)
    codes, uniques = pd.factorize(df["label"].astype(str), sort=True)
    vocab = [str(u) for u in uniques]
    class_index = {c: i for i, c in enumerate(classes)}
    mapping = np.array([class_index.get(v, -1) for v in vocab], dtype=np.int16)
    codes = codes.astype(np.int32, copy=False)
    y = mapping[codes] if len(mapping) else np.full(len(codes), -1, dtype=np.int16)
    raw_codes = raw_vocab = None
    if "label_raw" in df.columns:
        rc, ru = pd.factorize(df["label_raw"].astype(str), sort=True)
        raw_codes, raw_vocab = rc.astype(np.int32, copy=False), [str(u) for u in ru]
    return SplitData(split, X, y.astype(np.int16, copy=False), codes, vocab, raw_codes, raw_vocab), fixed


def load_dataset_arrays(name: str, root: str | os.PathLike | None = None,
                        splits: list[str] | None = None) -> DatasetArrays:
    """Load a prepared dataset split by split (see module docstring).

    ``root`` defaults to ``data/prepared``; ``splits=None`` loads every split of the card.
    """
    from aegis.datasets import PREPARED_ROOT, load_prepared

    root_path = Path(root) if root is not None else PREPARED_ROOT
    card_path = root_path / name / "card.json"
    if not card_path.exists():
        raise FileNotFoundError(f"prepared dataset {name!r} not found ({card_path} is missing)")
    card = json.loads(card_path.read_text(encoding="utf-8"))
    wanted = splits or list(card.get("splits", MAIN_SPLITS))
    arrays = DatasetArrays(name=card.get("name", name), plane=card.get("plane", "unknown"),
                           feature_names=list(card["feature_names"]), classes=list(card["classes"]), card=card)
    if not arrays.classes or arrays.classes[0] != "benign":
        raise ValueError(f"dataset {name!r}: classes must start with 'benign' (got {arrays.classes[:3]})")
    for split in wanted:
        if not (root_path / name / f"{split}.parquet").exists():
            log.warning("dataset %s: split %r listed but missing on disk - skipped", name, split)
            continue
        ds = load_prepared(name, root=root_path, splits=[split])
        df = ds.frames.pop(split)
        del ds
        data, fixed = split_from_frame(df, split, arrays.feature_names, arrays.classes)
        del df
        arrays.splits[split] = data
        arrays.nonfinite_fixed[split] = fixed
        if fixed:
            log.warning("dataset %s/%s: %d non-finite feature values replaced by 0", name, split, fixed)
        log.info("loaded %s/%s: %d rows x %d features (%.0f MB)", name, split, data.n, data.X.shape[1],
                 data.X.nbytes / 1e6)
    required = MAIN_SPLITS if splits is None else tuple(splits)
    for split in required:
        if split not in arrays.splits:
            raise ValueError(f"dataset {name!r} has no {split!r} split - cannot train/evaluate")
    return arrays


def select_features(data: SplitData, indices: np.ndarray) -> SplitData:
    """Same split restricted to some feature columns (used for cross-dataset tests)."""
    return SplitData(data.name, np.ascontiguousarray(data.X[:, indices]), data.y, data.label_codes,
                     list(data.label_vocab), data.raw_codes, data.raw_vocab)


def recode_labels(data: SplitData, classes: list[str]) -> SplitData:
    """Recompute ``y`` against another class vocabulary (labels unknown to it become -1)."""
    class_index = {c: i for i, c in enumerate(classes)}
    mapping = np.array([class_index.get(v, -1) for v in data.label_vocab], dtype=np.int16)
    y = mapping[data.label_codes] if len(mapping) else np.full(data.n, -1, dtype=np.int16)
    return SplitData(data.name, data.X, y, data.label_codes, list(data.label_vocab), data.raw_codes, data.raw_vocab)
