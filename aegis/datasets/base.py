"""The "prepared dataset" contract shared by data preparation and model training.

On disk a prepared dataset is a folder::

    data/prepared/<name>/
        card.json            dataset card (provenance, classes, counts, preprocessing steps)
        train.parquet        training split
        val.parquet          validation split (model selection / thresholds / early stopping)
        test.parquet         held-out test split (reported metrics)
        <extra>.parquet      optional extra test sets, e.g.
                               zeroday     - attack families never seen in training
                               evasion     - obfuscated variants of known attacks
                               cross_test  - another dataset used to test generalisation

Every parquet file has the columns:
    <feature columns>  float32, listed in card["feature_names"] (same order everywhere)
    label              harmonised class name (see aegis.core.taxonomy), "benign" for normal traffic
    label_raw          original label in the source dataset
    group              grouping key (attack campaign, user session, capture day ...).
                       Rows of one group never end up in two different splits: this
                       prevents near-duplicate traffic from leaking from train to test.
    source             dataset / file the row comes from
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import pandas as pd

from aegis.config import PROJECT_ROOT

PREPARED_ROOT = PROJECT_ROOT / "data" / "prepared"
META_COLUMNS = ["label", "label_raw", "group", "source"]
STANDARD_SPLITS = ("train", "val", "test")


@dataclass
class PreparedDataset:
    name: str
    plane: str                                   # "http" | "network" | "benchmark"
    feature_names: list[str]
    classes: list[str]                           # training label vocabulary, "benign" first
    frames: dict[str, pd.DataFrame] = field(default_factory=dict)
    card: dict = field(default_factory=dict)

    def X(self, split: str):
        return self.frames[split][self.feature_names].to_numpy(dtype="float32", copy=False)

    def y(self, split: str):
        return self.frames[split]["label"].to_numpy()

    def groups(self, split: str):
        return self.frames[split]["group"].to_numpy()

    @property
    def splits(self) -> list[str]:
        return list(self.frames)


def _check(ds: PreparedDataset) -> None:
    if not ds.classes or ds.classes[0] != "benign":
        raise ValueError("classes must start with 'benign'")
    for split, df in ds.frames.items():
        missing = [c for c in ds.feature_names + META_COLUMNS if c not in df.columns]
        if missing:
            raise ValueError(f"split {split!r} is missing columns {missing[:5]}...")


def save_prepared(ds: PreparedDataset, root: Path | str = PREPARED_ROOT) -> Path:
    """Write a prepared dataset (parquet per split + card.json). Returns the folder."""
    _check(ds)
    out = Path(root) / ds.name
    out.mkdir(parents=True, exist_ok=True)
    counts = {}
    for split, df in ds.frames.items():
        df = df.copy()
        df[ds.feature_names] = df[ds.feature_names].astype("float32")
        for col in META_COLUMNS:
            df[col] = df[col].astype(str)
        df.to_parquet(out / f"{split}.parquet", index=False)
        counts[split] = {str(k): int(v) for k, v in df["label"].value_counts().sort_index().items()}
    card = dict(ds.card)
    card.update({
        "name": ds.name,
        "plane": ds.plane,
        "feature_names": list(ds.feature_names),
        "classes": list(ds.classes),
        "splits": list(ds.frames),
        "counts": counts,
    })
    (out / "card.json").write_text(json.dumps(card, indent=2, default=str), encoding="utf-8")
    return out


def load_prepared(name: str, root: Path | str = PREPARED_ROOT, splits: list[str] | None = None) -> PreparedDataset:
    """Load a prepared dataset. ``splits=None`` loads every split listed in the card."""
    folder = Path(root) / name
    card = json.loads((folder / "card.json").read_text(encoding="utf-8"))
    wanted = splits or card["splits"]
    frames = {s: pd.read_parquet(folder / f"{s}.parquet") for s in wanted if (folder / f"{s}.parquet").exists()}
    return PreparedDataset(
        name=card["name"], plane=card["plane"], feature_names=card["feature_names"],
        classes=card["classes"], frames=frames, card=card,
    )


def list_prepared(root: Path | str = PREPARED_ROOT) -> list[str]:
    root = Path(root)
    return sorted(p.name for p in root.iterdir() if (p / "card.json").exists()) if root.exists() else []
