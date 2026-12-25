"""Helpers shared by the dataset preparation modules (CIC, NSL-KDD, AEGIS-Lab).

Nothing here is specific to one dataset:

* :class:`CleaningLog` records every cleaning / preprocessing step with its
  counts, so the dataset card documents exactly what was done to the data
  (requirement 4.3 of the cahier des charges);
* :class:`MemoryMonitor` measures the peak RAM of the preparation (this
  process + its worker processes) with :mod:`psutil`;
* :func:`split_groups_by_class` is the *group-aware* train/val/test split used
  by the lab datasets (all rows of one campaign stay in the same split);
* :func:`provenance` reads ``data/public/MANIFEST.json`` (URL, SHA-256 and
  download date of the raw files) for the dataset card.
"""
from __future__ import annotations

import json
import math
import os
import threading
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import numpy as np
import psutil

from aegis.config import PROJECT_ROOT

MANIFEST_PATH = PROJECT_ROOT / "data" / "public" / "MANIFEST.json"
SPLIT_FRACTIONS = (0.70, 0.15, 0.15)            # train / val / test


def log(msg: str) -> None:
    """Progress messages (flushed immediately: they may come from worker processes)."""
    print(msg, flush=True)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def json_safe(obj: Any) -> Any:
    """Convert numpy scalars / arrays / sets / paths recursively into JSON-serialisable values."""
    if isinstance(obj, dict):
        return {str(k): json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset)):
        items = sorted(obj, key=str) if isinstance(obj, (set, frozenset)) else obj
        return [json_safe(v) for v in items]
    if isinstance(obj, np.integer):
        return int(obj)
    if isinstance(obj, np.floating):
        v = float(obj)
        return v if math.isfinite(v) else None
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, np.ndarray):
        return [json_safe(v) for v in obj.tolist()]
    if isinstance(obj, Path):
        return obj.as_posix()
    return obj


def update_card(folder: Path | str, updates: dict) -> None:
    """Merge ``updates`` into ``<folder>/card.json`` (nested dicts are merged one level deep).

    Used to add measurements that are only known after :func:`save_prepared`
    has written the card (total duration, peak RAM including the save).
    """
    path = Path(folder) / "card.json"
    card = json.loads(path.read_text(encoding="utf-8"))
    for key, value in updates.items():
        if isinstance(value, dict) and isinstance(card.get(key), dict):
            card[key].update(value)
        else:
            card[key] = value
    path.write_text(json.dumps(json_safe(card), indent=2, default=str), encoding="utf-8")


def provenance(manifest_key: str) -> dict:
    """Entry of ``data/public/MANIFEST.json`` written by ``scripts/download_datasets.py``.

    It holds the download URL, the size and the SHA-256 checksum of every raw
    file, which lets anyone verify that they use exactly the same data.
    """
    try:
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    entry = manifest.get(manifest_key) or {}
    files = []
    for f in entry.get("files", []):
        item = dict(f)
        if item.get("path"):
            item["path"] = str(item["path"]).replace("\\", "/")
        files.append(item)
    return {"manifest_key": manifest_key, "downloaded_at": entry.get("downloaded_at"), "files": files}


class CleaningLog:
    """Ordered list of preprocessing steps with their effect on the data.

    Each step stores how many rows were removed (if any), how many individual
    values ("cells") were modified (if any) and an optional per-class
    breakdown. The list goes to ``card["cleaning"]`` and is rendered as a table
    in the dataset report.
    """

    def __init__(self) -> None:
        self.steps: list[dict] = []

    def add(self, step: str, description: str, *, rows_removed: int | None = None,
            cells_changed: int | None = None, rows_after: int | None = None,
            per_class: Mapping[str, int] | None = None, details: Any = None) -> None:
        entry: dict[str, Any] = {"step": step, "description": description}
        if rows_removed is not None:
            entry["rows_removed"] = int(rows_removed)
        if cells_changed is not None:
            entry["cells_changed"] = int(cells_changed)
        if rows_after is not None:
            entry["rows_after"] = int(rows_after)
        if per_class:
            entry["per_class"] = {str(k): int(v) for k, v in sorted(per_class.items()) if int(v)}
        if details is not None:
            entry["details"] = json_safe(details)
        self.steps.append(entry)

    def to_list(self) -> list[dict]:
        return list(self.steps)

    def summary(self) -> list[str]:
        """One short line per step, e.g. ``"drop_duplicates (187,185 rows removed)"`` (for model cards)."""
        lines = []
        for s in self.steps:
            bits = []
            if s.get("rows_removed"):
                bits.append(f"{s['rows_removed']:,} rows removed")
            if s.get("cells_changed"):
                bits.append(f"{s['cells_changed']:,} values changed")
            lines.append(s["step"] + (f" ({', '.join(bits)})" if bits else ""))
        return lines


class MemoryMonitor:
    """Samples the RAM used by this process and all its children in a background thread.

    Usage::

        with MemoryMonitor() as mem:
            ...heavy work (possibly with a process pool)...
        print(mem.peak_total_mb)

    ``peak_total_mb`` is the highest observed sum of the resident set sizes
    (RSS = physical RAM actually used) of the whole process tree, which is
    what matters on a 15 GB laptop. Sampling misses very short spikes, so on
    Windows the per-process ``peak_wset`` counter is also folded in for the
    parent process.
    """

    def __init__(self, interval: float = 0.25) -> None:
        self.interval = interval
        self.peak_total_mb = 0.0
        self.peak_parent_mb = 0.0
        self.peak_workers = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._proc = psutil.Process(os.getpid())

    def sample(self) -> None:
        try:
            parent = self._proc.memory_info().rss
            total = parent
            children = self._proc.children(recursive=True)
            for child in children:
                try:
                    total += child.memory_info().rss
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return
        self.peak_parent_mb = max(self.peak_parent_mb, parent / 1e6)
        self.peak_total_mb = max(self.peak_total_mb, total / 1e6)
        self.peak_workers = max(self.peak_workers, len(children))

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            self.sample()

    def __enter__(self) -> "MemoryMonitor":
        self.sample()
        self._thread = threading.Thread(target=self._run, name="aegis-memory-monitor", daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        self.sample()
        peak_wset = getattr(self._proc.memory_info(), "peak_wset", None)
        if peak_wset:
            self.peak_parent_mb = max(self.peak_parent_mb, peak_wset / 1e6)
            self.peak_total_mb = max(self.peak_total_mb, self.peak_parent_mb)

    def summary(self) -> dict:
        return {
            "peak_rss_total_mb": round(self.peak_total_mb),
            "peak_rss_parent_mb": round(self.peak_parent_mb),
            "max_worker_processes_seen": self.peak_workers,
            "ram_total_mb": round(psutil.virtual_memory().total / 1e6),
        }


def worker_peak_mb() -> float:
    """Peak RAM of the *current* process (Windows: peak working set; else current RSS)."""
    info = psutil.Process().memory_info()
    return round(getattr(info, "peak_wset", info.rss) / 1e6, 1)


def allocate_quota(sizes: Mapping[str, int], cap: int | None) -> dict[str, int]:
    """Distribute ``cap`` rows over buckets proportionally to their sizes (largest remainder method).

    Used for the caps: e.g. "keep 2.5 M benign flows in total, taken from each
    day proportionally to its number of benign flows". Returns the number of
    rows to keep per bucket; with ``cap=None`` (or enough rows) everything is kept.
    """
    total = sum(sizes.values())
    if cap is None or total <= cap:
        return {k: int(v) for k, v in sizes.items()}
    exact = {k: cap * v / total for k, v in sizes.items()}
    quota = {k: int(math.floor(x)) for k, x in exact.items()}
    missing = cap - sum(quota.values())
    for k in sorted(exact, key=lambda k: (exact[k] - quota[k], k), reverse=True)[:missing]:
        quota[k] += 1
    return quota


def temporal_cut(n: int, fractions: tuple[float, float, float] = SPLIT_FRACTIONS) -> tuple[int, int]:
    """Boundaries (end of train, end of val) for ``n`` rows sorted in time: 70% / 15% / 15%.

    Rows ``[0, train_end)`` -> train, ``[train_end, val_end)`` -> val, the rest -> test.
    Integer arithmetic on fractions expressed in 1/10000: in floating point
    ``350 * 0.7`` is 244.99999999999997, which would silently floor to 244.
    """
    p_train = int(round(fractions[0] * 10_000))
    p_val_end = int(round((fractions[0] + fractions[1]) * 10_000))
    return n * p_train // 10_000, n * p_val_end // 10_000


def split_groups_by_class(group_sizes: Mapping[str, Mapping[str, int]], seed: int,
                          fractions: tuple[float, float, float] = SPLIT_FRACTIONS) -> dict[str, str]:
    """Assign every group (campaign, client IP ...) to "train", "val" or "test".

    Why groups? Requests of one attack campaign are near-duplicates of each
    other. If some of them were in train and others in test, the model would be
    evaluated on traffic it has practically already seen (leakage) and the
    scores would be too optimistic. So whole groups are assigned to one split.

    Algorithm (per class, using the class that dominates each group):

    1. groups are sorted by size, largest first (random order among equal sizes);
    2. each group goes to the split whose row count is furthest below its target
       (70 / 15 / 15 % of the class rows);
    3. when a class has >= 3 groups, the last groups are forced into still-empty
       splits so that every split contains this class.

    ``group_sizes`` maps group -> {class: n_rows}. Returns group -> split.
    """
    names = ("train", "val", "test")
    by_class: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for group, per_class in group_sizes.items():
        if not per_class:
            continue
        dominant = sorted(per_class.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        by_class[dominant].append((group, int(sum(per_class.values()))))
    rng = np.random.default_rng(seed)
    assignment: dict[str, str] = {}
    for cls in sorted(by_class):
        groups = by_class[cls]
        order = rng.permutation(len(groups))
        groups = [groups[i] for i in order]
        groups.sort(key=lambda g: -g[1])                       # stable: random among ties
        total = sum(size for _, size in groups)
        target = [f * total for f in fractions]
        current = [0, 0, 0]
        n_groups = [0, 0, 0]
        for i, (group, size) in enumerate(groups):
            remaining = len(groups) - i
            empty = [s for s in range(3) if n_groups[s] == 0]
            if len(groups) >= 3 and empty and remaining <= len(empty):
                choices = empty
            else:
                choices = [0, 1, 2]
            best = max(choices, key=lambda s: (target[s] - current[s], -s))
            current[best] += size
            n_groups[best] += 1
            assignment[group] = names[best]
    return assignment
