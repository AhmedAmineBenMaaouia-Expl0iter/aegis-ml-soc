"""AEGIS-Lab datasets: our own traffic, captured by our own IDPS.

Why build our own dataset?
==========================
Public datasets (CIC, NSL-KDD) describe *other* networks. The HTTP model of
AEGIS must recognise attacks against *our* lab application, with the exact
features computed by *our* gateway. So we generate labelled traffic: simulated
benign users and attack tools send requests through the IDPS gateway, and the
gateway's capture writer (``aegis.idps.capture.CaptureWriter``) records every
request with its 46 features, computed by the same ``FeatureExtractor`` that
is used for live detection (no training/serving skew).

The ground truth comes from ``X-Lab-Truth-*`` headers that only our own
generators send (stripped by the gateway, never used as features):
``truth_label`` (class), ``truth_campaign`` (one attack run, or one simulated
user session) and ``truth_variant`` (e.g. "default", "evasion").

Two datasets are built here:

* :func:`prepare_lab_http` - HTTP plane, one row per request (46 features);
* :func:`prepare_lab_flows` - network plane, one row per flow (73 CIC features)
  recorded by the live flow sensor, labelled from the lab IP address plan.

Splitting by campaign (group)
=============================
Requests of one campaign are near-duplicates (same tool, same target, same
rhythm). A random split would put some of them in train and the others in
test, and the test score would measure memorisation rather than detection.
Whole campaigns are therefore assigned to train, val or test (about 70 / 15 /
15 % of the rows of each class, see :func:`aegis.datasets._common.split_groups_by_class`).
"""
from __future__ import annotations

import ipaddress
import json
import math
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Iterable, Iterator, Literal, Sequence

import numpy as np
import pandas as pd

from aegis.core.net import ATTACK_FAMILY_OCTET
from aegis.core.taxonomy import BENIGN, FLOW_CLASSES, HTTP_TRAIN_CLASSES, HTTP_ZERO_DAY_ATTACKS
from aegis.datasets._common import (
    CleaningLog,
    MemoryMonitor,
    json_safe,
    log,
    now_iso,
    split_groups_by_class,
    update_card,
)
from aegis.datasets.base import META_COLUMNS, PREPARED_ROOT, PreparedDataset, save_prepared
from aegis.datasets.cic import FLOW_FEATURE_DESCRIPTIONS, LOWER_BOUNDS
from aegis.features.flow_schema import FLOW_FEATURES
from aegis.features.http import FEATURE_DESCRIPTIONS, FEATURE_NAMES

EXTRA_SPLITS = ("zeroday", "evasion")
_BLOCK = 65_536


# ---------------------------------------------------------------------------
# Reading JSONL captures
# ---------------------------------------------------------------------------
def _iter_jsonl(paths: Sequence[Path], stats: Counter) -> Iterator[tuple[str, dict]]:
    """Yield (file name, record) for every valid JSON object line; count the others in ``stats``."""
    for path in paths:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                stats["lines"] += 1
                try:
                    rec = json.loads(line)
                except ValueError:
                    stats["malformed_lines"] += 1           # e.g. last line cut when the gateway was killed
                    continue
                if not isinstance(rec, dict):
                    stats["malformed_lines"] += 1
                    continue
                yield path.name, rec


class _FeatureBuffer:
    """Grows a float32 matrix block by block (cheaper than lists of Python floats)."""

    def __init__(self, n_features: int) -> None:
        self.n_features = n_features
        self.blocks: list[np.ndarray] = []
        self.current = np.empty((_BLOCK, n_features), dtype=np.float32)
        self.used = 0

    def append(self, values: list[float]) -> None:
        if self.used == _BLOCK:
            self.blocks.append(self.current)
            self.current = np.empty((_BLOCK, self.n_features), dtype=np.float32)
            self.used = 0
        self.current[self.used] = values
        self.used += 1

    def array(self) -> np.ndarray:
        parts = self.blocks + [self.current[: self.used]]
        return np.concatenate(parts) if len(parts) > 1 else parts[0].copy()


def _as_float(value: object) -> float:
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return math.nan


def _paths(paths: Iterable[Path | str]) -> list[Path]:
    out = [Path(p) for p in paths]
    if not out:
        raise ValueError("no capture file given")
    missing = [str(p) for p in out if not p.exists()]
    if missing:
        raise FileNotFoundError(f"capture file(s) not found: {missing}")
    return out


def _ts_iso(ts: float | None) -> str | None:
    if ts is None or not math.isfinite(ts):
        return None
    return pd.Timestamp(ts, unit="s", tz="UTC").isoformat()


def _empty_frame(features: list[str]) -> pd.DataFrame:
    data = {f: pd.Series(dtype="float32") for f in features}
    data.update({c: pd.Series(dtype="str") for c in META_COLUMNS})
    return pd.DataFrame(data)


def _duplicate_stats(X: np.ndarray, labels: np.ndarray) -> dict:
    """How many rows repeat an earlier (features, label) row, and how many vectors have conflicting labels."""
    if len(X) == 0:
        return {"duplicate_rows": 0, "duplicate_rows_per_class": {}, "conflicting_vectors": 0,
                "conflicting_rows_per_class": {}}
    h = pd.util.hash_pandas_object(pd.DataFrame(X), index=False).to_numpy()
    df = pd.DataFrame({"h": h, "label": labels})
    dup = df.duplicated().to_numpy()
    uniq = df.loc[~dup]
    conflicting_h = uniq["h"][uniq["h"].duplicated(keep=False)].unique()
    conf_rows = df["h"].isin(conflicting_h).to_numpy()
    pairs = Counter(" vs ".join(sorted(map(str, v))) for v in
                    uniq.loc[uniq["h"].isin(conflicting_h)].groupby("h")["label"].unique())
    return {
        "duplicate_rows": int(dup.sum()),
        "duplicate_rows_per_class": dict(Counter(labels[dup].tolist())),
        "conflicting_vectors": int(len(conflicting_h)),
        "conflicting_rows_per_class": dict(Counter(labels[conf_rows].tolist())),
        "conflicting_vectors_by_class_pair": dict(pairs.most_common()),
        "note": "reported only, not removed: identical requests (same page, same flood packet) are normal "
                "traffic; campaigns never span two splits, so duplicates cannot leak from train to test.",
    }


def _assign_splits(routing: np.ndarray, labels: np.ndarray, groups: np.ndarray, seed: int) -> tuple[np.ndarray, dict]:
    """Split rows of the main pool by group; extra pools keep their name. Returns (split names, group->split)."""
    split = routing.astype(object).copy()
    main = routing == "main"
    sizes: dict[str, Counter] = defaultdict(Counter)
    for g, c in zip(groups[main].tolist(), labels[main].tolist()):
        sizes[g][c] += 1
    assignment = split_groups_by_class(sizes, seed)
    split[main] = [assignment[g] for g in groups[main].tolist()]
    return split, assignment


def _campaign_table(split: np.ndarray, labels: np.ndarray, groups: np.ndarray) -> dict:
    """Number of distinct groups per class and split (documents the group split)."""
    table: dict[str, dict[str, int]] = defaultdict(dict)
    df = pd.DataFrame({"s": split, "c": labels, "g": groups})
    for (c, s), n in df.groupby(["c", "s"])["g"].nunique().items():
        table[str(c)][str(s)] = int(n)
    return dict(table)


def _build_frames(X: np.ndarray, feature_names: list[str], meta: pd.DataFrame, split: np.ndarray,
                  order_key: np.ndarray) -> dict[str, pd.DataFrame]:
    frames: dict[str, pd.DataFrame] = {}
    for name in ("train", "val", "test") + EXTRA_SPLITS:
        idx = np.flatnonzero(split == name)
        if len(idx) == 0:
            if name in ("train", "val", "test"):
                frames[name] = _empty_frame(feature_names)
            continue
        idx = idx[np.argsort(order_key[idx], kind="stable")]           # chronological order
        df = pd.DataFrame(X[idx], columns=feature_names, copy=True)
        for col in META_COLUMNS:
            df[col] = meta[col].to_numpy()[idx]
        frames[name] = df
    return frames


# ---------------------------------------------------------------------------
# HTTP plane
# ---------------------------------------------------------------------------
def prepare_lab_http(
    capture_paths: Sequence[Path | str],
    *,
    out_name: str = "aegis_lab_http",
    seed: int = 42,
    class_cap: int | None = 60_000,
    benign_cap: int | None = None,
    unknown_labels: Literal["error", "zeroday", "drop"] = "error",
    root: Path | str = PREPARED_ROOT,
) -> Path:
    """Build the AEGIS-Lab HTTP dataset from capture JSONL files written by the IDPS gateway.

    * rows without ``truth_label`` (e.g. manual browsing) are dropped;
    * ``label = truth_label``, ``label_raw = "<label>/<variant>"``, ``group = truth_campaign``,
      ``source`` = capture file name;
    * zero-day families (``HTTP_ZERO_DAY_ATTACKS``) -> ``zeroday`` split, never trained on;
    * ``truth_variant == "evasion"`` -> ``evasion`` split (obfuscated variants of known attacks);
    * everything else is split by campaign into train / val / test (~70/15/15 per class);
    * per-class caps (fixed seed): ``class_cap`` per attack class, ``benign_cap`` for benign
      (floods produce many near-identical rows).

    ``unknown_labels`` decides what happens to labels that are neither training
    classes nor zero-day families: ``"error"`` (default, stop and list them),
    ``"zeroday"`` or ``"drop"``.
    """
    t0 = time.perf_counter()
    paths = _paths(capture_paths)
    known = set(HTTP_TRAIN_CLASSES) | set(HTTP_ZERO_DAY_ATTACKS)
    with MemoryMonitor() as mem:
        stats: Counter = Counter()
        feats = _FeatureBuffer(len(FEATURE_NAMES))
        cols: dict[str, list] = defaultdict(list)
        for fname, rec in _iter_jsonl(paths, stats):
            label = str(rec.get("truth_label") or "").strip().lower()
            if not label:
                stats["no_truth_label"] += 1
                continue
            f = rec.get("features")
            if not isinstance(f, dict):
                stats["no_features"] += 1
                continue
            values = [_as_float(f.get(name)) for name in FEATURE_NAMES]
            if any(name not in f for name in FEATURE_NAMES):
                stats["incomplete_features"] += 1
                continue
            bad = sum(1 for v in values if not math.isfinite(v))
            if bad:
                stats["non_finite_values"] += bad
                values = [v if math.isfinite(v) else 0.0 for v in values]
            variant = str(rec.get("truth_variant") or "default").strip() or "default"
            campaign = str(rec.get("truth_campaign") or "").strip()
            src_ip = str(rec.get("src_ip") or "")
            if not campaign:
                stats["no_campaign_grouped_by_ip"] += 1
                campaign = f"ip:{src_ip}"
            feats.append(values)
            cols["label"].append(label)
            cols["variant"].append(variant)
            cols["group"].append(campaign)
            cols["source"].append(fname)
            cols["src_ip"].append(src_ip)
            cols["ts"].append(_as_float(rec.get("ts")))
            cols["status"].append(int(_as_float(rec.get("status"))) if math.isfinite(_as_float(rec.get("status"))) else -1)
        X = feats.array()
        labels = np.asarray(cols["label"], dtype=object)
        n_read = len(labels)
        log(f"[lab-http] {stats['lines']:,} lines read, {n_read:,} labelled requests kept")

        cleaning = CleaningLog()
        cleaning.add("parse_jsonl", "Capture lines parsed as JSON; malformed lines (e.g. cut by a crash) skipped.",
                     rows_removed=stats["malformed_lines"], rows_after=stats["lines"] - stats["malformed_lines"])
        cleaning.add("drop_unlabelled", "Requests without lab ground truth (truth_label), e.g. manual browsing by "
                     "the analyst, are dropped.", rows_removed=stats["no_truth_label"])
        cleaning.add("drop_incomplete_features", "Requests whose 'features' object is missing or lacks one of the "
                     "46 feature names (capture written by another feature version) are dropped.",
                     rows_removed=stats["no_features"] + stats["incomplete_features"])
        cleaning.add("non_finite_to_zero", "Non-finite feature values replaced by 0.",
                     cells_changed=stats["non_finite_values"])
        if stats["no_campaign_grouped_by_ip"]:
            cleaning.add("missing_campaign", "Requests without truth_campaign are grouped by source IP "
                         "(group 'ip:<address>').", cells_changed=stats["no_campaign_grouped_by_ip"])

        # unknown labels
        unknown = sorted(set(labels.tolist()) - known)
        if unknown:
            unk_counts = {u: int((labels == u).sum()) for u in unknown}
            if unknown_labels == "error":
                raise ValueError(f"unknown truth labels {unk_counts}: expected one of {sorted(known)}. "
                                 "Use unknown_labels='zeroday' or 'drop' to accept them.")
            if unknown_labels == "drop":
                keep = ~np.isin(labels, unknown)
                X, labels = X[keep], labels[keep]
                cols = {k: [v for v, m in zip(vs, keep) if m] for k, vs in cols.items()}
            cleaning.add("unknown_labels", f"Labels outside the taxonomy handled with policy '{unknown_labels}'.",
                         per_class=unk_counts)

        variants = np.asarray(cols["variant"], dtype=object)
        groups = np.asarray(cols["group"], dtype=object)
        ts = np.asarray(cols["ts"], dtype=np.float64)
        routing = np.full(len(labels), "main", dtype=object)
        routing[variants == "evasion"] = "evasion"
        zd_labels = set(HTTP_ZERO_DAY_ATTACKS) | (set(unknown) if unknown_labels == "zeroday" else set())
        routing[np.isin(labels, list(zd_labels))] = "zeroday"
        shared = {}
        for pool in EXTRA_SPLITS:
            in_pool = set(groups[routing == pool].tolist())
            both = in_pool & set(groups[routing == "main"].tolist())
            if both:
                shared[pool] = len(both)
                mask = (routing == pool) & np.isin(groups, list(both))
                groups[mask] = np.asarray([f"{g}#{pool}" for g in groups[mask]], dtype=object)
        cleaning.add("route_extra_splits",
                     "Zero-day families (" + ", ".join(HTTP_ZERO_DAY_ATTACKS) + ") -> 'zeroday' split; "
                     "truth_variant 'evasion' -> 'evasion' split. Neither is used for training.",
                     details={"rows": {p: int((routing == p).sum()) for p in ("main",) + EXTRA_SPLITS},
                              "campaigns_also_in_main_renamed": shared or None})

        # caps per (pool, class)
        rng = np.random.default_rng(seed)
        keep_idx = []
        capped: Counter = Counter()
        for pool in ("main",) + EXTRA_SPLITS:
            pool_idx = np.flatnonzero(routing == pool)
            if len(pool_idx) == 0:
                continue
            pool_labels = labels[pool_idx]
            kept = []
            for c in sorted(set(pool_labels.tolist())):
                idx = pool_idx[pool_labels == c]
                cap = benign_cap if c == BENIGN else class_cap
                if cap is not None and len(idx) > cap:
                    capped[f"{pool}/{c}"] += len(idx) - cap
                    idx = np.sort(rng.choice(idx, size=cap, replace=False))
                kept.append(idx)
            keep_idx.append(np.concatenate(kept))
        sel = np.sort(np.concatenate(keep_idx)) if keep_idx else np.zeros(0, dtype=np.int64)
        cleaning.add("caps", f"At most class_cap={class_cap} rows per attack class and benign_cap={benign_cap} benign "
                     f"rows per pool (train/val/test pool, zeroday, evasion), uniform random sample (seed {seed}).",
                     rows_removed=sum(capped.values()), details=dict(capped) or None)
        X, labels, variants, groups, ts, routing = X[sel], labels[sel], variants[sel], groups[sel], ts[sel], routing[sel]
        sources = np.asarray(cols["source"], dtype=object)[sel]
        src_ips = np.asarray(cols["src_ip"], dtype=object)[sel]
        status = np.asarray(cols["status"], dtype=np.int64)[sel]

        dup_stats = _duplicate_stats(X, labels)
        split, assignment = _assign_splits(routing, labels, groups, seed)
        cleaning.add("group_split",
                     "Rows of the main pool split by campaign (group) into train / val / test, about 70/15/15 % of "
                     "the rows of each class; a class with >= 3 campaigns has campaigns in every split.",
                     details={"campaigns": len(assignment)})

        meta = pd.DataFrame({
            "label": labels, "label_raw": [f"{l}/{v}" for l, v in zip(labels, variants)],
            "group": groups, "source": sources,
        })
        frames = _build_frames(X, list(FEATURE_NAMES), meta, split, np.nan_to_num(ts, nan=0.0))
        train_labels = set(frames["train"]["label"].astype(str).tolist())
        classes = [c for c in HTTP_TRAIN_CLASSES if c in train_labels]
        if BENIGN not in classes:
            classes.insert(0, BENIGN)
        missing_classes = [c for c in HTTP_TRAIN_CLASSES if c not in classes]
        if missing_classes:
            log(f"[lab-http] WARNING: no training data for classes {missing_classes}")

        finite_ts = ts[np.isfinite(ts)]
        per_class_ips = {c: int(len(set(src_ips[labels == c].tolist()))) for c in sorted(set(labels.tolist()))}
        status_by_class = {c: dict(Counter(status[labels == c].tolist()).most_common(6))
                           for c in sorted(set(labels.tolist()))}
        card = {
            "title": "AEGIS-Lab HTTP dataset",
            "description": "HTTP requests captured by the AEGIS IDPS gateway in front of the lab web application, "
                           "labelled with the ground truth of our own traffic generators.",
            "source": {"files": [{"file": p.name, "bytes": p.stat().st_size} for p in paths]},
            "provenance": {"generator": "AEGIS lab traffic generators (benign users + attack simulators), "
                                        "captured by aegis.idps.capture.CaptureWriter",
                           "files": [p.name for p in paths]},
            "citation": ["AEGIS project (this repository): lab traffic generated and captured locally on loopback."],
            "license": "Generated by the project; no third-party data.",
            "collection": "All traffic runs on the loopback interface of one laptop (127.0.0.0/8): simulated benign "
                          "users (127.0.1.x-127.0.4.x, a NAT office 127.0.8.x, bots 127.0.9.x) and attack tools "
                          "(127.66.<family>.x, botnet 127.200.x.y) send requests through the IDPS gateway "
                          "(127.0.0.1:8000) to the deliberately vulnerable lab application (127.0.0.1:8080). The "
                          "gateway computes the 46 features at arrival time with the same FeatureExtractor used for "
                          "live detection and writes them with the X-Lab-Truth-* ground truth.",
            "created_at": now_iso(),
            "seed": seed,
            "rows_raw": stats["lines"],
            "n_features": len(FEATURE_NAMES),
            "feature_descriptions": {k: v[0] for k, v in FEATURE_DESCRIPTIONS.items()},
            "label_mapping": {"rule": "label = truth_label; label_raw = truth_label/truth_variant",
                              "zeroday_labels": list(HTTP_ZERO_DAY_ATTACKS), "evasion_variant": "evasion"},
            "cleaning": cleaning.to_list(),
            "preprocessing": cleaning.summary(),
            "duplicates": dup_stats,
            "campaigns_per_split": _campaign_table(split, labels, groups),
            "capture_period": {"first": _ts_iso(float(finite_ts.min())) if len(finite_ts) else None,
                               "last": _ts_iso(float(finite_ts.max())) if len(finite_ts) else None,
                               "duration_s": round(float(finite_ts.max() - finite_ts.min()), 1) if len(finite_ts) else 0},
            "source_ips": {"total": int(len(set(src_ips.tolist()))), "per_class": per_class_ips},
            "variants_per_class": {c: dict(Counter(variants[labels == c].tolist())) for c in sorted(set(labels.tolist()))},
            "status_codes_per_class": status_by_class,
            "missing_classes": missing_classes,
            "caps": {"class_cap": class_cap, "benign_cap": benign_cap},
            "zeroday_classes": sorted(set(labels[routing == "zeroday"].tolist())),
            "split": {"method": "group (campaign) split per class, ~70/15/15 % of rows; zero-day families -> "
                                "zeroday; evasion variants -> evasion",
                      "fractions": {"train": 0.70, "val": 0.15, "test": 0.15}},
        }
        ds = PreparedDataset(name=out_name, plane="http", feature_names=list(FEATURE_NAMES), classes=classes,
                             frames=frames, card=json_safe(card))
        out = save_prepared(ds, root)
    update_card(out, {"timing": {"total_s": round(time.perf_counter() - t0, 1)}, "memory": mem.summary()})
    log(f"[lab-http] {out_name}: " + ", ".join(f"{s}={len(f):,}" for s, f in frames.items()) + f" -> {out}")
    return out


# ---------------------------------------------------------------------------
# Network plane (flows from the live flow sensor)
# ---------------------------------------------------------------------------
FAMILY_BY_OCTET = {octet: family for family, octet in ATTACK_FAMILY_OCTET.items()}
# Lab attack family (from the source IP) -> class of the network-plane taxonomy.
FAMILY_TO_FLOW_CLASS: dict[str, str] = {
    "sqli": "web_attack", "xss": "web_attack", "recon": "web_attack",
    "path_traversal": "web_attack", "cmd_injection": "web_attack",
    "brute_force": "brute_force", "credential_stuffing": "brute_force",
    "dos": "dos", "port_scan": "port_scan",
    "ddos_botnet": "ddos",
    "benign_user": BENIGN, "benign_nat": BENIGN, "benign_bot": BENIGN, "benign_other": BENIGN,
}
assert set(ATTACK_FAMILY_OCTET) <= set(FAMILY_TO_FLOW_CLASS)
assert set(FAMILY_TO_FLOW_CLASS.values()) <= set(FLOW_CLASSES)


def ip_plan_family(ip: str) -> str | None:
    """Lab role of a loopback address according to the IP plan of ``aegis.core.net``.

    ``127.66.F.x`` -> attack family F (``ATTACK_FAMILY_OCTET``), ``127.200.x.y`` ->
    ``"ddos_botnet"``, ``127.0.1.x``-``127.0.9.x`` -> a benign role; anything else -> ``None``.
    """
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    if addr.version != 4 or not addr.is_loopback:
        return None
    o = addr.packed
    if o[1] == 66:
        return FAMILY_BY_OCTET.get(o[2])
    if o[1] == 200:
        return "ddos_botnet"
    if o[1] == 0 and 1 <= o[2] <= 9:
        if o[2] <= 4:
            return "benign_user"
        return {8: "benign_nat", 9: "benign_bot"}.get(o[2], "benign_other")
    return None


def client_endpoint(src_ip: str, dst_ip: str) -> str | None:
    """The client side of a lab flow: the endpoint that is not the server address 127.0.0.1."""
    candidates = [ip for ip in (src_ip, dst_ip) if ip and ip != "127.0.0.1"]
    if not candidates:
        return None
    return candidates[0]            # both non-server: the initiator (forward direction) is the client


def prepare_lab_flows(
    flow_capture_paths: Sequence[Path | str],
    *,
    out_name: str = "aegis_lab_flows",
    seed: int = 42,
    root: Path | str = PREPARED_ROOT,
) -> Path:
    """Build the AEGIS-Lab flow dataset from JSONL files of ``FlowEvent.to_dict()`` records.

    Each flow is labelled from the lab IP plan using its client endpoint (the
    address that is not 127.0.0.1): attackers ``127.66.F.x`` -> family F mapped
    to ``FLOW_CLASSES`` (:data:`FAMILY_TO_FLOW_CLASS`), botnet ``127.200.x.y``
    -> ddos, ``127.0.1.x``-``127.0.9.x`` -> benign; anything else (e.g. the
    gateway talking to the lab app, 127.0.0.1 <-> 127.0.0.1) is dropped.
    ``group`` = client IP, split by group per class (~70/15/15).
    Features follow the CIC cleaning conventions (non-finite -> 0, impossible
    negative values clipped, -1 sentinels kept) so the rows are comparable with
    the CIC training data.
    """
    t0 = time.perf_counter()
    paths = _paths(flow_capture_paths)
    with MemoryMonitor() as mem:
        stats: Counter = Counter()
        dropped_ips: Counter = Counter()
        feats = _FeatureBuffer(len(FLOW_FEATURES))
        cols: dict[str, list] = defaultdict(list)
        agreement: Counter = Counter()
        for fname, rec in _iter_jsonl(paths, stats):
            src, dst = str(rec.get("src_ip") or ""), str(rec.get("dst_ip") or "")
            client = client_endpoint(src, dst)
            family = ip_plan_family(client) if client else None
            if family is None:
                stats["not_in_ip_plan"] += 1
                dropped_ips[f"{src}->{dst}"] += 1
                continue
            f = rec.get("features")
            if not isinstance(f, dict):
                stats["no_features"] += 1
                continue
            values = []
            for name in FLOW_FEATURES:
                if name not in f:
                    stats["missing_feature_values"] += 1
                    values.append(0.0)
                    continue
                v = _as_float(f[name])
                if not math.isfinite(v):
                    stats["non_finite_values"] += 1
                    v = 0.0
                values.append(v)
            label = FAMILY_TO_FLOW_CLASS[family]
            truth = str(rec.get("truth_label") or "").strip().lower()
            if truth:
                agreement["same" if truth == label or FAMILY_TO_FLOW_CLASS.get(truth) == label else "different"] += 1
            feats.append(values)
            cols["label"].append(label)
            cols["family"].append(family)
            cols["group"].append(client)
            cols["source"].append(fname)
            cols["ts"].append(_as_float(rec.get("ts")))
        X = feats.array()
        below = X < LOWER_BOUNDS                       # same bounds as the CIC datasets
        n_clipped = int(below.sum())
        if n_clipped:
            np.maximum(X, LOWER_BOUNDS, out=X)
        X += np.float32(0.0)
        labels = np.asarray(cols["label"], dtype=object)
        groups = np.asarray(cols["group"], dtype=object)
        families = np.asarray(cols["family"], dtype=object)
        ts = np.asarray(cols["ts"], dtype=np.float64)
        log(f"[lab-flows] {stats['lines']:,} lines read, {len(labels):,} flows labelled from the IP plan")

        cleaning = CleaningLog()
        cleaning.add("parse_jsonl", "Flow lines parsed as JSON; malformed lines skipped.",
                     rows_removed=stats["malformed_lines"], rows_after=stats["lines"] - stats["malformed_lines"])
        cleaning.add("label_from_ip_plan",
                     "Label from the client endpoint (the address that is not 127.0.0.1): 127.66.F.x -> attack "
                     "family F, 127.200.x.y -> ddos, 127.0.1.x-127.0.9.x -> benign. Other flows (e.g. gateway <-> "
                     "lab app, both 127.0.0.1) are dropped.",
                     rows_removed=stats["not_in_ip_plan"],
                     details={"family_to_class": FAMILY_TO_FLOW_CLASS,
                              "most_common_dropped_pairs": dict(dropped_ips.most_common(5)),
                              "agreement_with_record_truth_label": dict(agreement) or None})
        cleaning.add("drop_missing_features", "Flows without a 'features' object are dropped; missing individual "
                     "features are set to 0 (counted).", rows_removed=stats["no_features"],
                     cells_changed=stats["missing_feature_values"])
        cleaning.add("non_finite_to_zero", "Non-finite values -> 0 (CIC convention).",
                     cells_changed=stats["non_finite_values"])
        cleaning.add("clip_negative", "Impossible negative values clipped to 0 (-1 sentinels kept).",
                     cells_changed=n_clipped)

        dup_stats = _duplicate_stats(X, labels)
        routing = np.full(len(labels), "main", dtype=object)
        split, assignment = _assign_splits(routing, labels, groups, seed)
        cleaning.add("group_split", "Flows split by client IP (group) into train / val / test, ~70/15/15 % of "
                     "the rows of each class; a class with >= 3 client IPs has IPs in every split.",
                     details={"groups": len(assignment)})
        meta = pd.DataFrame({"label": labels, "label_raw": families, "group": groups,
                             "source": np.asarray(cols["source"], dtype=object)})
        frames = _build_frames(X, list(FLOW_FEATURES), meta, split, np.nan_to_num(ts, nan=0.0))
        train_labels = set(frames["train"]["label"].astype(str).tolist())
        classes = [c for c in FLOW_CLASSES if c in train_labels]
        if BENIGN not in classes:
            classes.insert(0, BENIGN)
        finite_ts = ts[np.isfinite(ts)]
        card = {
            "title": "AEGIS-Lab flow dataset",
            "description": "Network flows (CIC features) measured by the AEGIS live flow sensor on the loopback "
                           "lab, labelled from the lab IP address plan.",
            "source": {"files": [{"file": p.name, "bytes": p.stat().st_size} for p in paths]},
            "provenance": {"generator": "AEGIS live flow sensor (FlowEvent JSONL)", "files": [p.name for p in paths]},
            "citation": ["AEGIS project (this repository): lab traffic generated and captured locally on loopback."],
            "license": "Generated by the project; no third-party data.",
            "collection": "Flows of the lab traffic (benign users, attack tools, botnet) captured on the Npcap "
                          "loopback adapter and turned into CICFlowMeter-style features by the AEGIS flow meter "
                          "(same 73 features and conventions as the CIC datasets).",
            "created_at": now_iso(),
            "seed": seed,
            "rows_raw": stats["lines"],
            "n_features": len(FLOW_FEATURES),
            "feature_descriptions": FLOW_FEATURE_DESCRIPTIONS,
            "label_mapping": {"rule": "IP plan of the client endpoint", "family_to_class": FAMILY_TO_FLOW_CLASS},
            "cleaning": cleaning.to_list(),
            "preprocessing": cleaning.summary(),
            "duplicates": dup_stats,
            "groups_per_split": _campaign_table(split, labels, groups),
            "families_per_class": {c: dict(Counter(families[labels == c].tolist())) for c in sorted(set(labels.tolist()))},
            "capture_period": {"first": _ts_iso(float(finite_ts.min())) if len(finite_ts) else None,
                               "last": _ts_iso(float(finite_ts.max())) if len(finite_ts) else None},
            "client_ips": int(len(set(groups.tolist()))),
            "zeroday_classes": [],
            "split": {"method": "group (client IP) split per class, ~70/15/15 % of rows",
                      "fractions": {"train": 0.70, "val": 0.15, "test": 0.15}},
        }
        ds = PreparedDataset(name=out_name, plane="network", feature_names=list(FLOW_FEATURES), classes=classes,
                             frames=frames, card=json_safe(card))
        out = save_prepared(ds, root)
    update_card(out, {"timing": {"total_s": round(time.perf_counter() - t0, 1)}, "memory": mem.summary()})
    log(f"[lab-flows] {out_name}: " + ", ".join(f"{s}={len(f):,}" for s, f in frames.items()) + f" -> {out}")
    return out
