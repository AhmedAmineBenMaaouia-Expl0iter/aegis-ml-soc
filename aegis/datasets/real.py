"""The real-traffic baseline of THIS PC (dataset "pc_real_flows").

Source: flows captured on the PC's real network adapter by
``python -m aegis real --minutes 120 --out data/raw/real/flows_<time>.jsonl``
(:mod:`aegis.idps.realtraffic`). Only flow metadata exists (73 CICFlowMeter
features + program name + server name), never packet contents.

These flows are deliberately labelled ``unlabeled`` - NOT ``benign``. Nobody
inspected them one by one, and a real machine can be infected without knowing it.
They are used for two things only:

1. training UNSUPERVISED "normality" models (anomaly detection learns what is
   normal for this machine, and is robust to a small share of bad flows hidden
   in the baseline - the ``contamination`` idea);
2. measuring how many alerts each network model would raise on real traffic
   (an upper bound of the false-alarm rate in real life).

They are never used to train a supervised model as "benign" examples.

Split: temporal (first 70 % of the capture -> train, next 15 % -> val, last
15 % -> test), so models are always evaluated on LATER traffic than they learnt
from. ``group`` = owning program.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from aegis.config import resolve_path
from aegis.datasets.base import PreparedDataset, save_prepared
from aegis.features.flow_schema import FLOW_FEATURES

UNLABELED = "unlabeled"
CONTEXT_COLUMNS = ["process", "server_name", "direction", "remote_ip", "ts"]


def _read(paths: list[Path]) -> pd.DataFrame:
    rows = []
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            for line in fh:
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                feats = ev.get("features") or {}
                if not feats:
                    continue
                meta = ev.get("meta") or {}
                row = {f: feats.get(f, 0.0) for f in FLOW_FEATURES}
                row.update({"process": meta.get("process") or "unknown", "server_name": meta.get("server_name") or "",
                            "direction": meta.get("direction") or "", "remote_ip": meta.get("remote_ip") or "",
                            "ts": float(ev.get("ts") or 0.0), "source": p.name})
                rows.append(row)
    return pd.DataFrame(rows)


def prepare_real_flows(paths: list[str | Path] | None = None, *, out_name: str = "pc_real_flows",
                       min_flows: int = 200) -> Path:
    """Build the prepared dataset from real-traffic captures (default: every data/raw/real/flows_*.jsonl)."""
    files = [Path(p) for p in paths] if paths else sorted(resolve_path("data/raw/real").glob("flows_*.jsonl"))
    files = [p for p in files if p.exists() and p.stat().st_size > 0]
    if not files:
        raise FileNotFoundError("no real-traffic capture found: run `python -m aegis real --minutes 60 --out "
                                "data/raw/real/flows_<time>.jsonl` first")
    df = _read(files)
    if len(df) < min_flows:
        raise ValueError(f"only {len(df)} real flows captured: record longer (at least {min_flows})")
    raw_rows = len(df)
    feats = df[FLOW_FEATURES].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
    n_nonfinite = int(feats.isna().sum().sum())
    feats = feats.fillna(0.0)
    # same conventions as the CIC training data: absent Init Win = 0 (captures made before the
    # convention was aligned hold -1), impossible negatives (16-bit header-length wrap) -> 0
    init_cols = ["FWD Init Win Bytes", "Bwd Init Win Bytes"]
    n_init_fixed = int((feats[init_cols] == -1).sum().sum())
    feats[init_cols] = feats[init_cols].replace(-1, 0)
    from aegis.features.flow_schema import SENTINEL_FEATURES
    plain = [f for f in FLOW_FEATURES if f not in SENTINEL_FEATURES]
    n_neg = int((feats[plain] < 0).sum().sum())
    feats[plain] = feats[plain].clip(lower=0)
    df[FLOW_FEATURES] = feats.astype("float32")
    df = df.sort_values("ts").reset_index(drop=True)
    df["label"] = UNLABELED
    df["label_raw"] = UNLABELED
    df["group"] = df["process"].astype(str)
    n = len(df)
    cut1, cut2 = int(n * 0.70), int(n * 0.85)
    frames = {"train": df.iloc[:cut1].copy(), "val": df.iloc[cut1:cut2].copy(), "test": df.iloc[cut2:].copy()}
    t0 = datetime.fromtimestamp(df["ts"].iloc[0], timezone.utc).isoformat(timespec="seconds")
    t1 = datetime.fromtimestamp(df["ts"].iloc[-1], timezone.utc).isoformat(timespec="seconds")
    card = {
        "description": "Real network traffic of this PC (flow metadata only), used as the UNLABELED normality "
                       "baseline: unsupervised training and false-alarm measurement. Never labelled benign.",
        "source": [str(p) for p in files],
        "capture_period_utc": [t0, t1],
        "collection": "passive Npcap capture of the real adapter (aegis.idps.realtraffic), CIC-compatible flow meter",
        "rows_raw": raw_rows, "non_finite_values_replaced_by_0": n_nonfinite,
        "init_win_minus1_set_to_0": n_init_fixed, "negative_values_clipped": n_neg,
        "split": {"method": "temporal 70/15/15 (models are tested on later traffic)",
                  "fractions": {"train": 0.70, "val": 0.15, "test": 0.15}},
        "programs": df["process"].value_counts().head(15).to_dict(),
        "top_servers": df.loc[df["server_name"] != "", "server_name"].value_counts().head(15).to_dict(),
        "protocols": df["Protocol"].map({6.0: "TCP", 17.0: "UDP", 1.0: "ICMP"}).fillna("other").value_counts().to_dict(),
        "privacy": "metadata only, stored locally; data/raw/ and data/prepared/ are git-ignored",
    }
    # classes[0] must be "benign" by contract; this dataset has no benign rows on purpose (label = "unlabeled")
    ds = PreparedDataset(name=out_name, plane="network", feature_names=list(FLOW_FEATURES),
                         classes=["benign", UNLABELED], frames=frames, card=card)
    return save_prepared(ds)
