"""NSL-KDD -> prepared benchmark dataset.

What is NSL-KDD?
================
KDD Cup 1999 is the historical intrusion-detection benchmark: connection
records extracted from the DARPA 1998 evaluation (a simulated US Air Force LAN
attacked during 9 weeks by MIT Lincoln Laboratory). Each record summarises one
TCP/UDP/ICMP connection with 41 features:

* *basic* features of the connection (duration, protocol, service, bytes, flag ...);
* *content* features computed from the payload by domain experts (failed
  logins, root shells, file creations ...), useful against R2L / U2R attacks;
* *traffic* features over the last 2 seconds or the last 100 connections to the
  same host / service (count, srv_count, error rates ...), useful against DoS
  and probing.

KDD'99 contained huge numbers of duplicate records. NSL-KDD (Tavallaee et al.,
2009) removed them and re-balanced the difficulty: ``KDDTrain+`` (125,973
records) and ``KDDTest+`` (22,544 records). Each line ends with the attack name
and a *difficulty level* (how many of 21 reference classifiers labelled it
correctly; low = hard). KDDTest+ contains 17 attack types that never appear
in KDDTrain+, which makes it a good test of generalisation to new attacks.

The data are old (1998) and synthetic, so NSL-KDD is used in AEGIS only as a
*benchmark* to compare algorithms with the literature, not to train the live
detectors (``plane="benchmark"``).

Preparation
===========
* the 41 standard feature names are assigned (the files have no header);
* ``protocol_type``, ``service`` and ``flag`` are one-hot encoded with the
  categories seen in the *training* split only (a category never seen in
  training becomes all zeros, as it would in production);
* the difficulty level is NOT a feature (it was computed from the labels!) -
  only its statistics are kept in the card;
* attack names are mapped to 5 classes: benign (normal), dos, probe, r2l, u2r
  (:data:`ATTACK_CATEGORIES`, standard table of the literature);
* splits: train / val = stratified (by attack name) 85 / 15 % of KDDTrain+,
  test = all of KDDTest+ (the standard benchmark, comparable with published
  results), zeroday = the KDDTest+ rows whose attack name never appears in
  KDDTrain+ (a subset of test).
"""
from __future__ import annotations

import time
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

from aegis.config import resolve_path
from aegis.core.taxonomy import BENIGN
from aegis.datasets._common import CleaningLog, MemoryMonitor, json_safe, log, now_iso, provenance, update_card
from aegis.datasets.base import PREPARED_ROOT, PreparedDataset, save_prepared

DEFAULT_TRAIN = "data/public/nsl_kdd/KDDTrain+.txt"
DEFAULT_TEST = "data/public/nsl_kdd/KDDTest+.txt"
NSL_CLASSES = (BENIGN, "dos", "probe", "r2l", "u2r")
VAL_PERCENT = 15                       # validation share of KDDTrain+ (stratified per attack name)

KDD_FEATURES: list[str] = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent",
    "hot", "num_failed_logins", "logged_in", "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]
CATEGORICAL = ["protocol_type", "service", "flag"]
FILE_COLUMNS = KDD_FEATURES + ["attack", "difficulty"]
assert len(KDD_FEATURES) == 41

KDD_FEATURE_DESCRIPTIONS: dict[str, str] = {
    "duration": "length of the connection (s)", "protocol_type": "tcp, udp or icmp",
    "service": "network service on the destination (http, ftp, private ...)",
    "flag": "normal or error status of the connection (SF, S0, REJ ...)",
    "src_bytes": "bytes from source to destination", "dst_bytes": "bytes from destination to source",
    "land": "1 if source and destination address/port are equal", "wrong_fragment": "number of wrong fragments",
    "urgent": "number of urgent packets", "hot": "number of 'hot' indicators (e.g. entering a system directory)",
    "num_failed_logins": "failed login attempts", "logged_in": "1 if successfully logged in",
    "num_compromised": "number of 'compromised' conditions", "root_shell": "1 if a root shell was obtained",
    "su_attempted": "1 if 'su root' was attempted", "num_root": "number of root accesses",
    "num_file_creations": "file creation operations", "num_shells": "shell prompts",
    "num_access_files": "operations on access-control files", "num_outbound_cmds": "outbound commands in ftp",
    "is_host_login": "1 if the login belongs to the 'host' list", "is_guest_login": "1 if guest login",
    "count": "connections to the same host in the past 2 s", "srv_count": "connections to the same service in 2 s",
    "serror_rate": "% of same-host connections with SYN errors", "srv_serror_rate": "% same-service SYN errors",
    "rerror_rate": "% of same-host connections with REJ errors", "srv_rerror_rate": "% same-service REJ errors",
    "same_srv_rate": "% of same-host connections to the same service",
    "diff_srv_rate": "% of same-host connections to different services",
    "srv_diff_host_rate": "% of same-service connections to different hosts",
    "dst_host_count": "connections to the same host (last 100)",
    "dst_host_srv_count": "connections to the same service (last 100)",
    "dst_host_same_srv_rate": "% same service (last 100 to the host)",
    "dst_host_diff_srv_rate": "% different services (last 100 to the host)",
    "dst_host_same_src_port_rate": "% same source port (last 100 to the host)",
    "dst_host_srv_diff_host_rate": "% different hosts (last 100 to the service)",
    "dst_host_serror_rate": "% SYN errors (last 100 to the host)",
    "dst_host_srv_serror_rate": "% SYN errors (last 100 to the service)",
    "dst_host_rerror_rate": "% REJ errors (last 100 to the host)",
    "dst_host_srv_rerror_rate": "% REJ errors (last 100 to the service)",
}

# Standard attack -> category table (KDD'99 "training_attack_types" + the attacks
# that only appear in the test set, as used in the NSL-KDD literature).
ATTACK_CATEGORIES: dict[str, str] = {
    "normal": BENIGN,
    # Denial of service: exhaust a resource so that legitimate users are refused
    "back": "dos", "land": "dos", "neptune": "dos", "pod": "dos", "smurf": "dos", "teardrop": "dos",
    "apache2": "dos", "mailbomb": "dos", "processtable": "dos", "udpstorm": "dos",
    # Probing: surveillance / scanning to find hosts, ports and vulnerabilities
    "ipsweep": "probe", "nmap": "probe", "portsweep": "probe", "satan": "probe", "mscan": "probe", "saint": "probe",
    # Remote to local: an outside attacker gains local access (password guessing, exploits ...)
    "ftp_write": "r2l", "guess_passwd": "r2l", "imap": "r2l", "multihop": "r2l", "phf": "r2l", "spy": "r2l",
    "warezclient": "r2l", "warezmaster": "r2l", "httptunnel": "r2l", "named": "r2l", "sendmail": "r2l",
    "snmpgetattack": "r2l", "snmpguess": "r2l", "worm": "r2l", "xlock": "r2l", "xsnoop": "r2l",
    # User to root: a local user escalates to root privileges (buffer overflows, rootkits ...)
    "buffer_overflow": "u2r", "loadmodule": "u2r", "perl": "u2r", "rootkit": "u2r", "ps": "u2r",
    "sqlattack": "u2r", "xterm": "u2r",
}
CATEGORY_DESCRIPTIONS = {
    BENIGN: "normal traffic",
    "dos": "denial of service: exhaust a resource so that legitimate users are refused",
    "probe": "probing: scanning to discover hosts, ports and vulnerabilities",
    "r2l": "remote to local: an outside attacker gains access to a local account",
    "u2r": "user to root: a local user escalates to root privileges",
}


def read_kdd_file(path: Path | str) -> pd.DataFrame:
    """Read one NSL-KDD text file (no header: 41 features + attack name + difficulty level)."""
    df = pd.read_csv(path, header=None, names=FILE_COLUMNS, skipinitialspace=True, index_col=False)
    if df.shape[1] != len(FILE_COLUMNS) or df["difficulty"].isna().all():
        raise ValueError(f"{path}: expected {len(FILE_COLUMNS)} comma-separated columns per line")
    df["attack"] = df["attack"].astype(str).str.strip().str.rstrip(".").str.lower()
    for col in CATEGORICAL:
        df[col] = df[col].astype(str).str.strip()
    return df


def _stratified_val_mask(strata: np.ndarray, percent: int, rng: np.random.Generator) -> np.ndarray:
    """Boolean mask selecting ``percent`` % of the rows of every stratum (rounded half up) for validation.

    Stratifying by attack *name* keeps even rare attacks (a few rows) in both
    train and validation when possible. Integer arithmetic avoids float rounding traps.
    """
    mask = np.zeros(len(strata), dtype=bool)
    for value in sorted(set(strata.tolist())):
        idx = np.flatnonzero(strata == value)
        n_val = (len(idx) * percent + 50) // 100
        n_val = min(n_val, len(idx) - 1) if len(idx) > 1 else 0          # keep >= 1 row in train
        if n_val > 0:
            mask[rng.choice(idx, size=n_val, replace=False)] = True
    return mask


def _encode(df: pd.DataFrame, categories: dict[str, list[str]]) -> tuple[pd.DataFrame, dict[str, int]]:
    """Numeric features + one-hot columns ``<column>=<category>`` (unknown categories -> all zeros)."""
    numeric = [c for c in KDD_FEATURES if c not in CATEGORICAL]
    out = {c: df[c].to_numpy(dtype=np.float32) for c in numeric}
    unknown: dict[str, int] = {}
    for col in CATEGORICAL:
        values = df[col].to_numpy(dtype=object)
        unknown[col] = int((~np.isin(values, categories[col])).sum())
        for cat in categories[col]:
            out[f"{col}={cat}"] = (values == cat).astype(np.float32)
    return pd.DataFrame(out, index=df.index), unknown


def _difficulty_stats(df: pd.DataFrame) -> dict:
    stats = {"mean": round(float(df["difficulty"].mean()), 2),
             "histogram": {str(int(k)): int(v) for k, v in df["difficulty"].value_counts().sort_index().items()},
             "per_class_mean": {c: round(float(v), 2) for c, v in df.groupby("label")["difficulty"].mean().items()}}
    stats["below_21"] = int((df["difficulty"] < 21).sum())        # the "KDDTest-21" style hard subset
    return stats


def prepare_nsl_kdd(
    train_path: Path | str | None = None,
    test_path: Path | str | None = None,
    *,
    out_name: str = "nsl_kdd",
    seed: int = 42,
    root: Path | str = PREPARED_ROOT,
) -> Path:
    """Prepare NSL-KDD as ``data/prepared/<out_name>`` (``plane="benchmark"``). Returns the folder."""
    t0 = time.perf_counter()
    train_path = Path(train_path) if train_path else resolve_path(DEFAULT_TRAIN)
    test_path = Path(test_path) if test_path else resolve_path(DEFAULT_TEST)
    with MemoryMonitor() as mem:
        log(f"[nsl_kdd] reading {train_path.name} and {test_path.name}")
        train_all = read_kdd_file(train_path)
        test = read_kdd_file(test_path)
        unknown = sorted((set(train_all["attack"]) | set(test["attack"])) - set(ATTACK_CATEGORIES))
        if unknown:
            raise ValueError(f"attack names not in aegis.datasets.nslkdd.ATTACK_CATEGORIES: {unknown}")
        for df in (train_all, test):
            df["label"] = df["attack"].map(ATTACK_CATEGORIES)

        cleaning = CleaningLog()
        cleaning.add("assign_column_names", "The files have no header: the 41 standard KDD feature names are "
                     "assigned, followed by the attack name and the difficulty level.",
                     rows_after=len(train_all) + len(test))
        cleaning.add("map_attack_categories", "Attack names mapped to benign / dos / probe / r2l / u2r with the "
                     "standard table (including the test-only attacks).",
                     details={"train_attack_names": int(train_all["attack"].nunique()),
                              "test_attack_names": int(test["attack"].nunique())})

        # numeric sanity: NaN / inf / negatives (NSL-KDD is clean, but we check and record it)
        numeric = [c for c in KDD_FEATURES if c not in CATEGORICAL]
        bad_cells = 0
        for df in (train_all, test):
            vals = df[numeric].to_numpy(dtype=np.float64)
            bad = ~np.isfinite(vals)
            bad_cells += int(bad.sum())
            if bad.any():
                vals[bad] = 0.0
                df[numeric] = vals
        cleaning.add("non_finite_to_zero", "Non-finite numeric values replaced by 0 (none expected).",
                     cells_changed=bad_cells)

        # duplicates are reported, not removed: NSL-KDD's authors already removed redundant records
        dup_train = int(train_all.duplicated(subset=KDD_FEATURES + ["attack"]).sum())
        dup_test = int(test.duplicated(subset=KDD_FEATURES + ["attack"]).sum())
        cross = int(test.merge(train_all[KDD_FEATURES + ["attack"]].drop_duplicates(),
                               on=KDD_FEATURES + ["attack"], how="inner").shape[0])
        cleaning.add("duplicates_report", "Duplicate records counted but kept: NSL-KDD's authors already removed "
                     "the redundant records of KDD'99, and the official files must stay comparable with the "
                     "literature.", rows_removed=0,
                     details={"duplicates_in_train": dup_train, "duplicates_in_test": dup_test,
                              "test_rows_identical_to_a_train_row": cross})

        # split train / val (stratified by attack name so that rare attacks are in both when possible)
        rng = np.random.default_rng(seed)
        val_mask = _stratified_val_mask(train_all["attack"].to_numpy(dtype=object), VAL_PERCENT, rng)
        train = train_all.loc[~val_mask]
        val = train_all.loc[val_mask]
        train_names = set(train_all["attack"])
        zd_mask = ~test["attack"].isin(train_names).to_numpy()
        zeroday = test.loc[zd_mask]

        categories = {c: sorted(train[c].unique().tolist()) for c in CATEGORICAL}
        frames: dict[str, pd.DataFrame] = {}
        unknown_cats: dict[str, dict[str, int]] = {}
        parts = {"train": (train, "KDDTrain+"), "val": (val, "KDDTrain+"), "test": (test, "KDDTest+"),
                 "zeroday": (zeroday, "KDDTest+")}
        for split, (df, origin) in parts.items():
            X, unk = _encode(df, categories)
            unknown_cats[split] = unk
            meta = pd.DataFrame({
                "label": df["label"].to_numpy(),
                "label_raw": df["attack"].to_numpy(),
                # the split name is part of the group, so a group string never appears in two splits
                # (zeroday rows are copies of test rows: same data, distinct group names)
                "group": (origin + ":" + df["attack"] + ":" + split).to_numpy(),
                "source": f"nsl_kdd/{origin}.txt",
            }, index=df.index)
            frames[split] = pd.concat([X, meta], axis=1).reset_index(drop=True)
        feature_names = [c for c in frames["train"].columns if c not in ("label", "label_raw", "group", "source")]
        cleaning.add("one_hot_encoding",
                     "protocol_type, service and flag one-hot encoded with the categories of the train split "
                     "only; an unseen category becomes all zeros. The difficulty level is dropped from the "
                     "features (it was derived from the labels) and only summarised in this card.",
                     details={"categories": {c: len(v) for c, v in categories.items()},
                              "rows_with_unknown_category": unknown_cats})
        cleaning.add("split", "train / val = stratified (per attack name) 85 / 15 % of KDDTrain+ (seed "
                     f"{seed}); test = KDDTest+; zeroday = KDDTest+ rows whose attack name never appears in "
                     "KDDTrain+ (subset of test).",
                     details={s: len(f) for s, f in frames.items()})

        novel = Counter(zeroday["attack"])
        card = {
            "title": "NSL-KDD (Tavallaee et al. 2009)",
            "description": "Connection records of the DARPA 1998 / KDD Cup 1999 evaluation with redundant records "
                           "removed. Historical benchmark used to compare algorithms with the literature.",
            "source": {"url": "https://www.unb.ca/cic/datasets/nsl.html",
                       "mirror": "https://github.com/defcom17/NSL_KDD",
                       "files": [{"file": train_path.name, "rows": len(train_all)},
                                 {"file": test_path.name, "rows": len(test)}]},
            "provenance": provenance("nsl_kdd"),
            "citation": [
                "M. Tavallaee, E. Bagheri, W. Lu, A. A. Ghorbani. A Detailed Analysis of the KDD CUP 99 Data Set. "
                "IEEE CISDA 2009.",
                "R. Lippmann et al. Evaluating Intrusion Detection Systems: The 1998 DARPA Off-line Intrusion "
                "Detection Evaluation. DISCEX 2000.",
            ],
            "license": "Free for research use (Canadian Institute for Cybersecurity).",
            "collection": "MIT Lincoln Laboratory simulated a US Air Force local network for 9 weeks in 1998 "
                          "(DARPA intrusion detection evaluation) and injected 4 families of attacks. The tcpdump "
                          "captures were turned into connection records with 41 features for the KDD Cup 1999. "
                          "NSL-KDD removes the duplicate records of KDD'99 (78 % of train, 75 % of test) and "
                          "re-samples the records according to their difficulty. Synthetic and old (1998): useful "
                          "as a benchmark, not representative of today's traffic.",
            "created_at": now_iso(),
            "seed": seed,
            "rows_raw": len(train_all) + len(test),
            "n_features": len(feature_names),
            "feature_descriptions": {**KDD_FEATURE_DESCRIPTIONS,
                                     **{f: f"one-hot: {f.split('=')[0]} is '{f.split('=', 1)[1]}'"
                                        for f in feature_names if "=" in f}},
            "label_mapping": {
                "table": ATTACK_CATEGORIES,
                "categories": CATEGORY_DESCRIPTIONS,
                "note": "httptunnel is listed as r2l here (some papers list it as u2r).",
                "observed": [{"label_raw": a, "class": ATTACK_CATEGORIES[a],
                              "train_rows": int((train_all["attack"] == a).sum()),
                              "test_rows": int((test["attack"] == a).sum())}
                             for a in sorted(set(train_all["attack"]) | set(test["attack"]))],
            },
            "categories": categories,
            "cleaning": cleaning.to_list(),
            "preprocessing": cleaning.summary(),
            "difficulty": {"KDDTrain+": _difficulty_stats(train_all), "KDDTest+": _difficulty_stats(test)},
            # no *class* is held out: the zero-day rows are new attack NAMES of known categories
            "zeroday_classes": [],
            "zeroday_attack_names": dict(sorted(novel.items())),
            "split": {"method": "train/val stratified 85/15 of KDDTrain+, test = KDDTest+, "
                                "zeroday = KDDTest+ rows of attack names absent from KDDTrain+ (subset of test)",
                      "fractions": {"train": 0.85, "val": 0.15},
                      "why": "KDDTest+ is the official test set: it was recorded separately and contains attack "
                             "types that never appear in KDDTrain+, so it measures generalisation and keeps "
                             "results comparable with the literature. The validation part (stratified per attack "
                             "name) is used for model selection and thresholds without ever touching the test set.",
                      "zeroday_is_subset_of_test": True},
        }
        ds = PreparedDataset(name=out_name, plane="benchmark", feature_names=feature_names,
                             classes=list(NSL_CLASSES), frames=frames, card=json_safe(card))
        out = save_prepared(ds, root)
    update_card(out, {"timing": {"total_s": round(time.perf_counter() - t0, 1)}, "memory": mem.summary()})
    log(f"[nsl_kdd] done in {time.perf_counter() - t0:.1f} s -> {out} "
        + ", ".join(f"{s}={len(f):,}" for s, f in frames.items()))
    return out
