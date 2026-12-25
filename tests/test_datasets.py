"""Tests of the dataset layer (aegis.datasets) on tiny synthetic inputs.

None of these tests touches the real (large) public files: every input - a CIC-like
zip, NSL-KDD-like text files, gateway capture JSONL and flow-sensor JSONL - is built
in a temporary folder with known contents, so every count can be checked exactly.
"""
from __future__ import annotations

import io
import json
import math
import zipfile
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from aegis.core.taxonomy import HTTP_TRAIN_CLASSES
from aegis.datasets import load_prepared
from aegis.datasets._common import allocate_quota, split_groups_by_class, temporal_cut
from aegis.datasets.base import META_COLUMNS
from aegis.datasets.cic import (
    MissingColumnsError,
    UnmappedLabelError,
    harmonise_label,
    map_labels,
    prepare_cic,
    prepare_cic_combined,
    resolve_columns,
)
from aegis.features.flow_schema import FLOW_FEATURES
from aegis.features.http import FEATURE_NAMES

# ---------------------------------------------------------------------------
# Synthetic CIC "improved" zip
# ---------------------------------------------------------------------------
EXTRA_COLS = ["Fwd Bytes/Bulk Avg", "Fwd Packet/Bulk Avg", "Fwd Bulk Rate Avg", "Bwd Bytes/Bulk Avg",
              "Bwd Packet/Bulk Avg", "Bwd Bulk Rate Avg", "Subflow Fwd Packets", "Subflow Fwd Bytes",
              "Subflow Bwd Packets", "Subflow Bwd Bytes"]
HEADER = ["id", "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp"] + \
         [f for f in FLOW_FEATURES if f not in ("Dst Port", "Protocol")] + EXTRA_COLS + ["Label", "Attempted Category"]


class CicBuilder:
    """Generates CIC-like rows whose features are all distinct (Flow Duration is a unique counter)."""

    def __init__(self, seed: int = 0) -> None:
        self.rng = np.random.default_rng(seed)
        self.counter = 0

    def rows(self, label: str, n: int, start: datetime, attempted: int = -1,
             src: str = "172.16.0.1", proto: int = 6) -> list[dict]:
        out = []
        for i in range(n):
            self.counter += 1
            feats = {f: str(int(self.rng.integers(1, 1000))) for f in FLOW_FEATURES}
            feats["Protocol"] = str(proto)
            feats["Flow Duration"] = str(self.counter)        # increases with time inside a (file, label)
            feats["ICMP Code"] = "-1"
            feats["ICMP Type"] = "-1"
            ts = start + timedelta(seconds=i)
            row = {"id": str(self.counter), "Flow ID": f"x-{self.counter}", "Src IP": src, "Src Port": "40000",
                   "Dst IP": "192.168.10.50", "Timestamp": ts.strftime("%Y-%m-%d %H:%M:%S.%f"),
                   "Label": label, "Attempted Category": str(attempted)}
            row.update(feats)
            row.update({c: "0" for c in EXTRA_COLS})
            out.append(row)
        return out


def _write_zip(path: Path, members: dict[str, list[dict]], header: list[str] = HEADER, seed: int = 1) -> Path:
    rng = np.random.default_rng(seed)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, rows in members.items():
            order = rng.permutation(len(rows))                 # files are not sorted by time
            buf = io.StringIO()
            buf.write(",".join(header) + "\n")
            for i in order:
                buf.write(",".join(rows[i].get(c, "0") for c in header) + "\n")
            zf.writestr(name, buf.getvalue())
    return path


def build_cic2017_like(path: Path) -> Path:
    """monday (benign) + friday (attacks). Expected numbers are documented in the test below."""
    b = CicBuilder(seed=0)
    monday = b.rows("BENIGN", 400, datetime(2017, 7, 3, 9, 0, 0))
    monday[10]["Flow Bytes/s"] = "inf"
    monday[11]["Flow Packets/s"] = ""                         # NaN
    monday[12]["Flow IAT Mean"] = "-inf"
    monday[20]["Fwd Header Length"] = "-32000"                 # CICFlowMeter 16-bit overflow
    monday[21]["Bwd Header Length"] = "-31000"
    monday[30]["FWD Init Win Bytes"] = "-5"                    # below the -1 sentinel -> -1
    monday[31]["FWD Init Win Bytes"] = "-1"                    # sentinel kept
    dups = [dict(monday[i], Timestamp=(datetime(2017, 7, 3, 18, 0, i)).strftime("%Y-%m-%d %H:%M:%S.%f"),
                 id=f"dup{i}") for i in range(5)]
    conflict = b.rows("BENIGN", 1, datetime(2017, 7, 3, 12, 0, 0))[0]
    conflict["Flow Duration"] = "999999"
    unlabeled = b.rows("", 2, datetime(2017, 7, 3, 13, 0, 0))
    friday = (b.rows("DoS Hulk", 350, datetime(2017, 7, 7, 10, 0, 0))
              + b.rows("Portscan", 320, datetime(2017, 7, 7, 13, 0, 0))
              + b.rows("DoS Hulk - Attempted", 10, datetime(2017, 7, 7, 10, 30, 0), attempted=0)
              + b.rows("Heartbleed", 3, datetime(2017, 7, 7, 15, 0, 0))
              + b.rows("Infiltration", 5, datetime(2017, 7, 7, 15, 30, 0))
              + b.rows("BENIGN", 100, datetime(2017, 7, 7, 8, 0, 0), src="192.168.10.5"))
    conflict_attack = dict(conflict, Label="Portscan", Timestamp="2017-07-07 14:00:00.000000", id="c2")
    members = {"monday.csv": monday + dups + [conflict] + unlabeled, "friday.csv": friday + [conflict_attack]}
    return _write_zip(path, members)


def _report_text(prepared_folder: Path, tmp_path: Path) -> str:
    """Write the Markdown report of a prepared dataset and return its text (checks the chart exists)."""
    from aegis.datasets.report import write_dataset_report

    md = write_dataset_report(prepared_folder.name, root=prepared_folder.parent, out_dir=tmp_path / "reports")
    assert (tmp_path / "reports" / "figures" / f"{prepared_folder.name}_classes.png").exists()
    text = md.read_text(encoding="utf-8")
    assert "## 5. Cleaning and preprocessing" in text and "## 8. Features" in text
    return text


@pytest.fixture(scope="module")
def cic_root(tmp_path_factory) -> Path:
    """Prepared 2017-like dataset (built once for several tests)."""
    base = tmp_path_factory.mktemp("cic")
    zpath = build_cic2017_like(base / "CICIDS2017_improved.zip")
    root = base / "prepared"
    prepare_cic("cicids2017", zpath, root=root, workers=1, chunksize=300)
    return root


# ---------------------------------------------------------------------------
# Label harmonisation and columns
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("raw, expected", [
    ("BENIGN", "benign"), ("Benign", "benign"),
    ("DoS Hulk", "dos"), ("DoS GoldenEye", "dos"), ("DoS Slowloris", "dos"), ("DoS Slowhttptest", "dos"),
    ("DDoS", "ddos"), ("Portscan", "port_scan"), ("Infiltration - Portscan", "port_scan"),
    ("FTP-Patator", "brute_force"), ("SSH-Patator", "brute_force"),
    ("Web Attack - Brute Force", "web_attack"), ("Web Attack - XSS", "web_attack"),
    ("Web Attack – SQL Injection", "web_attack"), ("Web Attack � Brute Force", "web_attack"),
    ("Botnet", "botnet"), ("Infiltration", "infiltration"), ("Heartbleed", "heartbleed"),
    ("DoS Hulk - Attempted", "benign"), ("Botnet - Attempted", "benign"),
    ("Web Attack - Brute Force - Attempted", "benign"), ("Infiltration - Attempted", "benign"),
    # CSE-CIC-IDS2018 names
    ("DoS attacks-Hulk", "dos"), ("DoS attacks-GoldenEye", "dos"), ("DoS attacks-Slowloris", "dos"),
    ("DoS attacks-SlowHTTPTest", "dos"), ("DDoS attacks-LOIC-HTTP", "ddos"), ("DDOS attack-HOIC", "ddos"),
    ("DDOS attack-LOIC-UDP", "ddos"), ("DDoS-LOIC-UDP", "ddos"), ("FTP-BruteForce", "brute_force"),
    ("SSH-Bruteforce", "brute_force"), ("Brute Force -Web", "web_attack"), ("Brute Force -XSS", "web_attack"),
    ("SQL Injection", "web_attack"), ("Bot", "botnet"), ("Botnet Ares", "botnet"),
    ("Infilteration", "infiltration"), ("Infiltration - NMAP Portscan", "port_scan"),
    ("Infiltration - Communication Victim Attacker", "infiltration"),
    ("Infiltration - Dropbox Download", "infiltration"), ("FTP-BruteForce - Attempted", "benign"),
])
def test_harmonise_label(raw: str, expected: str) -> None:
    assert harmonise_label(raw) == expected


def test_attempted_column_and_unknown_labels() -> None:
    assert harmonise_label("DoS Hulk", attempted=True) == "benign"
    assert harmonise_label("Something New") is None
    assert harmonise_label("Something New - Attempted") is None        # unknown base attack is not accepted
    with pytest.raises(UnmappedLabelError) as exc:
        map_labels(["BENIGN", "Something New", "Weird Attack"])
    assert "Something New" in str(exc.value) and "Weird Attack" in str(exc.value)


def test_resolve_columns_normalises_and_reports_missing() -> None:
    header = [f"  {c.upper()} " for c in FLOW_FEATURES] + [" Label", "TIMESTAMP", "Source IP"]
    mapping = resolve_columns(header)
    assert mapping["Flow Bytes/s"] == "  FLOW BYTES/S "
    assert mapping["Src IP"] == "Source IP"                             # alias
    assert "Attempted Category" not in mapping                          # optional
    original_2018 = [c for c in FLOW_FEATURES if c != "Total Fwd Packet"] + ["Tot Fwd Pkts", "Label", "Timestamp"]
    assert resolve_columns(original_2018)["Total Fwd Packet"] == "Tot Fwd Pkts"
    broken = [c for c in original_2018 if c not in ("ICMP Code", "Timestamp")]
    with pytest.raises(MissingColumnsError) as exc:
        resolve_columns(broken, member="x.csv")
    assert "ICMP Code" in str(exc.value) and "Timestamp" in str(exc.value) and "x.csv" in str(exc.value)


# ---------------------------------------------------------------------------
# CIC end to end
# ---------------------------------------------------------------------------
def test_prepare_cic_schema_and_counts(cic_root: Path) -> None:
    ds = load_prepared("cicids2017", cic_root)
    assert ds.plane == "network"
    assert ds.feature_names == FLOW_FEATURES
    assert ds.classes == ["benign", "dos", "port_scan"]
    assert set(ds.frames) == {"train", "val", "test", "zeroday"}
    for split, df in ds.frames.items():
        assert all(df[f].dtype == np.float32 for f in FLOW_FEATURES), split
        assert all(c in df.columns for c in META_COLUMNS)
        X = ds.X(split)
        assert X.dtype == np.float32 and np.isfinite(X).all()
    card = ds.card
    steps = {s["step"]: s for s in card["cleaning"]}
    assert steps["drop_missing_labels"]["rows_removed"] == 2
    assert steps["attempted_to_benign"]["cells_changed"] == 10
    assert steps["non_finite_to_zero"]["cells_changed"] == 3
    assert steps["clip_negative"]["cells_changed"] == 3
    assert steps["drop_duplicates"]["rows_removed"] == 5
    assert steps["drop_duplicates"]["per_class"] == {"benign": 5}
    assert steps["drop_conflicting_labels"]["rows_removed"] == 2
    assert steps["drop_conflicting_labels"]["per_class"] == {"benign": 1, "port_scan": 1}
    assert card["counts"]["train"] == {"benign": 357, "dos": 245, "port_scan": 224}
    assert card["counts"]["val"] == {"benign": 76, "dos": 52, "port_scan": 48}
    assert card["counts"]["test"] == {"benign": 77, "dos": 53, "port_scan": 48}
    assert card["counts"]["zeroday"] == {"heartbleed": 3, "infiltration": 5}
    assert sorted(card["zeroday_classes"]) == ["heartbleed", "infiltration"]
    assert card["rows_raw"] == 1197
    assert set(card["dst_port_stats"]) == {"benign", "dos", "port_scan", "heartbleed", "infiltration"}
    assert card["ip_stats"]["benign"]["distinct_src_ips"] == 2


def test_prepare_cic_cleaning_values(cic_root: Path) -> None:
    ds = load_prepared("cicids2017", cic_root)
    allx = pd.concat(ds.frames.values(), ignore_index=True)
    assert (allx["Fwd Header Length"] >= 0).all() and (allx["Bwd Header Length"] >= 0).all()
    assert allx["FWD Init Win Bytes"].min() == -1                       # sentinel kept, -5 clipped to -1
    assert (allx["ICMP Code"] == -1).all()                              # sentinel kept
    attempted = allx[allx["label_raw"] == "DoS Hulk - Attempted"]
    assert len(attempted) == 10 and set(attempted["label"]) == {"benign"}
    assert set(allx["source"]) == {"cicids2017/monday.csv", "cicids2017/friday.csv"}


def test_prepare_cic_temporal_split_and_groups(cic_root: Path) -> None:
    ds = load_prepared("cicids2017", cic_root)
    groups = {s: set(df["group"]) for s, df in ds.frames.items()}
    splits = list(groups)
    for i, a in enumerate(splits):
        for b in splits[i + 1:]:
            assert not groups[a] & groups[b], (a, b)
    # Flow Duration grows with time inside every (file, original label): train < val < test
    for (src, raw), _ in ds.frames["train"].groupby(["source", "label_raw"]):
        parts = [ds.frames[s][(ds.frames[s]["source"] == src) & (ds.frames[s]["label_raw"] == raw)]
                 for s in ("train", "val", "test")]
        fd = [p["Flow Duration"] for p in parts if len(p)]
        for older, newer in zip(fd, fd[1:]):
            assert older.max() < newer.min(), (src, raw)
    assert all(g.endswith(":train") for g in groups["train"])
    assert "monday.csv:BENIGN:test" in groups["test"]


def test_cic_caps_2018_names_and_process_pool(tmp_path: Path) -> None:
    b = CicBuilder(seed=5)
    day1 = (b.rows("Benign", 300, datetime(2018, 2, 14, 9))
            + b.rows("FTP-BruteForce", 120, datetime(2018, 2, 14, 10))
            + b.rows("SSH-Bruteforce", 80, datetime(2018, 2, 14, 14))
            + b.rows("FTP-BruteForce - Attempted", 5, datetime(2018, 2, 14, 11), attempted=0))
    day2 = (b.rows("Benign", 100, datetime(2018, 2, 15, 9))
            + b.rows("DoS attacks-GoldenEye", 90, datetime(2018, 2, 15, 10))
            + b.rows("DoS attacks-Slowloris", 60, datetime(2018, 2, 15, 11))
            + b.rows("DDOS attack-HOIC", 40, datetime(2018, 2, 15, 12))
            + b.rows("Infiltration - NMAP Portscan", 30, datetime(2018, 2, 15, 13))
            + b.rows("Infilteration", 4, datetime(2018, 2, 15, 14)))
    zpath = _write_zip(tmp_path / "CSECICIDS2018_improved.zip",
                       {"Wednesday-14-02-2018.csv": day1, "Thursday-15-02-2018.csv": day2})
    out = prepare_cic("csecicids2018", zpath, root=tmp_path / "prepared", benign_cap=200, class_cap=100,
                      workers=2, chunksize=100, rare_min_rows=10)
    ds = load_prepared(out.name, out.parent)
    caps = ds.card["caps"]["per_class"]
    assert caps["benign"] == {"available": 405, "cap": 200, "kept": 200}
    assert caps["brute_force"] == {"available": 200, "cap": 100, "kept": 100}
    assert caps["dos"]["kept"] == 100 and caps["ddos"]["kept"] == 40
    allx = pd.concat(ds.frames.values(), ignore_index=True)
    benign = allx[allx["label"] == "benign"]
    per_file = Counter(benign["source"])
    assert per_file == {"csecicids2018/Wednesday-14-02-2018.csv": 151, "csecicids2018/Thursday-15-02-2018.csv": 49}
    assert Counter(allx["label"]) == {"benign": 200, "brute_force": 100, "dos": 100, "ddos": 40,
                                      "port_scan": 30, "infiltration": 4}
    assert ds.classes == ["benign", "dos", "ddos", "port_scan", "brute_force"]
    assert set(ds.frames["zeroday"]["label"]) == {"infiltration"}
    assert ds.card["workers"] == 2


def test_cic_unmapped_label_fails_loudly(tmp_path: Path) -> None:
    b = CicBuilder()
    zpath = _write_zip(tmp_path / "x.zip", {"a.csv": b.rows("BENIGN", 5, datetime(2018, 1, 1))
                                            + b.rows("Totally New Attack", 2, datetime(2018, 1, 1))})
    with pytest.raises(UnmappedLabelError) as exc:
        prepare_cic("csecicids2018", zpath, root=tmp_path / "prepared", workers=1)
    assert "Totally New Attack" in str(exc.value) and "a.csv" in str(exc.value)
    assert not (tmp_path / "prepared" / "csecicids2018" / "card.json").exists()


def test_cic_missing_columns_fails_loudly(tmp_path: Path) -> None:
    header = [c for c in HEADER if c not in ("ICMP Code", "Total TCP Flow Time")]
    zpath = _write_zip(tmp_path / "x.zip", {"a.csv": CicBuilder().rows("BENIGN", 3, datetime(2018, 1, 1))},
                       header=header)
    with pytest.raises(MissingColumnsError) as exc:
        prepare_cic("cicids2017", zpath, root=tmp_path / "prepared", workers=1)
    assert "ICMP Code" in str(exc.value) and "Total TCP Flow Time" in str(exc.value)


def test_cic_combined(cic_root: Path, tmp_path: Path) -> None:
    b = CicBuilder(seed=9)
    rows = (b.rows("Benign", 60, datetime(2018, 2, 28, 9)) + b.rows("Infilteration", 20, datetime(2018, 2, 28, 10))
            + b.rows("DoS attacks-Hulk", 30, datetime(2018, 2, 28, 11)))
    zpath = _write_zip(tmp_path / "y.zip", {"Wednesday-28-02-2018.csv": rows})
    prepare_cic("csecicids2018", zpath, root=cic_root, workers=1, rare_min_rows=10)
    out = prepare_cic_combined(root=cic_root, per_source_cap=40)
    ds = load_prepared(out.name, cic_root)
    assert ds.card["parts"] == ["cicids2017", "csecicids2018"]
    assert "infiltration" in ds.classes                                  # trained thanks to the 2018 part
    test = ds.frames["test"]
    moved = test[(test["label"] == "infiltration") & test["source"].str.startswith("cicids2017/")]
    assert len(moved) == 5                                               # 2017 zeroday rows moved to test
    assert set(ds.frames["zeroday"]["label"]) == {"heartbleed"}
    for split, df in ds.frames.items():
        per = df.assign(part=df["source"].str.split("/").str[0]).groupby(["part", "label"]).size()
        assert per.max() <= 40, split
    assert "zeroday_known_classes_to_test" in _report_text(out, tmp_path)


# ---------------------------------------------------------------------------
# NSL-KDD
# ---------------------------------------------------------------------------
def _kdd_line(rng: np.random.Generator, attack: str, service: str = "http", proto: str = "tcp",
              flag: str = "SF", difficulty: int = 20) -> str:
    nums = [str(int(rng.integers(0, 500))) for _ in range(38)]
    values = nums[:1] + [proto, service, flag] + nums[1:]
    return ",".join(values + [attack, str(difficulty)])


def test_prepare_nsl_kdd(tmp_path: Path) -> None:
    from aegis.datasets.nslkdd import prepare_nsl_kdd

    rng = np.random.default_rng(3)
    train = ([_kdd_line(rng, "normal", s) for s in ["http", "ftp", "private"] * 20]
             + [_kdd_line(rng, "neptune", "private", flag="S0") for _ in range(30)]
             + [_kdd_line(rng, "satan", "private", proto="udp") for _ in range(15)]
             + [_kdd_line(rng, "guess_passwd", "telnet") for _ in range(10)]
             + [_kdd_line(rng, "buffer_overflow", "telnet") for _ in range(6)]
             + [_kdd_line(rng, "spy", "telnet", difficulty=3) for _ in range(2)])
    test = ([_kdd_line(rng, "normal", "http") for _ in range(19)] + [_kdd_line(rng, "normal", "gopher_new")]
            + [_kdd_line(rng, "neptune", "private", flag="S0") for _ in range(10)]
            + [_kdd_line(rng, "apache2", "http") for _ in range(4)]
            + [_kdd_line(rng, "mscan", "private", proto="icmp", flag="OTH") for _ in range(3)]
            + [_kdd_line(rng, "xterm", "telnet") for _ in range(2)]
            + [_kdd_line(rng, "guess_passwd", "telnet") for _ in range(3)])
    (tmp_path / "KDDTrain+.txt").write_text("\n".join(train) + "\n", encoding="utf-8")
    (tmp_path / "KDDTest+.txt").write_text("\n".join(test) + "\n", encoding="utf-8")
    out = prepare_nsl_kdd(tmp_path / "KDDTrain+.txt", tmp_path / "KDDTest+.txt", root=tmp_path / "prepared")
    ds = load_prepared("nsl_kdd", tmp_path / "prepared")
    assert out.name == "nsl_kdd" and ds.plane == "benchmark"
    assert ds.classes == ["benign", "dos", "probe", "r2l", "u2r"]
    assert len(ds.frames["train"]) + len(ds.frames["val"]) == 123
    assert len(ds.frames["val"]) == 19                                   # 9 + 5 + 2 + 2 + 1 + 0 (stratified)
    assert len(ds.frames["test"]) == 42
    zd = ds.frames["zeroday"]
    assert Counter(zd["label_raw"]) == {"apache2": 4, "mscan": 3, "xterm": 2}
    assert Counter(zd["label"]) == {"dos": 4, "probe": 3, "u2r": 2}
    assert "difficulty" not in ds.feature_names and "difficulty" in ds.card
    assert "service=gopher_new" not in ds.feature_names                  # categories fitted on train only
    assert "protocol_type=icmp" not in ds.feature_names
    gopher = ds.frames["test"][ds.frames["test"]["label_raw"] == "normal"]
    service_cols = [f for f in ds.feature_names if f.startswith("service=")]
    assert (gopher[service_cols].sum(axis=1) == 0).sum() == 1           # unknown service -> all zeros
    assert len(ds.feature_names) == 38 + 2 + 4 + 2                        # numeric + protocols + services + flags
    assert all(ds.frames["train"][f].dtype == np.float32 for f in ds.feature_names)
    assert ds.card["counts"]["test"]["benign"] == 20
    assert ds.card["zeroday_classes"] == []                              # known categories, new attack names
    assert ds.card["zeroday_attack_names"] == {"apache2": 4, "mscan": 3, "xterm": 2}
    assert ds.card["split"]["zeroday_is_subset_of_test"] is True
    groups = {s: set(df["group"]) for s, df in ds.frames.items()}
    assert all(not (groups[a] & groups[b]) for a in groups for b in groups if a < b)
    assert "KDDTest+:apache2:zeroday" in groups["zeroday"]
    text = _report_text(out, tmp_path)
    assert "| samples (distinct rows) | 165 |" in text and "apache2 (4)" in text


# ---------------------------------------------------------------------------
# AEGIS-Lab HTTP captures
# ---------------------------------------------------------------------------
def _http_record(rng: np.random.Generator, i: int, label: str | None, campaign: str, variant: str = "default",
                 src: str = "127.0.1.1", ts: float = 1.7e9, drop_feature: bool = False) -> dict:
    feats = {name: round(float(rng.random() * 10), 6) for name in FEATURE_NAMES}
    if drop_feature:
        feats.pop(FEATURE_NAMES[3])
    return {"id": f"r{i}", "ts": ts, "src_ip": src, "src_port": 50000, "method": "GET", "path": "/",
            "query": "", "body": "", "user_agent": "test", "content_type": "", "username": None,
            "status": 200, "resp_bytes": 10, "upstream_ms": 1.0, "truth_label": label,
            "truth_campaign": campaign, "truth_variant": variant, "features": feats}


def _write_capture(path: Path) -> Path:
    rng = np.random.default_rng(11)
    recs = []
    i = 0

    def add(label, campaign, n, variant="default", src="127.0.1.1"):
        nonlocal i
        for _ in range(n):
            i += 1
            recs.append(_http_record(rng, i, label, campaign, variant, src, ts=1.7e9 + i))

    for u in range(12):
        add("benign", f"user-{u:02d}", 20, src=f"127.0.1.{u + 1}")
    for c in range(4):
        add("sqli", f"sqli-{c}", 15, src=f"127.66.1.{c + 1}")
    add("sqli", "sqli-evasion", 10, variant="evasion", src="127.66.1.9")
    add("sqli", "sqli-0", 5, variant="evasion", src="127.66.1.1")          # same campaign as a main one
    for label, n in (("xss", 10), ("brute_force", 12), ("credential_stuffing", 8), ("recon", 10)):
        for c in range(3):
            add(label, f"{label}-{c}", n, src=f"127.66.9.{c + 1}")
    for c in range(3):
        add("dos", f"dos-{c}", 50, src=f"127.66.5.{c + 1}")
    for c in range(2):
        add("path_traversal", f"pt-{c}", 6, src=f"127.66.8.{c + 1}")
    add("cmd_injection", "ci-0", 4, src="127.66.9.9")
    recs.append(_http_record(rng, 9999, None, "", src="127.0.0.1"))          # analyst browsing, no truth
    recs.append(_http_record(rng, 9998, "benign", "user-00", drop_feature=True))
    lines = [json.dumps(r) for r in recs]
    lines.insert(5, "{this is not json")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_prepare_lab_http(tmp_path: Path) -> None:
    from aegis.datasets.lab import prepare_lab_http

    cap = _write_capture(tmp_path / "capture.jsonl")
    out = prepare_lab_http([cap], root=tmp_path / "prepared", class_cap=100)
    ds = load_prepared(out.name, out.parent)
    assert ds.plane == "http" and ds.feature_names == list(FEATURE_NAMES)
    assert ds.classes == list(HTTP_TRAIN_CLASSES)
    assert set(ds.frames) == {"train", "val", "test", "zeroday", "evasion"}
    assert Counter(ds.frames["zeroday"]["label"]) == {"path_traversal": 12, "cmd_injection": 4}
    ev = ds.frames["evasion"]
    assert len(ev) == 15 and set(ev["label_raw"]) == {"sqli/evasion"}
    assert "sqli-0#evasion" in set(ev["group"])                         # renamed: never in two splits
    # campaign split: no group in two splits, every class with >= 3 campaigns in every split
    seen: dict[str, str] = {}
    for split, df in ds.frames.items():
        for g in set(df["group"]):
            assert g not in seen, (g, seen.get(g), split)
            seen[g] = split
    for cls in HTTP_TRAIN_CLASSES:
        for split in ("train", "val", "test"):
            assert (ds.frames[split]["label"] == cls).any(), (cls, split)
    main = pd.concat([ds.frames[s] for s in ("train", "val", "test")])
    assert (main["label"] == "dos").sum() == 100                         # class cap
    assert (main["label"] == "benign").sum() == 240                      # incomplete-feature row dropped
    steps = {s["step"]: s for s in ds.card["cleaning"]}
    assert steps["parse_jsonl"]["rows_removed"] == 1
    assert steps["drop_unlabelled"]["rows_removed"] == 1
    assert steps["drop_incomplete_features"]["rows_removed"] == 1
    assert set(main["source"]) == {"capture.jsonl"}
    assert ds.card["source_ips"]["total"] > 10
    assert ds.card["campaigns_per_split"]["benign"]["train"] >= 6
    assert all(ds.frames["train"][f].dtype == np.float32 for f in FEATURE_NAMES)
    text = _report_text(out, tmp_path)
    assert "Distinct groups (campaigns)" in text and "w60_fail_ratio" in text


def test_prepare_lab_http_unknown_labels(tmp_path: Path) -> None:
    from aegis.datasets.lab import prepare_lab_http

    rng = np.random.default_rng(0)
    recs = [_http_record(rng, i, "benign", f"u{i % 3}") for i in range(9)] + [_http_record(rng, 99, "ssrf", "s")]
    cap = tmp_path / "c.jsonl"
    cap.write_text("\n".join(json.dumps(r) for r in recs), encoding="utf-8")
    with pytest.raises(ValueError, match="ssrf"):
        prepare_lab_http([cap], root=tmp_path / "p")
    out = prepare_lab_http([cap], root=tmp_path / "p", unknown_labels="zeroday")
    assert set(load_prepared(out.name, out.parent).frames["zeroday"]["label"]) == {"ssrf"}


# ---------------------------------------------------------------------------
# AEGIS-Lab flows (IP-plan labelling)
# ---------------------------------------------------------------------------
def test_ip_plan_family_and_client() -> None:
    from aegis.datasets.lab import client_endpoint, ip_plan_family

    assert ip_plan_family("127.66.1.4") == "sqli"
    assert ip_plan_family("127.66.7.1") == "port_scan"
    assert ip_plan_family("127.200.3.9") == "ddos_botnet"
    assert ip_plan_family("127.0.2.17") == "benign_user"
    assert ip_plan_family("127.0.9.1") == "benign_bot"
    assert ip_plan_family("127.0.0.1") is None and ip_plan_family("10.0.0.1") is None
    assert ip_plan_family("127.66.99.1") is None
    assert client_endpoint("127.0.0.1", "127.66.5.2") == "127.66.5.2"
    assert client_endpoint("127.0.0.1", "127.0.0.1") is None


def test_prepare_lab_flows(tmp_path: Path) -> None:
    from aegis.datasets.lab import prepare_lab_flows

    rng = np.random.default_rng(4)
    lines = []

    def flow(src, dst, n, truth=None, missing=False, infinite=False):
        for _ in range(n):
            feats = {f: float(rng.integers(0, 100)) for f in FLOW_FEATURES}
            if missing:
                feats.pop("Flow IAT Max")
            if infinite:
                feats["Flow Bytes/s"] = math.inf
            lines.append(json.dumps({"src_ip": src, "dst_ip": dst, "src_port": 40000, "dst_port": 8000,
                                     "protocol": 6, "features": feats, "ts": 1.7e9 + len(lines),
                                     "id": f"f{len(lines)}", "truth_label": truth, "source": "live"}))

    for k in range(1, 7):
        flow(f"127.0.1.{k}", "127.0.0.1", 5, truth="benign")
    for k in range(1, 4):
        flow(f"127.66.1.{k}", "127.0.0.1", 4, truth="sqli")
        flow(f"127.66.3.{k}", "127.0.0.1", 4)
        flow(f"127.200.0.{k}", "127.0.0.1", 3)
    flow("127.200.0.4", "127.0.0.1", 3)
    flow("127.66.7.1", "127.0.0.1", 10)
    flow("127.0.0.1", "127.66.5.2", 3)                                    # reversed direction
    flow("127.66.5.1", "127.0.0.1", 3, missing=True)
    flow("127.66.5.3", "127.0.0.1", 3, infinite=True)
    flow("127.0.0.1", "127.0.0.1", 5)                                     # gateway <-> lab app: dropped
    flow("127.5.5.5", "127.0.0.1", 1)                                     # not in the plan: dropped
    path = tmp_path / "flows.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    out = prepare_lab_flows([path], root=tmp_path / "prepared")
    ds = load_prepared(out.name, out.parent)
    assert ds.plane == "network" and ds.feature_names == FLOW_FEATURES
    allx = pd.concat(ds.frames.values(), ignore_index=True)
    assert Counter(allx["label"]) == {"benign": 30, "web_attack": 12, "brute_force": 12, "ddos": 12,
                                      "port_scan": 10, "dos": 9}
    assert set(allx.loc[allx["group"] == "127.66.5.2", "label"]) == {"dos"}
    assert ds.classes == ["benign", "dos", "ddos", "port_scan", "brute_force", "web_attack"]
    steps = {s["step"]: s for s in ds.card["cleaning"]}
    assert steps["label_from_ip_plan"]["rows_removed"] == 6
    assert steps["drop_missing_features"]["cells_changed"] == 3
    assert steps["non_finite_to_zero"]["cells_changed"] == 3
    groups = {s: set(df["group"]) for s, df in ds.frames.items()}
    assert not (groups["train"] & groups["val"]) and not (groups["train"] & groups["test"])
    assert not (groups["val"] & groups["test"])
    assert np.isfinite(ds.X("train")).all()
    assert "Distinct groups (client IPs)" in _report_text(out, tmp_path)


# ---------------------------------------------------------------------------
# Helpers, report and CLI
# ---------------------------------------------------------------------------
def test_split_groups_by_class_and_quota() -> None:
    sizes = {f"b{i}": {"benign": 10 + i} for i in range(20)}
    sizes.update({f"a{i}": {"sqli": 5} for i in range(3)})
    sizes.update({"x0": {"xss": 7}, "x1": {"xss": 3}})
    sizes.update({"mixed": {"sqli": 2, "benign": 9}})                    # dominant class decides
    assign = split_groups_by_class(sizes, seed=1)
    assert set(assign) == set(sizes)
    assert {assign[f"a{i}"] for i in range(3)} == {"train", "val", "test"}
    assert assign["x0"] == "train"
    benign_rows = Counter()
    for g, s in assign.items():
        benign_rows[s] += sizes[g].get("benign", 0) if g.startswith("b") else 0
    total = sum(benign_rows.values())
    assert 0.6 < benign_rows["train"] / total < 0.8
    assert assign == split_groups_by_class(sizes, seed=1)                # reproducible
    assert allocate_quota({"a": 305, "b": 100}, 200) == {"a": 151, "b": 49}
    assert allocate_quota({"a": 5, "b": 7}, None) == {"a": 5, "b": 7}
    assert temporal_cut(20) == (14, 17) and temporal_cut(1) == (0, 0)


def test_report_and_cli(cic_root: Path, tmp_path: Path, capsys) -> None:
    from aegis.datasets.__main__ import main
    from aegis.datasets.report import write_dataset_report

    md = write_dataset_report("cicids2017", root=cic_root, out_dir=tmp_path / "reports")
    text = md.read_text(encoding="utf-8")
    for heading in ("## 1. Summary", "## 2. Source and provenance", "## 3. Collection conditions",
                    "## 4. Classes and label mapping", "## 5. Cleaning and preprocessing",
                    "## 6. Train / validation / test separation", "## 7. Class distribution per split",
                    "## 8. Features"):
        assert heading in text
    assert "drop_duplicates" in text and "DoS Hulk - Attempted" in text
    png = tmp_path / "reports" / "figures" / "cicids2017_classes.png"
    assert png.exists() and png.stat().st_size > 5_000
    assert main(["--root", str(cic_root), "--reports-dir", str(tmp_path / "r2"), "list"]) == 0
    out = capsys.readouterr().out
    assert "cicids2017" in out and "train" in out
    assert main(["--root", str(cic_root), "--reports-dir", str(tmp_path / "r2"), "report", "cicids2017"]) == 0
    assert (tmp_path / "r2" / "cicids2017.md").exists()
