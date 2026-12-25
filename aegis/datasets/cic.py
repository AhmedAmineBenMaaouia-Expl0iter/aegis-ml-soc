"""CIC-IDS2017 and CSE-CIC-IDS2018 ("improved" versions) -> prepared network-flow datasets.

What are these datasets?
========================
Both were produced by the Canadian Institute for Cybersecurity (CIC, University
of New Brunswick). Realistic benign traffic and real attacks were generated on
an instrumented network, every packet was recorded (pcap), and the packets
were then grouped into bidirectional *flows* described by ~80 statistics
computed by the CICFlowMeter tool (durations, packet sizes, inter-arrival
times, TCP flags ...). Each flow carries a label (BENIGN or the attack name).

The original CSV files are known to contain many errors (flows cut in the
wrong place by CICFlowMeter bugs, wrong labels, attack flows that contain no
attack at all). Researchers of KU Leuven (DistriNet) regenerated the flows with
a corrected CICFlowMeter and relabelled them: these "improved" versions are
the ones used here. They add a column "Attempted Category": an attack flow in
which the attack did not actually happen (e.g. a TCP handshake to the target
with no malicious payload) is marked "... - Attempted". The authors explicitly
ask to treat those flows as BENIGN for training, which we do (the original
label is kept in ``label_raw``).

Preparation pipeline (every step is recorded with its counts in the card)
=========================================================================
0. Columns: header names are stripped and matched case-insensitively (plus an
   alias table) to the 73 features of ``aegis.features.flow_schema``; a clear
   error lists missing columns.
1. Pass 1 (fast, parallel): count the raw labels of every CSV member. Every
   label must be covered by :data:`LABEL_RULES`; otherwise we stop and list the
   unknown labels so the table can be extended (never guess a label!).
2. Pass 2 (parallel, one process per CSV member, chunked reading straight from
   the zip, no extraction to disk):
     a. drop rows without a label;
     b. harmonise labels to ``FLOW_CLASSES`` ("... - Attempted" -> benign);
     c. caps: very large classes are sub-sampled uniformly at random (fixed seed),
        proportionally per file, so the dataset fits in RAM (rare attacks are
        always kept entirely);
     d. non-finite values (+/-inf, NaN) -> 0, the same convention as the live
        flow meter; negative values clipped to 0 for features that cannot be
        negative (the -1 sentinels of Init Win Bytes and ICMP Code/Type are kept).
3. Global cleaning: exact duplicate rows (features + label) are removed (the
   oldest occurrence is kept); feature vectors that appear with two different
   labels are removed entirely (the model cannot learn them, they are noise).
4. Rare classes (< 300 rows after cleaning) and labels outside ``FLOW_CLASSES``
   are not used for supervised training: their rows go to the ``zeroday`` split
   to test the anomaly detector on attacks it has never seen.
5. Temporal split per (file, original label): rows sorted by timestamp, the
   oldest 70% -> train, next 15% -> val, newest 15% -> test. Testing on *later*
   traffic is more honest than a random split, where nearly identical flows of
   the same attack burst would land in both train and test. Splitting per
   *original* label (e.g. "DoS Hulk" and "DoS GoldenEye" separately rather than
   all "dos" together) guarantees that every attack tool appears in every split.
"""
from __future__ import annotations

import os
import re
import tempfile
import time
import zipfile
import zlib
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Literal, Sequence

import numpy as np
import pandas as pd
import psutil

from aegis.config import resolve_path
from aegis.core.taxonomy import BENIGN, FLOW_CLASSES
from aegis.datasets._common import (
    CleaningLog,
    MemoryMonitor,
    allocate_quota,
    json_safe,
    log,
    now_iso,
    provenance,
    update_card,
    worker_peak_mb,
)
from aegis.datasets.base import PREPARED_ROOT, PreparedDataset, list_prepared, load_prepared, save_prepared
from aegis.features.flow_schema import FLOW_FEATURES

CicKind = Literal["cicids2017", "csecicids2018"]

RARE_MIN_ROWS = 300            # below this a class is not trained on: its rows go to "zeroday"
SPLIT_NAMES = ("train", "val", "test", "zeroday")
# 70% train, 15% val, 15% test, in 1/10000 (integer arithmetic: 350 * 0.7 = 244.99999999999997 in floats)
TRAIN_END_PERMYRIAD, VAL_END_PERMYRIAD = 7_000, 8_500

# ---------------------------------------------------------------------------
# Dataset descriptions (go to the card and the report)
# ---------------------------------------------------------------------------
_CIC2017_COLLECTION = (
    "Recorded by the Canadian Institute for Cybersecurity on a dedicated testbed during 5 working days "
    "(Monday 3 July to Friday 7 July 2017). A victim network (web, mail and file servers, Windows / Ubuntu / "
    "macOS workstations behind a firewall) received realistic benign background traffic generated by the "
    "B-Profile system (behaviour of 25 users: HTTP, HTTPS, FTP, SSH, e-mail). Attacks came from a separate "
    "attacker network: FTP and SSH brute force (Tuesday), DoS Slowloris / Slowhttptest / Hulk / GoldenEye and "
    "Heartbleed (Wednesday), web attacks (brute force, XSS, SQL injection) and an infiltration followed by an "
    "internal port scan (Thursday), Ares botnet, port scans and a LOIC DDoS (Friday). Monday contains benign "
    "traffic only. Full packet captures were converted to bidirectional flows. This 'improved' version "
    "(KU Leuven DistriNet) regenerates the flows with a corrected CICFlowMeter (TCP termination and timeout "
    "bugs, artefact flows) and corrects the labelling; flows of an attack that contain no malicious behaviour "
    "are marked '... - Attempted'."
)
_CIC2018_COLLECTION = (
    "Joint project of the Communications Security Establishment (CSE) and the Canadian Institute for "
    "Cybersecurity, run on Amazon AWS: a victim organisation of 5 departments (about 420 machines and 30 "
    "servers) and an attacking infrastructure of 50 machines, recorded during 10 working days (14 February "
    "to 2 March 2018). Attacks: FTP / SSH brute force, DoS (Hulk, GoldenEye, Slowloris, SlowHTTPTest), "
    "DDoS (LOIC-HTTP, LOIC-UDP, HOIC), web attacks (brute force, XSS, SQL injection), infiltration "
    "(malicious document, then internal Nmap scans from the victim) and the Ares botnet. Benign traffic was "
    "generated from user behaviour profiles. This 'improved' version (KU Leuven DistriNet) regenerates the "
    "flows with a corrected CICFlowMeter and corrects the labels; attack flows without malicious behaviour "
    "are marked '... - Attempted'."
)
_CITATIONS_COMMON = [
    "I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani. Toward Generating a New Intrusion Detection Dataset and "
    "Intrusion Traffic Characterization. ICISSP 2018.",
    "G. Engelen, V. Rimmer, W. Joosen. Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case "
    "Study. IEEE Security and Privacy Workshops (SPW) 2021.",
    "L. Liu, G. Engelen, T. Lynar, D. Essam, W. Joosen. Error Prevalence in NIDS datasets: A Case Study on "
    "CIC-IDS-2017 and CSE-CIC-IDS-2018. IEEE Conference on Communications and Network Security (CNS) 2022.",
]

KIND_DEFAULTS: dict[str, dict[str, Any]] = {
    "cicids2017": {
        "zip": "data/public/cicids2017_improved/CICIDS2017_improved.zip",
        "manifest_key": "cicids2017_improved",
        "benign_cap": None,
        "class_cap": None,
        "title": "CIC-IDS2017 - improved version (KU Leuven DistriNet)",
        "url": "https://intrusion-detection.distrinet-research.be/CNS2022/",
        "collection": _CIC2017_COLLECTION,
        "citation": _CITATIONS_COMMON,
        "license": "Free for research use; cite the authors (see the CIC and DistriNet web pages).",
    },
    "csecicids2018": {
        "zip": "data/public/csecicids2018_improved/CSECICIDS2018_improved.zip",
        "manifest_key": "csecicids2018_improved",
        "benign_cap": 2_500_000,
        "class_cap": 800_000,
        "title": "CSE-CIC-IDS2018 - improved version (KU Leuven DistriNet)",
        "url": "https://intrusion-detection.distrinet-research.be/CNS2022/",
        "collection": _CIC2018_COLLECTION,
        "citation": _CITATIONS_COMMON,
        "license": "Free for research use; cite the authors (see the CIC and DistriNet web pages).",
    },
}

# ---------------------------------------------------------------------------
# Label harmonisation
# ---------------------------------------------------------------------------
# Each original label (after removing a " - Attempted" suffix) is matched,
# case-insensitively and in order, against these rules. The first rule that
# matches gives the harmonised class. The "examples" column documents which
# original labels of each dataset the rule is meant for.
LABEL_RULES: list[tuple[str, str, str]] = [
    (r"^benign$", "benign", "BENIGN"),
    (r"^ddos\b", "ddos",
     "DDoS (2017, LOIC); DDoS attacks-LOIC-HTTP, DDOS attack-HOIC, DDOS attack-LOIC-UDP, DDoS-LOIC-UDP (2018)"),
    (r"^dos\b", "dos",
     "DoS Hulk / GoldenEye / Slowloris / Slowhttptest (2017); DoS attacks-Hulk / -GoldenEye / -Slowloris / "
     "-SlowHTTPTest (2018)"),
    (r"^infil(?:t|te)ration\b.*\bport\s*-?\s*scan", "port_scan",
     "Infiltration - Portscan (2017), Infiltration - NMAP Portscan (2018): scans run by the compromised host"),
    (r"^port\s*-?\s*scan$", "port_scan", "Portscan / PortScan"),
    (r"^(?:ftp|ssh)\s*-?\s*(?:patator|brute\s*-?\s*force)$", "brute_force",
     "FTP-Patator, SSH-Patator (2017); FTP-BruteForce, SSH-Bruteforce (2018)"),
    (r"^web\s*attack\b", "web_attack", "Web Attack - Brute Force / XSS / SQL Injection"),
    (r"^brute\s*force\s*-\s*(?:web|xss)$", "web_attack", "Brute Force -Web, Brute Force -XSS (2018)"),
    (r"^(?:sql\s*injection|xss)$", "web_attack", "SQL Injection (2018)"),
    (r"^bot(?:net)?\b", "botnet", "Botnet (2017, Ares); Bot, Botnet Ares (2018)"),
    (r"^infil(?:t|te)ration\b", "infiltration",
     "Infiltration (2017); Infilteration, Infiltration - Communication Victim Attacker, "
     "Infiltration - Dropbox Download (2018)"),
    (r"^heartbleed$", "heartbleed",
     "Heartbleed (2017): OpenSSL CVE-2014-0160 exploit, a handful of flows -> always zeroday"),
]
_COMPILED_RULES = [(re.compile(p, re.IGNORECASE), cls) for p, cls, _ in LABEL_RULES]
ATTEMPTED_SUFFIX_RE = re.compile(r"\s*-\s*attempted\s*$", re.IGNORECASE)

# Class vocabulary used internally (int codes). "heartbleed" is a real attack
# label of CIC-IDS2017 that has no FLOW_CLASSES counterpart: it is always zeroday.
ALL_CLASSES: list[str] = list(FLOW_CLASSES) + ["heartbleed"]
CLASS_CODE = {c: i for i, c in enumerate(ALL_CLASSES)}
BENIGN_CODE = CLASS_CODE[BENIGN]
assert {cls for _, cls, _ in LABEL_RULES} <= set(ALL_CLASSES)


class UnmappedLabelError(ValueError):
    """Raised when the data contains labels that :data:`LABEL_RULES` does not cover."""


class MissingColumnsError(ValueError):
    """Raised when a CSV member lacks columns required by the AEGIS flow schema."""


def _clean_label_text(raw: str) -> str:
    """Normalise odd characters seen in CIC labels (e.g. the Windows-1252 en dash of the 2017 originals)."""
    text = str(raw).replace("�", "-").replace("–", "-").replace("—", "-").replace("\x96", "-")
    return re.sub(r"\s+", " ", text).strip()


def split_attempted(raw_label: str) -> tuple[str, bool]:
    """``"DoS Hulk - Attempted"`` -> ``("DoS Hulk", True)``; other labels -> ``(label, False)``."""
    text = _clean_label_text(raw_label)
    base = ATTEMPTED_SUFFIX_RE.sub("", text)
    return base, base != text


def harmonise_label(raw_label: str, attempted: bool = False) -> str | None:
    """Map one original CIC label to the AEGIS flow taxonomy.

    Returns ``"benign"`` for attempted attacks (suffix " - Attempted" or
    ``attempted=True`` from the "Attempted Category" column), the class of the
    first matching rule otherwise, and ``None`` if no rule matches.
    The base attack name of an attempted label must still be a known attack:
    an unknown name is reported (``None``) instead of being silently accepted.
    """
    base, suffix = split_attempted(raw_label)
    cls = None
    for rx, target in _COMPILED_RULES:
        if rx.search(base):
            cls = target
            break
    if cls is None:
        return None
    return BENIGN if (suffix or attempted) else cls


def map_labels(raw_labels: Iterable[str]) -> dict[str, str]:
    """Harmonise many labels at once; raises :class:`UnmappedLabelError` listing every unknown label."""
    mapping: dict[str, str] = {}
    unknown: list[str] = []
    for raw in sorted(set(raw_labels)):
        cls = harmonise_label(raw)
        if cls is None:
            unknown.append(raw)
        else:
            mapping[raw] = cls
    if unknown:
        raise UnmappedLabelError(
            f"{len(unknown)} label(s) not covered by aegis.datasets.cic.LABEL_RULES: {unknown}. "
            "Add a rule (regex -> class) for them; labels are never guessed."
        )
    return mapping


# ---------------------------------------------------------------------------
# Column names
# ---------------------------------------------------------------------------
# Alternative spellings of the columns in the other CIC releases (original
# MachineLearningCVE 2017 files, original 2018 files, CICFlowMeter versions).
COLUMN_ALIASES: dict[str, list[str]] = {
    "Dst Port": ["Destination Port"],
    "Total Fwd Packet": ["Total Fwd Packets", "Tot Fwd Pkts"],
    "Total Bwd packets": ["Total Backward Packets", "Total Bwd Packets", "Tot Bwd Pkts"],
    "Total Length of Fwd Packet": ["Total Length of Fwd Packets", "TotLen Fwd Pkts"],
    "Total Length of Bwd Packet": ["Total Length of Bwd Packets", "TotLen Bwd Pkts"],
    "Fwd Packet Length Max": ["Fwd Pkt Len Max"], "Fwd Packet Length Min": ["Fwd Pkt Len Min"],
    "Fwd Packet Length Mean": ["Fwd Pkt Len Mean"], "Fwd Packet Length Std": ["Fwd Pkt Len Std"],
    "Bwd Packet Length Max": ["Bwd Pkt Len Max"], "Bwd Packet Length Min": ["Bwd Pkt Len Min"],
    "Bwd Packet Length Mean": ["Bwd Pkt Len Mean"], "Bwd Packet Length Std": ["Bwd Pkt Len Std"],
    "Flow Bytes/s": ["Flow Byts/s"], "Flow Packets/s": ["Flow Pkts/s"],
    "Fwd IAT Total": ["Fwd IAT Tot"], "Bwd IAT Total": ["Bwd IAT Tot"],
    "Fwd Header Length": ["Fwd Header Len"], "Bwd Header Length": ["Bwd Header Len"],
    "Fwd Packets/s": ["Fwd Pkts/s"], "Bwd Packets/s": ["Bwd Pkts/s"],
    "Packet Length Min": ["Min Packet Length", "Pkt Len Min"],
    "Packet Length Max": ["Max Packet Length", "Pkt Len Max"],
    "Packet Length Mean": ["Pkt Len Mean"], "Packet Length Std": ["Pkt Len Std"],
    "Packet Length Variance": ["Pkt Len Var"],
    "FIN Flag Count": ["FIN Flag Cnt"], "SYN Flag Count": ["SYN Flag Cnt"], "RST Flag Count": ["RST Flag Cnt"],
    "PSH Flag Count": ["PSH Flag Cnt"], "ACK Flag Count": ["ACK Flag Cnt"], "URG Flag Count": ["URG Flag Cnt"],
    "CWR Flag Count": ["CWE Flag Count", "CWE Flag Cnt", "CWR Flag Cnt"], "ECE Flag Count": ["ECE Flag Cnt"],
    "Average Packet Size": ["Pkt Size Avg"],
    "Fwd Segment Size Avg": ["Avg Fwd Segment Size", "Fwd Seg Size Avg"],
    "Bwd Segment Size Avg": ["Avg Bwd Segment Size", "Bwd Seg Size Avg"],
    "FWD Init Win Bytes": ["Init_Win_bytes_forward", "Init Fwd Win Byts", "Init Fwd Win Bytes"],
    "Bwd Init Win Bytes": ["Init_Win_bytes_backward", "Init Bwd Win Byts", "Init Bwd Win Bytes"],
    "Fwd Act Data Pkts": ["act_data_pkt_fwd", "Fwd Act Data Packets"],
    "Fwd Seg Size Min": ["min_seg_size_forward"],
    "Src IP": ["Source IP"],
    "Dst IP": ["Destination IP"],
}
REQUIRED_META = ["Label", "Timestamp"]
OPTIONAL_META = ["Attempted Category", "Src IP", "Dst IP"]

# Lower bound of every feature: CICFlowMeter features are counts, sizes, durations
# and rates (>= 0), except the -1 sentinels documented in flow_schema.
_SENTINEL_FEATURES = ("FWD Init Win Bytes", "Bwd Init Win Bytes", "ICMP Code", "ICMP Type")
LOWER_BOUNDS = np.array([-1.0 if f in _SENTINEL_FEATURES else 0.0 for f in FLOW_FEATURES], dtype=np.float32)

FLOW_FEATURE_DESCRIPTIONS: dict[str, str] = {
    "Dst Port": "destination (server) port", "Protocol": "IP protocol number (6 TCP, 17 UDP, 1 ICMP, 0 other)",
    "Flow Duration": "time between the first and the last packet (us)",
    "Total Fwd Packet": "packets client -> server (forward)", "Total Bwd packets": "packets server -> client (backward)",
    "Total Length of Fwd Packet": "payload bytes forward", "Total Length of Bwd Packet": "payload bytes backward",
    "Fwd Packet Length Max": "largest forward payload", "Fwd Packet Length Min": "smallest forward payload",
    "Fwd Packet Length Mean": "mean forward payload size", "Fwd Packet Length Std": "std of forward payload size",
    "Bwd Packet Length Max": "largest backward payload", "Bwd Packet Length Min": "smallest backward payload",
    "Bwd Packet Length Mean": "mean backward payload size", "Bwd Packet Length Std": "std of backward payload size",
    "Flow Bytes/s": "payload bytes per second", "Flow Packets/s": "packets per second",
    "Flow IAT Mean": "mean inter-arrival time between packets (us)", "Flow IAT Std": "std of inter-arrival time",
    "Flow IAT Max": "longest gap between packets", "Flow IAT Min": "shortest gap between packets",
    "Fwd IAT Total": "sum of gaps between forward packets", "Fwd IAT Mean": "mean gap between forward packets",
    "Fwd IAT Std": "std of gaps between forward packets", "Fwd IAT Max": "longest gap between forward packets",
    "Fwd IAT Min": "shortest gap between forward packets",
    "Bwd IAT Total": "sum of gaps between backward packets", "Bwd IAT Mean": "mean gap between backward packets",
    "Bwd IAT Std": "std of gaps between backward packets", "Bwd IAT Max": "longest gap between backward packets",
    "Bwd IAT Min": "shortest gap between backward packets",
    "Fwd PSH Flags": "forward packets with TCP PSH", "Bwd PSH Flags": "backward packets with TCP PSH",
    "Fwd URG Flags": "forward packets with TCP URG", "Bwd URG Flags": "backward packets with TCP URG",
    "Fwd RST Flags": "forward packets with TCP RST", "Bwd RST Flags": "backward packets with TCP RST",
    "Fwd Header Length": "transport header bytes forward", "Bwd Header Length": "transport header bytes backward",
    "Fwd Packets/s": "forward packets per second", "Bwd Packets/s": "backward packets per second",
    "Packet Length Min": "smallest payload (both directions)", "Packet Length Max": "largest payload",
    "Packet Length Mean": "mean payload size", "Packet Length Std": "std of payload size",
    "Packet Length Variance": "variance of payload size",
    "FIN Flag Count": "packets with TCP FIN", "SYN Flag Count": "packets with TCP SYN",
    "RST Flag Count": "packets with TCP RST", "PSH Flag Count": "packets with TCP PSH",
    "ACK Flag Count": "packets with TCP ACK", "URG Flag Count": "packets with TCP URG",
    "CWR Flag Count": "packets with TCP CWR", "ECE Flag Count": "packets with TCP ECE",
    "Down/Up Ratio": "backward / forward packet ratio", "Average Packet Size": "mean payload size over all packets",
    "Fwd Segment Size Avg": "mean forward segment payload", "Bwd Segment Size Avg": "mean backward segment payload",
    "FWD Init Win Bytes": "TCP window of the first forward packet (-1: no TCP packet)",
    "Bwd Init Win Bytes": "TCP window of the first backward packet (-1: no TCP packet)",
    "Fwd Act Data Pkts": "forward packets carrying payload",
    "Fwd Seg Size Min": "smallest forward segment (header) size",
    "Active Mean": "mean duration of active periods (us)", "Active Std": "std of active periods",
    "Active Max": "longest active period", "Active Min": "shortest active period",
    "Idle Mean": "mean duration of idle periods (> 5 s without packets)", "Idle Std": "std of idle periods",
    "Idle Max": "longest idle period", "Idle Min": "shortest idle period",
    "ICMP Code": "ICMP code (-1 for non-ICMP flows)", "ICMP Type": "ICMP type (-1 for non-ICMP flows)",
    "Total TCP Flow Time": "duration of the TCP connection (us)",
}
assert set(FLOW_FEATURE_DESCRIPTIONS) == set(FLOW_FEATURES)


def normalise_column_name(name: str) -> str:
    """``" Flow Bytes/s "`` -> ``"flowbytes/s"``: lower-case, only letters, digits and '/'."""
    return re.sub(r"[^a-z0-9/]+", "", str(name).strip().lower())


def resolve_columns(header: Sequence[str], member: str = "?") -> dict[str, str]:
    """Map every canonical column (features + meta) to its actual name in ``header``.

    Matching is done on :func:`normalise_column_name` (spaces, case and
    punctuation ignored) and then on :data:`COLUMN_ALIASES`. Raises
    :class:`MissingColumnsError` listing every required column that is absent.
    """
    by_norm: dict[str, str] = {}
    for col in header:
        by_norm.setdefault(normalise_column_name(col), col)
    mapping: dict[str, str] = {}
    missing: list[str] = []
    for canonical in FLOW_FEATURES + REQUIRED_META + OPTIONAL_META:
        found = None
        for candidate in [canonical] + COLUMN_ALIASES.get(canonical, []):
            found = by_norm.get(normalise_column_name(candidate))
            if found is not None:
                break
        if found is not None:
            mapping[canonical] = found
        elif canonical not in OPTIONAL_META:
            missing.append(canonical)
    if missing:
        raise MissingColumnsError(
            f"{member}: {len(missing)} required column(s) missing after normalisation "
            f"(strip, case-insensitive, aliases): {missing}. Columns found: {list(header)}"
        )
    return mapping


# ---------------------------------------------------------------------------
# Reading the zip (runs in worker processes)
# ---------------------------------------------------------------------------
@dataclass
class _MemberTask:
    """Work item sent to a worker process (must be picklable)."""

    zip_path: str
    member: str
    index: int
    colmap: dict[str, str]
    chunksize: int
    seed: int = 42
    label_map: dict[str, str] = field(default_factory=dict)
    quotas: dict[str, tuple[int, int]] = field(default_factory=dict)   # class -> (rows expected, rows kept)
    out_path: str = ""


def _list_csv_members(zf: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    members = [i for i in zf.infolist() if not i.is_dir() and i.filename.lower().endswith(".csv")
               and not Path(i.filename).name.startswith(".") and "__MACOSX" not in i.filename]
    return sorted(members, key=lambda i: i.filename)


def _read_header(zip_path: str, member: str) -> list[str]:
    with zipfile.ZipFile(zip_path) as zf, zf.open(member) as fh:
        return [str(c) for c in pd.read_csv(fh, nrows=0).columns]


def _attempted_flags(values: pd.Series | None, n: int) -> np.ndarray:
    """True where the "Attempted Category" column says the attack was only attempted (value != -1)."""
    if values is None:
        return np.zeros(n, dtype=bool)
    arr = values.to_numpy(dtype="float64", na_value=np.nan)
    return np.isfinite(arr) & (arr != -1)


def _count_labels(task: _MemberTask) -> dict:
    """Pass 1: count (raw label, attempted flag) pairs of one member (only 2 columns are converted)."""
    t0 = time.perf_counter()
    label_col = task.colmap["Label"]
    att_col = task.colmap.get("Attempted Category")
    usecols = [label_col] + ([att_col] if att_col else [])
    dtype = {label_col: "str"}
    if att_col:
        dtype[att_col] = "float64"
    counts: Counter = Counter()
    rows = missing = 0
    with zipfile.ZipFile(task.zip_path) as zf, zf.open(task.member) as fh:
        for chunk in pd.read_csv(fh, usecols=usecols, dtype=dtype, chunksize=max(task.chunksize, 200_000)):
            rows += len(chunk)
            labels = chunk[label_col].str.strip()
            miss = (labels.isna() | (labels == "")).to_numpy()
            missing += int(miss.sum())
            att = _attempted_flags(chunk[att_col] if att_col else None, len(chunk))
            keep = ~miss
            codes, uniques = pd.factorize(labels[keep])
            combined = codes.astype(np.int64) * 2 + att[keep]
            binc = np.bincount(combined, minlength=2 * len(uniques))
            for k in np.flatnonzero(binc):
                counts[(str(uniques[k // 2]), bool(k % 2))] += int(binc[k])
    seconds = time.perf_counter() - t0
    log(f"[cic] pass 1 {task.member}: {rows:,} rows in {seconds:.1f} s ({rows / max(seconds, 1e-9):,.0f} rows/s)")
    return {"member": task.member, "rows": rows, "missing": missing, "counts": counts, "seconds": seconds}


_TS_FORMATS = ["ISO8601", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S",
               "%m/%d/%Y %I:%M:%S %p", "%d/%m/%Y %H:%M", "%m/%d/%Y %H:%M"]
_NAT = np.iinfo(np.int64).min


def _choose_ts_format(sample: pd.Series) -> str:
    """Pick the timestamp format that parses the most values of ``sample`` (first one wins on ties)."""
    best, best_ok = _TS_FORMATS[0], -1
    for fmt in _TS_FORMATS:
        ok = int(pd.to_datetime(sample, format=fmt, errors="coerce").notna().sum())
        if ok > best_ok:
            best, best_ok = fmt, ok
        if ok == len(sample):
            break
    return best


def _parse_ts_us(values: pd.Series, fmt: str) -> np.ndarray:
    """Timestamps -> int64 microseconds since 1970 (unparseable -> ``_NAT``).

    ``utc=True`` makes naive and offset-carrying timestamps comparable (naive ones
    are taken as they are); only the order of the flows matters for the split.
    """
    parsed = pd.to_datetime(values, format=fmt, errors="coerce", utc=True).dt.tz_localize(None)
    arr = parsed.to_numpy(dtype="datetime64[us]")
    return arr.view("int64").copy()


def _fill_missing_ts(ts: np.ndarray) -> tuple[np.ndarray, int, bool]:
    """Replace unparseable timestamps by the previous valid one (file order). Returns (ts, n_filled, all_missing)."""
    bad = ts == _NAT
    n_bad = int(bad.sum())
    if n_bad == 0:
        return ts, 0, False
    if n_bad == len(ts):                       # no usable time at all: fall back to file order
        return np.arange(len(ts), dtype=np.int64), n_bad, True
    idx = np.where(~bad, np.arange(len(ts)), 0)
    np.maximum.accumulate(idx, out=idx)
    first_valid = int(np.flatnonzero(~bad)[0])
    idx[:first_valid] = first_valid
    return ts[idx], n_bad, False


def _read_member(task: _MemberTask) -> dict:
    """Pass 2: read one CSV member in chunks, harmonise, sample, clean; write the kept rows to parquet."""
    t0 = time.perf_counter()
    cm = task.colmap
    rename = {actual: canonical for canonical, actual in cm.items()}
    dtype: dict[str, str] = {cm[f]: "float32" for f in FLOW_FEATURES}
    dtype[cm["Label"]] = "str"
    dtype[cm["Timestamp"]] = "str"
    for col in ("Src IP", "Dst IP"):
        if col in cm:
            dtype[cm[col]] = "str"
    if "Attempted Category" in cm:
        dtype[cm["Attempted Category"]] = "float64"
    usecols = list(cm.values())

    # caps: exact uniform sample of k rows among the n rows of a class in this member
    masks: dict[int, np.ndarray] = {}
    for cls_name, (n_expected, k) in task.quotas.items():
        if k < n_expected:
            rng = np.random.default_rng([task.seed, zlib.crc32(task.member.encode()), CLASS_CODE[cls_name]])
            mask = np.zeros(n_expected, dtype=bool)
            mask[rng.choice(n_expected, size=k, replace=False)] = True
            masks[CLASS_CODE[cls_name]] = mask
    seen = np.zeros(len(ALL_CLASSES), dtype=np.int64)

    n_feat = len(FLOW_FEATURES)
    posinf = np.zeros(n_feat, np.int64)
    neginf = np.zeros(n_feat, np.int64)
    nans = np.zeros(n_feat, np.int64)
    clipped = np.zeros(n_feat, np.int64)
    rows_nonfinite = rows_clipped = 0
    rows_read = missing = attempted_suffix = attempted_column = attempted_mismatch = 0
    attempted_by_raw: Counter = Counter()
    raw_vocab: dict[str, int] = {}
    src_ips: dict[int, Counter] = defaultdict(Counter)
    dst_ips: dict[int, set] = defaultdict(set)
    ts_format: str | None = None
    parts: list[pd.DataFrame] = []
    raw_code_parts: list[np.ndarray] = []
    last_print = 0.0
    has_att = "Attempted Category" in cm

    with zipfile.ZipFile(task.zip_path) as zf, zf.open(task.member) as fh:
        reader = pd.read_csv(fh, usecols=usecols, dtype=dtype, chunksize=task.chunksize)
        for chunk in reader:
            chunk.columns = [rename.get(c, c) for c in chunk.columns]     # canonical names, no copy
            rows_read += len(chunk)
            labels = chunk["Label"].str.strip()
            miss = (labels.isna() | (labels == "")).to_numpy()
            if miss.any():
                missing += int(miss.sum())
                chunk = chunk.loc[~miss]
                labels = labels.loc[~miss]
            n = len(chunk)
            if n == 0:
                continue
            codes, uniques = pd.factorize(labels)
            uniq = [str(u) for u in uniques]
            suffix = np.array([split_attempted(u)[1] for u in uniq], dtype=bool)[codes]
            cls = np.array([CLASS_CODE[task.label_map[u]] for u in uniq], dtype=np.int16)[codes]
            att = _attempted_flags(chunk["Attempted Category"] if has_att else None, n)
            attempted_suffix += int(suffix.sum())
            attempted_column += int(att.sum())
            if has_att:
                attempted_mismatch += int((suffix != att).sum())
            if att.any():
                cls = np.where(att, np.int16(BENIGN_CODE), cls)
            relabelled = suffix | att
            if relabelled.any():
                attempted_by_raw.update(Counter(np.asarray(uniq, dtype=object)[codes[relabelled]].tolist()))

            # --- caps (exact uniform sampling decided from the pass-1 counts) --------------
            keep = np.ones(n, dtype=bool)
            for code in np.unique(cls).tolist():
                rows = np.flatnonzero(cls == code)
                start = int(seen[code])
                seen[code] += len(rows)
                mask = masks.get(code)
                if mask is not None:
                    if seen[code] > len(mask):
                        raise RuntimeError(f"{task.member}: more '{ALL_CLASSES[code]}' rows than counted in pass 1")
                    keep[rows] = mask[start:start + len(rows)]
            idx = np.flatnonzero(keep)
            if len(idx) == 0:
                continue

            # --- feature cleaning ---------------------------------------------------------
            X = chunk[FLOW_FEATURES].to_numpy(dtype=np.float32)
            X = X[idx] if len(idx) < n else (X if X.flags.writeable else X.copy())
            bad = ~np.isfinite(X)
            if bad.any():
                posinf += np.isposinf(X).sum(axis=0)
                neginf += np.isneginf(X).sum(axis=0)
                nans += np.isnan(X).sum(axis=0)
                rows_nonfinite += int(bad.any(axis=1).sum())
                X[bad] = 0.0
            below = X < LOWER_BOUNDS
            if below.any():
                clipped += below.sum(axis=0)
                rows_clipped += int(below.any(axis=1).sum())
                np.maximum(X, LOWER_BOUNDS, out=X)
            X += np.float32(0.0)                  # -0.0 -> +0.0 so equal vectors hash equally
            del bad, below

            # --- meta columns -------------------------------------------------------------
            kept_cls = cls[idx]
            ts_values = chunk["Timestamp"].iloc[idx]
            if ts_format is None:
                ts_format = _choose_ts_format(ts_values.iloc[:2000])
            ts = _parse_ts_us(ts_values, ts_format)
            local = np.array([raw_vocab.setdefault(u, len(raw_vocab)) for u in uniq], dtype=np.int32)
            raw_code_parts.append(local[codes[idx]])
            if "Src IP" in chunk:
                pairs = pd.DataFrame({"c": kept_cls, "ip": chunk["Src IP"].iloc[idx].to_numpy()}).value_counts()
                for (c, ip), k in pairs.items():
                    src_ips[int(c)][str(ip)] += int(k)
            if "Dst IP" in chunk:
                grouped = pd.DataFrame({"c": kept_cls, "ip": chunk["Dst IP"].iloc[idx].to_numpy()}).groupby("c")["ip"]
                for c, ips in grouped.unique().items():
                    dst_ips[int(c)].update(str(i) for i in ips)
            part = pd.DataFrame(X, columns=FLOW_FEATURES, copy=False)
            part["cls"] = kept_cls
            part["ts"] = ts
            parts.append(part)

            now = time.perf_counter()
            if now - last_print > 5:
                last_print = now
                rate = rows_read / max(now - t0, 1e-9)
                log(f"[cic] pass 2 {task.member}: {rows_read:,} rows read ({rate:,.0f} rows/s), "
                    f"worker RAM peak {worker_peak_mb():,.0f} MB")

    for cls_name, (n_expected, _) in task.quotas.items():
        got = int(seen[CLASS_CODE[cls_name]])
        if got != n_expected:
            raise RuntimeError(f"{task.member}: pass 2 saw {got} '{cls_name}' rows, pass 1 counted {n_expected}")

    if parts:
        df = pd.concat(parts, ignore_index=True)
        raw_codes = np.concatenate(raw_code_parts)
    else:
        df = pd.DataFrame({f: pd.Series(dtype="float32") for f in FLOW_FEATURES})
        df["cls"] = pd.Series(dtype="int16")
        df["ts"] = pd.Series(dtype="int64")
        raw_codes = np.zeros(0, dtype=np.int32)
    del parts
    ts_all, ts_filled, ts_all_missing = _fill_missing_ts(df["ts"].to_numpy().copy())
    df["ts"] = ts_all
    vocab = sorted(raw_vocab, key=raw_vocab.get)
    df["raw"] = raw_codes
    df.to_parquet(task.out_path, index=False)

    seconds = time.perf_counter() - t0
    log(f"[cic] pass 2 {task.member}: done, {rows_read:,} rows in {seconds:.1f} s "
        f"({rows_read / max(seconds, 1e-9):,.0f} rows/s), kept {len(df):,}, worker RAM peak {worker_peak_mb():,.0f} MB")
    return {
        "member": task.member, "path": task.out_path, "raw_vocab": vocab, "rows_read": rows_read,
        "rows_kept": len(df), "missing_label": missing, "attempted_suffix": attempted_suffix,
        "attempted_column": attempted_column, "attempted_mismatch": attempted_mismatch,
        "attempted_by_raw": dict(attempted_by_raw),
        "posinf": posinf, "neginf": neginf, "nan": nans, "rows_nonfinite": rows_nonfinite,
        "clipped": clipped, "rows_clipped": rows_clipped,
        "ts_format": ts_format, "ts_filled": ts_filled, "ts_all_missing": ts_all_missing,
        "ts_min": int(ts_all.min()) if len(ts_all) else None, "ts_max": int(ts_all.max()) if len(ts_all) else None,
        "src_ips": {k: dict(v) for k, v in src_ips.items()},
        "dst_ips": {k: sorted(v) for k, v in dst_ips.items()},
        "seconds": seconds, "peak_mb": worker_peak_mb(),
    }


def _default_workers(requested: int | None, n_tasks: int, chunksize: int) -> int:
    """Number of worker processes: min(6, CPU count, members), reduced if RAM is short.

    Measured on CIC-IDS2017 (Windows, pandas C parser): a worker peaks at about
    300 MB + 3 KB per row of the chunk being parsed (text buffers, float64
    conversion, cleaning masks), i.e. ~1.8 GB with 500k-row chunks. We leave
    ~1.5 GB for the OS and the parent process. A smaller ``chunksize`` lowers
    the RAM per worker and therefore allows more parallel workers.
    """
    if requested is not None:
        return max(1, min(int(requested), max(n_tasks, 1)))
    workers = min(6, os.cpu_count() or 1, max(n_tasks, 1))
    per_worker = 300e6 + chunksize * 3000
    available = psutil.virtual_memory().available - 1.5e9
    by_ram = max(1, int(available // per_worker))
    if by_ram < workers:
        log(f"[cic] only {psutil.virtual_memory().available / 1e9:.1f} GB RAM available: using {by_ram} "
            f"worker(s) instead of {workers} (a smaller --chunksize, e.g. 200000, allows more workers)")
    return max(1, min(workers, by_ram))


def _run_tasks(fn: Callable[[_MemberTask], dict], tasks: list[_MemberTask], workers: int,
               sizes: dict[str, int]) -> list[dict]:
    """Run ``fn`` on every task, in parallel processes when ``workers > 1`` (largest members first)."""
    order = sorted(range(len(tasks)), key=lambda i: -sizes.get(tasks[i].member, 0))
    results: list[dict | None] = [None] * len(tasks)
    if workers <= 1 or len(tasks) <= 1:
        for i in order:
            results[i] = fn(tasks[i])
        return results  # type: ignore[return-value]
    with ProcessPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(fn, tasks[i]): i for i in order}
        try:
            for fut in as_completed(futures):
                results[futures[fut]] = fut.result()
        except BaseException:
            for fut in futures:
                fut.cancel()
            raise
    return results  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def prepare_cic(
    kind: CicKind,
    zip_path: Path | str | None = None,
    *,
    out_name: str | None = None,
    benign_cap: int | None | Literal["auto"] = "auto",
    class_cap: int | None | Literal["auto"] = "auto",
    seed: int = 42,
    workers: int | None = None,
    chunksize: int = 500_000,
    root: Path | str = PREPARED_ROOT,
    rare_min_rows: int = RARE_MIN_ROWS,
) -> Path:
    """Prepare CIC-IDS2017 or CSE-CIC-IDS2018 (improved) as ``data/prepared/<out_name>``.

    Parameters
    ----------
    kind:        ``"cicids2017"`` or ``"csecicids2018"`` (selects defaults, descriptions, provenance).
    zip_path:    the DistriNet zip (default: ``data/public/<kind>_improved/...zip``). Read in place.
    out_name:    name of the prepared dataset (default: ``kind``).
    benign_cap:  max benign rows in total, taken proportionally from each file
                 (``"auto"``: None for 2017, 2.5 M for 2018; ``None`` = keep all).
    class_cap:   max rows per attack class (``"auto"``: None for 2017, 800 k for 2018).
    seed:        random seed of the caps (reproducible sampling).
    workers:     worker processes (default ``min(6, CPUs, members)``, reduced if RAM is short).
    chunksize:   CSV rows parsed at a time by a worker (memory / speed trade-off).
    root:        folder that receives prepared datasets.
    rare_min_rows: classes with fewer rows after cleaning go to the ``zeroday`` split (default 300).

    Returns the folder of the prepared dataset.
    """
    if kind not in KIND_DEFAULTS:
        raise ValueError(f"unknown CIC dataset kind {kind!r}; expected one of {list(KIND_DEFAULTS)}")
    cfg = KIND_DEFAULTS[kind]
    zpath = Path(zip_path) if zip_path is not None else resolve_path(cfg["zip"])
    if not zpath.exists():
        part = zpath.with_name(zpath.name + ".part")
        hint = " (download still in progress: a .part file exists)" if part.exists() else ""
        raise FileNotFoundError(f"{zpath} not found{hint}; run scripts/download_datasets.py first")
    out_name = out_name or kind
    benign_cap = cfg["benign_cap"] if benign_cap == "auto" else benign_cap
    class_cap = cfg["class_cap"] if class_cap == "auto" else class_cap
    t_start = time.perf_counter()
    log(f"[cic] preparing {out_name!r} from {zpath.name} (benign_cap={benign_cap}, class_cap={class_cap}, seed={seed})")

    with MemoryMonitor() as mem, tempfile.TemporaryDirectory(prefix="aegis_cic_", ignore_cleanup_errors=True) as tmp:
        # --- members and columns ------------------------------------------------------------
        with zipfile.ZipFile(zpath) as zf:
            infos = _list_csv_members(zf)
        if not infos:
            raise ValueError(f"{zpath} contains no CSV file")
        members = [i.filename for i in infos]
        sizes = {i.filename: i.file_size for i in infos}
        errors, colmaps = [], {}
        for m in members:
            try:
                colmaps[m] = resolve_columns(_read_header(str(zpath), m), m)
            except MissingColumnsError as exc:
                errors.append(str(exc))
        if errors:
            raise MissingColumnsError("\n".join(errors))
        n_workers = _default_workers(workers, len(members), chunksize)
        log(f"[cic] {len(members)} CSV member(s), {sum(sizes.values()) / 1e9:.2f} GB uncompressed, "
            f"{n_workers} worker process(es)")

        # --- pass 1: label census ----------------------------------------------------------------
        t1 = time.perf_counter()
        tasks = [_MemberTask(str(zpath), m, i, colmaps[m], chunksize, seed) for i, m in enumerate(members)]
        census = {r["member"]: r for r in _run_tasks(_count_labels, tasks, n_workers, sizes)}
        pass1_s = time.perf_counter() - t1
        raw_counts: Counter = Counter()
        for r in census.values():
            for (raw, _att), n in r["counts"].items():
                raw_counts[raw] += n
        try:
            label_map = map_labels(raw_counts)
        except UnmappedLabelError as exc:
            where = {raw: [m for m, r in census.items() if any(k[0] == raw for k in r["counts"])]
                     for raw in raw_counts if harmonise_label(raw) is None}
            raise UnmappedLabelError(f"{exc} Found in: {where}") from None

        # rows per (member, class) -> caps (quotas proportional to each member's share)
        per_member_class: dict[str, Counter] = {m: Counter() for m in members}
        for m, r in census.items():
            for (raw, att), n in r["counts"].items():
                per_member_class[m][BENIGN if att else label_map[raw]] += n
        class_totals: Counter = Counter()
        for c in per_member_class.values():
            class_totals.update(c)
        cap_info: dict[str, dict] = {}
        for cls, total in sorted(class_totals.items()):
            cap = benign_cap if cls == BENIGN else class_cap
            quota = allocate_quota({m: per_member_class[m][cls] for m in members if per_member_class[m][cls]}, cap)
            for m, k in quota.items():
                if k < per_member_class[m][cls]:
                    tasks[members.index(m)].quotas[cls] = (per_member_class[m][cls], k)
            cap_info[cls] = {"available": int(total), "cap": cap, "kept": int(sum(quota.values()))}

        # --- pass 2: read, harmonise, sample, clean ---------------------------------------------
        t2 = time.perf_counter()
        for t in tasks:
            t.label_map = label_map
            t.out_path = str(Path(tmp) / f"{t.index:03d}.parquet")
        results = {r["member"]: r for r in _run_tasks(_read_member, tasks, n_workers, sizes)}
        pass2_s = time.perf_counter() - t2

        # --- global cleaning and split --------------------------------------------------------
        t3 = time.perf_counter()
        ds = _assemble(kind, out_name, members, colmaps, results, census, label_map, cap_info,
                       benign_cap, class_cap, seed, rare_min_rows)
        assemble_s = time.perf_counter() - t3
        ds.card["timing"] = {
            "pass1_label_census_s": round(pass1_s, 1), "pass2_read_clean_s": round(pass2_s, 1),
            "global_clean_split_s": round(assemble_s, 1),
            "rows_per_s_pass2": round(sum(r["rows_read"] for r in results.values()) / max(pass2_s, 1e-9)),
        }
        ds.card["workers"] = n_workers
        ds.card["chunksize"] = chunksize
        out = save_prepared(ds, root)
        del ds
    total_s = time.perf_counter() - t_start
    update_card(out, {"timing": {"total_s": round(total_s, 1)}, "memory": mem.summary()})
    log(f"[cic] {out_name}: done in {total_s:.1f} s, peak RAM (all processes) {mem.peak_total_mb:,.0f} MB -> {out}")
    return out


def _ts_iso(us: int | None) -> str | None:
    return None if us is None else str(pd.Timestamp(int(us), unit="us"))


def _per_class(codes: np.ndarray) -> dict[str, int]:
    counts = np.bincount(codes, minlength=len(ALL_CLASSES)) if len(codes) else np.zeros(len(ALL_CLASSES), int)
    return {ALL_CLASSES[c]: int(k) for c, k in enumerate(counts) if k}


def _assemble(kind: str, out_name: str, members: list[str], colmaps: dict[str, dict[str, str]],
              results: dict[str, dict], census: dict[str, dict], label_map: dict[str, str],
              cap_info: dict[str, dict], benign_cap: int | None, class_cap: int | None,
              seed: int, rare_min_rows: int = RARE_MIN_ROWS) -> PreparedDataset:
    """Global part of the pipeline: dedup, conflicts, rare classes, temporal split, card."""
    cfg = KIND_DEFAULTS[kind]
    log("[cic] global cleaning: loading the kept rows of every member")
    file_names = [Path(m).name for m in members]
    if len(set(file_names)) < len(file_names):        # same file name in two folders of the zip
        file_names = list(members)
    frames, file_codes = [], []
    raw_index: dict[str, int] = {}
    for fi, m in enumerate(members):
        part = pd.read_parquet(results[m]["path"])
        remap = np.array([raw_index.setdefault(v, len(raw_index)) for v in results[m]["raw_vocab"]], dtype=np.int32)
        part["raw"] = remap[part["raw"].to_numpy()] if len(remap) else part["raw"]
        frames.append(part)
        file_codes.append(np.full(len(part), fi, dtype=np.int16))
        os.remove(results[m]["path"])
    raw_names = sorted(raw_index, key=raw_index.get)
    df = pd.concat(frames, ignore_index=True)
    del frames
    file_code = np.concatenate(file_codes) if file_codes else np.zeros(0, np.int16)
    cls = df.pop("cls").to_numpy().astype(np.int64)
    ts = df.pop("ts").to_numpy()
    raw = df.pop("raw").to_numpy().astype(np.int64)
    n0 = len(df)
    log(f"[cic] {n0:,} rows after reading/sampling; removing duplicates and conflicting labels")

    cleaning = CleaningLog()
    rows_total = sum(r["rows_read"] for r in results.values())
    renamed = {Path(m).name: {c: a for c, a in cm.items() if a != c} for m, cm in colmaps.items()}
    renamed = {m: v for m, v in renamed.items() if v}
    cleaning.add("strip_column_names",
                 "Column names stripped and matched case-insensitively (plus an alias table for other CIC "
                 "releases) to the 73 AEGIS flow features. Identifiers (Flow ID, IPs, source port, timestamp) "
                 "and the bulk / subflow columns are not used as features.",
                 details={"renamed_columns": renamed} if renamed else None)
    missing = sum(r["missing_label"] for r in results.values())
    cleaning.add("drop_missing_labels", "Rows whose Label is empty or missing are dropped.",
                 rows_removed=missing, rows_after=rows_total - missing)
    attempted: Counter = Counter()
    for r in results.values():
        attempted.update(r["attempted_by_raw"])
    cleaning.add("attempted_to_benign",
                 "Flows labelled '<attack> - Attempted' (Attempted Category != -1) contain no malicious behaviour: "
                 "relabelled benign, as instructed by the dataset authors (original label kept in label_raw).",
                 cells_changed=sum(attempted.values()),
                 details={"by_original_label": dict(sorted(attempted.items())),
                          "suffix_vs_column_mismatches": sum(r["attempted_mismatch"] for r in results.values())})
    capped = {c: v["available"] - v["kept"] for c, v in cap_info.items() if v["available"] > v["kept"]}
    cleaning.add("caps",
                 f"Classes larger than their cap (benign_cap={benign_cap}, class_cap={class_cap}) are sub-sampled "
                 "uniformly at random (fixed seed), proportionally to the number of rows of the class in each "
                 "file (hence uniformly in time). Rare attacks are always kept entirely.",
                 rows_removed=sum(capped.values()), per_class=capped, rows_after=n0)
    posinf = sum(r["posinf"] for r in results.values())
    neginf = sum(r["neginf"] for r in results.values())
    nans = sum(r["nan"] for r in results.values())
    nonfinite_detail = {f: {"+inf": int(posinf[j]), "-inf": int(neginf[j]), "nan": int(nans[j])}
                        for j, f in enumerate(FLOW_FEATURES) if posinf[j] or neginf[j] or nans[j]}
    cleaning.add("non_finite_to_zero",
                 "+inf / -inf are replaced by NaN, then NaN by 0 (rates divided by a zero duration in "
                 "CICFlowMeter; same convention as the live AEGIS flow meter).",
                 cells_changed=int(posinf.sum() + neginf.sum() + nans.sum()),
                 details={"rows_affected": sum(r["rows_nonfinite"] for r in results.values()),
                          "per_feature": nonfinite_detail})
    clipped = sum(r["clipped"] for r in results.values())
    cleaning.add("clip_negative",
                 "Negative values are impossible for counts, sizes, durations and rates (e.g. the 16-bit overflow "
                 "of 'Fwd/Bwd Header Length' in CICFlowMeter): clipped to 0. The -1 sentinels of Init Win Bytes "
                 "and ICMP Code/Type are kept (values below -1 clipped to -1).",
                 cells_changed=int(clipped.sum()),
                 details={"rows_affected": sum(r["rows_clipped"] for r in results.values()),
                          "per_feature": {f: int(clipped[j]) for j, f in enumerate(FLOW_FEATURES) if clipped[j]}})

    # --- exact duplicates (features + label): keep the oldest occurrence --------------------------
    h = pd.util.hash_pandas_object(df, index=False).to_numpy() if n0 else np.zeros(0, np.uint64)
    order = np.lexsort((np.arange(n0), ts))
    dup = np.empty(n0, dtype=bool)
    dup[order] = pd.DataFrame({"h": h[order], "c": cls[order]}).duplicated().to_numpy()
    cleaning.add("drop_duplicates",
                 "Exact duplicate rows (same 73 feature values and same label) are removed, keeping the oldest "
                 "occurrence. Duplicates inflate scores and, when they fall in both train and test, leak test "
                 "data. Rows are compared through a 64-bit hash of the feature vector (collisions negligible).",
                 rows_removed=int(dup.sum()), per_class=_per_class(cls[dup]), rows_after=int(n0 - dup.sum()))

    # --- conflicting labels ------------------------------------------------------------------------
    rem = np.flatnonzero(~dup)
    conflict = np.zeros(n0, dtype=bool)
    conflict[rem[pd.Series(h[rem]).duplicated(keep=False).to_numpy()]] = True
    pairs: Counter = Counter()
    if conflict.any():
        cdf = pd.DataFrame({"h": h[conflict], "c": cls[conflict]})
        for classes_ in cdf.groupby("h")["c"].unique():
            pairs[" vs ".join(sorted(ALL_CLASSES[int(c)] for c in classes_))] += 1
    cleaning.add("drop_conflicting_labels",
                 "Feature vectors that occur with two or more different labels are removed entirely: the classes "
                 "cannot be told apart from these features, so these labels are noise for the model.",
                 rows_removed=int(conflict.sum()), per_class=_per_class(cls[conflict]),
                 rows_after=int(n0 - dup.sum() - conflict.sum()),
                 details={"distinct_vectors_by_class_pair": dict(pairs.most_common())})

    keep = ~(dup | conflict)
    del h, dup, conflict, order
    df = df.loc[keep].reset_index(drop=True)
    cls, ts, file_code, raw = cls[keep], ts[keep], file_code[keep], raw[keep]
    n = len(df)

    # destination ports per class: "Dst Port" IS a feature, and an attack bound to one port
    # (e.g. SSH brute force -> 22) lets a model learn the port instead of the behaviour
    port_stats: dict[str, dict] = {}
    ports = df["Dst Port"].to_numpy()
    for c in np.unique(cls).tolist():
        values, counts_ = np.unique(ports[cls == c], return_counts=True)
        top = np.argsort(-counts_, kind="stable")[:3]
        port_stats[ALL_CLASSES[c]] = {
            "distinct_ports": int(len(values)),
            "top_ports": [{"port": int(values[i]), "share": round(float(counts_[i]) / counts_.sum(), 4)} for i in top],
        }

    # --- rare classes -> zeroday ------------------------------------------------------------------
    counts = np.bincount(cls, minlength=len(ALL_CLASSES)) if n else np.zeros(len(ALL_CLASSES), int)
    zeroday_codes = [c for c, k in enumerate(counts)
                     if k and (k < rare_min_rows or ALL_CLASSES[c] not in FLOW_CLASSES)]
    is_zd = np.isin(cls, zeroday_codes)
    cleaning.add("rare_classes_to_zeroday",
                 f"Classes with fewer than {rare_min_rows} rows after cleaning (or outside FLOW_CLASSES) are not "
                 "used for supervised training: their rows form the 'zeroday' split (unseen attacks for the "
                 "anomaly detector).",
                 per_class={ALL_CLASSES[c]: int(counts[c]) for c in zeroday_codes})

    # --- temporal split per (file, original label) ------------------------------------------------
    n_raw = max(len(raw_names), 1)
    key = file_code.astype(np.int64) * n_raw + raw
    order = np.lexsort((np.arange(n), ts, key))
    sk = key[order]
    starts = np.flatnonzero(np.r_[True, sk[1:] != sk[:-1]]) if n else np.zeros(0, dtype=np.int64)
    lengths = np.diff(np.r_[starts, n])
    pos = np.arange(n) - np.repeat(starts, lengths)
    run_len = np.repeat(lengths, lengths)
    train_end = run_len.astype(np.int64) * TRAIN_END_PERMYRIAD // 10_000
    val_end = run_len.astype(np.int64) * VAL_END_PERMYRIAD // 10_000
    split = np.empty(n, dtype=np.int8)
    split[order] = np.where(pos < train_end, 0, np.where(pos < val_end, 1, 2))
    split[is_zd] = 3
    cut_points = []
    for s0, ln in zip(starts.tolist(), lengths.tolist()):
        rows_sorted = order[s0:s0 + ln]
        r0 = int(rows_sorted[0])
        if is_zd[r0]:
            continue
        te, ve = int(train_end[s0]), int(val_end[s0])
        cut_points.append({
            "file": file_names[int(file_code[r0])], "label_raw": raw_names[int(raw[r0])],
            "label": ALL_CLASSES[int(cls[r0])], "rows": ln, "train": te, "val": ve - te, "test": ln - ve,
            "first": _ts_iso(int(ts[rows_sorted[0]])),
            "train_until": _ts_iso(int(ts[rows_sorted[te - 1]])) if te > 0 else None,
            "val_until": _ts_iso(int(ts[rows_sorted[ve - 1]])) if ve > 0 else None,
            "last": _ts_iso(int(ts[rows_sorted[-1]])),
        })

    # --- output frames -------------------------------------------------------------------------------
    sources = [f"{kind}/{f}" for f in file_names]
    out_frames: dict[str, pd.DataFrame] = {}
    for s, name in enumerate(SPLIT_NAMES):
        idx = np.flatnonzero(split == s)
        if len(idx) == 0 and name == "zeroday":
            continue
        idx = idx[np.argsort(ts[idx], kind="stable")]                 # chronological order
        sub = df.iloc[idx].reset_index(drop=True)
        sub["label"] = pd.Categorical.from_codes(cls[idx], categories=ALL_CLASSES)
        sub["label_raw"] = pd.Categorical.from_codes(raw[idx], categories=raw_names or ["?"])
        gkey = file_code[idx].astype(np.int64) * n_raw + raw[idx]
        uniq, inv = np.unique(gkey, return_inverse=True)
        gnames = [f"{file_names[int(k) // n_raw]}:{raw_names[int(k) % n_raw]}:{name}" for k in uniq]
        sub["group"] = pd.Categorical.from_codes(inv.reshape(-1).astype(np.int32), categories=gnames or ["?"])
        sub["source"] = pd.Categorical.from_codes(file_code[idx].astype(np.int32), categories=sources)
        out_frames[name] = sub
        log(f"[cic] split {name}: {len(sub):,} rows")
    del df

    train_labels = set(out_frames["train"]["label"].astype(str).unique())
    classes = [c for c in FLOW_CLASSES if c in train_labels]
    if BENIGN not in classes:
        classes.insert(0, BENIGN)
    cleaning.add("temporal_split",
                 "Per (file, original label): rows sorted by Timestamp; oldest 70% -> train, next 15% -> val, "
                 "newest 15% -> test. group = '<file>:<original label>:<split>'.",
                 details={"rows": {k: len(v) for k, v in out_frames.items()}})

    # --- card ---------------------------------------------------------------------------------------
    agg_src: dict[int, Counter] = defaultdict(Counter)
    agg_dst: dict[int, set] = defaultdict(set)
    for r in results.values():
        for c, ips in r["src_ips"].items():
            agg_src[int(c)].update(ips)
        for c, ips in r["dst_ips"].items():
            agg_dst[int(c)].update(ips)
    ip_stats: dict[str, dict] = {}
    for c, cnt in sorted(agg_src.items()):
        total = sum(cnt.values())
        ip_stats[ALL_CLASSES[c]] = {
            "distinct_src_ips": len(cnt), "distinct_dst_ips": len(agg_dst.get(c, ())),
            "top_src_ips": [{"ip": ip, "share": round(k / total, 4)} for ip, k in cnt.most_common(3)],
        }
    observed = []
    for raw_label in sorted(label_map):
        plain = sum(r["counts"].get((raw_label, False), 0) for r in census.values())
        att_rows = sum(r["counts"].get((raw_label, True), 0) for r in census.values())
        observed.append({"label_raw": raw_label, "rows": int(plain + att_rows), "class": label_map[raw_label],
                         "attempted_column_rows": int(att_rows)})
    files_info = []
    for m in members:
        r = results[m]
        files_info.append({
            "file": Path(m).name, "rows": r["rows_read"], "rows_kept_after_caps": r["rows_kept"],
            "first_flow": _ts_iso(r["ts_min"]), "last_flow": _ts_iso(r["ts_max"]),
            "timestamp_format": r["ts_format"], "unparseable_timestamps": r["ts_filled"],
            "seconds": round(r["seconds"], 1), "worker_peak_mb": r["peak_mb"],
        })
    card = {
        "title": cfg["title"],
        "kind": kind,
        "description": "Network flows (CICFlowMeter features) labelled with the AEGIS flow taxonomy.",
        "source": {"url": cfg["url"], "archive": Path(cfg["zip"]).name, "files": files_info},
        "provenance": provenance(cfg["manifest_key"]),
        "citation": cfg["citation"],
        "license": cfg["license"],
        "collection": cfg["collection"],
        "created_at": now_iso(),
        "seed": seed,
        "rows_raw": rows_total,
        "n_features": len(FLOW_FEATURES),
        "feature_descriptions": FLOW_FEATURE_DESCRIPTIONS,
        "label_mapping": {
            "rules": [{"pattern": p, "class": c, "examples": e} for p, c, e in LABEL_RULES],
            "attempted_rule": "label ends with ' - Attempted' or Attempted Category != -1  ->  benign",
            "observed": observed,
        },
        "cleaning": cleaning.to_list(),
        "preprocessing": cleaning.summary(),
        "caps": {"benign_cap": benign_cap, "class_cap": class_cap, "per_class": cap_info},
        "zeroday_classes": [ALL_CLASSES[c] for c in zeroday_codes],
        "rare_min_rows": rare_min_rows,
        "split": {
            "method": "temporal per (file, original label): oldest 70% train / next 15% val / newest 15% test; "
                      "rare or non-taxonomy classes -> zeroday",
            "fractions": {"train": 0.70, "val": 0.15, "test": 0.15},
            "why": "flows of one attack burst are near-identical, so a random split would put copies of the same "
                   "burst in train and test and overestimate the scores. Splitting in time tests the model on "
                   "LATER traffic, as in production; doing it per (file, original label) keeps every attack tool "
                   "(e.g. DoS Hulk and DoS GoldenEye) present in train, val and test. Every row has a `group` "
                   "('<file>:<original label>:<split>'), so a group never spans two splits.",
            "cut_points": cut_points,
        },
        "ip_stats": ip_stats,
        "dst_port_stats": port_stats,
        "notes": [
            "IP addresses, source ports and timestamps are NOT features: a model would learn shortcuts such as "
            "'this IP is the attacker' that never generalise to another network.",
            "'Dst Port' IS a feature of the AEGIS schema. When an attack class uses one or two ports only "
            "(see dst_port_stats), a model may partly learn the port instead of the behaviour: compare the "
            "scores with and without this feature, and test on another dataset (cic_combined, AEGIS-Lab flows).",
            "Caps are applied before deduplication, so a capped class may end slightly below its cap.",
            "worker_peak_mb in the source file table is the peak RAM of the worker process that read the file "
            "(a worker may read several files).",
        ],
    }
    return PreparedDataset(name=out_name, plane="network", feature_names=list(FLOW_FEATURES), classes=classes,
                           frames=out_frames, card=json_safe(card))


def prepare_cic_combined(
    out_name: str = "cic_combined",
    parts: Sequence[str] = ("cicids2017", "csecicids2018"),
    per_source_cap: int | None = None,
    *,
    seed: int = 42,
    root: Path | str = PREPARED_ROOT,
) -> Path:
    """Concatenate already-prepared CIC datasets split by split (train with train, test with test ...).

    Works with whichever of ``parts`` exist. ``source`` keeps the origin of each
    row. ``per_source_cap`` limits the rows taken from each part for each
    (split, class) - uniform random sample with ``seed`` - so that one dataset
    does not drown the other. Rows of a part's ``zeroday`` split whose class is
    a training class of the combined dataset (e.g. 2017 web attacks when 2018
    has enough of them) are moved to ``test``: they are no longer unseen.
    """
    t0 = time.perf_counter()
    available = set(list_prepared(root))
    used = [p for p in parts if p in available]
    if not used:
        raise FileNotFoundError(f"none of {list(parts)} is prepared in {root}; run their preparation first")
    loaded = [load_prepared(p, root) for p in used]
    features = loaded[0].feature_names
    for ds in loaded[1:]:
        if ds.feature_names != features:
            raise ValueError(f"{ds.name} has a different feature list than {loaded[0].name}")
    train_labels: set[str] = set()
    for ds in loaded:
        if "train" in ds.frames:
            train_labels.update(ds.frames["train"]["label"].astype(str).unique())
    classes = [c for c in FLOW_CLASSES if c in train_labels]
    if BENIGN not in classes:
        classes.insert(0, BENIGN)
    rng = np.random.default_rng(seed)
    moved: Counter = Counter()
    capped: Counter = Counter()
    split_order = list(SPLIT_NAMES)
    all_splits = sorted({s for ds in loaded for s in ds.frames},
                        key=lambda s: split_order.index(s) if s in split_order else len(split_order))
    pieces: dict[str, list[pd.DataFrame]] = defaultdict(list)
    for ds in loaded:
        for split in all_splits:
            df = ds.frames.get(split)
            if df is None or df.empty:
                continue
            if split == "zeroday":
                known = df["label"].astype(str).isin(classes).to_numpy()
                if known.any():
                    moved.update(df.loc[known, "label"].astype(str).value_counts().to_dict())
                    pieces["test"].append(df.loc[known])
                    df = df.loc[~known]
            if per_source_cap is not None and len(df):
                labels = df["label"].astype(str).to_numpy()
                keep_idx = []
                for c in sorted(set(labels.tolist())):
                    idx = np.flatnonzero(labels == c)
                    if len(idx) > per_source_cap:
                        capped[f"{ds.name}/{split}/{c}"] += len(idx) - per_source_cap
                        idx = np.sort(rng.choice(idx, size=per_source_cap, replace=False))
                    keep_idx.append(idx)
                df = df.iloc[np.sort(np.concatenate(keep_idx))]
            if len(df):
                pieces[split].append(df)
    frames = {s: pd.concat(pieces[s], ignore_index=True) for s in all_splits if pieces.get(s)}
    for s in ("train", "val", "test"):
        if s not in frames:
            frames[s] = pd.DataFrame({c: pd.Series(dtype="float32") for c in features}
                                     | {c: pd.Series(dtype="str") for c in ("label", "label_raw", "group", "source")})
    frames = {s: frames[s] for s in sorted(frames, key=lambda s: split_order.index(s) if s in split_order else 99)}
    cleaning = CleaningLog()
    cleaning.add("concatenate", f"Splits of {used} concatenated split by split (same 73 features in the same "
                 "order); 'source' keeps the origin dataset/file of every row.",
                 details={ds.name: ds.card.get("counts", {}) for ds in loaded})
    cleaning.add("zeroday_known_classes_to_test",
                 "Rows of a part's zeroday split whose class is trained in the combined dataset are moved to test.",
                 per_class=dict(moved))
    if per_source_cap is not None:
        cleaning.add("per_source_cap", f"At most {per_source_cap} rows per (part, split, class), uniform random "
                     f"sample (seed {seed}).", rows_removed=sum(capped.values()), details=dict(capped))
    card = {
        "title": "CIC flow datasets combined (" + " + ".join(used) + ")",
        "description": "Union of the prepared CIC flow datasets, for a network-plane model trained on more "
                       "diverse traffic (two testbeds, two years).",
        "parts": used, "missing_parts": [p for p in parts if p not in available],
        "per_source_cap": per_source_cap, "seed": seed, "created_at": now_iso(),
        "citation": KIND_DEFAULTS["cicids2017"]["citation"],
        "collection": " ".join(f"[{ds.name}] {ds.card.get('collection', '')}" for ds in loaded),
        "provenance": {ds.name: ds.card.get("provenance", {}) for ds in loaded},
        "n_features": len(features),
        "feature_descriptions": FLOW_FEATURE_DESCRIPTIONS,
        "cleaning": cleaning.to_list(),
        "preprocessing": cleaning.summary(),
        "zeroday_classes": sorted(frames["zeroday"]["label"].astype(str).unique().tolist()) if "zeroday" in frames else [],
        "split": {"method": "each part keeps its own split (temporal per file and original label); the splits "
                            "are concatenated"},
        "timing": {"total_s": round(time.perf_counter() - t0, 1)},
    }
    ds = PreparedDataset(name=out_name, plane="network", feature_names=features, classes=classes, frames=frames,
                         card=json_safe(card))
    out = save_prepared(ds, root)
    log(f"[cic] combined {used} -> {out} ({sum(len(f) for f in frames.values()):,} rows)")
    return out
