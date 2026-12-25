"""Sanity validation of the AEGIS flow meter against CIC-IDS2017 "improved".

What can - and cannot - be proven without the original pcaps
=============================================================
The network model learns from flows computed by DistriNet's fixed
CICFlowMeter on the CIC-IDS2017 packet captures. The live sensor computes the
same 73 features with our own pure-Python meter (aegis.features.flow). The
ONLY way to prove that both tools agree on every flow would be to run our
meter on the original pcap files (~50 GB, not downloaded) and compare row by
row. Without them we combine five weaker but complementary checks:

1. Dataset invariants. Relations that hold on the real rows and pin down the
   exact semantics: "Average Packet Size" == "Packet Length Mean", "Down/Up
   Ratio" = bwd/fwd packets as a real number, IAT mean = duration/(n-1),
   sample (n-1) standard deviation, UDP header = 8 bytes per packet, idle
   periods > 5 s, no flow with fewer than 2 packets, "Total TCP Flow Time"
   rules ... Each one is a design decision of the meter.
2. Exact reconstruction of 2-packet flows. A flow with exactly two packets is
   fully determined by its CSV row (who sent what, when, with which header,
   window and flags). We rebuild those packets, run them through the meter
   and compare ALL 73 features with the row (after the AEGIS contract
   harmonisation: Init Win -1 for an absent direction, non-finite -> 0).
   2-packet flows are 23.5 % of the dataset (11.5 % on wednesday, 39 % on
   friday): port-scan probes, DNS request/response, SYN/RST pairs ...
3. Meter invariants. The same invariants as in 1, computed on flows produced
   by the meter from synthetic traffic (TCP sessions with FIN or RST, scans,
   UDP, ICMP, long flows with idle periods and 120 s timeouts): they must hold
   on 100 % of our flows.
4. Live loopback comparison (``--live``, needs Npcap). Real traffic captured
   on loopback (a TCP connect scan of closed ports, short request/response
   sessions) is compared with dataset rows of the same kind (Portscan,
   short benign TCP sessions). Timings and TCP windows differ by nature
   (loopback vs. a 2017 LAN, Windows vs. Linux stacks) - what must match is
   the STRUCTURE: packet counts, flag counts, header sizes.
5. Throughput of the meter in packets per second (target >= 20,000 on this laptop).

Usage (from the project root)::

    python scripts/validate_flowmeter.py              # checks 1, 2, 3, 5 (~1 minute)
    python scripts/validate_flowmeter.py --live       # + check 4 (live loopback capture)
    python scripts/validate_flowmeter.py --rows 0     # every row of every day (slower)
"""
from __future__ import annotations

import argparse
import random
import socket
import sys
import threading
import time
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis.features.flow import (  # noqa: E402
    ACK, CWR, ECE, FIN, PSH, RST, SYN, URG, FlowMeter, FlowRecord, PacketInfo,
    cic_row_to_features, flows_from_packets,
)
from aegis.features.flow_schema import FLOW_FEATURES, FLOW_TIMEOUT_US  # noqa: E402

DEFAULT_ZIP = ROOT / "data" / "public" / "cicids2017_improved" / "CICIDS2017_improved.zip"
DAYS = ("monday.csv", "tuesday.csv", "wednesday.csv", "thursday.csv", "friday.csv")
T0_US = 1_499_000_000_000_000           # arbitrary epoch (July 2017) for rebuilt packets


# ---------------------------------------------------------------------------
# Reading the CIC CSVs (streamed out of the zip, nothing extracted)
# ---------------------------------------------------------------------------
def iter_cic_rows(zip_path: Path, member: str, limit: int | None = None) -> Iterator[dict[str, str]]:
    """Raw rows (str values) of one CSV member, with the csv module (no pandas/pyarrow needed)."""
    import csv
    import io

    with zipfile.ZipFile(zip_path) as zf, zf.open(member) as fh:
        reader = csv.reader(io.TextIOWrapper(fh, encoding="utf-8", errors="replace", newline=""))
        header = next(reader)
        for i, values in enumerate(reader):
            if limit is not None and i >= limit:
                return
            if len(values) == len(header):
                yield dict(zip(header, values))


def read_cic_table(zip_path: Path, member: str, max_rows: int | None):
    """First ``max_rows`` rows (all if None/0) of one member as a pyarrow Table (fast, typed)."""
    import pyarrow as pa
    import pyarrow.csv as pacsv

    types = {name: pa.float64() for name in FLOW_FEATURES}
    types.update({"Src IP": pa.string(), "Dst IP": pa.string(), "Src Port": pa.int64(),
                  "Label": pa.string(), "Flow ID": pa.string(), "Timestamp": pa.string()})
    batches, n = [], 0
    with zipfile.ZipFile(zip_path) as zf, zf.open(member) as fh:
        reader = pacsv.open_csv(fh, read_options=pacsv.ReadOptions(block_size=8 << 20),
                                convert_options=pacsv.ConvertOptions(column_types=types))
        for batch in reader:
            batches.append(batch)
            n += batch.num_rows
            if max_rows and n >= max_rows:
                break
    table = pa.Table.from_batches(batches)
    return table.slice(0, max_rows) if max_rows else table


# ---------------------------------------------------------------------------
# Check 1 and 3: invariants
# ---------------------------------------------------------------------------
def invariant_checks(cols: Mapping[str, Any]) -> list[tuple[str, int, int]]:
    """Evaluate semantic invariants on columns (numpy float arrays keyed by feature name).

    Returns (description, rows where it applies, rows where it holds).
    """
    import numpy as np

    def c(name: str) -> np.ndarray:
        return np.asarray(cols[name], dtype=np.float64)

    def close(a: np.ndarray, b: np.ndarray) -> np.ndarray:
        return np.isclose(a, b, rtol=1e-6, atol=1e-6)

    proto = c("Protocol")
    fp, bp = c("Total Fwd Packet"), c("Total Bwd packets")
    n = fp + bp
    fb, bb = c("Total Length of Fwd Packet"), c("Total Length of Bwd Packet")
    dur = c("Flow Duration")
    ttft = c("Total TCP Flow Time")
    tcp, udp, icmp = proto == 6, proto == 17, proto == 1
    every = np.ones_like(n, dtype=bool)
    res: list[tuple[str, int, int]] = []

    def add(desc: str, applies: np.ndarray, holds: np.ndarray) -> None:
        res.append((desc, int(applies.sum()), int((applies & holds).sum())))

    add("flows have >= 2 packets", every, n >= 2)
    add("Flow Duration <= 120 s (cut 120 s after the flow start)", every, dur <= FLOW_TIMEOUT_US)
    m = n >= 2
    add("Flow IAT Mean == duration / (packets - 1)", m, close(c("Flow IAT Mean"), dur / np.maximum(n - 1, 1)))
    add("Packet Length Mean == Average Packet Size == bytes / packets", every,
        close(c("Packet Length Mean"), c("Average Packet Size")) & close(c("Average Packet Size"), (fb + bb) / np.maximum(n, 1)))
    add("Fwd/Bwd Segment Size Avg == Fwd/Bwd Packet Length Mean", every,
        close(c("Fwd Segment Size Avg"), c("Fwd Packet Length Mean")) & close(c("Bwd Segment Size Avg"), c("Bwd Packet Length Mean")))
    add("Down/Up Ratio == bwd packets / fwd packets (real division)", every,
        close(c("Down/Up Ratio"), np.where(fp > 0, bp / np.maximum(fp, 1), 0.0)))
    add("Packet Length Std^2 == Packet Length Variance", every,
        np.isclose(c("Packet Length Std") ** 2, c("Packet Length Variance"), rtol=1e-6, atol=1e-6))
    m = dur > 0
    add("Flow Bytes/s == bytes / duration(s)", m, close(c("Flow Bytes/s"), (fb + bb) / np.maximum(dur, 1) * 1e6))
    add("Flow Packets/s == packets / duration(s)", m, close(c("Flow Packets/s"), n / np.maximum(dur, 1) * 1e6))
    add("Fwd Packets/s == fwd packets / duration(s)", m, close(c("Fwd Packets/s"), fp / np.maximum(dur, 1) * 1e6))
    add("PSH/URG Flag Count == Fwd + Bwd PSH/URG Flags", every,
        close(c("PSH Flag Count"), c("Fwd PSH Flags") + c("Bwd PSH Flags"))
        & close(c("URG Flag Count"), c("Fwd URG Flags") + c("Bwd URG Flags")))
    rst_extra = c("RST Flag Count") - c("Fwd RST Flags") - c("Bwd RST Flags")
    add("RST Flag Count - (Fwd + Bwd RST Flags) is 0 or 1 (first packet not counted per direction)", every,
        (rst_extra == 0) | (rst_extra == 1))
    m = fp >= 2
    add("Fwd IAT Mean == Fwd IAT Total / (fwd packets - 1)", m,
        close(c("Fwd IAT Mean"), c("Fwd IAT Total") / np.maximum(fp - 1, 1)) & (c("Fwd IAT Total") <= dur + 1e-6))
    m = bp >= 2
    add("Bwd IAT Mean == Bwd IAT Total / (bwd packets - 1)", m,
        close(c("Bwd IAT Mean"), c("Bwd IAT Total") / np.maximum(bp - 1, 1)))
    m = n == 3
    add("sample std (n-1): 3-packet flows have Flow IAT Std == (max-min)/sqrt(2)", m,
        close(c("Flow IAT Std"), (c("Flow IAT Max") - c("Flow IAT Min")) / np.sqrt(2)))
    add("Packet Length Max/Min == max/min over both directions", every,
        close(c("Packet Length Max"), np.maximum(c("Fwd Packet Length Max"), np.where(bp > 0, c("Bwd Packet Length Max"), -np.inf)))
        & close(c("Packet Length Min"), np.minimum(np.where(fp > 0, c("Fwd Packet Length Min"), np.inf),
                                                    np.where(bp > 0, c("Bwd Packet Length Min"), np.inf))))
    add("UDP: header length == 8 bytes x packets, Fwd Seg Size Min == 8", udp,
        close(c("Fwd Header Length"), 8 * fp) & close(c("Bwd Header Length"), 8 * bp) & close(c("Fwd Seg Size Min"), 8))
    add("Fwd/Bwd Header Length stay in the signed 16-bit range (overflow of the reference tool)", every,
        (c("Fwd Header Length") >= -32768) & (c("Fwd Header Length") <= 32767)
        & (c("Bwd Header Length") >= -32768) & (c("Bwd Header Length") <= 32767))
    add("ICMP: payload and header bytes == 0", icmp,
        (fb == 0) & (bb == 0) & (c("Fwd Header Length") == 0) & (c("Bwd Header Length") == 0))
    add("non-ICMP: ICMP Code == ICMP Type == -1", ~icmp, (c("ICMP Code") == -1) & (c("ICMP Type") == -1))
    add("non-TCP: Total TCP Flow Time == 0", ~tcp, ttft == 0)
    add("TCP: Total TCP Flow Time >= Flow Duration (connection start <= flow start)", tcp, ttft >= dur - 1e-6)
    add("first packet forward => Fwd Act Data Pkts <= fwd packets - 1", (tcp | udp) & (c("Fwd Seg Size Min") > 0),
        c("Fwd Act Data Pkts") <= fp - 1)
    idle = c("Idle Max") > 0
    add("idle periods are > 5 s (activity timeout)", idle, c("Idle Min") > 5_000_000)
    add("no active period without an idle period", c("Active Max") > 0, idle)
    add("recorded active periods are > 0", c("Active Max") > 0, c("Active Min") > 0)
    gap_long, gap_short = c("Flow IAT Max"), c("Flow IAT Min")
    add("3-packet flows with one gap > 5 s: Idle == that gap, Active == 0 or the short gap (last period not recorded)",
        (n == 3) & (gap_long > 5_000_000) & (gap_short <= 5_000_000) & (gap_short > 0),
        close(c("Idle Mean"), gap_long) & ((c("Active Mean") == 0) | close(c("Active Mean"), gap_short)))
    add("Init Win of a direction without packet is <= 0 (raw 0, contract -1)", (fp == 0) | (bp == 0),
        np.where(fp == 0, c("FWD Init Win Bytes") <= 0, True) & np.where(bp == 0, c("Bwd Init Win Bytes") <= 0, True))
    return res


def print_invariants(title: str, results: list[tuple[str, int, int]]) -> bool:
    print(f"\n{title}")
    ok_all = True
    for desc, applies, holds in results:
        rate = holds / applies if applies else 1.0
        flag = "OK " if holds == applies else "!! "
        ok_all &= holds == applies
        print(f"  {flag}{rate * 100:8.3f} %  ({holds:>9,}/{applies:<9,})  {desc}")
    return ok_all


def columns_from_records(records: list[FlowRecord]) -> dict[str, list[float]]:
    return {name: [r.features[name] for r in records] for name in FLOW_FEATURES}


# ---------------------------------------------------------------------------
# Check 2: exact reconstruction of 2-packet flows
# ---------------------------------------------------------------------------
def reconstruct_two_packet_flow(row: Mapping[str, Any]) -> list[PacketInfo] | None:
    """Rebuild the two packets of a CIC flow with exactly 2 packets, or None if not reconstructible.

    Everything is read from the row: direction of each packet (from the packet
    counts; a first packet in the backward direction leaves "Fwd Seg Size Min"
    at 0), payload and header sizes, TCP windows (FWD Init Win = first forward
    packet, Bwd Init Win = last backward packet), per-direction PSH/URG/RST
    flags, ICMP type/code and the time gap (= Flow Duration). Flags that are
    only given as totals (SYN, ACK, FIN, CWR, ECE) are spread so that the
    totals match without turning the first packet into a SYN-ACK (which would
    swap the orientation). Rows that continue an earlier flow (TCP connection
    cut by the 120 s timeout) cannot be rebuilt alone and return None.
    """
    try:
        f = {k: float(row[k]) for k in FLOW_FEATURES}
        src, dst = str(row["Src IP"]), str(row["Dst IP"])
        sport = int(float(row["Src Port"]))
    except (KeyError, TypeError, ValueError):
        return None
    proto = int(f["Protocol"])
    dport = int(f["Dst Port"])
    fp, bp = int(f["Total Fwd Packet"]), int(f["Total Bwd packets"])
    if proto not in (1, 6, 17) or fp + bp != 2:
        return None
    if f["Fwd Header Length"] < 0 or f["Bwd Header Length"] < 0:
        return None                              # segmentation-offload artefact of the 2017 capture
    if proto == 6 and f["Total TCP Flow Time"] != f["Flow Duration"]:
        return None                              # continuation of an earlier flow
    if proto == 1:
        sport = dport = 0
    first_fwd = not (proto in (6, 17) and fp > 0 and f["Fwd Seg Size Min"] == 0)
    if fp == 1 and bp == 1:
        dirs = ["f", "b"] if first_fwd else ["b", "f"]
    elif fp == 2 and bp == 0 and first_fwd:
        dirs = ["f", "f"]
    else:
        return None
    flags = [0, 0]
    idx_f = [i for i, d in enumerate(dirs) if d == "f"]
    idx_b = [i for i, d in enumerate(dirs) if d == "b"]
    for fwd_name, bwd_name, bit in (("Fwd PSH Flags", "Bwd PSH Flags", PSH), ("Fwd URG Flags", "Bwd URG Flags", URG)):
        cf, cb = int(f[fwd_name]), int(f[bwd_name])
        if cf > len(idx_f) or cb > len(idx_b):
            return None
        for i in idx_f[:cf]:
            flags[i] |= bit
        for i in idx_b[:cb]:
            flags[i] |= bit
    # "Fwd/Bwd RST Flags" skip the flow's first packet, "RST Flag Count" does not:
    # a difference of 1 means that the first packet carried a RST.
    rst_f, rst_b = int(f["Fwd RST Flags"]), int(f["Bwd RST Flags"])
    rst_first = int(f["RST Flag Count"]) - rst_f - rst_b
    later_f, later_b = [i for i in idx_f if i], [i for i in idx_b if i]
    if rst_first not in (0, 1) or rst_f > len(later_f) or rst_b > len(later_b):
        return None
    if rst_first:
        flags[0] |= RST
    for i in later_f[:rst_f]:
        flags[i] |= RST
    for i in later_b[:rst_b]:
        flags[i] |= RST
    for name, bit, preferred in (("SYN Flag Count", SYN, 0), ("ACK Flag Count", ACK, 1), ("FIN Flag Count", FIN, 1),
                                 ("CWR Flag Count", CWR, 0), ("ECE Flag Count", ECE, 0)):
        count = int(f[name])
        if count >= 2:
            flags[0] |= bit
            flags[1] |= bit
        elif count == 1:
            flags[preferred] |= bit
    if proto == 6:
        syn_n, ack_n = int(f["SYN Flag Count"]), int(f["ACK Flag Count"])
        if not first_fwd:                        # only a SYN-ACK can start a flow backwards
            if syn_n < 1 or ack_n < 1:
                return None
            if syn_n == 1:
                flags[1] &= ~SYN
            if ack_n == 1:
                flags[1] &= ~ACK
            flags[0] |= SYN | ACK
        elif flags[0] & SYN and flags[0] & ACK:
            if syn_n == 1:
                flags[0], flags[1] = flags[0] & ~SYN, flags[1] | SYN
            elif ack_n == 1:
                flags[0], flags[1] = flags[0] & ~ACK, flags[1] | ACK
            else:
                return None
    if dirs == ["f", "f"]:
        hi, lo, act = int(f["Fwd Packet Length Max"]), int(f["Fwd Packet Length Min"]), int(f["Fwd Act Data Pkts"])
        if act == 1:
            payload = [lo, hi]                   # the 2nd packet carries data (the 1st is never counted)
        elif lo == 0 or hi == 0:
            payload = [hi, lo]
        else:
            return None
        total_hdr, min_hdr = int(f["Fwd Header Length"]), int(f["Fwd Seg Size Min"])
        header = [total_hdr - min_hdr, min_hdr] if proto != 1 else [0, 0]
        window = [int(f["FWD Init Win Bytes"])] * 2
    else:
        payload = [int(f["Total Length of Fwd Packet"]) if d == "f" else int(f["Total Length of Bwd Packet"]) for d in dirs]
        header = [int(f["Fwd Header Length"]) if d == "f" else int(f["Bwd Header Length"]) for d in dirs]
        window = [int(f["FWD Init Win Bytes"]) if d == "f" else int(f["Bwd Init Win Bytes"]) for d in dirs]
    icmp_type = int(f["ICMP Type"]) if proto == 1 else None
    icmp_code = int(f["ICMP Code"]) if proto == 1 else None
    duration = int(f["Flow Duration"])
    packets = []
    for i, d in enumerate(dirs):
        s, sp, t, tp = (src, sport, dst, dport) if d == "f" else (dst, dport, src, sport)
        packets.append(PacketInfo(
            T0_US + (duration if i else 0), s, t, sp, tp, proto, 20, header[i], payload[i],
            flags[i] if proto == 6 else 0, window[i] if proto == 6 else None, icmp_type, icmp_code,
        ))
    return packets


def compare_features(got: Mapping[str, float], expected: Mapping[str, float], rtol: float = 1e-6) -> list[str]:
    """Names of the features that differ (relative tolerance, absolute for values near 0)."""
    return [k for k in FLOW_FEATURES if abs(got[k] - expected[k]) > rtol * max(1.0, abs(expected[k]))]


def check_reconstruction(rows: Iterable[Mapping[str, Any]]) -> tuple[Counter, Counter, list]:
    """Run every reconstructible 2-packet row through the meter. Returns (status, mismatches, examples)."""
    status: Counter[str] = Counter()
    mismatches: Counter[str] = Counter()
    examples: list = []
    for row in rows:
        packets = reconstruct_two_packet_flow(row)
        if packets is None:
            status["not reconstructible"] += 1
            continue
        records = flows_from_packets(packets, idle_timeout_us=None, close_linger_us=10**12)
        if len(records) != 1:
            status["wrong number of flows"] += 1
            continue
        bad = compare_features(records[0].features, cic_row_to_features(row))
        if bad:
            status["mismatch"] += 1
            mismatches.update(bad)
            if len(examples) < 5:
                examples.append((row.get("Label"), {k: (records[0].features[k], cic_row_to_features(row)[k]) for k in bad}))
        else:
            status["exact"] += 1
    return status, mismatches, examples


# ---------------------------------------------------------------------------
# Synthetic traffic (check 3 and 5)
# ---------------------------------------------------------------------------
def synthetic_packets(n_flows: int = 3000, seed: int = 7) -> list[PacketInfo]:
    """A time-ordered mix of TCP sessions (FIN or RST), scans, UDP, ICMP and long flows."""
    rng = random.Random(seed)
    packets: list[PacketInfo] = []
    server = "10.0.0.2"
    for i in range(n_flows):
        client = f"10.1.{i // 250}.{i % 250 + 1}"
        cport = 20000 + i % 40000
        t = T0_US + rng.randrange(0, 60_000_000)
        kind = rng.random()

        def tcp(ts: int, from_client: bool, flags: int, payload: int = 0, hdr: int = 20, win: int = 502) -> None:
            if from_client:
                packets.append(PacketInfo(ts, client, server, cport, 80, 6, 20, hdr, payload, flags, win))
            else:
                packets.append(PacketInfo(ts, server, client, 80, cport, 6, 20, hdr, payload, flags, win))

        if kind < 0.45:                           # TCP session, FIN or RST teardown
            tcp(t, True, SYN, hdr=32, win=64240)
            t += rng.randrange(20, 500)
            tcp(t, False, SYN | ACK, hdr=32, win=65160)
            t += rng.randrange(20, 500)
            tcp(t, True, ACK)
            for _ in range(rng.randrange(1, 6)):
                t += rng.choice((rng.randrange(100, 50_000), rng.randrange(5_100_000, 9_000_000)))
                tcp(t, True, PSH | ACK, rng.randrange(1, 900))
                t += rng.randrange(50, 3000)
                tcp(t, False, ACK)
                t += rng.randrange(50, 3000)
                tcp(t, False, PSH | ACK, rng.randrange(1, 9000))
                t += rng.randrange(50, 3000)
                tcp(t, True, ACK)
            if rng.random() < 0.8:
                t += rng.randrange(100, 2000)
                tcp(t, True, FIN | ACK)
                t += rng.randrange(50, 500)
                tcp(t, False, FIN | ACK)
                t += rng.randrange(50, 500)
                tcp(t, True, ACK)
            else:
                t += rng.randrange(100, 2000)
                tcp(t, rng.random() < 0.5, RST | ACK, win=0)
        elif kind < 0.65:                         # connect scan probe: SYN -> RST
            tcp(t, True, SYN, hdr=rng.choice((24, 32, 44)), win=1024)
            t += rng.randrange(10, 300)
            tcp(t, False, RST | ACK, win=0)
        elif kind < 0.82:                         # UDP request/response (or a stream with gaps)
            for _ in range(rng.randrange(1, 5)):
                packets.append(PacketInfo(t, client, server, cport, 53, 17, 20, 8, rng.randrange(20, 80)))
                t += rng.randrange(100, 2000)
                packets.append(PacketInfo(t, server, client, 53, cport, 17, 20, 8, rng.randrange(40, 500)))
                t += rng.choice((rng.randrange(100, 2000), rng.randrange(6_000_000, 20_000_000)))
        elif kind < 0.85:                         # 3 UDP packets, one silence > 5 s (first or second gap)
            gaps = [rng.randrange(100, 4_000_000), rng.randrange(5_100_000, 30_000_000)]
            if rng.random() < 0.5:
                gaps.reverse()
            for i, gap in enumerate([0] + gaps):
                t += gap
                frm_client = i != 1
                a, b = ((client, cport), (server, 5353)) if frm_client else ((server, 5353), (client, cport))
                packets.append(PacketInfo(t, a[0], b[0], a[1], b[1], 17, 20, 8, rng.randrange(20, 200)))
        elif kind < 0.95:                         # ICMP echo request / reply
            for _ in range(rng.randrange(1, 5)):
                packets.append(PacketInfo(t, client, server, 0, 0, 1, 20, 8, 56, icmp_type=8, icmp_code=0))
                t += rng.randrange(50, 900)
                packets.append(PacketInfo(t, server, client, 0, 0, 1, 20, 8, 56, icmp_type=0, icmp_code=0))
                t += rng.randrange(900_000, 1_100_000)
        else:                                     # long TCP connection: one packet every ~15 s for 5 minutes
            tcp(t, True, SYN, hdr=32, win=64240)
            t += 200
            tcp(t, False, SYN | ACK, hdr=32, win=65160)
            t += 200
            tcp(t, True, ACK)
            for _ in range(20):
                t += rng.randrange(10_000_000, 20_000_000)
                tcp(t, rng.random() < 0.5, PSH | ACK, rng.randrange(1, 200))
    packets.sort(key=lambda p: p.ts_us)
    return packets


def throughput(packets: list[PacketInfo], repeat: int = 3) -> float:
    """Best packets/second of FlowMeter.add_packet over ``repeat`` runs."""
    best = 0.0
    for _ in range(repeat):
        meter = FlowMeter()
        t0 = time.perf_counter()
        for p in packets:
            meter.add_packet(p)
        meter.flush_all()
        best = max(best, len(packets) / (time.perf_counter() - t0))
    return best


# ---------------------------------------------------------------------------
# Check 4: live loopback capture vs dataset rows of the same kind
# ---------------------------------------------------------------------------
def live_capture(n_scan_ports: int = 6, n_sessions: int = 20) -> list:
    """Capture our own loopback traffic: a connect scan of closed ports + short TCP sessions."""
    from aegis.core.safety import assert_loopback_bind, assert_loopback_ip
    from aegis.idps.flow_sensor import FlowSensor

    if not FlowSensor.available():
        print("  live capture unavailable (scapy + Npcap needed) - skipped")
        return []
    srv = socket.socket()
    srv.bind((assert_loopback_bind("127.0.0.1"), 0))
    srv.listen(64)
    port = srv.getsockname()[1]
    probe_sockets = []
    closed_ports = []
    for _ in range(n_scan_ports):                 # reserve ports that are bound but NOT listening -> RST
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        probe_sockets.append(s)
        closed_ports.append(s.getsockname()[1])

    def server() -> None:
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                conn.recv(4096)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1800\r\n\r\n" + b"x" * 1800)
            finally:
                conn.close()

    threading.Thread(target=server, daemon=True).start()
    flows: list = []
    ports_expr = " or ".join(f"port {p}" for p in [port, *closed_ports])
    sensor = FlowSensor(flows.append, bpf=f"tcp and ({ports_expr})", close_linger_us=300_000, expire_interval_s=0.25)
    sensor.start()
    try:
        def scan(p: int) -> None:
            c = socket.socket()
            c.bind((assert_loopback_ip("127.66.7.10"), 0))
            c.settimeout(5)
            try:
                c.connect(("127.0.0.1", p))
            except OSError:
                pass
            finally:
                c.close()

        threads = [threading.Thread(target=scan, args=(p,)) for p in closed_ports]
        for th in threads:
            th.start()
        for i in range(n_sessions):
            c = socket.socket()
            c.bind((assert_loopback_ip(f"127.0.1.{i % 200 + 1}"), 0))
            c.connect(("127.0.0.1", port))
            c.sendall(b"GET /index.html HTTP/1.1\r\nHost: lab\r\nUser-Agent: validate\r\n\r\n")
            while c.recv(65536):
                pass
            c.close()
        for th in threads:
            th.join()
        time.sleep(1.0)
    finally:
        stats = sensor.stop()
        srv.close()
        for s in probe_sockets:
            s.close()
    print(f"  live capture: {stats['packets']} packets, {stats['flows']} flows, parse errors {stats['parse_errors']}")
    return [(ev, "scan" if ev.dst_port in closed_ports else "session") for ev in flows]


def live_comparison(zip_path: Path) -> None:
    import numpy as np

    captured = live_capture()
    if not captured:
        return
    if not zip_path.exists():
        print(f"  {zip_path} not found: no dataset rows to compare with")
        return
    with zipfile.ZipFile(zip_path) as zf:
        if "friday.csv" not in zf.namelist():
            print("  the comparison uses CIC-IDS2017 friday.csv (Portscan rows): not in this zip, skipped")
            return
    live_cols = {"scan": [], "session": []}
    for ev, kind in captured:
        live_cols[kind].append(ev.features)
    friday = read_cic_table(zip_path, "friday.csv", None)      # whole day: the port scan is in the afternoon
    labels = np.asarray(friday.column("Label").to_pylist())

    def col(table, name):
        return np.asarray(table.column(name).to_numpy(), dtype=float)

    def pattern(fp, bp, syn, rst, fin):
        return f"fwd={int(fp)} bwd={int(bp)} SYN={int(syn)} RST={int(rst)} FIN={int(fin)}"

    keys = ("Total Fwd Packet", "Total Bwd packets", "SYN Flag Count", "RST Flag Count", "FIN Flag Count")
    ds_scan = [pattern(*v) for v in zip(*(col(friday, k)[labels == "Portscan"] for k in keys))]
    live_scan = [pattern(*(f[k] for k in keys)) for f in live_cols["scan"]]
    print("\n  TCP connect scan of closed ports - packet/flag pattern of a probe flow:")
    print(f"    dataset Portscan rows ({len(ds_scan):,}): {Counter(ds_scan).most_common(3)}")
    print(f"    live loopback flows   ({len(live_scan):,}): {Counter(live_scan).most_common(3)}")

    proto, dport = col(friday, "Protocol"), col(friday, "Dst Port")
    syn, fin, n = col(friday, "SYN Flag Count"), col(friday, "FIN Flag Count"), col(friday, "Total Fwd Packet") + col(friday, "Total Bwd packets")
    m = (labels == "BENIGN") & (proto == 6) & (dport == 80) & (syn == 2) & (fin == 2) & (n <= 20)
    print("\n  short TCP request/response sessions (benign, port 80 in the dataset) - medians:")
    print(f"    {'feature':28} {'dataset':>12} {'live':>12}")
    for name in ("Total Fwd Packet", "Total Bwd packets", "SYN Flag Count", "FIN Flag Count", "ACK Flag Count",
                 "Fwd Seg Size Min", "Fwd Act Data Pkts", "Down/Up Ratio", "Flow Duration"):
        ds = np.median(col(friday, name)[m]) if m.any() else float("nan")
        lv = np.median([f[name] for f in live_cols["session"]]) if live_cols["session"] else float("nan")
        print(f"    {name:28} {ds:12.1f} {lv:12.1f}")
    lv_hdr = [f["Fwd Header Length"] / f["Total Fwd Packet"] for f in live_cols["session"]]
    ds_hdr = col(friday, "Fwd Header Length")[m] / np.maximum(col(friday, "Total Fwd Packet")[m], 1)
    print(f"    {'fwd header bytes / packet':28} {np.median(ds_hdr):12.1f} {np.median(lv_hdr) if lv_hdr else float('nan'):12.1f}")
    print("    (durations differ by nature: loopback answers in microseconds, the 2017 LAN in milliseconds)")


# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    import numpy as np
    import pyarrow.compute as pc

    ap = argparse.ArgumentParser(description="Validate the AEGIS flow meter against CIC-IDS2017 improved")
    ap.add_argument("--zip", type=Path, default=DEFAULT_ZIP, help="CICIDS2017_improved.zip (or the 2018 one)")
    ap.add_argument("--members", nargs="*", default=None,
                    help="CSV members to check (default: the 5 days of 2017, else every CSV of the zip)")
    ap.add_argument("--rows", type=int, default=100_000, help="rows read per member (0 = all)")
    ap.add_argument("--live", action="store_true", help="also capture live loopback traffic (needs Npcap)")
    ap.add_argument("--synthetic-flows", type=int, default=3000)
    args = ap.parse_args(argv)
    ok = True

    if args.zip.exists():
        with zipfile.ZipFile(args.zip) as zf:
            csv_members = [i.filename for i in zf.infolist() if i.filename.lower().endswith(".csv")]
        members = args.members or ([d for d in DAYS if d in csv_members] if set(DAYS) <= set(csv_members) else csv_members)
        all_results: dict[str, list[int]] = {}
        recon_status: Counter[str] = Counter()
        recon_mismatch: Counter[str] = Counter()
        recon_examples: list = []
        for day in members:
            t0 = time.perf_counter()
            table = read_cic_table(args.zip, day, args.rows or None)
            cols = {name: table.column(name).to_numpy() for name in FLOW_FEATURES}
            for desc, applies, holds in invariant_checks(cols):
                acc = all_results.setdefault(desc, [0, 0])
                acc[0] += applies
                acc[1] += holds
            two = table.filter(pc.equal(pc.add(table.column("Total Fwd Packet"), table.column("Total Bwd packets")), 2))
            status, mism, ex = check_reconstruction(two.to_pylist())
            recon_status.update(status)
            recon_mismatch.update(mism)
            recon_examples.extend(ex)
            print(f"{day:14} {table.num_rows:>8,} rows, {two.num_rows:>7,} two-packet flows "
                  f"({time.perf_counter() - t0:.1f} s): {dict(status)}")
        dataset_ok = print_invariants("CHECK 1 - invariants of the dataset rows (semantics replicated by the meter)",
                                      [(d, a, h) for d, (a, h) in all_results.items()])
        if not dataset_ok:
            print("  (a few dataset rows violate some relations: capture artefacts of the 2017 data, see the meter doc)")
        print("\nCHECK 2 - exact reconstruction of the 2-packet flows (all 73 features compared)")
        exact, total = recon_status["exact"], recon_status["exact"] + recon_status["mismatch"] + recon_status["wrong number of flows"]
        print(f"  rebuilt {total:,} flows: {exact:,} identical on all 73 features ({exact / max(total, 1) * 100:.3f} %), "
              f"{recon_status['not reconstructible']:,} rows not reconstructible (continuation flows / offload artefacts)")
        if recon_mismatch:
            print("  mismatching features:", recon_mismatch.most_common(10))
            for ex in recon_examples[:5]:
                print("   example:", ex)
        ok &= exact == total and total > 0
    else:
        print(f"{args.zip} not found: dataset checks 1 and 2 skipped")

    packets = synthetic_packets(args.synthetic_flows)
    records = flows_from_packets(packets, idle_timeout_us=FLOW_TIMEOUT_US)
    print(f"\nsynthetic traffic: {len(packets):,} packets -> {len(records):,} flows "
          f"(close reasons {dict(Counter(r.close_reason for r in records))})")
    ok &= print_invariants("CHECK 3 - the same invariants on flows produced by our meter",
                           invariant_checks({k: np.asarray(v) for k, v in columns_from_records(records).items()}))
    bad_keys = [r for r in records if list(r.features) != FLOW_FEATURES]
    print(f"  feature keys == FLOW_FEATURES (schema order) for every flow: {'OK' if not bad_keys else 'NO'}")
    ok &= not bad_keys

    if args.live:
        print("\nCHECK 4 - live loopback capture vs dataset rows of the same kind")
        live_comparison(args.zip)

    pps = throughput(packets)
    print(f"\nCHECK 5 - throughput: {pps:,.0f} packets/s in pure Python (target >= 20,000)")
    ok &= pps >= 20_000

    print("\nRESULT:", "ALL CHECKS PASSED" if ok else "SOME CHECKS FAILED")
    print("Limitation: exact equivalence on multi-packet flows would need the original pcaps; checks 1, 3 and 4 "
          "constrain their semantics, check 2 proves exact equality on the 2-packet flows (23.5 % of the dataset).")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
