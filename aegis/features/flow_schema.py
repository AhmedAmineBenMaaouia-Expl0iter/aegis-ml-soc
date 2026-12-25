"""Network-plane feature schema (contract between dataset preparation and the live flow sensor).

A *flow* is the bidirectional conversation identified by the 5-tuple
(src IP, src port, dst IP, dst port, protocol). The "forward" direction is the
direction of the first packet (the client that opened the connection).

The public datasets CIC-IDS2017 / CSE-CIC-IDS2018 ("improved" versions by KU
Leuven DistriNet) describe every flow with CICFlowMeter features. AEGIS uses the
73 features below (exact CIC column names). Identifiers (Flow ID, IPs, source
port, timestamp), the 6 "bulk" features (almost always 0) and the 4 "subflow"
features (computed inconsistently by CICFlowMeter) are deliberately excluded.

Conventions shared by every producer of these features:
  * durations and inter-arrival times (IAT) are in MICROSECONDS;
  * packet "length" = transport payload length in bytes (TCP/UDP data);
  * header length = transport header bytes (TCP data-offset*4, UDP 8);
  * rates (Flow Bytes/s, Flow Packets/s, Fwd/Bwd Packets/s) use the flow duration
    in seconds; any non-finite value (division by zero) is written as 0;
  * "ICMP Code" / "ICMP Type" are -1 for non-ICMP flows;
  * "FWD Init Win Bytes" / "Bwd Init Win Bytes" are 0 when the direction has no TCP packet
    (the value found in the CIC "improved" CSVs, verified on 2.1 M rows);
  * before inference, live features go through :func:`model_ready` (same cleaning as the
    training data: non-finite -> 0, impossible negative values -> 0).
"""
from __future__ import annotations

import math
from typing import Any, Mapping

FLOW_FEATURES: list[str] = [
    "Dst Port", "Protocol", "Flow Duration",
    "Total Fwd Packet", "Total Bwd packets", "Total Length of Fwd Packet", "Total Length of Bwd Packet",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags", "Fwd RST Flags", "Bwd RST Flags",
    "Fwd Header Length", "Bwd Header Length", "Fwd Packets/s", "Bwd Packets/s",
    "Packet Length Min", "Packet Length Max", "Packet Length Mean", "Packet Length Std", "Packet Length Variance",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count",
    "URG Flag Count", "CWR Flag Count", "ECE Flag Count",
    "Down/Up Ratio", "Average Packet Size", "Fwd Segment Size Avg", "Bwd Segment Size Avg",
    "FWD Init Win Bytes", "Bwd Init Win Bytes", "Fwd Act Data Pkts", "Fwd Seg Size Min",
    "Active Mean", "Active Std", "Active Max", "Active Min",
    "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
    "ICMP Code", "ICMP Type", "Total TCP Flow Time",
]

# Columns of the CIC "improved" CSV files that are identifiers or labels, never features.
CIC_ID_COLUMNS = ["id", "Flow ID", "Src IP", "Src Port", "Dst IP", "Timestamp"]
CIC_LABEL_COLUMNS = ["Label", "Attempted Category"]

# CICFlowMeter timeouts (microseconds) used by the live flow meter.
FLOW_TIMEOUT_US = 120_000_000      # a flow is cut after 120 s
ACTIVITY_TIMEOUT_US = 5_000_000    # gaps > 5 s separate "active" and "idle" periods

assert len(FLOW_FEATURES) == len(set(FLOW_FEATURES)) == 73

# Features that may legitimately be negative (-1 sentinel); every other feature is a count,
# size, duration or rate and is >= 0.
SENTINEL_FEATURES = frozenset({"ICMP Code", "ICMP Type", "FWD Init Win Bytes", "Bwd Init Win Bytes"})


def model_ready(features: Mapping[str, Any]) -> dict[str, float]:
    """Clean live flow features exactly like the training data was cleaned.

    * missing / non-numeric / non-finite (inf, NaN from zero-duration flows) -> 0;
    * negative values of non-sentinel features -> 0 (the reference flow meter stores header
      lengths in a signed 16-bit field that wraps around for huge flows; the dataset
      preparation clips those negatives to 0, so we do the same).
    """
    out: dict[str, float] = {}
    for name in FLOW_FEATURES:
        try:
            x = float(features.get(name, 0.0))
        except (TypeError, ValueError):
            x = 0.0
        if not math.isfinite(x):
            x = 0.0
        if x < 0 and name not in SENTINEL_FEATURES:
            x = 0.0
        out[name] = x
    return out
