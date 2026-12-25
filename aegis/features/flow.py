"""CICFlowMeter-compatible flow meter, in pure Python (network plane of AEGIS).

Why this module exists
======================
The network-plane model of AEGIS is trained on the public CIC-IDS2017 /
CSE-CIC-IDS2018 datasets in their "improved" version (KU Leuven DistriNet:
Engelen et al. 2021, "Troubleshooting an Intrusion Detection Dataset: the
CICIDS2017 Case Study"; Liu et al. 2022, "Error Prevalence in NIDS datasets";
see also Lanvin et al. 2023). Every row of those datasets describes one *flow*
with features computed by a (fixed) CICFlowMeter. When AEGIS runs live, the
flow sensor must compute the SAME numbers from the packets it captures,
otherwise the model sees values it never saw in training ("training/serving
skew") and its accuracy collapses. This module is that re-implementation.

Vocabulary (for the student)
============================
* **Flow** - all packets of one bidirectional conversation, identified by the
  5-tuple (src IP, src port, dst IP, dst port, protocol). Packets A->B and B->A
  belong to the same flow.
* **Forward / backward** - "forward" is the direction of the endpoint that
  started the flow (normally the client: the sender of the first packet),
  "backward" the other one (normally the server).
* **Payload length** - number of application bytes carried by a TCP/UDP packet
  (headers excluded). CIC calls it "packet length".
* **IAT** - inter-arrival time: delay between two consecutive packets.
* **Active / idle** - a flow alternates bursts of activity and silences. A
  silence longer than ``ACTIVITY_TIMEOUT_US`` (5 s) is an *idle* period; the
  bursts in-between are *active* periods.
* **Streaming statistics** - we never store packets. Every statistic is updated
  incrementally (count, sum, min, max and Welford's algorithm for the standard
  deviation), so memory per flow is constant (O(1)) whatever its length.

Usage
=====
>>> meter = FlowMeter()
>>> for packet in packets:                      # PacketInfo objects, time-ordered
...     for record in meter.add_packet(packet):  # flows completed by this packet
...         handle(record.to_flow_event())
>>> meter.expire(now_us)      # call ~once per second: idle / terminated flows
>>> meter.flush_all()         # at shutdown: every remaining flow

How every feature is computed - and how we know it
===================================================
Markers:
  [verified on data]  checked on the real CIC-IDS2017 improved CSVs
                      (data/public/cicids2017_improved, 5 days, 2,099,976 flows);
                      the numbers quoted are from those checks.
  [reference code]    behaviour of the DistriNet CICFlowMeter source code,
                      consistent with the data but not directly measurable.
  [assumption]        our own choice (live-capture needs, or no evidence).

Flow life cycle
---------------
1. Flow key: the 5-tuple, looked up in both directions. ICMP has no ports:
   ICMP flows use ports 0, so all ICMP between two hosts is one flow
   [verified on data: ICMP rows have Dst Port 0].
2. Orientation: forward = source of the first packet, EXCEPT when a new TCP
   flow starts with a SYN-ACK: then forward = destination of the SYN-ACK (the
   client) and the first packet is a backward packet [reference code].
3. Timeout: a flow is cut when a packet arrives MORE than 120 s
   (``FLOW_TIMEOUT_US``) after the flow START (not after the last packet). That
   packet starts the next flow [verified on data: max Flow Duration
   119,999,998 us over 2.1 M flows; on tuesday every TCP flow continuing a
   connection cut this way has Total TCP Flow Time - Flow Duration
   >= 120,000,001 us, i.e. strictly more than 120 s].
4. Continuation flows: when a flow is cut (point 3, or a SYN on a terminated
   connection, point 5) the packet that caused the cut starts the next flow.
   For TCP that next flow is a FRESH connection only if the old one was
   terminated AND the packet is a pure SYN (SYN without ACK); in every other
   case it CONTINUES the conversation: it keeps the original orientation
   (client = forward, even if the server speaks first) and the connection
   start used by "Total TCP Flow Time". UDP continues when the gap since the
   last packet is <= 120 s [verified on data, consecutive flows of the same
   5-tuple over the 5 days: terminated + timeout + non-SYN packet -> continued
   ~3,000 times, never fresh; terminated + SYN -> fresh ~216,000 times, except
   ~2,500 flows whose first packet is the server's SYN-ACK (backward), which
   continued; ~170 rows (0.01 %) fit neither case. On tuesday, 117 TCP flows
   count every forward packet in "Fwd Act Data Pkts" because their first
   packet is backward].
5. TCP termination (DistriNet fix of the original CICFlowMeter, which cut the
   flow at the FIRST FIN): FIN from one side -> FIN from the other side -> the
   next ACK makes the flow "ready for termination"; a RST makes it ready
   immediately. A ready flow is NOT closed at once: it keeps absorbing later
   packets of the same 5-tuple (retransmitted FIN, extra RSTs ...) until a
   SYN arrives or the 120 s timeout [reference code; verified on data: 3,946 of
   3,972 FTP-Patator flows contain FIN=2 *and* RST=2, i.e. packets after the
   RST stayed in the flow]. The packet that creates a flow never advances this
   state machine [reference code].
6. A new ICMP packet whose type AND code both differ from the flow's starts a
   new flow (echo request 8/0 and echo reply 0/0 stay together) [reference
   code; verified on data: type-8 flows with both directions exist].
7. Flows with a single packet are never emitted [verified on data: 0 of
   2,099,976 rows have Total Fwd Packet + Total Bwd packets < 2] ->
   ``min_packets=2``.

Live-only additions (the reference tool works offline and closes a flow only
when another packet of the same 5-tuple arrives or at the end of the file):
8. ``close_linger_us`` (default 1 s) [assumption]: a flow that is ready for
   termination is emitted once it has been silent for this long, so late
   packets (point 5) still get merged but alerts are not delayed.
9. ``idle_timeout_us`` (default 30 s) [assumption]: a flow silent for this long
   is emitted (bounded detection latency for UDP / half-open TCP). The
   reference has no idle timeout; ``idle_timeout_us=FLOW_TIMEOUT_US`` gives
   exactly the reference results (any later packet would be cut by point 3
   anyway) at the price of up to 4 minutes of latency.
10. A TCP/UDP flow emitted early (linger, idle timeout, eviction) leaves a
    small "continuation tombstone" (orientation, connection start, terminated
    or not) so that, if the 5-tuple shows up again, the next flow follows the
    rule of point 4 exactly as if the flow had stayed in memory [assumption].
11. Memory is bounded: at most ``max_flows`` active flows; beyond that the
    least recently active flow is emitted early ("evicted") [assumption].
12. A packet whose timestamp goes backwards is treated as simultaneous with
    the previous packet of its flow (IATs are never negative) [assumption;
    the original CICFlowMeter produced negative IATs, a known dataset bug].

Per-feature semantics
---------------------
* Times are integers in MICROSECONDS. "Flow Duration" = last - first packet of
  this flow [verified on data].
* "Total TCP Flow Time": TCP only, = last packet of this flow - first packet of
  the whole TCP connection (sums the pieces of a connection split into
  several flows, see point 4); 0 for UDP/ICMP [verified on data: 0 for 100 %
  of non-TCP rows, >= Flow Duration for 100 % of TCP rows, equal to it for
  89.6 % of tuesday TCP rows; on a connection split in two flows the
  difference is exactly the start gap, 120,032,822 us].
* Payload length ("packet length"): TCP/UDP application bytes computed from
  the IP total length, link-layer padding excluded [verified on data:
  Portscan SYN/RST flows have length 0, not the 6 bytes of Ethernet padding].
  ICMP packets count 0 payload and 0 header bytes [verified on data: max 0
  over the 588 ICMP rows of the 5 days].
* "Fwd/Bwd Header Length": sum of TRANSPORT header lengths, IP header
  excluded: TCP data-offset*4, UDP 8, ICMP 0 [verified on data: exactly 8 per
  packet on ~1 M UDP rows; TCP mostly 20 or 32 per packet]. The reference
  tool stores this sum in a signed 16-bit field, so above 32,767 bytes it
  wraps around (e.g. 37,412 -> -28,124) and we replicate that overflow
  [verified on data: both features always lie in [-32768, 32767] whereas
  other counters reach 511,681; in all 861 cases where a TCP direction has
  more than 1,638 packets (true sum > 32,767 even with 20-byte headers) the
  value is exactly the 16-bit-wrapped sum]. Only flows with more than ~1,600
  packets in one direction are concerned.
* Mean / Std / Max / Min: std is the SAMPLE standard deviation (n-1
  denominator), 0 with fewer than two values; all statistics are 0 when there
  is no value (e.g. Bwd IAT with < 2 backward packets) [verified on data:
  100 % of 3-packet flows match the n-1 formula, 0 % the population formula].
* "Flow IAT *": over consecutive packets of the flow (both directions);
  Flow IAT Mean = duration / (packets - 1) [verified on data: 100 %].
  "Fwd/Bwd IAT *": over consecutive packets of one direction; "IAT Total" =
  last - first packet of that direction [verified on data: 100 %].
* Rates use the flow duration in seconds: "Flow Bytes/s" = (fwd+bwd payload
  bytes)/s, "Flow Packets/s", "Fwd Packets/s", "Bwd Packets/s"
  [verified on data: 100 %]. Duration 0 -> rate 0 (AEGIS contract: non-finite
  -> 0; the raw CSVs contain "inf" for the 5 such rows).
* "Packet Length Min/Max/Mean/Std/Variance": over all packets, variance =
  std^2 [verified on data: 100 %].
* "Average Packet Size" == "Packet Length Mean" == bytes/packets, and
  "Fwd/Bwd Segment Size Avg" == "Fwd/Bwd Packet Length Mean" in this version
  of the tool [verified on data: 100 % of rows].
* "Down/Up Ratio" = backward packets / forward packets as a real number, 0 if
  there is no forward packet [verified on data: the 111,326 tuesday rows with a
  non-integer ratio all hold the exact ratio - the original tool used an
  integer division, the improved one does not].
* Flag counts ("FIN/SYN/RST/PSH/ACK/URG/CWR/ECE Flag Count"): number of packets
  of the flow (both directions, first packet included) carrying the flag;
  "Fwd/Bwd PSH|URG Flags": the same per direction, so PSH Flag Count =
  Fwd PSH Flags + Bwd PSH Flags [verified on data: 100 %; ECN handshakes show
  CWR=1, ECE=2 as expected]. "Fwd/Bwd RST Flags" (added by DistriNet) do NOT
  count the flow's first packet, whereas "RST Flag Count" does [verified on
  data: in the ~2,400 rows where RST Flag Count = Fwd + Bwd RST Flags + 1, the
  missing RST is always in the direction of the first packet, e.g. 627 friday
  probe flows whose first captured packet is the RST-ACK].
* "FWD Init Win Bytes": TCP window field of the flow's FIRST packet when that
  packet is forward (the SYN of the client); 0 when the flow's first packet is
  backward (SYN-ACK swap or continuation flow) [verified on data: SYN windows
  29200/8192/65535/1024(nmap) dominate; 1,116 continuation rows hold 0].
* "Bwd Init Win Bytes": despite its name, the window of the LAST backward
  packet. This is a bug of the original CICFlowMeter that the improved
  datasets still contain, and we replicate it on purpose because the model
  learned it [verified on data: DoS Hulk 158,442 of 158,468 flows hold 235 -
  the scaled window of the Apache server's last packets - and only 13 hold
  28960, its SYN-ACK window; FTP-Patator: 3,952 of 3,972 hold 0, the window of
  the server's final RST].
* Init Win when the direction has NO packet, or for UDP/ICMP flows: 0
  (``absent_init_win`` = :data:`INIT_WIN_ABSENT`), exactly what the raw improved
  CSVs hold (no -1 anywhere in 2.1 M rows), so live flows match the training data.
  (An earlier version of the contract used -1; it was aligned to the data.)
* "Fwd Seg Size Min": minimum forward TRANSPORT header length (it is a header
  size, not a payload size) - 20 or 32 for TCP, 8 for UDP, 0 for ICMP; 0 when
  the flow's first packet is backward, because the original code seeds the
  minimum only from a forward first packet [verified on data: the 1,116
  continuation rows above all hold 0].
* "Fwd Act Data Pkts": forward packets carrying >= 1 payload byte, the flow's
  FIRST packet excluded (another quirk of the tool) [verified on data: 100 %
  of ~1 M UDP flows hold Total Fwd Packet - 1 although every forward packet
  carries data].
* "Active/Idle Mean/Std/Max/Min": on each packet after the first, if
  (t - end_of_active_period) > 5 s an idle period (t - end) is recorded and, if
  it lasted > 0, the active period that just ended; then a new active period
  starts at t. Otherwise the active period is extended to t. The LAST active
  period is never recorded, and no active period is recorded for a flow that
  never went idle [verified on data: 0 rows with an active value but no idle
  value, 0 rows with a duration <= 5 s and active > 0, every idle value > 5 s;
  in the 1,305 three-packet flows with exactly one gap > 5 s, Idle = that
  gap and Active = the short gap (1,261 rows, long gap last) or 0 (44 rows,
  long gap first: the final active period is not recorded); on a 90 s SMB
  keep-alive flow active+idle sums to the duration minus its last burst].
* "ICMP Code"/"ICMP Type": of the flow's first packet, -1 for non-ICMP flows
  [verified on data].
* "Dst Port", "Protocol": forward destination port (0 for ICMP), IP protocol
  number (6 TCP, 17 UDP, 1 ICMP).

Known, accepted differences with the datasets
---------------------------------------------
* The CIC capture saw "super packets" (segmentation offload, payloads up to
  24,820 bytes); loopback segments can be even larger (64 KB), so payload
  statistics of bulk transfers are not comparable anyway.
* ~170 rows (0.01 %) do not follow the continuation rule of point 4 (probably
  capture reordering in 2017); the meter applies the rule.
* Exact equivalence can only be proven with the original pcaps, which we do
  not have. scripts/validate_flowmeter.py rebuilds the packets of the 2-packet
  flows of the CSVs (fully determined by their row, 23.5 % of the dataset) and
  runs them through the meter: 488,161 of 488,161 rebuilt flows (all 5 days)
  are identical on all 73 features. It also checks 27 semantic invariants on
  the dataset rows (100 % of the 2,099,976 rows) and on the meter's own flows,
  and compares live loopback captures with dataset rows of the same kind.
"""
from __future__ import annotations

import math
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from aegis.core.models import FlowEvent
from aegis.features.flow_schema import ACTIVITY_TIMEOUT_US, FLOW_FEATURES, FLOW_TIMEOUT_US

__all__ = [
    "FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR",
    "TCP", "UDP", "ICMP",
    "INIT_WIN_ABSENT", "DEFAULT_IDLE_TIMEOUT_US", "DEFAULT_CLOSE_LINGER_US", "DEFAULT_MAX_FLOWS",
    "PacketInfo", "RunningStats", "FlowRecord", "FlowMeter",
    "flows_from_packets", "cic_row_to_features", "sanitize_features",
]

# --- TCP flag bits (byte 13 of the TCP header) ------------------------------
FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80

# --- IP protocol numbers -----------------------------------------------------
TCP, UDP, ICMP = 6, 17, 1

# --- Defaults ------------------------------------------------------------------
# Init Win of a direction without TCP packet (and of UDP/ICMP flows). The raw CIC "improved"
# CSVs hold 0 there and the models are trained on them, so the live meter writes 0 too: the
# model must see exactly the numbers it learnt from.
INIT_WIN_ABSENT = 0
DEFAULT_IDLE_TIMEOUT_US = 30_000_000  # live only: emit flows silent for 30 s
DEFAULT_CLOSE_LINGER_US = 1_000_000   # live only: keep a FIN/RST-terminated flow 1 s for late packets
DEFAULT_MAX_FLOWS = 100_000           # memory bound (~1.2 KB per active flow -> ~120 MB at most)
DEFAULT_MAX_CONTINUATIONS = 50_000    # memory bound of the continuation tombstones

# --- TCP connection state machine of the DistriNet CICFlowMeter ---------------
_OPEN, _FIRST_FIN, _SECOND_FIN, _READY = 0, 1, 2, 3


@dataclass(slots=True)
class PacketInfo:
    """The few fields of one captured IP packet that the flow meter needs.

    The sensor (aegis.idps.flow_sensor) fills it from raw bytes; tests build it
    by hand. Lengths are in bytes, ``ts_us`` is an integer timestamp in
    microseconds. ``payload_len`` and ``transport_header_len`` describe the
    packet physically (e.g. 8-byte ICMP header); CIC conventions (ICMP counted
    as 0) are applied by the meter, not here.
    """

    ts_us: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int                     # 6 TCP, 17 UDP, 1 ICMP
    ip_header_len: int = 20
    transport_header_len: int = 0     # TCP data-offset*4, UDP 8, ICMP 8
    payload_len: int = 0              # application bytes (no header, no padding)
    tcp_flags: int = 0                # FIN=0x01 SYN=0x02 RST=0x04 PSH=0x08 ACK=0x10 URG=0x20 ECE=0x40 CWR=0x80
    tcp_window: int | None = None     # raw 16-bit window field (not multiplied by the window scale)
    icmp_type: int | None = None
    icmp_code: int | None = None


class RunningStats:
    """Streaming count / sum / min / max / mean / sample standard deviation.

    Welford's algorithm updates the mean and the sum of squared deviations
    (``m2``) one value at a time. It is numerically stable (no catastrophic
    cancellation as with sum(x^2) - n*mean^2) and needs O(1) memory, which is
    what a flow meter watching millions of packets needs. The sample variance
    is ``m2 / (n - 1)`` (CICFlowMeter uses Apache commons-math, i.e. the n-1
    "sample" formula - verified on the data).
    """

    __slots__ = ("n", "total", "min", "max", "_mean", "_m2")

    def __init__(self) -> None:
        self.n = 0
        self.total = 0
        self.min = 0
        self.max = 0
        self._mean = 0.0
        self._m2 = 0.0

    def add(self, x: int) -> None:
        n = self.n + 1
        self.n = n
        self.total += x
        if n == 1:
            self.min = self.max = x
            self._mean = float(x)
            return
        if x < self.min:
            self.min = x
        elif x > self.max:
            self.max = x
        delta = x - self._mean
        mean = self._mean + delta / n
        self._mean = mean
        self._m2 += delta * (x - mean)

    @property
    def mean(self) -> float:
        """Exact mean (sum / n) - identical to Welford's running mean up to rounding."""
        return self.total / self.n if self.n else 0.0

    @property
    def variance(self) -> float:
        return self._m2 / (self.n - 1) if self.n > 1 and self._m2 > 0.0 else 0.0

    @property
    def std(self) -> float:
        return math.sqrt(self.variance)


def _list_stats(values: list[int] | None) -> tuple[float, float, float, float]:
    """(mean, sample std, max, min) of a short list (active / idle periods); zeros if empty."""
    if not values:
        return 0.0, 0.0, 0.0, 0.0
    n = len(values)
    mean = sum(values) / n
    std = math.sqrt(sum((v - mean) ** 2 for v in values) / (n - 1)) if n > 1 else 0.0
    return mean, std, float(max(values)), float(min(values))


def _finite(x: float) -> float:
    return x if math.isfinite(x) else 0.0


def _int16(x: int) -> int:
    """Wrap an integer to a signed 16-bit value, like the reference tool does for header lengths."""
    return ((x + 32768) & 0xFFFF) - 32768


def sanitize_features(features: Mapping[str, Any]) -> dict[str, float]:
    """Return the 73 FLOW_FEATURES (schema order) as finite floats; missing or invalid -> 0."""
    out: dict[str, float] = {}
    for name in FLOW_FEATURES:
        try:
            x = float(features.get(name, 0.0))
        except (TypeError, ValueError):
            x = 0.0
        out[name] = x if math.isfinite(x) else 0.0
    return out


def cic_row_to_features(row: Mapping[str, Any], absent_init_win: int = INIT_WIN_ABSENT) -> dict[str, float]:
    """Harmonise one raw CIC "improved" CSV row with the AEGIS flow contract.

    * keeps exactly the 73 FLOW_FEATURES, in schema order, as floats;
    * non-finite values ("inf", "NaN" for zero-duration flows) -> 0;
    * Init Win of a direction without TCP packet -> ``absent_init_win`` (-1):
      both directions for UDP/ICMP flows, the forward one when
      Total Fwd Packet == 0, the backward one when Total Bwd packets == 0
      (the raw CSVs hold 0 there, our live meter writes -1, see module doc).
    """
    feats = sanitize_features(row)
    if int(feats["Protocol"]) != TCP:
        feats["FWD Init Win Bytes"] = float(absent_init_win)
        feats["Bwd Init Win Bytes"] = float(absent_init_win)
    else:
        if feats["Total Fwd Packet"] <= 0:
            feats["FWD Init Win Bytes"] = float(absent_init_win)
        if feats["Total Bwd packets"] <= 0:
            feats["Bwd Init Win Bytes"] = float(absent_init_win)
    return feats


@dataclass(slots=True)
class FlowRecord:
    """A finished flow: its 5-tuple (forward = initiator), time span and the 73 features."""

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    first_ts_us: int
    last_ts_us: int
    features: dict[str, float]
    close_reason: str = "flush"       # fin | rst | timeout | idle | evicted | icmp_change | flush

    @property
    def n_packets(self) -> int:
        return int(self.features["Total Fwd Packet"] + self.features["Total Bwd packets"])

    @property
    def duration_us(self) -> int:
        return self.last_ts_us - self.first_ts_us

    def to_flow_event(self, source: str = "live", truth_label: str | None = None) -> FlowEvent:
        """Convert to the FlowEvent exchanged by AEGIS components.

        ``ts`` is the flow START (epoch seconds), like the CIC "Timestamp" column.
        """
        return FlowEvent(
            src_ip=self.src_ip, dst_ip=self.dst_ip, src_port=self.src_port, dst_port=self.dst_port,
            protocol=self.protocol, features=dict(self.features), ts=self.first_ts_us / 1e6,
            truth_label=truth_label, source=source,
        )


class _Flow:
    """State of one active flow (internal). Only O(1) aggregates are kept, never packets."""

    __slots__ = (
        "key", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
        "start_us", "last_us", "conn_start_us", "first_is_fwd",
        "fwd_len", "bwd_len", "all_len", "flow_iat", "fwd_iat", "bwd_iat",
        "fwd_last_us", "bwd_last_us", "fwd_hdr", "bwd_hdr",
        "n_fin", "n_syn", "n_rst", "n_psh", "n_ack", "n_urg", "n_cwr", "n_ece",
        "fwd_psh", "bwd_psh", "fwd_urg", "bwd_urg", "fwd_rst", "bwd_rst", "fwd_fin", "bwd_fin",
        "fwd_init_win", "bwd_last_win", "fwd_seg_min", "fwd_act_data",
        "start_active", "end_active", "active", "idle",
        "icmp_type", "icmp_code", "state", "ready_reason",
    )

    def __init__(self, key: tuple, src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: int,
                 ts: int, conn_start_us: int) -> None:
        self.key = key
        self.src_ip = src_ip
        self.src_port = src_port
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.protocol = protocol
        self.start_us = ts
        self.last_us = ts
        self.conn_start_us = conn_start_us
        self.first_is_fwd = True
        self.fwd_len = RunningStats()
        self.bwd_len = RunningStats()
        self.all_len = RunningStats()
        self.flow_iat = RunningStats()
        self.fwd_iat = RunningStats()
        self.bwd_iat = RunningStats()
        self.fwd_last_us: int | None = None
        self.bwd_last_us: int | None = None
        self.fwd_hdr = 0
        self.bwd_hdr = 0
        self.n_fin = self.n_syn = self.n_rst = self.n_psh = 0
        self.n_ack = self.n_urg = self.n_cwr = self.n_ece = 0
        self.fwd_psh = self.bwd_psh = self.fwd_urg = self.bwd_urg = 0
        self.fwd_rst = self.bwd_rst = self.fwd_fin = self.bwd_fin = 0
        self.fwd_init_win = 0
        self.bwd_last_win: int | None = None
        self.fwd_seg_min = 0
        self.fwd_act_data = 0
        self.start_active = ts
        self.end_active = ts
        self.active: list[int] | None = None      # created lazily: most flows never go idle
        self.idle: list[int] | None = None
        self.icmp_type = -1
        self.icmp_code = -1
        self.state = _OPEN
        self.ready_reason = ""

    # -- packet accounting ----------------------------------------------------
    def first_packet(self, p: PacketInfo, fwd: bool, hdr: int, payload: int) -> None:
        """Account the packet that creates the flow (special rules of the reference tool)."""
        self.first_is_fwd = fwd
        if self.protocol == ICMP:
            self.icmp_type = -1 if p.icmp_type is None else p.icmp_type
            self.icmp_code = -1 if p.icmp_code is None else p.icmp_code
        if fwd:
            self.fwd_seg_min = hdr                    # seeded only by a FORWARD first packet
            if self.protocol == TCP:
                self.fwd_init_win = p.tcp_window or 0
        self._count(p, fwd, self.start_us, hdr, payload, False)

    def add(self, p: PacketInfo, fwd: bool, ts: int, hdr: int, payload: int, activity_timeout: int) -> None:
        """Account a packet that joins an existing flow."""
        # Active / idle periods (CIC: on every packet except the flow's first one).
        end = self.end_active
        if ts - end > activity_timeout:
            if end > self.start_active:
                if self.active is None:
                    self.active = []
                self.active.append(end - self.start_active)
            if self.idle is None:
                self.idle = []
            self.idle.append(ts - end)
            self.start_active = ts
        self.end_active = ts
        # Flow inter-arrival time.
        self.flow_iat.add(ts - self.last_us)
        self.last_us = ts
        self._count(p, fwd, ts, hdr, payload, True)
        # TCP termination state machine (FIN, FIN, ACK -> ready; RST -> ready).
        if self.protocol == TCP:
            flags = p.tcp_flags
            if flags & FIN:
                if self.state == _OPEN:
                    self.state = _FIRST_FIN
                elif self.state == _FIRST_FIN and self.fwd_fin > 0 and self.bwd_fin > 0:
                    self.state = _SECOND_FIN
            elif flags & RST:
                if self.state != _READY:
                    self.state = _READY
                    self.ready_reason = "rst"
            elif flags & ACK and self.state == _SECOND_FIN:
                self.state = _READY
                self.ready_reason = "fin"

    def _count(self, p: PacketInfo, fwd: bool, ts: int, hdr: int, payload: int, not_first: bool) -> None:
        flags = p.tcp_flags
        self.all_len.add(payload)
        if fwd:
            self.fwd_len.add(payload)
            self.fwd_hdr += hdr
            if self.fwd_last_us is not None:
                self.fwd_iat.add(ts - self.fwd_last_us)
            self.fwd_last_us = ts
            if not_first:
                if hdr < self.fwd_seg_min:
                    self.fwd_seg_min = hdr
                if payload >= 1:
                    self.fwd_act_data += 1
            if flags:
                if flags & PSH:
                    self.fwd_psh += 1
                if flags & URG:
                    self.fwd_urg += 1
                if not_first:                             # per-direction RST/FIN skip the first packet
                    if flags & RST:
                        self.fwd_rst += 1
                    if flags & FIN:
                        self.fwd_fin += 1
        else:
            self.bwd_len.add(payload)
            self.bwd_hdr += hdr
            if self.bwd_last_us is not None:
                self.bwd_iat.add(ts - self.bwd_last_us)
            self.bwd_last_us = ts
            if self.protocol == TCP:
                self.bwd_last_win = p.tcp_window or 0     # LAST backward window (CIC quirk)
            if flags:
                if flags & PSH:
                    self.bwd_psh += 1
                if flags & URG:
                    self.bwd_urg += 1
                if not_first:
                    if flags & RST:
                        self.bwd_rst += 1
                    if flags & FIN:
                        self.bwd_fin += 1
        if flags:
            if flags & FIN:
                self.n_fin += 1
            if flags & SYN:
                self.n_syn += 1
            if flags & RST:
                self.n_rst += 1
            if flags & PSH:
                self.n_psh += 1
            if flags & ACK:
                self.n_ack += 1
            if flags & URG:
                self.n_urg += 1
            if flags & CWR:
                self.n_cwr += 1
            if flags & ECE:
                self.n_ece += 1

    @property
    def n_packets(self) -> int:
        return self.fwd_len.n + self.bwd_len.n

    # -- feature computation --------------------------------------------------
    def features(self, absent_init_win: int) -> dict[str, float]:
        fl, bl, al = self.fwd_len, self.bwd_len, self.all_len
        fp, bp = fl.n, bl.n
        n = fp + bp
        dur = self.last_us - self.start_us
        secs = dur / 1e6

        def rate(x: float) -> float:
            return x / secs if dur > 0 else 0.0

        if self.protocol == TCP:
            if fp == 0:
                fwd_win = absent_init_win
            else:
                fwd_win = self.fwd_init_win if self.first_is_fwd else 0
            bwd_win = self.bwd_last_win if (bp and self.bwd_last_win is not None) else absent_init_win
            tcp_time = self.last_us - self.conn_start_us
        else:
            fwd_win = bwd_win = absent_init_win
            tcp_time = 0
        a_mean, a_std, a_max, a_min = _list_stats(self.active)
        i_mean, i_std, i_max, i_min = _list_stats(self.idle)
        fi, wi, bi = self.flow_iat, self.fwd_iat, self.bwd_iat
        raw = {
            "Dst Port": self.dst_port,
            "Protocol": self.protocol,
            "Flow Duration": dur,
            "Total Fwd Packet": fp,
            "Total Bwd packets": bp,
            "Total Length of Fwd Packet": fl.total,
            "Total Length of Bwd Packet": bl.total,
            "Fwd Packet Length Max": fl.max,
            "Fwd Packet Length Min": fl.min,
            "Fwd Packet Length Mean": fl.mean,
            "Fwd Packet Length Std": fl.std,
            "Bwd Packet Length Max": bl.max,
            "Bwd Packet Length Min": bl.min,
            "Bwd Packet Length Mean": bl.mean,
            "Bwd Packet Length Std": bl.std,
            "Flow Bytes/s": rate(fl.total + bl.total),
            "Flow Packets/s": rate(n),
            "Flow IAT Mean": fi.mean,
            "Flow IAT Std": fi.std,
            "Flow IAT Max": fi.max,
            "Flow IAT Min": fi.min,
            "Fwd IAT Total": wi.total,
            "Fwd IAT Mean": wi.mean,
            "Fwd IAT Std": wi.std,
            "Fwd IAT Max": wi.max,
            "Fwd IAT Min": wi.min,
            "Bwd IAT Total": bi.total,
            "Bwd IAT Mean": bi.mean,
            "Bwd IAT Std": bi.std,
            "Bwd IAT Max": bi.max,
            "Bwd IAT Min": bi.min,
            "Fwd PSH Flags": self.fwd_psh,
            "Bwd PSH Flags": self.bwd_psh,
            "Fwd URG Flags": self.fwd_urg,
            "Bwd URG Flags": self.bwd_urg,
            "Fwd RST Flags": self.fwd_rst,
            "Bwd RST Flags": self.bwd_rst,
            "Fwd Header Length": _int16(self.fwd_hdr),     # 16-bit overflow of the reference tool
            "Bwd Header Length": _int16(self.bwd_hdr),
            "Fwd Packets/s": rate(fp),
            "Bwd Packets/s": rate(bp),
            "Packet Length Min": al.min,
            "Packet Length Max": al.max,
            "Packet Length Mean": al.mean,
            "Packet Length Std": al.std,
            "Packet Length Variance": al.variance,
            "FIN Flag Count": self.n_fin,
            "SYN Flag Count": self.n_syn,
            "RST Flag Count": self.n_rst,
            "PSH Flag Count": self.n_psh,
            "ACK Flag Count": self.n_ack,
            "URG Flag Count": self.n_urg,
            "CWR Flag Count": self.n_cwr,
            "ECE Flag Count": self.n_ece,
            "Down/Up Ratio": bp / fp if fp else 0.0,
            "Average Packet Size": al.mean,
            "Fwd Segment Size Avg": fl.mean,
            "Bwd Segment Size Avg": bl.mean,
            "FWD Init Win Bytes": fwd_win,
            "Bwd Init Win Bytes": bwd_win,
            "Fwd Act Data Pkts": self.fwd_act_data,
            "Fwd Seg Size Min": self.fwd_seg_min,
            "Active Mean": a_mean,
            "Active Std": a_std,
            "Active Max": a_max,
            "Active Min": a_min,
            "Idle Mean": i_mean,
            "Idle Std": i_std,
            "Idle Max": i_max,
            "Idle Min": i_min,
            "ICMP Code": self.icmp_code,
            "ICMP Type": self.icmp_type,
            "Total TCP Flow Time": tcp_time,
        }
        # Schema order + finite floats (contract: non-finite -> 0).
        return {name: _finite(float(raw[name])) for name in FLOW_FEATURES}

    def record(self, reason: str, absent_init_win: int) -> FlowRecord:
        return FlowRecord(
            src_ip=self.src_ip, dst_ip=self.dst_ip, src_port=self.src_port, dst_port=self.dst_port,
            protocol=self.protocol, first_ts_us=self.start_us, last_ts_us=self.last_us,
            features=self.features(absent_init_win), close_reason=reason,
        )


def _icmp_changed(p: PacketInfo, flow: _Flow) -> bool:
    """CIC rule: a new ICMP flow starts when BOTH the type and the code differ from the flow's."""
    p_type = -1 if p.icmp_type is None else p.icmp_type
    p_code = -1 if p.icmp_code is None else p.icmp_code
    return p_type != flow.icmp_type and p_code != flow.icmp_code


@dataclass(slots=True)
class _Continuation:
    """What we remember about a TCP/UDP flow emitted early (linger / idle / eviction) - see point 10."""

    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    conn_start_us: int
    last_us: int
    terminated: bool                  # the TCP connection had reached "ready for termination"


class FlowMeter:
    """Turns a time-ordered stream of :class:`PacketInfo` into CIC flow records.

    Not thread-safe: one thread at a time (the live sensor serialises calls
    with a lock). Every public method returns the list of flows it completed.

    Parameters (all times in microseconds):
        flow_timeout_us:     a packet arriving more than this after the flow
                             start cuts the flow (CIC: 120 s).
        activity_timeout_us: silence threshold separating active/idle periods (CIC: 5 s).
        idle_timeout_us:     live only - emit a flow silent for this long
                             (``None`` = never, like offline CICFlowMeter).
        close_linger_us:     live only - how long a FIN/RST-terminated flow stays
                             open for late packets (0 = emit at once).
        max_flows:           memory bound on active flows (least recently active is evicted).
        min_packets:         smaller flows are discarded (CIC datasets: 2).
        absent_init_win:     Init Win value when a direction has no TCP packet (contract: -1).
        max_continuations:   memory bound of the continuation tombstones.
    """

    def __init__(
        self,
        *,
        flow_timeout_us: int = FLOW_TIMEOUT_US,
        activity_timeout_us: int = ACTIVITY_TIMEOUT_US,
        idle_timeout_us: int | None = DEFAULT_IDLE_TIMEOUT_US,
        close_linger_us: int = DEFAULT_CLOSE_LINGER_US,
        max_flows: int = DEFAULT_MAX_FLOWS,
        min_packets: int = 2,
        absent_init_win: int = INIT_WIN_ABSENT,
        max_continuations: int = DEFAULT_MAX_CONTINUATIONS,
    ) -> None:
        if max_flows < 1:
            raise ValueError("max_flows must be >= 1")
        self.flow_timeout_us = int(flow_timeout_us)
        self.activity_timeout_us = int(activity_timeout_us)
        self.idle_timeout_us = None if idle_timeout_us is None else int(idle_timeout_us)
        self.close_linger_us = int(close_linger_us)
        self.max_flows = int(max_flows)
        self.min_packets = int(min_packets)
        self.absent_init_win = int(absent_init_win)
        self.max_continuations = int(max_continuations)
        # Active flows in "least recently active first" order (LRU): O(1) idle expiry and eviction.
        self._flows: OrderedDict[tuple, _Flow] = OrderedDict()
        self._closing: dict[tuple, _Flow] = {}        # flows ready for termination (FIN/RST seen)
        self._conts: OrderedDict[tuple, _Continuation] = OrderedDict()
        # counters
        self.packets = 0
        self.ignored_packets = 0
        self.flows_emitted = 0
        self.flows_dropped_small = 0
        self.flows_evicted = 0

    # -- public API -------------------------------------------------------------
    @property
    def active_flows(self) -> int:
        return len(self._flows)

    def stats(self) -> dict[str, int]:
        return {
            "packets": self.packets,
            "ignored_packets": self.ignored_packets,
            "flows_emitted": self.flows_emitted,
            "flows_dropped_small": self.flows_dropped_small,
            "flows_evicted": self.flows_evicted,
            "active_flows": len(self._flows),
            "closing_flows": len(self._closing),
            "continuations": len(self._conts),
        }

    def add_packet(self, p: PacketInfo) -> list[FlowRecord]:
        """Account one packet; return the flows this packet completed (often empty)."""
        out: list[FlowRecord] = []
        self.packets += 1
        proto = p.protocol
        if proto == TCP or proto == UDP:
            sport, dport = p.src_port, p.dst_port
            hdr, payload = p.transport_header_len, p.payload_len
        elif proto == ICMP:
            sport = dport = 0               # CIC: ICMP flows have no ports
            hdr = payload = 0               # CIC: ICMP header/payload count as 0 bytes
        else:
            self.ignored_packets += 1
            return out
        src, dst = p.src_ip, p.dst_ip
        flows = self._flows
        key = (src, sport, dst, dport, proto)
        flow = flows.get(key)
        if flow is None:
            rkey = (dst, dport, src, sport, proto)
            flow = flows.get(rkey)
            if flow is not None:
                key = rkey
        ts = p.ts_us
        if flow is None:
            self._open(p, src, sport, dst, dport, proto, ts, hdr, payload)
        else:
            if ts < flow.last_us:           # clock went backwards: treat as simultaneous
                ts = flow.last_us
            if ts - flow.start_us > self.flow_timeout_us:
                # 120 s after the flow start: this packet starts the next flow.
                reason = flow.ready_reason if flow.state == _READY else "timeout"
                self._cut(flow, reason, p, src, sport, dst, dport, proto, ts, hdr, payload, out)
            elif flow.state == _READY and p.tcp_flags & SYN:
                # A SYN on a terminated connection: the 5-tuple is being reused.
                self._cut(flow, flow.ready_reason, p, src, sport, dst, dport, proto, ts, hdr, payload, out)
            elif proto == ICMP and _icmp_changed(p, flow):
                self._close(flow, "icmp_change", out)
                self._start_fresh(p, src, sport, dst, dport, proto, ts, hdr, payload)
            else:
                fwd = src == flow.src_ip and sport == flow.src_port
                flow.add(p, fwd, ts, hdr, payload, self.activity_timeout_us)
                flows.move_to_end(key)
                if flow.state == _READY:
                    if self.close_linger_us <= 0:
                        self._close(flow, flow.ready_reason, out)
                    else:
                        self._closing[key] = flow
        if len(flows) > self.max_flows:
            self._evict(out)
        return out

    def expire(self, now_us: int) -> list[FlowRecord]:
        """Emit the flows that are finished at time ``now_us`` (call it about once per second).

        * terminated flows (FIN/RST) silent for more than ``close_linger_us``;
        * flows silent for more than ``idle_timeout_us``.
        """
        out: list[FlowRecord] = []
        if self._closing:
            linger = self.close_linger_us
            for flow in list(self._closing.values()):
                if now_us - flow.last_us > linger:
                    self._close(flow, flow.ready_reason, out, tombstone=True)
        if self.idle_timeout_us is not None and self._flows:
            limit = now_us - self.idle_timeout_us
            stale = []
            for flow in self._flows.values():   # least recently active first
                if flow.last_us >= limit:
                    break
                stale.append(flow)
            for flow in stale:
                self._close(flow, "idle", out, tombstone=True)
        return out

    def flush_all(self) -> list[FlowRecord]:
        """Emit every remaining flow (end of capture). The meter is empty afterwards."""
        out: list[FlowRecord] = []
        for flow in list(self._flows.values()):
            self._close(flow, flow.ready_reason or "flush", out)
        self._closing.clear()
        self._conts.clear()
        return out

    # -- internals ---------------------------------------------------------------
    def _continues(self, terminated: bool, last_us: int, p: PacketInfo, proto: int, ts: int) -> bool:
        """Does the packet that replaces a cut flow continue the same conversation?

        TCP: a new connection (fresh flow) only when the old one was terminated
        (FIN/FIN/ACK or RST) AND the packet is a pure SYN; anything else - a
        timeout in the middle of a connection, a late packet, a SYN-ACK - keeps
        the orientation and the connection start [verified on data: on the 5
        days, terminated + non-SYN packet always continues; terminated + SYN
        restarts fresh unless the new flow starts with the server's SYN-ACK].
        UDP: continues when the gap since the last packet is <= the flow timeout.
        """
        if proto == TCP:
            return not (terminated and (p.tcp_flags & (SYN | ACK)) == SYN)
        if proto == UDP:
            return ts - last_us <= self.flow_timeout_us
        return False

    def _open(self, p: PacketInfo, src: str, sport: int, dst: str, dport: int, proto: int,
              ts: int, hdr: int, payload: int) -> None:
        """First packet of a 5-tuple with no active flow: continuation of an early-emitted flow, or a new one."""
        cont = None
        if self._conts:
            cont = self._conts.pop((src, sport, dst, dport, proto), None)
            if cont is None:
                cont = self._conts.pop((dst, dport, src, sport, proto), None)
        if cont is not None and self._continues(cont.terminated, cont.last_us, p, proto, ts):
            self._start(p, cont.src_ip, cont.src_port, cont.dst_ip, cont.dst_port, proto, ts,
                        cont.conn_start_us, src, sport, hdr, payload)
        else:
            self._start_fresh(p, src, sport, dst, dport, proto, ts, hdr, payload)

    def _start_fresh(self, p: PacketInfo, src: str, sport: int, dst: str, dport: int, proto: int,
                     ts: int, hdr: int, payload: int) -> None:
        if proto == TCP and (p.tcp_flags & (SYN | ACK)) == (SYN | ACK):
            # The flow starts with the server's SYN-ACK: the client (its destination) is "forward".
            self._start(p, dst, dport, src, sport, proto, ts, ts, src, sport, hdr, payload)
        else:
            self._start(p, src, sport, dst, dport, proto, ts, ts, src, sport, hdr, payload)

    def _start(self, p: PacketInfo, f_src: str, f_sport: int, f_dst: str, f_dport: int, proto: int, ts: int,
               conn_start_us: int, pkt_src: str, pkt_sport: int, hdr: int, payload: int) -> None:
        key = (f_src, f_sport, f_dst, f_dport, proto)
        flow = _Flow(key, f_src, f_sport, f_dst, f_dport, proto, ts, conn_start_us)
        flow.first_packet(p, pkt_src == f_src and pkt_sport == f_sport, hdr, payload)
        self._flows[key] = flow

    def _cut(self, flow: _Flow, reason: str, p: PacketInfo, src: str, sport: int, dst: str, dport: int,
             proto: int, ts: int, hdr: int, payload: int, out: list[FlowRecord]) -> None:
        """Close ``flow``; the current packet starts the next flow (continuation or fresh)."""
        self._close(flow, reason, out)
        if self._continues(flow.state == _READY, flow.last_us, p, proto, ts):
            # Same conversation: keep the orientation and the connection start.
            self._start(p, flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port, proto, ts,
                        flow.conn_start_us, src, sport, hdr, payload)
        else:
            self._start_fresh(p, src, sport, dst, dport, proto, ts, hdr, payload)

    def _close(self, flow: _Flow, reason: str, out: list[FlowRecord], tombstone: bool = False) -> None:
        key = flow.key
        if self._flows.get(key) is flow:
            del self._flows[key]
        if self._closing.get(key) is flow:
            del self._closing[key]
        if flow.n_packets >= self.min_packets:
            out.append(flow.record(reason, self.absent_init_win))
            self.flows_emitted += 1
        else:
            self.flows_dropped_small += 1
        if tombstone and flow.protocol in (TCP, UDP) and self.max_continuations > 0:
            self._conts[key] = _Continuation(flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port,
                                             flow.conn_start_us, flow.last_us, flow.state == _READY)
            self._conts.move_to_end(key)
            while len(self._conts) > self.max_continuations:
                self._conts.popitem(last=False)

    def _evict(self, out: list[FlowRecord]) -> None:
        while len(self._flows) > self.max_flows:
            flow = next(iter(self._flows.values()))
            self.flows_evicted += 1
            self._close(flow, "evicted", out, tombstone=True)


def flows_from_packets(packets: Iterable[PacketInfo], **meter_options: Any) -> list[FlowRecord]:
    """Run a whole packet sequence through a fresh :class:`FlowMeter` and flush it.

    Handy for tests, notebooks and offline processing. Expiry by linger / idle
    timeout is evaluated on packet timestamps, so the result does not depend on
    the wall clock.
    """
    meter = FlowMeter(**meter_options)
    out: list[FlowRecord] = []
    last_expire: int | None = None
    for p in packets:
        out.extend(meter.add_packet(p))
        if last_expire is None or p.ts_us - last_expire >= 1_000_000:
            out.extend(meter.expire(p.ts_us))
            last_expire = p.ts_us
    out.extend(meter.flush_all())
    return out
