"""Tests of the network-plane sensor: CIC flow meter, frame parser, live loopback sensor, replay.

Run from the project root:
    .\\.venv\\Scripts\\python.exe -m pytest tests\\test_flow.py -q

Expected values are derived by hand from the packet lists written in each
test (per-packet payloads, gaps ...); the reference semantics are documented
in aegis/features/flow.py.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import math
import random
import socket
import statistics
import struct
import threading
import time
import zipfile
from pathlib import Path

import pytest

from aegis.core.models import FlowEvent
from aegis.core.safety import UnsafeTargetError, assert_loopback_bind, assert_loopback_ip
from aegis.features.flow import (
    ACK, CWR, ECE, FIN, PSH, RST, SYN, FlowMeter, PacketInfo, RunningStats,
    cic_row_to_features, flows_from_packets, sanitize_features,
)
from aegis.features.flow_schema import FLOW_FEATURES
from aegis.idps.flow_replay import EndpointSynthesizer, cic_label_to_class, replay_cic_csv, replay_prepared
from aegis.idps.flow_sensor import DLT_EN10MB, DLT_NULL, FlowSensor, parse_frame

ROOT = Path(__file__).resolve().parent.parent
CIC_ZIP = ROOT / "data" / "public" / "cicids2017_improved" / "CICIDS2017_improved.zip"
T0 = 1_700_000_000_000_000                    # an epoch in microseconds
C, S = ("10.0.0.1", 40000), ("10.0.0.2", 80)  # client, server
SEC = 1_000_000


def tcp(t: int, from_client: bool, flags: int, payload: int = 0, hdr: int = 20, win: int = 229) -> PacketInfo:
    (src, sport), (dst, dport) = (C, S) if from_client else (S, C)
    return PacketInfo(T0 + t, src, dst, sport, dport, 6, 20, hdr, payload, flags, win)


def udp(t: int, from_client: bool, payload: int) -> PacketInfo:
    if from_client:
        return PacketInfo(T0 + t, C[0], S[0], 53000, 53, 17, 20, 8, payload)
    return PacketInfo(T0 + t, S[0], C[0], 53, 53000, 17, 20, 8, payload)


def icmp(t: int, from_client: bool, itype: int, code: int) -> PacketInfo:
    src, dst = (C[0], S[0]) if from_client else (S[0], C[0])
    return PacketInfo(T0 + t, src, dst, 0, 0, 1, 20, 8, 56, icmp_type=itype, icmp_code=code)


def feed(meter: FlowMeter, packets: list[PacketInfo]) -> list:
    out = []
    for p in packets:
        out.extend(meter.add_packet(p))
    return out


def approx(x: float) -> object:
    return pytest.approx(x, rel=1e-9, abs=1e-9)


# ---------------------------------------------------------------------------
# Flow meter: hand-computed flows
# ---------------------------------------------------------------------------
def test_tcp_handshake_data_and_fin_teardown_hand_computed() -> None:
    packets = [
        tcp(0, True, SYN, hdr=32, win=29200),          # client SYN (options -> 32-byte header)
        tcp(100, False, SYN | ACK, hdr=32, win=28960),
        tcp(200, True, ACK),
        tcp(1000, True, PSH | ACK, 100),                 # request: 100 bytes
        tcp(1500, False, ACK, win=227),
        tcp(3000, False, PSH | ACK, 500, win=227),       # response: 500 bytes
        tcp(3100, True, ACK),
        tcp(5000, True, FIN | ACK),
        tcp(5100, False, FIN | ACK, win=227),
        tcp(5200, True, ACK),                            # final ACK -> ready for termination
    ]
    meter = FlowMeter(close_linger_us=0)                 # emit as soon as the connection is closed
    records = feed(meter, packets)
    assert len(records) == 1 and meter.active_flows == 0
    r = records[0]
    f = r.features
    assert list(f) == FLOW_FEATURES
    assert (r.src_ip, r.src_port, r.dst_ip, r.dst_port, r.protocol) == (C[0], C[1], S[0], S[1], 6)
    assert r.close_reason == "fin" and r.first_ts_us == T0 and r.last_ts_us == T0 + 5200
    fwd_len, bwd_len = [0, 0, 100, 0, 0, 0], [0, 0, 500, 0]
    flow_iat = [100, 100, 800, 500, 1500, 100, 1900, 100, 100]
    fwd_iat, bwd_iat = [200, 800, 2100, 1900, 200], [1400, 1500, 2100]
    expected = {
        "Dst Port": 80, "Protocol": 6, "Flow Duration": 5200,
        "Total Fwd Packet": 6, "Total Bwd packets": 4,
        "Total Length of Fwd Packet": 100, "Total Length of Bwd Packet": 500,
        "Fwd Packet Length Max": 100, "Fwd Packet Length Min": 0,
        "Fwd Packet Length Mean": statistics.mean(fwd_len), "Fwd Packet Length Std": statistics.stdev(fwd_len),
        "Bwd Packet Length Max": 500, "Bwd Packet Length Min": 0,
        "Bwd Packet Length Mean": 125, "Bwd Packet Length Std": statistics.stdev(bwd_len),
        "Flow Bytes/s": 600 / 0.0052, "Flow Packets/s": 10 / 0.0052,
        "Flow IAT Mean": 5200 / 9, "Flow IAT Std": statistics.stdev(flow_iat), "Flow IAT Max": 1900, "Flow IAT Min": 100,
        "Fwd IAT Total": 5200, "Fwd IAT Mean": 1040, "Fwd IAT Std": statistics.stdev(fwd_iat),
        "Fwd IAT Max": 2100, "Fwd IAT Min": 200,
        "Bwd IAT Total": 5000, "Bwd IAT Mean": 5000 / 3, "Bwd IAT Std": statistics.stdev(bwd_iat),
        "Bwd IAT Max": 2100, "Bwd IAT Min": 1400,
        "Fwd PSH Flags": 1, "Bwd PSH Flags": 1, "Fwd URG Flags": 0, "Bwd URG Flags": 0,
        "Fwd RST Flags": 0, "Bwd RST Flags": 0,
        "Fwd Header Length": 32 + 5 * 20, "Bwd Header Length": 32 + 3 * 20,   # transport headers only
        "Fwd Packets/s": 6 / 0.0052, "Bwd Packets/s": 4 / 0.0052,
        "Packet Length Min": 0, "Packet Length Max": 500, "Packet Length Mean": 60,
        "Packet Length Std": statistics.stdev(fwd_len + bwd_len), "Packet Length Variance": statistics.variance(fwd_len + bwd_len),
        "FIN Flag Count": 2, "SYN Flag Count": 2, "RST Flag Count": 0, "PSH Flag Count": 2, "ACK Flag Count": 9,
        "URG Flag Count": 0, "CWR Flag Count": 0, "ECE Flag Count": 0,
        "Down/Up Ratio": 4 / 6, "Average Packet Size": 60,
        "Fwd Segment Size Avg": statistics.mean(fwd_len), "Bwd Segment Size Avg": 125,
        "FWD Init Win Bytes": 29200,          # window of the client's SYN
        "Bwd Init Win Bytes": 227,            # CIC quirk: window of the LAST backward packet, not of the SYN-ACK
        "Fwd Act Data Pkts": 1, "Fwd Seg Size Min": 20,
        "Active Mean": 0, "Active Std": 0, "Active Max": 0, "Active Min": 0,       # never idle > 5 s
        "Idle Mean": 0, "Idle Std": 0, "Idle Max": 0, "Idle Min": 0,
        "ICMP Code": -1, "ICMP Type": -1, "Total TCP Flow Time": 5200,
    }
    assert set(expected) == set(FLOW_FEATURES)
    for name, value in expected.items():
        assert f[name] == approx(value), name


def test_rst_termination_linger_late_packets_and_port_reuse() -> None:
    meter = FlowMeter(close_linger_us=SEC)
    assert feed(meter, [tcp(0, True, SYN, hdr=32, win=1024), tcp(50, False, RST | ACK, win=0)]) == []
    assert meter.expire(T0 + SEC // 2) == []                       # still lingering
    assert feed(meter, [tcp(80, False, RST | ACK, win=0)]) == []    # late RST is merged, not a new flow
    records = meter.expire(T0 + 80 + SEC + 1)
    assert len(records) == 1
    f = records[0].features
    assert records[0].close_reason == "rst"
    assert (f["Total Fwd Packet"], f["Total Bwd packets"]) == (1, 2)
    assert (f["RST Flag Count"], f["Bwd RST Flags"], f["Fwd RST Flags"]) == (2, 2, 0)
    assert (f["FWD Init Win Bytes"], f["Bwd Init Win Bytes"], f["Fwd Seg Size Min"]) == (1024, 0, 32)
    # Same 5-tuple reused: a pure SYN after a terminated connection starts a FRESH flow ...
    assert feed(meter, [tcp(5 * SEC, True, SYN, hdr=32), tcp(5 * SEC + 40, False, RST | ACK, win=0)]) == []
    # ... and a new SYN while that flow is terminated cuts it immediately.
    records = feed(meter, [tcp(5 * SEC + 500_000, True, SYN, hdr=32)])
    assert len(records) == 1 and records[0].close_reason == "rst"
    f = records[0].features
    assert f["Flow Duration"] == 40 and f["Total TCP Flow Time"] == 40        # fresh connection
    assert meter.active_flows == 1


def test_rst_of_the_first_packet_is_not_counted_per_direction() -> None:
    # Capture reordering seen in CIC-IDS2017 (friday): the server's RST-ACK is captured before the probe SYN.
    records = flows_from_packets([tcp(0, False, RST | ACK, win=0), tcp(2, True, SYN, hdr=24, win=1024)])
    assert len(records) == 1
    f = records[0].features
    assert records[0].src_ip == S[0]                                   # first packet = forward
    assert (f["RST Flag Count"], f["Fwd RST Flags"], f["Bwd RST Flags"]) == (1, 0, 0)
    assert (f["SYN Flag Count"], f["ACK Flag Count"]) == (1, 1)
    assert (f["FWD Init Win Bytes"], f["Bwd Init Win Bytes"]) == (0, 1024)


def test_udp_flow_first_packet_not_counted_in_act_data() -> None:
    records = flows_from_packets([udp(0, True, 40), udp(300, False, 120), udp(1300, True, 40)])
    assert len(records) == 1
    f = records[0].features
    assert (f["Protocol"], f["Dst Port"]) == (17, 53)
    assert (f["Total Fwd Packet"], f["Total Bwd packets"]) == (2, 1)
    assert f["Fwd Act Data Pkts"] == 1                                 # 2 data packets, the first is not counted
    assert (f["Fwd Header Length"], f["Bwd Header Length"], f["Fwd Seg Size Min"]) == (16, 8, 8)
    assert (f["FWD Init Win Bytes"], f["Bwd Init Win Bytes"]) == (0, 0)     # contract: no TCP packet -> 0 (as in CIC)
    assert (f["ICMP Code"], f["ICMP Type"], f["Total TCP Flow Time"]) == (-1, -1, 0)
    assert f["Flow Bytes/s"] == approx(200 / 0.0013)
    assert f["Down/Up Ratio"] == approx(0.5)


def test_icmp_echo_flow_and_type_code_change() -> None:
    meter = FlowMeter()
    assert feed(meter, [icmp(0, True, 8, 0), icmp(400, False, 0, 0)]) == []    # request + reply: one flow
    records = feed(meter, [icmp(1000, True, 3, 3)])                            # type AND code differ -> new flow
    assert len(records) == 1 and records[0].close_reason == "icmp_change"
    f = records[0].features
    assert (f["ICMP Type"], f["ICMP Code"], f["Dst Port"], f["Protocol"]) == (8, 0, 0, 1)
    assert (f["Total Fwd Packet"], f["Total Bwd packets"]) == (1, 1)
    assert (f["Total Length of Fwd Packet"], f["Fwd Header Length"], f["Fwd Seg Size Min"]) == (0, 0, 0)
    assert meter.flows_dropped_small == 0 and meter.active_flows == 1
    assert meter.flush_all() == [] and meter.flows_dropped_small == 1      # the lone type-3 packet


def test_active_and_idle_periods() -> None:
    times = [0, 1, 2, 10, 10.5, 20, 21]          # seconds; 5 s activity timeout
    records = flows_from_packets([udp(int(t * SEC), i % 2 == 0, 10) for i, t in enumerate(times)])
    f = records[0].features
    active, idle = [2 * SEC, SEC // 2], [8 * SEC, 9.5 * SEC]   # the last active period (20 -> 21 s) is never recorded
    assert (f["Active Mean"], f["Active Max"], f["Active Min"]) == (statistics.mean(active), 2 * SEC, SEC // 2)
    assert f["Active Std"] == approx(statistics.stdev(active))
    assert (f["Idle Mean"], f["Idle Max"], f["Idle Min"]) == (statistics.mean(idle), 9.5 * SEC, 8 * SEC)
    assert f["Idle Std"] == approx(statistics.stdev(idle))
    assert f["Flow Duration"] == 21 * SEC


def test_reversed_first_packet() -> None:
    # A flow first seen through the server's SYN-ACK: the client is still "forward".
    records = flows_from_packets([tcp(0, False, SYN | ACK, hdr=32, win=28960), tcp(70, True, ACK, win=229)])
    f = records[0].features
    assert (records[0].src_ip, records[0].dst_port) == (C[0], 80)
    assert (f["Total Fwd Packet"], f["Total Bwd packets"]) == (1, 1)
    assert (f["Fwd Seg Size Min"], f["FWD Init Win Bytes"], f["Bwd Init Win Bytes"]) == (0, 0, 28960)
    # Any other first packet defines the forward direction, even if it comes from the server.
    records = flows_from_packets([tcp(0, False, PSH | ACK, 300), tcp(90, True, ACK)])
    assert (records[0].src_ip, records[0].src_port, records[0].dst_port) == (S[0], 80, C[1])
    assert records[0].features["Fwd Act Data Pkts"] == 0


def test_flow_timeout_cut_and_continuation() -> None:
    packets = [tcp(0, True, SYN, hdr=32, win=64240), tcp(100, False, SYN | ACK, hdr=32), tcp(200, True, ACK)]
    packets += [tcp(k * 10 * SEC, k % 2 == 0, PSH | ACK, 10) for k in range(1, 26)]   # one packet / 10 s until 250 s
    meter = FlowMeter(idle_timeout_us=None)
    records = feed(meter, packets) + meter.flush_all()
    assert [r.close_reason for r in records] == ["timeout", "flush"]
    first, second = records
    assert first.features["Flow Duration"] == 120 * SEC                       # last packet before the 130 s cut
    assert second.first_ts_us == T0 + 130 * SEC
    assert (second.src_ip, second.src_port) == C                               # orientation kept
    f = second.features
    assert f["Flow Duration"] == 120 * SEC
    assert f["Total TCP Flow Time"] == 250 * SEC                               # since the connection start
    assert (f["Fwd Seg Size Min"], f["FWD Init Win Bytes"]) == (0, 0)           # first packet came from the server
    assert f["SYN Flag Count"] == 0


def test_idle_timeout_then_continuation_from_tombstone() -> None:
    meter = FlowMeter(idle_timeout_us=30 * SEC)
    feed(meter, [tcp(0, True, SYN, hdr=32), tcp(100, False, SYN | ACK, hdr=32), tcp(200, True, ACK),
                 tcp(SEC, True, PSH | ACK, 50)])
    assert meter.expire(T0 + 20 * SEC) == []
    records = meter.expire(T0 + 32 * SEC)
    assert len(records) == 1 and records[0].close_reason == "idle"
    feed(meter, [tcp(50 * SEC, False, PSH | ACK, 80), tcp(50 * SEC + 10, True, ACK)])
    records = meter.flush_all()
    assert len(records) == 1
    r = records[0]
    assert (r.src_ip, r.src_port) == C                                         # continuation keeps the client as forward
    assert r.features["Total TCP Flow Time"] == 50 * SEC + 10
    assert r.features["Flow Duration"] == 10


def test_bounded_memory_evicts_least_recently_active_flows() -> None:
    meter = FlowMeter(max_flows=50)
    emitted = []
    for i in range(500):
        client = (f"10.9.{i // 200}.{i % 200 + 1}", 30000 + i)
        for t, (a, b), flags in ((2 * i, (client, S), SYN), (2 * i + 1, (S, client), SYN | ACK)):
            emitted += meter.add_packet(PacketInfo(T0 + t, a[0], b[0], a[1], b[1], 6, 20, 32, 0, flags, 1000))
        assert meter.active_flows <= 50
    assert meter.flows_evicted == 450 and len(emitted) == 450
    assert all(r.close_reason == "evicted" for r in emitted)
    assert len(meter.flush_all()) == 50


def test_header_length_wraps_like_a_signed_16_bit_counter() -> None:
    # 2,000 forward packets x 20-byte headers = 40,000 bytes -> stored as 40,000 - 65,536 by the reference tool
    packets = [tcp(0, True, SYN, hdr=32), tcp(10, False, SYN | ACK, hdr=32)]
    packets += [tcp(100 + k, True, ACK) for k in range(1999)]
    f = flows_from_packets(packets)[0].features
    assert f["Total Fwd Packet"] == 2000
    assert f["Fwd Header Length"] == 32 + 1999 * 20 - 65536
    assert f["Bwd Header Length"] == 32
    packets += [tcp(5000 + k, True, ACK) for k in range(1300)]     # 66,012 bytes -> wraps to a small positive value
    assert flows_from_packets(packets)[0].features["Fwd Header Length"] == 32 + 3299 * 20 - 65536


def test_single_packet_flows_are_not_emitted_by_default() -> None:
    assert flows_from_packets([tcp(0, True, SYN, hdr=32)]) == []
    records = flows_from_packets([tcp(0, True, SYN, hdr=32)], min_packets=1)
    assert len(records) == 1 and records[0].features["Total Fwd Packet"] == 1


def test_out_of_order_timestamps_never_give_negative_iat() -> None:
    records = flows_from_packets([udp(1000, True, 10), udp(400, False, 10), udp(1200, True, 10)])
    f = records[0].features
    assert f["Flow IAT Min"] >= 0 and f["Bwd IAT Min"] >= 0 and f["Flow Duration"] == 200


def test_ecn_flags_and_flow_event_conversion() -> None:
    records = flows_from_packets([tcp(0, True, SYN | ECE | CWR, hdr=40), tcp(30, False, SYN | ACK | ECE, hdr=40)])
    f = records[0].features
    assert (f["CWR Flag Count"], f["ECE Flag Count"], f["SYN Flag Count"]) == (1, 2, 2)
    ev = records[0].to_flow_event(source="live")
    assert isinstance(ev, FlowEvent)
    assert (ev.src_ip, ev.dst_ip, ev.src_port, ev.dst_port, ev.protocol) == (C[0], S[0], C[1], 80, 6)
    assert ev.ts == T0 / 1e6 and ev.source == "live" and ev.truth_label is None
    assert list(ev.features) == FLOW_FEATURES
    assert all(isinstance(v, float) and math.isfinite(v) for v in ev.features.values())
    json.dumps(ev.to_dict())                                                  # serialisable for the capture file


def test_running_stats_matches_statistics_module() -> None:
    rng = random.Random(3)
    values = [rng.randrange(0, 10**8) for _ in range(1000)]
    rs = RunningStats()
    for v in values:
        rs.add(v)
    assert rs.n == 1000 and rs.total == sum(values) and (rs.min, rs.max) == (min(values), max(values))
    assert rs.mean == pytest.approx(statistics.mean(values), rel=1e-12)
    assert rs.std == pytest.approx(statistics.stdev(values), rel=1e-9)
    one = RunningStats()
    one.add(7)
    assert (one.mean, one.std, one.variance) == (7.0, 0.0, 0.0)


def test_meter_throughput_is_well_above_target() -> None:
    rng = random.Random(5)
    packets = []
    for i in range(1500):
        client = f"10.2.{i // 250}.{i % 250 + 1}"
        for k in range(20):
            frm = k % 2 == 0
            flags = SYN if k == 0 else (SYN | ACK if k == 1 else PSH | ACK)
            a, b = ((client, 50000), S) if frm else (S, (client, 50000))
            packets.append(PacketInfo(T0 + i * 7 + k * 13_000, a[0], b[0], a[1], b[1], 6, 20, 20, rng.randrange(0, 1400), flags, 500))
    packets.sort(key=lambda p: p.ts_us)
    best = 0.0
    for _ in range(3):
        meter = FlowMeter()
        t0 = time.perf_counter()
        for p in packets:
            meter.add_packet(p)
        meter.flush_all()
        best = max(best, len(packets) / (time.perf_counter() - t0))
    print(f"\nflow meter throughput: {best:,.0f} packets/s")
    assert best >= 20_000


# ---------------------------------------------------------------------------
# Raw frame parsing
# ---------------------------------------------------------------------------
def _ipv4(proto: int, src: str, dst: str, l4: bytes, total_len: int | None = None, frag: int = 0) -> bytes:
    total = 20 + len(l4) if total_len is None else total_len
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, frag, 64, proto, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    return header + l4


def _tcp_header(sport: int, dport: int, flags: int, window: int, options: bytes = b"") -> bytes:
    doff = (20 + len(options)) // 4
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, doff << 4, flags, window, 0, 0) + options


def test_parse_frame_loopback_tcp_with_options_and_header_only_capture() -> None:
    syn = _tcp_header(51000, 8000, SYN, 65535, b"\x02\x04\xff\xd7" + b"\x01" * 8)        # 32-byte header
    frame = b"\x02\x00\x00\x00" + _ipv4(6, "127.66.7.1", "127.0.0.1", syn)               # DLT_NULL, AF_INET
    p = parse_frame(frame, DLT_NULL, 1_700_000_000.123456)
    assert (p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.protocol) == ("127.66.7.1", "127.0.0.1", 51000, 8000, 6)
    assert (p.ip_header_len, p.transport_header_len, p.payload_len, p.tcp_flags, p.tcp_window) == (20, 32, 0, SYN, 65535)
    assert p.ts_us == 1_700_000_000_123_456
    # Header-only capture (small snaplen): the payload length comes from the IP total length.
    data = _tcp_header(8000, 51000, PSH | ACK, 512)
    frame = b"\x02\x00\x00\x00" + _ipv4(6, "127.0.0.1", "127.66.7.1", data, total_len=20 + 20 + 1460)
    assert parse_frame(frame, DLT_NULL, 0.0).payload_len == 1460


def test_parse_frame_ethernet_udp_icmp_ipv6_and_rejections() -> None:
    eth = b"\x00" * 12
    udp_dgram = struct.pack("!HHHH", 5353, 53, 18, 0) + b"0123456789"
    frame = eth + b"\x08\x00" + _ipv4(17, "127.0.1.5", "127.0.0.1", udp_dgram) + b"\x00" * 8   # + Ethernet padding
    p = parse_frame(frame, DLT_EN10MB, 0.0)
    assert (p.protocol, p.src_port, p.dst_port, p.transport_header_len, p.payload_len) == (17, 5353, 53, 8, 10)
    vlan = eth + b"\x81\x00\x00\x01" + b"\x08\x00" + _ipv4(17, "127.0.1.5", "127.0.0.1", udp_dgram)
    assert parse_frame(vlan, DLT_EN10MB, 0.0).payload_len == 10
    echo = struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"x" * 56
    p = parse_frame(b"\x02\x00\x00\x00" + _ipv4(1, "127.0.0.1", "127.0.0.1", echo), DLT_NULL, 0.0)
    assert (p.protocol, p.icmp_type, p.icmp_code, p.src_port, p.payload_len) == (1, 8, 0, 0, 56)
    seg = _tcp_header(443, 50000, ACK, 100)
    ip6 = struct.pack("!IHBB16s16s", 6 << 28, len(seg), 6, 64,
                      socket.inet_pton(socket.AF_INET6, "::1"), socket.inet_pton(socket.AF_INET6, "::1")) + seg
    p = parse_frame(b"\x17\x00\x00\x00" + ip6, DLT_NULL, 0.0)            # AF_INET6 on Windows = 23
    assert (p.src_ip, p.protocol, p.src_port, p.ip_header_len) == ("::1", 6, 443, 40)
    assert parse_frame(eth + b"\x08\x06" + b"\x00" * 28, DLT_EN10MB, 0.0) is None          # ARP
    frag = _ipv4(6, "127.0.0.1", "127.0.0.2", b"\x00" * 20, frag=10)
    assert parse_frame(b"\x02\x00\x00\x00" + frag, DLT_NULL, 0.0) is None                 # non-first fragment
    with pytest.raises((ValueError, struct.error, IndexError)):
        parse_frame(b"\x02\x00\x00\x00" + _ipv4(6, "127.0.0.1", "127.0.0.2", b"\x00" * 6), DLT_NULL, 0.0)


# ---------------------------------------------------------------------------
# Dataset harmonisation, labels, endpoints
# ---------------------------------------------------------------------------
def test_cic_row_harmonisation_with_the_contract() -> None:
    row = {name: "0" for name in FLOW_FEATURES}
    row.update({"Protocol": "17", "Total Fwd Packet": "1", "Total Bwd packets": "1", "Flow Bytes/s": "inf",
                "Flow Packets/s": "NaN", "Extra column": "x"})
    f = cic_row_to_features(row)
    assert list(f) == FLOW_FEATURES
    assert (f["FWD Init Win Bytes"], f["Bwd Init Win Bytes"]) == (0, 0)
    assert (f["Flow Bytes/s"], f["Flow Packets/s"]) == (0.0, 0.0)
    row.update({"Protocol": "6", "Total Bwd packets": "0", "FWD Init Win Bytes": "8192"})
    f = cic_row_to_features(row)
    assert (f["FWD Init Win Bytes"], f["Bwd Init Win Bytes"]) == (8192, 0)
    assert cic_row_to_features(row, absent_init_win=-1)["Bwd Init Win Bytes"] == -1   # still configurable
    assert sanitize_features({"Dst Port": "80"})["Dst Port"] == 80.0


def test_cic_label_mapping(monkeypatch: pytest.MonkeyPatch) -> None:
    import aegis.idps.flow_replay as fr

    cases = {
        "BENIGN": "benign", "DoS Hulk": "dos", "DoS Slowloris - Attempted": "benign", "DDoS": "ddos",
        "Portscan": "port_scan", "Infiltration - Portscan": "port_scan", "FTP-Patator": "brute_force",
        "SSH-Patator": "brute_force", "Web Attack - Brute Force": "web_attack", "Web Attack - XSS": "web_attack",
        "Web Attack - SQL Injection": "web_attack", "Botnet": "botnet", "Heartbleed": "heartbleed",
        "DDoS attacks-LOIC-HTTP": "ddos", "Infilteration": "infiltration", "Bot": "botnet",
        "FTP-BruteForce": "brute_force", "Brute Force -XSS": "web_attack", "Infiltration - NMAP Portscan": "port_scan",
    }
    for raw, expected in cases.items():                     # dataset-preparation rules when importable
        assert cic_label_to_class(raw) == expected, raw
    assert cic_label_to_class("DoS Hulk", attempted=True) == "benign"
    monkeypatch.setattr(fr, "_dataset_mapper", False)        # built-in copy of the rules gives the same answers
    for raw, expected in cases.items():
        assert fr.cic_label_to_class(raw) == expected, raw


def test_endpoint_synthesizer_pools() -> None:
    synth = EndpointSynthesizer(["benign", "dos", "port_scan"], seed=1, attacker_pool=3)
    src, sport, dst, dport = synth.endpoints("benign", 6, 443)
    assert src.startswith("10.0.") and dst == "192.168.10.50" and dport == 443 and 1024 <= sport < 65536
    pool = synth.attacker_ips("port_scan")
    assert pool == ["172.16.2.1", "172.16.2.2", "172.16.2.3"]
    assert {synth.endpoints("port_scan", 6, 22)[0] for _ in range(50)} <= set(pool)
    assert synth.endpoints("dos", 1, 80)[1::2] == (0, 0)                  # ICMP: no ports
    a = EndpointSynthesizer(TINY_CLASSES, seed=9)
    b = EndpointSynthesizer(TINY_CLASSES, seed=9)
    seq = ["benign", "dos", "port_scan", "benign", "dos"]
    assert [a.endpoints(lab, 6, 80) for lab in seq] == [b.endpoints(lab, 6, 80) for lab in seq]   # deterministic


# ---------------------------------------------------------------------------
# Replay
# ---------------------------------------------------------------------------
TINY_CLASSES = ["benign", "dos", "port_scan"]


def _make_tiny_prepared(root: Path, name: str = "tiny_flows") -> list[str]:
    """A 12-row prepared network dataset (test split only), written with save_prepared when pandas works."""
    rng = random.Random(0)
    labels = ["benign"] * 6 + ["dos"] * 3 + ["port_scan"] * 3
    rows = []
    for i, label in enumerate(labels):
        feats = {k: float(rng.randrange(0, 1000)) for k in FLOW_FEATURES}
        feats["Protocol"] = 17.0 if i % 4 == 0 else 6.0
        feats["Dst Port"] = 53.0 if feats["Protocol"] == 17 else 80.0
        rows.append({**feats, "label": label, "label_raw": label.upper(), "group": f"g{i}", "source": "unit-test"})
    try:
        import pandas as pd
        from aegis.datasets.base import PreparedDataset, save_prepared
    except Exception:  # noqa: BLE001 - pandas unusable here (e.g. a DLL blocked by Windows): same contract via pyarrow
        import pyarrow as pa
        import pyarrow.parquet as pq

        folder = root / name
        folder.mkdir(parents=True)
        cols = {k: pa.array([r[k] for r in rows], type=pa.float32()) for k in FLOW_FEATURES}
        for k in ("label", "label_raw", "group", "source"):
            cols[k] = pa.array([r[k] for r in rows], type=pa.string())
        pq.write_table(pa.table(cols), folder / "test.parquet")
        card = {"name": name, "plane": "network", "feature_names": list(FLOW_FEATURES),
                "classes": TINY_CLASSES, "splits": ["test"]}
        (folder / "card.json").write_text(json.dumps(card), encoding="utf-8")
        return labels
    save_prepared(PreparedDataset(name=name, plane="network", feature_names=list(FLOW_FEATURES),
                                  classes=TINY_CLASSES, frames={"test": pd.DataFrame(rows)}), root=root)
    return labels


async def test_replay_prepared_dataset(tmp_path: Path) -> None:
    labels = _make_tiny_prepared(tmp_path)
    events: list[FlowEvent] = []
    summary = await replay_prepared("tiny_flows", "test", on_flow=events.append, rate=2000, seed=4, root=tmp_path)
    assert summary["sent"] == 12 and len(events) == 12 and not summary["stopped"] and summary["errors"] == 0
    assert sorted(e.truth_label for e in events) == sorted(labels)
    for e in events:
        assert e.source == "replay:tiny_flows" and e.dst_ip == "192.168.10.50"
        assert list(e.features) == FLOW_FEATURES
        assert e.protocol == int(e.features["Protocol"]) and e.dst_port == int(e.features["Dst Port"])
        if e.truth_label == "benign":
            assert e.src_ip.startswith("10.0.")
        else:
            assert e.src_ip in summary["attacker_ips"][e.truth_label]
    # same seed -> same order and endpoints
    again: list[FlowEvent] = []
    await replay_prepared("tiny_flows", on_flow=again.append, rate=0, seed=4, root=tmp_path)
    assert [(e.truth_label, e.src_ip, e.src_port) for e in again] == [(e.truth_label, e.src_ip, e.src_port) for e in events]


async def test_replay_prepared_limit_stop_event_and_async_callback(tmp_path: Path) -> None:
    _make_tiny_prepared(tmp_path)
    stop = asyncio.Event()
    seen: list[FlowEvent] = []

    async def consumer(ev: FlowEvent) -> None:
        seen.append(ev)
        if len(seen) == 3:
            stop.set()

    summary = await replay_prepared("tiny_flows", on_flow=consumer, rate=0, root=tmp_path, stop_event=stop)
    assert summary["stopped"] and summary["sent"] == 3 and len(seen) == 3
    limited = await replay_prepared("tiny_flows", on_flow=lambda ev: None, rate=0, root=tmp_path, limit=5, shuffle=False)
    assert limited["sent"] == 5
    t0 = time.perf_counter()
    paced = await replay_prepared("tiny_flows", on_flow=lambda ev: None, rate=40, root=tmp_path, limit=9)
    assert paced["sent"] == 9 and time.perf_counter() - t0 >= 0.15           # 9 flows at 40/s take ~0.2 s


async def test_replay_cic_csv_from_zip(tmp_path: Path) -> None:
    header = ["id", "Flow ID", "Src IP", "Src Port", "Dst IP", "Timestamp"] + FLOW_FEATURES + ["Label", "Attempted Category"]
    rows = []
    for i, (label, proto) in enumerate([("BENIGN", 6), ("DoS Hulk", 6), ("Portscan", 6), ("BENIGN", 17)]):
        feats = {k: "1" for k in FLOW_FEATURES}
        feats.update({"Dst Port": "80", "Protocol": str(proto), "Flow Bytes/s": "inf", "Total Bwd packets": "0"})
        rows.append([str(i), "x", f"192.168.10.{i + 1}", str(40000 + i), "192.168.10.50", "2017-07-05 10:00:00"]
                    + [feats[k] for k in FLOW_FEATURES] + [label, "-1"])
    zpath = tmp_path / "mini_cic.zip"
    text = "\n".join(",".join(r) for r in [header] + rows) + "\n"
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("wednesday.csv", text)
    events: list[FlowEvent] = []
    summary = await replay_cic_csv(zpath, "wednesday.csv", on_flow=events.append, rate=0)
    assert summary["sent"] == 4 and summary["source"] == "replay:mini_cic/wednesday.csv"
    assert [e.truth_label for e in events] == ["benign", "dos", "port_scan", "benign"]
    assert (events[1].src_ip, events[1].src_port, events[1].dst_ip, events[1].dst_port) == ("192.168.10.2", 40001, "192.168.10.50", 80)
    f = events[0].features
    # absent Init Win = 0, the convention of the CIC "improved" CSVs the models are trained on
    assert f["Flow Bytes/s"] == 0.0 and f["Bwd Init Win Bytes"] == 0 and list(f) == FLOW_FEATURES
    assert events[3].protocol == 17 and events[3].features["FWD Init Win Bytes"] == 0
    limited = await replay_cic_csv(zpath, "wednesday.csv", on_flow=lambda ev: None, rate=0, limit=2, skip=1)
    assert limited["sent"] == 2 and limited["raw_labels"] == {"DoS Hulk": 1, "Portscan": 1}


# ---------------------------------------------------------------------------
# Against the real dataset (skipped when the zip is absent)
# ---------------------------------------------------------------------------
def _load_validator():
    spec = importlib.util.spec_from_file_location("validate_flowmeter", ROOT / "scripts" / "validate_flowmeter.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.skipif(not CIC_ZIP.exists(), reason="CIC-IDS2017 improved zip not downloaded")
def test_meter_reproduces_real_two_packet_cic_flows_exactly() -> None:
    validator = _load_validator()
    rows = [r for r in validator.iter_cic_rows(CIC_ZIP, "friday.csv", limit=12_000)
            if float(r["Total Fwd Packet"]) + float(r["Total Bwd packets"]) == 2]
    status, mismatches, examples = validator.check_reconstruction(rows)
    assert status["exact"] >= 1000, status
    assert status["mismatch"] == 0 and status["wrong number of flows"] == 0, (mismatches, examples)


# ---------------------------------------------------------------------------
# Live loopback capture (skipped without scapy + Npcap)
# ---------------------------------------------------------------------------
SENSOR_AVAILABLE = FlowSensor.available()


@pytest.mark.skipif(not SENSOR_AVAILABLE, reason="scapy + Npcap loopback capture not available")
async def test_live_sensor_captures_loopback_tcp_connections(tmp_path: Path) -> None:
    loop = asyncio.get_running_loop()
    received: list[FlowEvent] = []
    srv = socket.socket()
    srv.bind((assert_loopback_bind("127.0.0.1"), 0))
    srv.listen(16)
    port = srv.getsockname()[1]

    def serve() -> None:
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                conn.recv(4096)
                conn.sendall(b"pong" * 100)

    threading.Thread(target=serve, daemon=True).start()
    capture = tmp_path / "flows.jsonl"
    sensor = FlowSensor(received.append, bpf=f"tcp port {port}", loop=loop, capture_path=capture,
                        close_linger_us=100_000, expire_interval_s=0.1)
    sensor.start()
    try:
        def clients() -> None:
            for i in range(3):
                c = socket.socket()
                c.bind((assert_loopback_ip("127.66.7.1"), 0))
                c.connect(("127.0.0.1", port))
                c.sendall(b"ping %d" % i)
                while c.recv(4096):
                    pass
                c.close()

        await asyncio.to_thread(clients)
        deadline = loop.time() + 10
        while len(received) < 3 and loop.time() < deadline:
            await asyncio.sleep(0.05)
    finally:
        stats = sensor.stop()
        srv.close()
    await asyncio.sleep(0.05)                    # callbacks scheduled by stop() (call_soon_threadsafe)
    ours = [e for e in received if e.src_ip == "127.66.7.1" and e.dst_port == port]
    assert len(ours) == 3, [(e.src_ip, e.src_port, e.dst_port) for e in received]
    for ev in ours:
        f = ev.features
        assert (ev.dst_ip, ev.protocol, ev.source) == ("127.0.0.1", 6, "live")
        assert f["SYN Flag Count"] == 2 and f["FIN Flag Count"] == 2
        assert (f["Total Length of Fwd Packet"], f["Total Length of Bwd Packet"]) == (6, 400)
        assert f["Total Fwd Packet"] >= 3 and f["Total Bwd packets"] >= 2
        assert f["Fwd Seg Size Min"] >= 20 and f["Total TCP Flow Time"] == f["Flow Duration"]
        assert list(f) == FLOW_FEATURES
    assert len({e.src_port for e in ours}) == 3
    assert stats["parse_errors"] == 0 and stats["flows"] >= 3 and stats["running"] is False
    lines = capture.read_text(encoding="utf-8").splitlines()
    assert len(lines) == stats["flows"]
    assert json.loads(lines[0])["source"] == "live"


def test_stop_never_hangs_on_a_quiet_capture() -> None:
    """On a quiet adapter the capture thread only sees the stop request at the next packet: stop() must
    not wait forever (the 2.5 h real-traffic recording once hung at the end)."""
    import threading
    import time

    release = threading.Event()

    class StuckSniffer:                      # a capture thread blocked until its socket is closed
        running = True

        def __init__(self) -> None:
            self.thread = threading.Thread(target=release.wait, daemon=True)
            self.thread.start()

        def stop(self, join: bool = True) -> None:
            assert join is False             # joining without a timeout is what used to hang
            self.running = False

        def join(self, timeout: float | None = None) -> None:
            self.thread.join(timeout)

    class Sock:
        closed = False

        def close(self) -> None:
            Sock.closed = True
            release.set()                    # closing the socket unblocks the capture thread

    sensor = FlowSensor(lambda ev: None)
    sensor.stop_join_s = 0.2
    sensor._sniffer, sensor._socket, sensor.running = StuckSniffer(), Sock(), True
    t0 = time.monotonic()
    stats = sensor.stop()
    assert time.monotonic() - t0 < 2.0 and Sock.closed and stats["running"] is False
    assert sensor._socket is None and sensor._sniffer is None


def test_lab_bpf_excludes_internal_hops() -> None:
    from aegis.idps.flow_sensor import DEFAULT_BPF, lab_bpf

    cfg = {"lab": {"port": 8080}, "soc": {"port": 8800}}
    assert lab_bpf(cfg) == DEFAULT_BPF + " and not port 8080 and not port 8800"
    if SENSOR_AVAILABLE:                         # the driver must accept (compile) the filter
        sensor = FlowSensor(lambda ev: None, bpf=lab_bpf(cfg))
        sensor.start()
        assert sensor.stop()["parse_errors"] == 0
        bad = FlowSensor(lambda ev: None, bpf="this is not ( a filter")
        with pytest.raises(ValueError):
            bad.start()
        assert bad.running is False


@pytest.mark.skipif(not SENSOR_AVAILABLE, reason="scapy + Npcap loopback capture not available")
def test_sensor_refuses_non_loopback_interfaces() -> None:
    from aegis.idps.flow_sensor import _assert_loopback_iface, _iter_ifaces, _is_loopback_iface

    others = [i for i in _iter_ifaces() if not _is_loopback_iface(i)]
    name = str(others[0].network_name) if others else r"\Device\NPF_{00000000-NOT-A-LOOPBACK}"
    with pytest.raises(UnsafeTargetError):
        _assert_loopback_iface(name)
    sensor = FlowSensor(lambda ev: None, iface=name)
    with pytest.raises(UnsafeTargetError):
        sensor.start()
    assert sensor.running is False and sensor.stats()["packets"] == 0
