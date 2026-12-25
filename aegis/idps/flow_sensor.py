"""Live network-plane sensor: loopback packet capture -> FlowMeter -> FlowEvents.

How it works
============
::

    Npcap loopback adapter --(BPF filter)--> scapy AsyncSniffer thread
        --> parse_frame(): raw bytes -> PacketInfo  (a few struct reads, no scapy dissection)
        --> FlowMeter.add_packet()                  (aegis.features.flow, CIC semantics)
        --> finished flows -> FlowEvent -> on_flow(event)   [+ optional JSONL capture file]
    a timer thread calls FlowMeter.expire() every second (idle / FIN-RST terminated flows)

* **Capture**: on Windows, Npcap exposes the loopback traffic (127.0.0.0/8)
  through the ``\\Device\\NPF_Loopback`` adapter, readable by a normal user.
  Its link layer is "DLT_NULL": a 4-byte address-family header (2 = IPv4)
  followed by the IP packet. Ethernet (DLT_EN10MB) and raw-IP links are also
  understood, so the parser works on Linux ``lo`` captures and pcap files too.
* **BPF filter** (Berkeley Packet Filter): a tiny program run by the capture
  driver that drops uninteresting packets before they reach Python. The
  default keeps only lab traffic: ``host 127.0.0.1 and (tcp or udp or icmp)``.
* **Header-only capture**: Windows loopback TCP segments can be 64 KB. The
  flow features only need the headers (the payload LENGTH comes from the IP
  "total length" field), so we ask Npcap for the first 256 bytes of every
  packet (``snaplen``). Copying 64 KB through ctypes for every packet would
  limit the sensor to a few hundred packets per second.
* **Fast parsing**: scapy's object dissection costs ~50 us per packet; reading
  the dozen header fields we need with ``struct`` costs ~2 us. We therefore
  plug a tiny "session" into AsyncSniffer that hands us the raw bytes.
* **Threads**: AsyncSniffer runs in its own thread; the expiry timer in
  another. A lock serialises access to the (not thread-safe) FlowMeter. When
  an asyncio ``loop`` is given, ``on_flow`` is scheduled on it with
  ``loop.call_soon_threadsafe`` so the callback runs in the event-loop thread.
* **Safety**: the sensor only listens, never sends, and refuses to capture on
  an interface that is not a loopback adapter (``UnsafeTargetError``).

CLI::

    python -m aegis.idps.flow_sensor --seconds 30 --out data/raw/flows.jsonl
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import socket
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

from aegis.core.models import FlowEvent
from aegis.core.safety import UnsafeTargetError
from aegis.features.flow import FlowMeter, FlowRecord, PacketInfo

__all__ = [
    "NPCAP_LOOPBACK", "DEFAULT_BPF", "DEFAULT_SNAPLEN", "FrameError",
    "parse_frame", "find_loopback_iface", "lab_bpf", "FlowSensor", "main",
]

log = logging.getLogger("aegis.idps.flow_sensor")

NPCAP_LOOPBACK = r"\Device\NPF_Loopback"
DEFAULT_BPF = "host 127.0.0.1 and (tcp or udp or icmp)"
DEFAULT_SNAPLEN = 256            # bytes captured per packet: enough for IP + TCP headers with options

# pcap link-layer types ("DLT_*")
DLT_NULL, DLT_EN10MB, DLT_LOOP, DLT_LINUX_SLL = 0, 1, 108, 113
DLT_RAW_TYPES = frozenset({12, 14, 101})
_AF_INET6_CODES = frozenset({10, 23, 24, 28, 30})     # AF_INET6 on Linux, Windows, BSDs, macOS

_TCP_HDR = struct.Struct("!HHIIBBH")   # sport, dport, seq, ack, data-offset byte, flags, window
_UDP_HDR = struct.Struct("!HHH")       # sport, dport, length


class FrameError(ValueError):
    """A captured frame is truncated or malformed."""


# ---------------------------------------------------------------------------
# Raw frame -> PacketInfo
# ---------------------------------------------------------------------------
def _l3_offset(data: bytes, linktype: int) -> int | None:
    """Offset of the IP header inside a captured frame, or None for non-IP frames."""
    if linktype == DLT_NULL or linktype == DLT_LOOP:
        if len(data) < 4:
            raise FrameError("truncated loopback header")
        # DLT_NULL stores the address family in host byte order, DLT_LOOP in network order.
        fam = int.from_bytes(data[:4], "little" if linktype == DLT_NULL else "big")
        if fam == 2 or fam in _AF_INET6_CODES:
            return 4
        fam_other = int.from_bytes(data[:4], "big" if linktype == DLT_NULL else "little")
        if fam_other == 2 or fam_other in _AF_INET6_CODES:
            return 4
        return None
    if linktype == DLT_EN10MB:
        if len(data) < 14:
            raise FrameError("truncated Ethernet header")
        off = 14
        ethertype = (data[12] << 8) | data[13]
        while ethertype in (0x8100, 0x88A8):                # 802.1Q / 802.1ad VLAN tags
            if len(data) < off + 4:
                raise FrameError("truncated VLAN tag")
            ethertype = (data[off + 2] << 8) | data[off + 3]
            off += 4
        return off if ethertype in (0x0800, 0x86DD) else None
    if linktype in DLT_RAW_TYPES:
        return 0
    if linktype == DLT_LINUX_SLL:
        if len(data) < 16:
            raise FrameError("truncated Linux cooked header")
        proto = (data[14] << 8) | data[15]
        return 16 if proto in (0x0800, 0x86DD) else None
    return None


def parse_frame(data: bytes, linktype: int, ts: float) -> PacketInfo | None:
    """Decode the headers of one captured frame into a :class:`PacketInfo`.

    Returns None for frames the flow meter does not use (ARP, IPv6 extension
    headers, non-first IP fragments, other protocols). Raises
    :class:`FrameError` (or struct.error / IndexError) for malformed frames.

    The payload length is derived from the IP header length fields, not from
    the captured size, so header-only captures (small snaplen) still give the
    true payload length and Ethernet padding is never counted.
    """
    off = _l3_offset(data, linktype)
    if off is None:
        return None
    ts_us = int(round(ts * 1_000_000))
    version = data[off] >> 4
    if version == 4:
        ihl = (data[off] & 0x0F) * 4
        if ihl < 20 or len(data) < off + ihl:
            raise FrameError("bad IPv4 header length")
        total_len = (data[off + 2] << 8) | data[off + 3]
        frag_offset = ((data[off + 6] & 0x1F) << 8) | data[off + 7]
        if frag_offset:
            return None                     # non-first fragment: no transport header
        proto = data[off + 9]
        src = socket.inet_ntoa(data[off + 12:off + 16])
        dst = socket.inet_ntoa(data[off + 16:off + 20])
        t = off + ihl
        # total_len == 0 happens with segmentation offload on real NICs: fall back on the captured size
        ip_payload = total_len - ihl if total_len else len(data) - t
    elif version == 6:
        ihl = 40
        if len(data) < off + 40:
            raise FrameError("truncated IPv6 header")
        ip_payload = (data[off + 4] << 8) | data[off + 5]
        proto = data[off + 6]
        if proto not in (6, 17):
            return None                     # extension headers / ICMPv6: not metered
        src = socket.inet_ntop(socket.AF_INET6, data[off + 8:off + 24])
        dst = socket.inet_ntop(socket.AF_INET6, data[off + 24:off + 40])
        t = off + 40
    else:
        raise FrameError(f"unknown IP version {version}")

    if proto == 6:
        sport, dport, _seq, _ack, doff, flags, window = _TCP_HDR.unpack_from(data, t)
        thl = (doff >> 4) * 4
        if thl < 20:
            raise FrameError("bad TCP data offset")
        return PacketInfo(ts_us, src, dst, sport, dport, 6, ihl, thl, max(0, ip_payload - thl), flags, window)
    if proto == 17:
        sport, dport, _ulen = _UDP_HDR.unpack_from(data, t)
        return PacketInfo(ts_us, src, dst, sport, dport, 17, ihl, 8, max(0, ip_payload - 8))
    if proto == 1:
        if len(data) < t + 2:
            raise FrameError("truncated ICMP header")
        return PacketInfo(ts_us, src, dst, 0, 0, 1, ihl, 8, max(0, ip_payload - 8),
                          icmp_type=data[t], icmp_code=data[t + 1])
    return None


# ---------------------------------------------------------------------------
# scapy / Npcap plumbing (imported lazily: the module works without scapy)
# ---------------------------------------------------------------------------
_scapy_lock = threading.Lock()
_scapy_state: dict[str, Any] = {}


def _load_scapy() -> dict[str, Any]:
    """Import scapy's capture machinery once; raise RuntimeError if unusable."""
    with _scapy_lock:
        if "error" in _scapy_state:
            raise RuntimeError(_scapy_state["error"])
        if "conf" in _scapy_state:
            return _scapy_state
        try:
            import scapy.arch  # noqa: F401  (loads the Npcap / libpcap provider)
            import scapy.layers.l2  # noqa: F401  (registers link types such as DLT_NULL)
            from scapy.config import conf
            from scapy.sendrecv import AsyncSniffer
            from scapy.sessions import DefaultSession
        except Exception as exc:  # noqa: BLE001 - any import problem means "not available"
            _scapy_state["error"] = f"scapy is not usable: {exc}"
            raise RuntimeError(_scapy_state["error"]) from exc
        if sys.platform == "win32" and not getattr(conf, "use_pcap", False):
            _scapy_state["error"] = "Npcap is not installed (scapy cannot capture on Windows without it)"
            raise RuntimeError(_scapy_state["error"])

        class RawFrame:
            """What our session hands to AsyncSniffer: raw bytes + capture timestamp."""

            __slots__ = ("ts", "data", "sniffed_on")

            def __init__(self, ts: float, data: bytes) -> None:
                self.ts = ts
                self.data = data
                self.sniffed_on = None

        class RawSession(DefaultSession):
            """AsyncSniffer session that skips scapy's (slow) packet dissection."""

            def recv(self, sock):  # type: ignore[override]
                _cls, data, ts = sock.recv_raw()
                if data is None:
                    return []
                return [RawFrame(ts, data)]

        header_socket_cls = None
        try:
            from scapy.arch.libpcap import _L2libpcapSocket, open_pcap

            class HeaderOnlyPcapSocket(_L2libpcapSocket):
                """libpcap/Npcap capture socket keeping only the first ``snaplen`` bytes of each packet."""

                desc = "AEGIS header-only libpcap capture"

                def __init__(self, iface: str, bpf: str | None, snaplen: int) -> None:
                    self.iface = iface
                    self.type = 0x0003          # ETH_P_ALL
                    self.outs = None
                    self.promisc = False
                    fd = open_pcap(device=iface, snaplen=snaplen, promisc=False, to_ms=100)
                    super().__init__(fd)
                    if bpf:
                        try:
                            self.pcap_fd.setfilter(bpf)
                        except Exception:
                            self.close()              # do not leak the capture handle
                            raise

            header_socket_cls = HeaderOnlyPcapSocket
        except Exception as exc:  # noqa: BLE001 - internal scapy API changed: use the public one
            log.info("header-only capture socket unavailable (%s); using conf.L2listen", exc)

        _scapy_state.update(conf=conf, AsyncSniffer=AsyncSniffer, RawSession=RawSession,
                            HeaderSocket=header_socket_cls)
        return _scapy_state


def _iter_ifaces() -> list[Any]:
    conf = _load_scapy()["conf"]
    return list(conf.ifaces.values()) if conf.ifaces else []


def _is_loopback_iface(iface: Any) -> bool:
    names = " ".join(str(getattr(iface, a, "") or "") for a in ("name", "description", "network_name")).lower()
    return "npf_loopback" in names or "loopback" in names or str(getattr(iface, "name", "")) in ("lo", "lo0")


def find_loopback_iface() -> str | None:
    """Network name of the loopback capture adapter (Npcap ``\\Device\\NPF_Loopback`` preferred)."""
    try:
        ifaces = _iter_ifaces()
    except RuntimeError:
        return None
    for iface in ifaces:
        if str(getattr(iface, "network_name", "")).lower() == NPCAP_LOOPBACK.lower():
            return str(iface.network_name)
    for iface in ifaces:
        if _is_loopback_iface(iface):
            return str(getattr(iface, "network_name", "") or iface.name)
    return None


def _assert_loopback_iface(iface: str) -> str:
    """Return ``iface`` if it is a loopback capture adapter, else raise UnsafeTargetError."""
    wanted = iface.lower()
    for candidate in _iter_ifaces():
        names = {str(getattr(candidate, a, "") or "").lower() for a in ("name", "description", "network_name")}
        if wanted in names:
            if _is_loopback_iface(candidate):
                return iface
            break
    if wanted in (NPCAP_LOOPBACK.lower(), "lo", "lo0"):
        return iface
    raise UnsafeTargetError(f"refusing to capture on {iface!r}: the AEGIS flow sensor only watches loopback")


def _open_capture_socket(iface: str, bpf: str | None, snaplen: int) -> Any:
    state = _load_scapy()
    cls = state["HeaderSocket"]
    if cls is not None:
        try:
            return cls(iface, bpf, snaplen)
        except Exception as exc:  # noqa: BLE001
            if "filter" in str(exc).lower():
                raise ValueError(f"invalid BPF capture filter {bpf!r}: {exc}") from exc
            log.warning("header-only capture failed on %s (%s); falling back to conf.L2listen", iface, exc)
    return state["conf"].L2listen(iface=iface, filter=bpf or None, promisc=False)


def lab_bpf(config: dict | None = None) -> str:
    """Recommended capture filter for the running AEGIS lab.

    :data:`DEFAULT_BPF` sees every loopback conversation, including two
    internal hops that are not client traffic: the IDPS gateway forwarding
    requests to the lab application (127.0.0.1 -> 127.0.0.1:8080) and the
    analyst's SOC dashboard (127.0.0.1:8800). This filter excludes those ports
    (read from the configuration) so the network detector only sees traffic
    coming from the simulated users, attackers and botnet.
    """
    from aegis.config import load_config

    cfg = config or load_config()
    internal = sorted({int(cfg["lab"]["port"]), int(cfg["soc"]["port"])})
    return DEFAULT_BPF + "".join(f" and not port {port}" for port in internal)


def _datalink(sock: Any) -> int:
    try:
        return int(sock.pcap_fd.datalink())
    except Exception:  # noqa: BLE001 - unknown socket type: assume loopback framing on Windows
        return DLT_NULL if sys.platform == "win32" else DLT_EN10MB


# ---------------------------------------------------------------------------
# The sensor
# ---------------------------------------------------------------------------
class FlowSensor:
    """Live loopback flow sensor producing :class:`FlowEvent` objects.

    Args:
        on_flow: called with every finished flow (a FlowEvent).
        iface: capture adapter (default: Npcap ``\\Device\\NPF_Loopback`` when present).
        bpf: capture filter (default :data:`DEFAULT_BPF`; ``""`` = no filter).
        loop: asyncio loop; when given, ``on_flow`` runs in it via ``call_soon_threadsafe``.
        capture_path: optional JSONL file receiving ``FlowEvent.to_dict()`` of every flow.
        snaplen: bytes captured per packet (headers only).
        expire_interval_s: period of the expiry timer.
        source: ``FlowEvent.source`` of the produced events.
        **meter_options: forwarded to :class:`~aegis.features.flow.FlowMeter`
            (idle_timeout_us, close_linger_us, max_flows, ...).
    """

    def __init__(
        self,
        on_flow: Callable[[FlowEvent], Any],
        *,
        iface: str | None = None,
        bpf: str | None = None,
        loop: asyncio.AbstractEventLoop | None = None,
        capture_path: str | Path | None = None,
        snaplen: int = DEFAULT_SNAPLEN,
        expire_interval_s: float = 1.0,
        source: str = "live",
        **meter_options: Any,
    ) -> None:
        self.on_flow = on_flow
        self.iface: str | None = iface
        self.bpf = DEFAULT_BPF if bpf is None else bpf
        self.loop = loop
        self.capture_path = Path(capture_path) if capture_path else None
        self.snaplen = int(snaplen)
        self.expire_interval_s = float(expire_interval_s)
        self.stop_join_s = 5.0                 # max wait for the capture thread at stop() before forcing it
        self.source = source
        self.meter = FlowMeter(**meter_options)
        self._lock = threading.Lock()          # protects the meter
        self._io_lock = threading.Lock()       # protects the capture file
        self._stop_evt = threading.Event()
        self._started_evt = threading.Event()
        self._sniffer: Any = None
        self._socket: Any = None
        self._timer: threading.Thread | None = None
        self._capture_fh: Any = None
        self._linktype = DLT_NULL
        self._t_start: float | None = None
        self._t_stop: float | None = None
        self.running = False
        self.last_error: str | None = None
        # counters
        self._frames = 0
        self._metered = 0
        self._ignored = 0
        self._parse_errors = 0
        self._flows = 0
        self._callback_errors = 0
        self._capture_records = 0

    # -- availability ----------------------------------------------------------
    @staticmethod
    def available() -> bool:
        """True when scapy + a packet-capture driver (Npcap) + a loopback adapter are present."""
        try:
            _load_scapy()
        except RuntimeError:
            return False
        return find_loopback_iface() is not None

    # -- life cycle ------------------------------------------------------------
    def start(self) -> None:
        """Open the capture and start the sniffer + expiry threads (returns once capturing)."""
        if self.running:
            raise RuntimeError("FlowSensor already running")
        state = _load_scapy()
        iface = self.iface or find_loopback_iface()
        if not iface:
            raise RuntimeError("no loopback capture adapter found (install Npcap with loopback support)")
        self.iface = _assert_loopback_iface(iface)
        self._stop_evt.clear()
        self._started_evt.clear()
        self._socket = _open_capture_socket(self.iface, self.bpf, self.snaplen)
        self._linktype = _datalink(self._socket)
        if self.capture_path is not None:
            self.capture_path.parent.mkdir(parents=True, exist_ok=True)
            self._capture_fh = open(self.capture_path, "a", encoding="utf-8", newline="\n")
        self._sniffer = state["AsyncSniffer"](
            opened_socket=self._socket, session=state["RawSession"](), prn=self._on_frame,
            store=False, started_callback=self._started_evt.set,
        )
        self._sniffer.start()
        if not self._started_evt.wait(5.0):
            exc = getattr(self._sniffer, "exception", None)
            self._cleanup()
            raise RuntimeError(f"packet capture did not start: {exc}")
        self._t_start = time.monotonic()
        self._t_stop = None
        self.running = True
        self._timer = threading.Thread(target=self._expire_loop, name="FlowSensorExpiry", daemon=True)
        self._timer.start()
        log.info("flow sensor capturing on %s (linktype %d) filter=%r", self.iface, self._linktype, self.bpf)

    def stop(self) -> dict[str, Any]:
        """Stop capturing, emit every remaining flow, release everything. Returns the final stats."""
        if not self.running:
            return self.stats()
        self._stop_evt.set()
        sniffer = self._sniffer
        try:
            if sniffer is not None:
                if getattr(sniffer, "running", False):
                    # never join without a timeout: on a quiet adapter the capture thread only notices the
                    # stop request when the next packet arrives (seen on Wi-Fi at night: stop() hung)
                    sniffer.stop(join=False)
                sniffer.join(self.stop_join_s)
                thread = getattr(sniffer, "thread", None)
                if thread is not None and thread.is_alive():
                    self._close_socket()                      # unblocks the capture thread
                    sniffer.join(min(2.0, self.stop_join_s))
                    log.info("flow sensor: capture thread released by closing the socket")
        except Exception as exc:  # noqa: BLE001 - report but keep shutting down
            self.last_error = f"sniffer stop: {exc}"
            log.warning("flow sensor: %s", self.last_error)
        if self._timer is not None:
            self._timer.join(2.0 + self.expire_interval_s)
        with self._lock:
            records = self.meter.flush_all()
        self._emit(records)
        self._t_stop = time.monotonic()
        self.running = False
        self._cleanup()
        return self.stats()

    def _close_socket(self) -> None:
        if self._socket is not None:
            try:
                self._socket.close()
            except Exception:  # noqa: BLE001
                pass
            self._socket = None

    def _cleanup(self) -> None:
        self._close_socket()
        with self._io_lock:
            if self._capture_fh is not None:
                try:
                    self._capture_fh.close()
                finally:
                    self._capture_fh = None
        self._sniffer = None
        self._timer = None

    def __enter__(self) -> "FlowSensor":
        self.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.stop()

    # -- statistics ------------------------------------------------------------
    def stats(self) -> dict[str, Any]:
        if self._t_start is None:
            elapsed = 0.0
        else:
            elapsed = (self._t_stop or time.monotonic()) - self._t_start
        with self._lock:
            meter = self.meter.stats()
        return {
            "running": self.running,
            "iface": self.iface,
            "bpf": self.bpf,
            "packets": self._frames,                # frames delivered by the capture
            "metered_packets": self._metered,       # TCP/UDP/ICMP packets given to the flow meter
            "ignored_frames": self._ignored,
            "parse_errors": self._parse_errors,
            "flows": self._flows,
            "pps": round(self._frames / elapsed, 1) if elapsed > 0 else 0.0,
            "uptime_s": round(elapsed, 3),
            "active_flows": meter["active_flows"],
            "dropped_small_flows": meter["flows_dropped_small"],
            "evicted_flows": meter["flows_evicted"],
            "callback_errors": self._callback_errors,
            "capture_records": self._capture_records,
            "last_error": self.last_error,
        }

    # -- internals ------------------------------------------------------------
    def _on_frame(self, frame: Any) -> None:
        """Sniffer thread: one captured frame."""
        self._frames += 1
        try:
            packet = parse_frame(frame.data, self._linktype, frame.ts)
        except Exception:  # noqa: BLE001 - FrameError, struct.error, IndexError ...
            self._parse_errors += 1
            return
        if packet is None:
            self._ignored += 1
            return
        self._metered += 1
        with self._lock:
            records = self.meter.add_packet(packet)
        if records:
            self._emit(records)

    def _expire_loop(self) -> None:
        """Expiry thread: emit idle / terminated flows about once per interval."""
        while not self._stop_evt.wait(self.expire_interval_s):
            now_us = int(time.time() * 1_000_000)
            with self._lock:
                records = self.meter.expire(now_us)
            if records:
                self._emit(records)

    def _emit(self, records: list[FlowRecord]) -> None:
        """Deliver finished flows (called from the sniffer, expiry or stopping thread)."""
        for record in records:
            event = record.to_flow_event(source=self.source)
            line = json.dumps(event.to_dict(), ensure_ascii=False) if self._capture_fh is not None else None
            with self._io_lock:
                self._flows += 1
                if line is not None and self._capture_fh is not None:
                    self._capture_fh.write(line + "\n")
                    self._capture_fh.flush()
                    self._capture_records += 1
            try:
                if self.loop is not None:
                    self.loop.call_soon_threadsafe(self.on_flow, event)
                else:
                    self.on_flow(event)
            except Exception as exc:  # noqa: BLE001 - a bad callback must not kill the capture
                with self._io_lock:
                    self._callback_errors += 1
                self.last_error = f"on_flow: {exc!r}"
                log.warning("flow sensor callback failed: %r", exc)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _flow_summary(ev: FlowEvent) -> str:
    f = ev.features
    proto = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(ev.protocol, str(ev.protocol))
    return (f"{proto:4} {ev.src_ip}:{ev.src_port} -> {ev.dst_ip}:{ev.dst_port} "
            f"pkts {int(f['Total Fwd Packet'])}/{int(f['Total Bwd packets'])} "
            f"bytes {int(f['Total Length of Fwd Packet'])}/{int(f['Total Length of Bwd Packet'])} "
            f"dur {f['Flow Duration'] / 1000:.1f} ms SYN {int(f['SYN Flag Count'])} FIN {int(f['FIN Flag Count'])} "
            f"RST {int(f['RST Flag Count'])}")


def main(argv: list[str] | None = None) -> int:
    from aegis.config import resolve_path

    ap = argparse.ArgumentParser(description="AEGIS live flow sensor (loopback capture -> CIC flow features)")
    ap.add_argument("--seconds", type=float, default=30.0, help="capture duration (default 30 s)")
    ap.add_argument("--out", default=None, help="JSONL output of FlowEvent dicts, e.g. data/raw/flows.jsonl")
    ap.add_argument("--iface", default=None, help=f"capture adapter (default {NPCAP_LOOPBACK})")
    ap.add_argument("--bpf", default=None, help=f"BPF filter (default {DEFAULT_BPF!r})")
    ap.add_argument("--lab-filter", action="store_true",
                    help="use lab_bpf(): default filter minus the gateway->lab app and SOC ports")
    ap.add_argument("--idle-timeout", type=float, default=30.0, help="emit flows silent for this many seconds")
    ap.add_argument("--linger", type=float, default=1.0, help="seconds a FIN/RST-closed flow waits for late packets")
    ap.add_argument("--print-flows", action="store_true", help="print one line per finished flow")
    args = ap.parse_args(argv)

    if not FlowSensor.available():
        print("flow sensor unavailable: scapy + Npcap (with loopback support) are required", file=sys.stderr)
        return 2
    out = resolve_path(args.out) if args.out else None

    def on_flow(ev: FlowEvent) -> None:
        if args.print_flows:
            print(_flow_summary(ev), flush=True)

    bpf = lab_bpf() if args.lab_filter and args.bpf is None else args.bpf
    sensor = FlowSensor(on_flow, iface=args.iface, bpf=bpf, capture_path=out,
                        idle_timeout_us=int(args.idle_timeout * 1e6), close_linger_us=int(args.linger * 1e6))
    sensor.start()
    print(f"capturing on {sensor.iface} for {args.seconds:.0f} s (filter: {sensor.bpf!r}) - Ctrl+C to stop", flush=True)
    try:
        deadline = time.monotonic() + args.seconds
        while time.monotonic() < deadline:
            time.sleep(min(0.5, max(0.0, deadline - time.monotonic())))
    except KeyboardInterrupt:
        pass
    finally:
        stats = sensor.stop()
    print(json.dumps(stats, indent=2))
    if out:
        print(f"flows written to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
