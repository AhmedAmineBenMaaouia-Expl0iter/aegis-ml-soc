"""Real-traffic sensor: watch THIS PC's real network interface (Wi-Fi / Ethernet).

The lab sensor (:mod:`aegis.idps.flow_sensor`) only listens on loopback, where our
simulated attacks run. This sensor watches the machine's real traffic - your
browser, Windows Update, games, chat apps - like the network sensor of a real SOC
(Zeek / Suricata on a SPAN port), and gives the analyst the context needed to make
sense of a flow:

* **process attribution** - which program owns the connection (``chrome.exe``,
  ``svchost.exe`` ...), from the Windows connection table (``psutil.net_connections``,
  works without admin rights);
* **server names** - the domain behind an IP address, learnt from DNS answers
  (UDP 53) and from the TLS "Server Name Indication" (the host name a browser
  announces in clear text at the start of an HTTPS connection).

Privacy: only flow METADATA is kept (who talked to whom, when, how much, which
program, which domain). Packet contents are never stored; at most the first
1600 bytes of a packet are read in memory to find the DNS answer / TLS SNI.
Nothing leaves the PC.

Passive and safe: the sensor only listens (no packet is ever sent) and needs no
administrator rights (Npcap).

CLI::

    python -m aegis.idps.realtraffic --minutes 10 --out data/raw/real/flows.jsonl --print
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import struct
import sys
import threading
import time
from collections import Counter, OrderedDict
from pathlib import Path
from typing import Any, Callable

from aegis.core.models import FlowEvent
from aegis.idps.flow_sensor import (
    FlowSensor, _datalink, _l3_offset, _load_scapy, _open_capture_socket, parse_frame,
)

log = logging.getLogger("aegis.idps.realtraffic")

REAL_BPF = "ip and (tcp or udp or icmp)"        # IPv4 traffic of the real interface
REAL_SNAPLEN = 1600                              # headers + room for a DNS answer / TLS ClientHello


# ---------------------------------------------------------------------------
# Interface selection
# ---------------------------------------------------------------------------
def list_interfaces() -> list[dict[str, str]]:
    """Capture adapters known to Npcap (name, description, NPF device, IPv4)."""
    conf = _load_scapy()["conf"]
    out = []
    for iface in conf.ifaces.values():
        out.append({"name": str(getattr(iface, "name", "")), "description": str(getattr(iface, "description", "")),
                    "device": str(getattr(iface, "network_name", "")), "ip": str(getattr(iface, "ip", "") or "")})
    return out


def default_interface() -> str | None:
    """The adapter used to reach the Internet (routing-table lookup only: nothing is sent)."""
    conf = _load_scapy()["conf"]
    try:
        iface = conf.route.route("8.8.8.8")[0]
    except Exception:  # noqa: BLE001
        return None
    dev = getattr(iface, "network_name", None)
    if dev:
        return str(dev)
    for cand in conf.ifaces.values():               # route() may return a name instead of an object
        if str(iface) in (str(getattr(cand, "name", "")), str(getattr(cand, "description", ""))):
            return str(getattr(cand, "network_name", "") or cand.name)
    return str(iface) if iface else None


def resolve_interface(name: str | None) -> tuple[str, str]:
    """Map a user-friendly name ("Wi-Fi") or a device path to (npf_device, human_name)."""
    conf = _load_scapy()["conf"]
    wanted = (name or "").lower()
    if not wanted:
        dev = default_interface()
        if not dev:
            raise RuntimeError("no active network interface found")
        wanted = dev.lower()
    for iface in conf.ifaces.values():
        names = {str(getattr(iface, a, "") or "").lower() for a in ("name", "description", "network_name")}
        if wanted in names:
            return str(getattr(iface, "network_name", "") or iface.name), str(getattr(iface, "name", ""))
    raise RuntimeError(f"unknown interface {name!r}; available: {[i['name'] for i in list_interfaces()]}")


# ---------------------------------------------------------------------------
# Enrichment: process attribution, DNS cache, TLS SNI
# ---------------------------------------------------------------------------
class _TTLCache:
    def __init__(self, max_items: int = 50_000, ttl_s: float = 3600.0) -> None:
        self._d: OrderedDict[Any, tuple[float, Any]] = OrderedDict()
        self.max_items, self.ttl_s = max_items, ttl_s
        self._lock = threading.Lock()

    def put(self, key: Any, value: Any) -> None:
        with self._lock:
            self._d[key] = (time.time(), value)
            self._d.move_to_end(key)
            while len(self._d) > self.max_items:
                self._d.popitem(last=False)

    def get(self, key: Any) -> Any:
        with self._lock:
            item = self._d.get(key)
        if item is None or time.time() - item[0] > self.ttl_s:
            return None
        return item[1]

    def __len__(self) -> int:
        return len(self._d)


class ConnectionTable:
    """Which process owns which connection (polled from the OS every ``interval_s``)."""

    def __init__(self, interval_s: float = 1.0) -> None:
        self.interval_s = interval_s
        self._by_tuple = _TTLCache(200_000, ttl_s=180)     # (proto, lip, lport, rip, rport) -> (pid, name)
        self._by_port = _TTLCache(50_000, ttl_s=180)       # (proto, lport) -> (pid, name)
        self._names: dict[int, str] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.local_ips: set[str] = set()
        self.available = True
        self.polls = 0

    def _name(self, pid: int | None) -> str:
        if not pid:
            return "System" if pid == 4 else "?"
        name = self._names.get(pid)
        if name is None:
            import psutil
            try:
                name = psutil.Process(pid).name()
            except Exception:  # noqa: BLE001 - process gone or protected
                name = f"pid {pid}"
            self._names[pid] = name
        return name

    def poll(self) -> None:
        import psutil
        try:
            conns = psutil.net_connections(kind="inet")
        except Exception as exc:  # noqa: BLE001
            self.available = False
            log.warning("process attribution unavailable: %s", exc)
            return
        self.polls += 1
        for c in conns:
            if not c.laddr:
                continue
            proto = 6 if c.type == 1 else 17          # SOCK_STREAM=1 -> TCP, SOCK_DGRAM=2 -> UDP
            owner = (c.pid, self._name(c.pid))
            self.local_ips.add(c.laddr.ip)
            if c.raddr:
                self._by_tuple.put((proto, c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port), owner)
            self._by_port.put((proto, c.laddr.port), owner)

    def lookup(self, proto: int, src: str, sport: int, dst: str, dport: int) -> tuple[int | None, str] | None:
        hit = self._by_tuple.get((proto, src, sport, dst, dport))
        if hit:
            return hit
        hit = self._by_tuple.get((proto, dst, dport, src, sport))
        if hit:
            return hit
        return self._by_port.get((proto, sport)) or self._by_port.get((proto, dport))

    def _loop(self) -> None:
        while not self._stop.is_set():
            self.poll()
            self._stop.wait(self.interval_s)

    def start(self) -> None:
        try:
            import psutil  # noqa: F401
        except ImportError:
            self.available = False
            return
        self._thread = threading.Thread(target=self._loop, name="ConnTable", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()


_PS_DNS_CACHE = (
    "Get-DnsClientCache | Where-Object { $_.Type -eq 1 -or $_.Type -eq 28 } | "
    "ForEach-Object { \"$($_.Data)`t$($_.Entry)\" }"
)


def read_os_dns_cache(timeout: float = 30.0) -> list[tuple[str, str]]:
    """(ip, name) pairs from the Windows DNS client cache (local, read-only, no network traffic).

    Connections opened BEFORE the sensor started were resolved earlier, so their DNS answers
    were never seen on the wire; the OS cache still remembers them.
    """
    if sys.platform != "win32":
        return []
    import subprocess
    try:
        proc = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_DNS_CACHE],
                              capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return []
    out = []
    for line in proc.stdout.splitlines():
        ip, _, name = line.strip().partition("\t")
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        if name:
            out.append((ip, name.strip()))
    return out


def _read_dns_name(msg: bytes, off: int, depth: int = 0) -> tuple[str, int]:
    """Decode a (possibly compressed) DNS name; returns (name, offset after the name)."""
    labels, jumped, end = [], False, off
    while depth < 20:
        n = msg[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:                         # compression pointer
            ptr = ((n & 0x3F) << 8) | msg[off + 1]
            if not jumped:
                end = off + 2
            jumped, off, depth = True, ptr, depth + 1
            continue
        labels.append(msg[off + 1: off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    return ".".join(labels), (end if jumped else off)


def parse_dns_answers(msg: bytes) -> list[tuple[str, str]]:
    """(ip, name) pairs from the A/AAAA records of a DNS response (bounds-checked, never raises)."""
    try:
        if len(msg) < 12 or not (msg[2] & 0x80):     # QR bit: must be a response
            return []
        qd, an = struct.unpack("!HH", msg[4:8])
        off = 12
        qname = ""
        for _ in range(qd):
            qname, off = _read_dns_name(msg, off)
            off += 4
        out = []
        for _ in range(an):
            _name, off = _read_dns_name(msg, off)
            rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", msg[off: off + 10])
            off += 10
            rdata = msg[off: off + rdlen]
            off += rdlen
            if rtype == 1 and rdlen == 4:
                out.append((str(ipaddress.IPv4Address(rdata)), qname))
            elif rtype == 28 and rdlen == 16:
                out.append((str(ipaddress.IPv6Address(rdata)), qname))
        return out
    except Exception:  # noqa: BLE001 - truncated / malformed: ignore
        return []


def parse_tls_sni(payload: bytes) -> str | None:
    """Server name from a TLS ClientHello (first TCP payload of an HTTPS connection), else None."""
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:   # handshake record, ClientHello
            return None
        off = 9 + 2 + 32                               # record hdr(5) + hs hdr(4) + version(2) + random(32)
        off += 1 + payload[off]                        # session id
        cs_len = struct.unpack("!H", payload[off: off + 2])[0]
        off += 2 + cs_len                              # cipher suites
        off += 1 + payload[off]                        # compression methods
        ext_total = struct.unpack("!H", payload[off: off + 2])[0]
        off += 2
        end = min(len(payload), off + ext_total)
        while off + 4 <= end:
            etype, elen = struct.unpack("!HH", payload[off: off + 4])
            off += 4
            if etype == 0 and elen >= 5:               # server_name extension
                name_len = struct.unpack("!H", payload[off + 3: off + 5])[0]
                name = payload[off + 5: off + 5 + name_len].decode("ascii", "replace")
                return name or None
            off += elen
        return None
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------------------
# The sensor
# ---------------------------------------------------------------------------
class RealTrafficSensor(FlowSensor):
    """FlowSensor on a real adapter, with process / DNS / TLS-SNI enrichment of every flow."""

    def __init__(self, on_flow: Callable[[FlowEvent], Any], *, iface: str | None = None, bpf: str | None = None,
                 snaplen: int = REAL_SNAPLEN, enrich: bool = True, **kwargs: Any) -> None:
        super().__init__(on_flow, iface=iface, bpf=REAL_BPF if bpf is None else bpf, snaplen=snaplen, **kwargs)
        self.enrich = enrich
        self.conns = ConnectionTable() if enrich else None
        self.dns = _TTLCache(100_000, ttl_s=6 * 3600)
        self.sni = _TTLCache(100_000, ttl_s=600)
        self.iface_name = ""
        self.dns_answers = 0
        self.os_dns_names = 0
        self.sni_seen = 0
        self.processes: Counter = Counter()

    @staticmethod
    def available() -> bool:  # type: ignore[override]
        try:
            _load_scapy()
            return default_interface() is not None
        except RuntimeError:
            return False

    def start(self) -> None:
        """Same as FlowSensor.start, but on a real adapter (passive capture of this PC)."""
        if self.running:
            raise RuntimeError("sensor already running")
        state = _load_scapy()
        self.iface, self.iface_name = resolve_interface(self.iface)
        self.source = f"real:{self.iface_name}"
        self._stop_evt.clear()
        self._started_evt.clear()
        self._socket = _open_capture_socket(self.iface, self.bpf, self.snaplen)
        self._linktype = _datalink(self._socket)
        if self.capture_path is not None:
            self.capture_path.parent.mkdir(parents=True, exist_ok=True)
            self._capture_fh = open(self.capture_path, "a", encoding="utf-8", newline="\n")
        if self.conns is not None:
            self.conns.start()
        if self.enrich:
            threading.Thread(target=self._seed_dns_loop, name="OsDnsCache", daemon=True).start()
        self._sniffer = state["AsyncSniffer"](opened_socket=self._socket, session=state["RawSession"](),
                                              prn=self._on_frame, store=False,
                                              started_callback=self._started_evt.set)
        self._sniffer.start()
        if not self._started_evt.wait(5.0):
            exc = getattr(self._sniffer, "exception", None)
            self._cleanup()
            raise RuntimeError(f"packet capture did not start on {self.iface_name}: {exc}")
        self._t_start = time.monotonic()
        self._t_stop = None
        self.running = True
        self._timer = threading.Thread(target=self._expire_loop, name="RealSensorExpiry", daemon=True)
        self._timer.start()
        log.info("real-traffic sensor capturing on %s (%s) filter=%r", self.iface_name, self.iface, self.bpf)

    def stop(self) -> dict[str, Any]:
        stats = super().stop()
        if self.conns is not None:
            self.conns.stop()
        return stats

    def _seed_dns_loop(self, interval_s: float = 60.0) -> None:
        """Every minute, copy the OS DNS cache into ours (names of already-open connections)."""
        while not self._stop_evt.is_set():
            for ip, name in read_os_dns_cache():
                if self.dns.get(ip) is None:
                    self.dns.put(ip, name)
                    self.os_dns_names += 1
            self._stop_evt.wait(interval_s)

    # -- per packet: learn names --------------------------------------------------
    def _on_frame(self, frame: Any) -> None:
        if self.enrich:
            try:
                self._learn_names(frame.data)
            except Exception:  # noqa: BLE001 - enrichment must never break the capture
                pass
        super()._on_frame(frame)

    def _learn_names(self, data: bytes) -> None:
        off = _l3_offset(data, self._linktype)
        if off is None or len(data) < off + 20 or (data[off] >> 4) != 4:
            return
        ihl = (data[off] & 0x0F) * 4
        proto = data[off + 9]
        l4 = off + ihl
        if proto == 17 and len(data) >= l4 + 8:                       # UDP: DNS answers from port 53
            sport = struct.unpack("!H", data[l4: l4 + 2])[0]
            if sport == 53:
                for ip, name in parse_dns_answers(data[l4 + 8:]):
                    self.dns.put(ip, name)
                    self.dns_answers += 1
        elif proto == 6 and len(data) >= l4 + 20:                     # TCP: TLS ClientHello
            doff = (data[l4 + 12] >> 4) * 4
            payload = data[l4 + doff:]
            if payload[:1] == b"\x16":
                name = parse_tls_sni(payload)
                if name:
                    src = str(ipaddress.IPv4Address(data[off + 12: off + 16]))
                    dst = str(ipaddress.IPv4Address(data[off + 16: off + 20]))
                    sport, dport = struct.unpack("!HH", data[l4: l4 + 4])
                    self.sni.put((src, sport, dst, dport), name)
                    self.sni_seen += 1

    # -- per flow: attach context -------------------------------------------------
    def _emit(self, records: list) -> None:  # type: ignore[override]
        if not self.enrich:
            return super()._emit(records)
        for record in records:
            event = record.to_flow_event(source=self.source)
            self._enrich(event)
            self._deliver(event)

    def _enrich(self, ev: FlowEvent) -> None:
        local = self.conns.local_ips if self.conns else set()
        outbound = ev.src_ip in local or ipaddress.ip_address(ev.src_ip).is_private and ev.dst_ip not in local
        remote_ip = ev.dst_ip if outbound else ev.src_ip
        server = self.sni.get((ev.src_ip, ev.src_port, ev.dst_ip, ev.dst_port)) or self.dns.get(remote_ip)
        owner = self.conns.lookup(ev.protocol, ev.src_ip, ev.src_port, ev.dst_ip, ev.dst_port) if self.conns else None
        ev.meta.update({"iface": self.iface_name, "direction": "outbound" if outbound else "inbound",
                        "remote_ip": remote_ip, "server_name": server,
                        "process": owner[1] if owner else None, "pid": owner[0] if owner else None})
        if owner:
            self.processes[owner[1]] += 1

    def _deliver(self, event: FlowEvent) -> None:
        self._flows += 1
        if self._capture_fh is not None:
            line = json.dumps(event.to_dict(), ensure_ascii=False)
            with self._io_lock:
                if self._capture_fh is not None:
                    self._capture_fh.write(line + "\n")
                    self._capture_fh.flush()
                    self._capture_records += 1
        try:
            if self.loop is not None:
                self.loop.call_soon_threadsafe(self.on_flow, event)
            else:
                self.on_flow(event)
        except Exception as exc:  # noqa: BLE001
            self._callback_errors += 1
            self.last_error = f"on_flow: {exc!r}"

    def stats(self) -> dict[str, Any]:
        s = super().stats()
        s.update({"iface_name": self.iface_name, "dns_answers": self.dns_answers, "os_dns_names": self.os_dns_names,
                  "dns_cache": len(self.dns),
                  "sni_seen": self.sni_seen, "process_attribution": bool(self.conns and self.conns.available),
                  "top_processes": self.processes.most_common(8)})
        return s


def main(argv: list[str] | None = None) -> int:
    from aegis.config import resolve_path

    ap = argparse.ArgumentParser(description="AEGIS real-traffic sensor (this PC's network interface)")
    ap.add_argument("--iface", default=None, help="adapter name, e.g. Wi-Fi (default: the one with the default route)")
    ap.add_argument("--minutes", type=float, default=5.0)
    ap.add_argument("--out", default=None, help="JSONL output, e.g. data/raw/real/flows.jsonl")
    ap.add_argument("--print", dest="show", action="store_true", help="print one line per flow")
    ap.add_argument("--list", action="store_true", help="list capture interfaces and exit")
    args = ap.parse_args(argv)
    if args.list:
        for i in list_interfaces():
            print(f"{i['name']:40s} {i['ip']:16s} {i['device']}")
        return 0
    if not RealTrafficSensor.available():
        print("real-traffic sensor unavailable (scapy + Npcap required)", file=sys.stderr)
        return 2

    def on_flow(ev: FlowEvent) -> None:
        if args.show:
            m = ev.meta
            proto = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(ev.protocol, str(ev.protocol))
            f = ev.features
            print(f"{proto:4} {ev.src_ip}:{ev.src_port} -> {ev.dst_ip}:{ev.dst_port} "
                  f"[{m.get('process') or '?'}] {m.get('server_name') or ''} "
                  f"pkts {int(f['Total Fwd Packet'])}/{int(f['Total Bwd packets'])}", flush=True)

    sensor = RealTrafficSensor(on_flow, iface=args.iface,
                               capture_path=resolve_path(args.out) if args.out else None)
    sensor.start()
    print(f"capturing real traffic on {sensor.iface_name} for {args.minutes:g} min - Ctrl+C to stop", flush=True)
    try:
        time.sleep(args.minutes * 60)
    except KeyboardInterrupt:
        pass
    stats = sensor.stop()
    print(json.dumps(stats, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
