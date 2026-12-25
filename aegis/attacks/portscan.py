"""TCP port scan - MITRE T1595.001 / T1046.

A port scan asks "which services are listening?" by trying to open a TCP
connection to many ports. A successful connect means the port is *open*; a
refusal or timeout means closed/filtered. This is a layer-3/4 activity, so -
unlike the HTTP attacks - it carries **no** ground-truth HTTP headers; the
network sensor / honeyports detect it instead.

The scan binds each connection to a loopback *attacker* source IP and uses a
TCP *connect* scan (the simplest, most reliable kind) via
``asyncio.open_connection``. On Windows a connect to a closed loopback port can
block for a second or two, so we rely on a short timeout plus high concurrency.

Variants: ``fast`` (concurrency 200) and ``slow`` (1-5 ports/s, to slip under
rate thresholds). ``details["open_ports"]`` lists what was found.
"""
from __future__ import annotations

import asyncio
import time
from typing import Any
from urllib.parse import urlsplit

from aegis.attacks.common import (
    DEFAULT_TARGET, MAX_SCAN_RATE, AttackResult, RateLimiter, new_result,
)
from aegis.attacks.common import AttackConfig  # noqa: F401 (documentation import)
from aegis.core.net import attacker_ips
from aegis.core.safety import assert_loopback_ip

FAMILY = "port_scan"

# The honeyports the IDPS watches (any connection to them is, by itself, a scan).
HONEYPORTS = [2121, 2222, 2323, 4444, 5901, 6380, 9201, 27018]
# A subset of well-known service ports under 1024.
_WELL_KNOWN = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445,
               465, 587, 636, 993, 995, 1080]
#: Default scan: well-known ports + honeyports + the lab web ports + a range.
DEFAULT_PORTS = sorted(set(_WELL_KNOWN + HONEYPORTS + [8000, 8080] + list(range(2000, 2401))))

_VARIANTS: dict[str, dict[str, Any]] = {
    "fast": {"concurrency": 200, "timeout": 0.5, "rate": 0.0},
    "slow": {"concurrency": 4, "timeout": 1.0, "rate": 3.0},
}


async def run(target: str = DEFAULT_TARGET, **kwargs: Any) -> AttackResult:
    """Run a TCP connect scan of a loopback host (default 127.0.0.1)."""
    variant = kwargs.get("variant") if kwargs.get("variant") in _VARIANTS else "fast"
    v = _VARIANTS[variant]

    host = kwargs.get("host") or urlsplit(target).hostname or "127.0.0.1"
    assert_loopback_ip(host)

    src_ips = kwargs.get("src_ips") or attacker_ips(FAMILY, int(kwargs.get("src_n", 1)))
    src_ips = [assert_loopback_ip(ip) for ip in src_ips]

    ports = list(kwargs.get("ports") or DEFAULT_PORTS)
    timeout = float(kwargs.get("timeout") or v["timeout"])
    concurrency = int(kwargs.get("concurrency") or v["concurrency"])
    rate = float(kwargs.get("rate") if kwargs.get("rate") is not None else v["rate"])
    count = kwargs.get("count")
    duration = kwargs.get("duration")
    stop = kwargs.get("stop_event") or asyncio.Event()

    result = AttackResult(attack="portscan", family=FAMILY,
                          campaign=str(kwargs.get("campaign") or FAMILY), variant=variant)
    loop = asyncio.get_event_loop()
    t0 = loop.time()
    result.started = time.time()

    open_ports: list[int] = []
    sem = asyncio.Semaphore(max(1, concurrency))
    limiter = RateLimiter(min(rate, MAX_SCAN_RATE)) if rate > 0 else None

    async def scan(port: int, src_ip: str) -> None:
        async with sem:
            writer = None
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port, local_addr=(src_ip, 0)), timeout
                )
                open_ports.append(port)       # the three-way handshake completed -> open
            except asyncio.CancelledError:
                raise
            except BaseException:
                result.errors += 1            # closed / filtered / timed out (expected, not fatal)
            finally:
                if writer is not None:
                    try:
                        writer.close()
                        await writer.wait_closed()
                    except Exception:
                        pass

    tasks: list[asyncio.Task] = []
    for i, port in enumerate(ports):
        if stop.is_set():
            break
        if count is not None and i >= count:
            break
        if duration is not None and loop.time() - t0 >= duration:
            break
        if limiter is not None:
            await limiter.acquire()
        src_ip = src_ips[i % len(src_ips)]
        tasks.append(asyncio.create_task(scan(port, src_ip)))
    result.requests = len(tasks)
    await asyncio.gather(*tasks, return_exceptions=True)

    result.duration_s = loop.time() - t0
    result.successes = len(open_ports)
    result.details.update({
        "host": host,
        "ports_scanned": len(tasks),
        "open_ports": sorted(set(open_ports)),
        "achieved_rate_rps": round(len(tasks) / result.duration_s, 2) if result.duration_s else 0.0,
    })
    return result
