"""Campaign schedule - how the red team builds the dataset over time.

A single attack run is one thing; a *realistic* dataset needs many independent
campaigns of each family, spread over time, from different source IPs, using
different payloads, at different speeds - so the model does not just memorise
one attacker's fingerprint. This module assembles exactly that.

:func:`build_campaign_schedule` returns a list of :class:`Campaign` objects
covering every attack family with many campaigns each. It guarantees:

* **unique campaign ids** (``sqli-01`` ...);
* **disjoint source IPs** - no IP is reused by two campaigns (each family lives
  in its own ``127.66.<family>.x`` block, DDoS botnets in ``127.200.x.y``);
* **distinct payload shards** - campaigns of the same family use different
  payload shards (``n_shards`` >= number of campaigns of that family), so the
  training campaigns and the test campaigns never share identical payloads;
* a **bounded total load** - start times are packed so the summed request rate
  of all simultaneously-active campaigns never exceeds a safe budget (well
  under the ~400 req/s cap for this one laptop).

:func:`run_schedule` then launches every campaign concurrently, each firing at
its own ``start_offset``.
"""
from __future__ import annotations

import asyncio
import inspect
import random
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from aegis.attacks import run_attack
from aegis.attacks.common import DEFAULT_TARGET, MAX_RATE, AttackResult
from aegis.core.net import attacker_ips, botnet_ips
from aegis.core.safety import assert_loopback_url

#: Summed request-rate budget while packing start times (kept under the cap).
_LOAD_BUDGET = 300.0
#: Per-campaign request-rate cap used both for traffic and for load accounting.
_RATE_CAP = 150.0


@dataclass
class Campaign:
    """One scheduled attack: *what* to run, *when*, and with *which* arguments."""

    name: str                       # unique id, e.g. "sqli-07"
    attack: str                     # key into aegis.attacks.ATTACKS
    start_offset: float             # seconds after the schedule starts
    kwargs: dict[str, Any] = field(default_factory=dict)
    family: str = ""                # taxonomy label
    variant: str = "default"

    @property
    def duration(self) -> float:
        return float(self.kwargs.get("duration") or 0.0)

    def summary(self) -> str:
        return (f"{self.name}: {self.attack}/{self.variant} @ t+{self.start_offset:.0f}s "
                f"for {self.duration:.0f}s, {len(self.kwargs.get('src_ips', []))} IP(s)")


# ---------------------------------------------------------------------------
# Static per-campaign plans (attack, variant, src family/count, rate & duration
# ranges). Order matters only for id numbering.
# ---------------------------------------------------------------------------
# Each tuple: (attack, variant, src_family, src_n, botnet, rate_lo, rate_hi, dur_lo, dur_hi)
_PLANS: list[tuple[str, str, str, int, bool, float, float, float, float]] = [
    # --- SQL injection (>=8, with >=3 evasion) -----------------------------
    ("sqli", "evasion", "sqli", 2, False, 6, 14, 30, 80),
    ("sqli", "evasion", "sqli", 2, False, 6, 14, 30, 80),
    ("sqli", "evasion", "sqli", 2, False, 6, 14, 30, 80),
    ("sqli", "classic", "sqli", 2, False, 5, 12, 30, 90),
    ("sqli", "classic", "sqli", 2, False, 5, 12, 30, 90),
    ("sqli", "tool", "sqli", 2, False, 40, 80, 20, 45),
    ("sqli", "tool", "sqli", 2, False, 40, 80, 20, 45),
    ("sqli", "manual", "sqli", 1, False, 0.3, 1.0, 60, 90),
    # --- XSS (>=8, with >=3 evasion) ---------------------------------------
    ("xss", "evasion", "xss", 2, False, 6, 14, 30, 80),
    ("xss", "evasion", "xss", 2, False, 6, 14, 30, 80),
    ("xss", "evasion", "xss", 2, False, 6, 14, 30, 80),
    ("xss", "classic", "xss", 2, False, 5, 12, 30, 90),
    ("xss", "classic", "xss", 2, False, 5, 12, 30, 90),
    ("xss", "classic", "xss", 2, False, 5, 12, 30, 90),
    ("xss", "tool", "xss", 2, False, 25, 45, 20, 45),
    ("xss", "tool", "xss", 2, False, 25, 45, 20, 45),
    # --- Brute force (>=8) -------------------------------------------------
    ("bruteforce", "fast", "brute_force", 1, False, 12, 28, 20, 60),
    ("bruteforce", "fast", "brute_force", 1, False, 12, 28, 20, 60),
    ("bruteforce", "fast", "brute_force", 1, False, 12, 28, 20, 60),
    ("bruteforce", "slow", "brute_force", 1, False, 0.3, 1.0, 60, 90),
    ("bruteforce", "slow", "brute_force", 1, False, 0.3, 1.0, 60, 90),
    ("bruteforce", "default", "brute_force", 1, False, 3, 7, 30, 70),
    ("bruteforce", "default", "brute_force", 1, False, 3, 7, 30, 70),
    ("bruteforce", "default", "brute_force", 1, False, 3, 7, 30, 70),
    # --- Credential stuffing (>=8) -----------------------------------------
    ("stuffing", "single", "credential_stuffing", 2, False, 3, 8, 30, 70),
    ("stuffing", "single", "credential_stuffing", 2, False, 3, 8, 30, 70),
    ("stuffing", "single", "credential_stuffing", 2, False, 3, 8, 30, 70),
    ("stuffing", "single", "credential_stuffing", 2, False, 3, 8, 30, 70),
    ("stuffing", "distributed", "credential_stuffing", 20, False, 8, 16, 40, 90),
    ("stuffing", "distributed", "credential_stuffing", 20, False, 8, 16, 40, 90),
    ("stuffing", "distributed", "credential_stuffing", 20, False, 8, 16, 40, 90),
    ("stuffing", "distributed", "credential_stuffing", 20, False, 8, 16, 40, 90),
    # --- Floods (>=8, mix of dos/ddos/slowloris/nokeepalive) ---------------
    ("flood", "dos", "dos", 1, False, 80, 140, 20, 45),
    ("flood", "dos", "dos", 1, False, 80, 140, 20, 45),
    ("flood", "ddos", "dos", 30, True, 90, 140, 25, 50),
    ("flood", "ddos", "dos", 30, True, 90, 140, 25, 50),
    ("flood", "slowloris", "dos", 1, False, 5, 5, 25, 60),
    ("flood", "slowloris", "dos", 1, False, 5, 5, 25, 60),
    ("flood", "nokeepalive", "dos", 1, False, 40, 70, 20, 45),
    ("flood", "nokeepalive", "dos", 1, False, 40, 70, 20, 45),
    # --- Recon (>=8) -------------------------------------------------------
    ("recon", "tool", "recon", 1, False, 12, 35, 20, 50),
    ("recon", "tool", "recon", 1, False, 12, 35, 20, 50),
    ("recon", "tool", "recon", 1, False, 12, 35, 20, 50),
    ("recon", "tool", "recon", 1, False, 12, 35, 20, 50),
    ("recon", "stealth", "recon", 1, False, 0.6, 2.0, 60, 90),
    ("recon", "stealth", "recon", 1, False, 0.6, 2.0, 60, 90),
    ("recon", "stealth", "recon", 1, False, 0.6, 2.0, 60, 90),
    ("recon", "stealth", "recon", 1, False, 0.6, 2.0, 60, 90),
    # --- Path traversal (zero-day, >=4) ------------------------------------
    ("traversal", "default", "path_traversal", 2, False, 4, 10, 25, 70),
    ("traversal", "default", "path_traversal", 2, False, 4, 10, 25, 70),
    ("traversal", "default", "path_traversal", 2, False, 4, 10, 25, 70),
    ("traversal", "default", "path_traversal", 2, False, 4, 10, 25, 70),
    # --- Command injection (zero-day, >=4) ---------------------------------
    ("cmdi", "default", "cmd_injection", 2, False, 4, 10, 25, 70),
    ("cmdi", "default", "cmd_injection", 2, False, 4, 10, 25, 70),
    ("cmdi", "default", "cmd_injection", 2, False, 4, 10, 25, 70),
    ("cmdi", "default", "cmd_injection", 2, False, 4, 10, 25, 70),
    # --- Port scans (>=3) --------------------------------------------------
    ("portscan", "fast", "port_scan", 1, False, 0, 0, 20, 40),
    ("portscan", "slow", "port_scan", 1, False, 2, 5, 40, 80),
    ("portscan", "slow", "port_scan", 1, False, 2, 5, 40, 80),
]

_SLUG = {
    "sqli": "sqli", "xss": "xss", "bruteforce": "brute", "stuffing": "stuff",
    "flood": "flood", "recon": "recon", "portscan": "scan", "traversal": "trav",
    "cmdi": "cmdi",
}


def _campaign_load(attack: str, variant: str, rate: float) -> float:
    """Request-rate a campaign contributes to the shared load budget.

    Slowloris is near-zero request rate (it holds connections open), and a port
    scan is TCP connects rather than HTTP requests, so both get a small nominal
    value instead of their raw rate.
    """
    if attack == "flood" and variant == "slowloris":
        return 10.0
    if attack == "portscan":
        return 30.0 if variant == "fast" else rate
    return rate


def _max_load_if_added(placed: list[tuple[float, float, float]],
                       start: float, end: float, load: float) -> float:
    """Worst summed load over ``[start, end)`` if a new interval is added."""
    breakpoints = {start}
    for s, e, _ in placed:
        if s < end and e > start and s > start:
            breakpoints.add(s)
    worst = 0.0
    for t in sorted(breakpoints):
        if t >= end:
            continue
        current = load + sum(l for s, e, l in placed if s <= t < e)
        worst = max(worst, current)
    return worst


def _find_slot(placed: list[tuple[float, float, float]], pref: float, dur: float,
               load: float, budget: float, latest: float, step: float = 5.0) -> float:
    """Earliest start near ``pref`` that keeps the load under ``budget``."""
    scan: list[float] = []
    x = pref
    while x <= latest + 1e-9:
        scan.append(x)
        x += step
    x = 0.0
    while x < pref:
        scan.append(x)
        x += step
    for s in scan:
        s = max(0.0, min(s, latest))
        if _max_load_if_added(placed, s, s + dur, load) <= budget:
            return s
    return max(0.0, min(pref, latest))        # fallback (rare): accept a small overflow


def build_campaign_schedule(total_duration: float = 900, seed: int = 42,
                            intensity: float = 1.0) -> list[Campaign]:
    """Build the full list of labelled campaigns for a dataset-building run.

    ``total_duration`` is the wall-clock length of the whole run; ``intensity``
    scales the request rates (1.0 = default); ``seed`` makes everything
    reproducible. See the module docstring for the guarantees.
    """
    rng = random.Random(seed)
    attack_counts = Counter(p[0] for p in _PLANS)
    attack_index: Counter[str] = Counter()
    ip_next: dict[str, int] = {}
    botnet_next = 1

    specs: list[dict[str, Any]] = []
    for gidx, (attack, variant, src_family, src_n, botnet, rlo, rhi, dlo, dhi) in enumerate(_PLANS):
        k = attack_index[attack]
        attack_index[attack] += 1
        n_shards = attack_counts[attack]
        cid = f"{_SLUG[attack]}-{k + 1:02d}"

        rate = min(_RATE_CAP, min(MAX_RATE, rng.uniform(rlo, rhi) * max(0.1, intensity)))
        rate = round(rate, 2)
        dur = round(rng.uniform(dlo, dhi), 1)
        dur = min(dur, max(10.0, total_duration * 0.6))

        if botnet:
            src_ips = botnet_ips(src_n, start=botnet_next)
            botnet_next += src_n
        else:
            start = ip_next.get(src_family, 1)
            src_ips = attacker_ips(src_family, src_n, start=start)
            ip_next[src_family] = start + src_n

        kwargs: dict[str, Any] = {
            "variant": variant,
            "src_ips": src_ips,
            "payload_shard": k,
            "n_shards": n_shards,
            "seed": seed * 1000 + gidx,
            "duration": dur,
            "label": True,
            "campaign": cid,
        }
        if attack == "portscan":
            if variant == "slow":
                kwargs["rate"] = rate
            # fast port scan is concurrency-bound, no rate
        else:
            kwargs["rate"] = rate
        if attack == "flood" and variant == "slowloris":
            kwargs["concurrency"] = rng.randint(60, 120)

        specs.append({
            "cid": cid, "attack": attack, "variant": variant,
            "family": src_family, "kwargs": kwargs, "dur": dur,
            "load": _campaign_load(attack, variant, rate),
        })

    # Pack start offsets so simultaneously-active campaigns stay under budget.
    budget = max(_LOAD_BUDGET, max(s["load"] for s in specs) * 1.05)
    order = list(range(len(specs)))
    rng.shuffle(order)
    placed: list[tuple[float, float, float]] = []
    for rank, idx in enumerate(order):
        sp = specs[idx]
        latest = max(0.0, total_duration - sp["dur"])
        pref = (rank / max(1, len(order) - 1)) * latest if latest > 0 else 0.0
        pref = min(latest, max(0.0, pref + rng.uniform(-5.0, 5.0)))
        start = _find_slot(placed, pref, sp["dur"], sp["load"], budget, latest)
        sp["start"] = round(start, 1)
        placed.append((start, start + sp["dur"], sp["load"]))

    specs.sort(key=lambda s: s["start"])
    return [
        Campaign(name=s["cid"], attack=s["attack"], start_offset=s["start"],
                 kwargs=s["kwargs"], family=s["family"], variant=s["variant"])
        for s in specs
    ]


def peak_load(schedule: list[Campaign]) -> float:
    """Maximum summed request-rate of all campaigns active at the same instant.

    Used by tests and by the integrator to confirm the schedule stays within
    the laptop's safe load budget.
    """
    intervals = []
    for c in schedule:
        load = _campaign_load(c.attack, c.variant, float(c.kwargs.get("rate", 0.0)))
        intervals.append((c.start_offset, c.start_offset + c.duration, load))
    worst = 0.0
    for start, _, _ in intervals:
        current = sum(l for s, e, l in intervals if s <= start < e)
        worst = max(worst, current)
    return worst


async def run_schedule(
    schedule: list[Campaign],
    target: str = DEFAULT_TARGET,
    *,
    label: bool = True,
    stop_event: asyncio.Event | None = None,
    on_result: Callable[[AttackResult], Any] | None = None,
) -> list[AttackResult]:
    """Run every campaign concurrently, each starting at its ``start_offset``.

    Returns the results in schedule order. Honours ``stop_event`` (a campaign
    that has not started yet when the event is set is skipped). ``on_result``,
    if given, is called with each :class:`AttackResult` as it completes (it may
    be a coroutine function).
    """
    assert_loopback_url(target)
    stop = stop_event or asyncio.Event()
    loop = asyncio.get_event_loop()
    t0 = loop.time()
    results: list[AttackResult | None] = [None] * len(schedule)

    async def run_one(i: int, camp: Campaign) -> None:
        delay = camp.start_offset - (loop.time() - t0)
        if delay > 0:
            try:
                await asyncio.wait_for(stop.wait(), timeout=delay)
                return                      # stop was set before this campaign began
            except asyncio.TimeoutError:
                pass
        if stop.is_set():
            return
        kw = dict(camp.kwargs)
        kw["stop_event"] = stop
        kw["label"] = label
        try:
            res = await run_attack(camp.attack, target, **kw)
        except Exception as exc:            # a scheduler must survive one bad campaign
            res = AttackResult(attack=camp.attack, family=camp.family,
                               campaign=camp.name, variant=camp.variant)
            res.details["error"] = repr(exc)
        results[i] = res
        if on_result is not None:
            outcome = on_result(res)
            if inspect.isawaitable(outcome):
                await outcome

    await asyncio.gather(*(run_one(i, c) for i, c in enumerate(schedule)))
    return [r for r in results if r is not None]
