"""AEGIS attack simulators - the "red team" of the educational lab.

This package generates the *malicious* half of the AEGIS-Lab dataset. Every
attack here targets **only** the local, deliberately-vulnerable lab reached
through the IDPS gateway (http://127.0.0.1:8000); the loopback safety guards
make it impossible to point any of them at a real machine.

Public API
----------
* :class:`AttackResult` - what one attack run produced (counts, blocks, finds).
* :class:`AttackSpec`   - static description of an attack (name, family, run).
* :data:`ATTACKS`       - registry mapping a name to its :class:`AttackSpec`.
* :func:`run_attack`    - ``await run_attack("sqli", target, **kwargs)``.

Common keyword arguments understood by every attack: ``duration``, ``count``,
``rate``, ``concurrency``, ``src_ips``, ``seed``, ``label``, ``campaign``,
``variant``, ``payload_shard``, ``n_shards``, ``user_agent``, ``stop_event``.
See :mod:`aegis.attacks.common` for their meaning.

The campaign *schedule* that strings many of these together into a full
dataset-building run lives in :mod:`aegis.attacks.campaigns`.
"""
from __future__ import annotations

from typing import Any

from aegis.attacks.common import (
    DEFAULT_TARGET, AttackConfig, AttackResult, AttackSpec, Shot,
)
from aegis.core.safety import assert_loopback_url
from aegis.attacks import (
    bruteforce, cmdi, flood, portscan, recon, sqli, stuffing, traversal, xss,
)

__all__ = [
    "AttackResult", "AttackSpec", "AttackConfig", "Shot", "ATTACKS",
    "run_attack", "DEFAULT_TARGET",
]

ATTACKS: dict[str, AttackSpec] = {
    "sqli": AttackSpec(
        "sqli", sqli.FAMILY,
        "SQL injection against /login, /search and /product (auth bypass, UNION "
        "extraction, boolean/error/time-based and stacked queries).",
        sqli.run,
    ),
    "xss": AttackSpec(
        "xss", xss.FAMILY,
        "Reflected (/search) and stored (/comment) cross-site scripting; success "
        "is a payload reflected verbatim so a browser would run it.",
        xss.run,
    ),
    "bruteforce": AttackSpec(
        "bruteforce", bruteforce.FAMILY,
        "Password guessing against one account using the 10k-most-common list in "
        "order (fast, slow low-and-slow, or default pace).",
        bruteforce.run,
    ),
    "stuffing": AttackSpec(
        "stuffing", stuffing.FAMILY,
        "Credential stuffing: replay a synthetic leaked combo list once each, "
        "from one IP (single) or many (distributed).",
        stuffing.run,
    ),
    "flood": AttackSpec(
        "flood", flood.FAMILY,
        "HTTP denial-of-service: volumetric (dos), botnet (ddos), slowloris "
        "(slow half-open connections) or new-connection-per-request (nokeepalive).",
        flood.run,
    ),
    "recon": AttackSpec(
        "recon", recon.FAMILY,
        "Web content discovery / forced browsing of common and sensitive paths "
        "(tool-speed gobuster style, or slow stealth).",
        recon.run,
    ),
    "portscan": AttackSpec(
        "portscan", portscan.FAMILY,
        "TCP connect scan of loopback ports (well-known ports, honeyports and a "
        "range) from an attacker source IP; fast or slow.",
        portscan.run,
    ),
    "traversal": AttackSpec(
        "traversal", traversal.FAMILY,
        "Path traversal / LFI against /download (held out of training as a "
        "zero-day family); success leaks a fake /etc/passwd.",
        traversal.run,
    ),
    "cmdi": AttackSpec(
        "cmdi", cmdi.FAMILY,
        "OS command injection against /tools/ping (held out of training as a "
        "zero-day family); success returns fake command output.",
        cmdi.run,
    ),
}


async def run_attack(name: str, target: str = DEFAULT_TARGET, **kwargs: Any) -> AttackResult:
    """Run the attack called ``name`` against ``target`` (loopback only).

    Raises :class:`~aegis.core.safety.UnsafeTargetError` if ``target`` is not a
    loopback URL (the guard runs before anything is sent) and ``KeyError`` for
    an unknown attack name.
    """
    if name not in ATTACKS:
        raise KeyError(f"unknown attack {name!r}; known: {', '.join(sorted(ATTACKS))}")
    assert_loopback_url(target)
    return await ATTACKS[name].run(target, **kwargs)
