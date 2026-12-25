"""OS command injection - OWASP A03, CWE-78, MITRE T1059. (Zero-day family.)

Command injection smuggles extra shell commands into a system call by using
shell metacharacters (``;`` ``|`` ``&&`` ``$()`` `` ` ``). The AEGIS Shop
simulates a "ping" tool at ``GET /tools/ping?host=``; injecting
``127.0.0.1; id`` makes it return fake command output such as
``uid=33(www-data)``.

Like path traversal, this family is **held out of supervised training**
(:data:`aegis.core.taxonomy.HTTP_ZERO_DAY_ATTACKS`) so it can measure zero-day
detection. Nothing is ever run on the real OS - the target application only
*pretends* to execute, and this simulator only sends HTTP requests.

Payloads: the SecLists commix list (<=200 chars) plus hand-written basics
covering every metacharacter style.
"""
from __future__ import annotations

import re
from typing import Any

from aegis.attacks import payloads as pl
from aegis.attacks.common import (
    DEFAULT_TARGET, AttackConfig, AttackResult, Shot, enc, enc_raw, run_http_attack,
)

FAMILY = "cmd_injection"

# Fake command output proves the injection reached the (simulated) shell.
_OUTPUT_RE = re.compile(r"uid=\d+|gid=\d+|groups=|www-data|root:x:0:0|"
                        r"Microsoft Windows \[Version|Linux [\w.-]+ \d", re.IGNORECASE)


def _classify(result: AttackResult, shot: Shot, status: int, headers: Any, text: str, elapsed: float) -> None:
    if _OUTPUT_RE.search(text):
        result.successes += 1
        hits = result.details.setdefault("executed", [])
        payload = shot.meta.get("payload", "")
        if payload and payload not in hits and len(hits) < 25:
            hits.append(payload)


def _plan(cfg: AttackConfig):
    items = pl.build_cmdi_payloads(cfg.payload_shard or 0, cfg.n_shards, cfg.seed)

    async def gen():
        while items:
            for payload, raw in items:
                value = enc_raw(payload) if raw else enc(payload)
                yield Shot("GET", f"/tools/ping?host={value}", meta={"payload": payload})
            if cfg.duration is None:
                break
    return gen()


async def run(target: str = DEFAULT_TARGET, **kwargs: Any) -> AttackResult:
    """Run a command-injection campaign against ``target`` (loopback only)."""
    variant = str(kwargs.get("variant") or "default")
    kwargs["variant"] = variant
    return await run_http_attack(
        "cmdi", FAMILY, target, kwargs,
        variant=variant, rate=6.0, concurrency=4, src_n=2,
        plan_factory=_plan, classify=_classify,
    )
