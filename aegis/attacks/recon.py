"""Web reconnaissance / forced browsing - OWASP A01, CWE-425, MITRE T1595.003.

Before attacking, adversaries map the site: they request a wordlist of common
file and directory names (``/admin``, ``/.env``, ``/backup.zip`` ...) looking
for anything that is not a 404. Tools like gobuster/dirb do this at speed.

The tell-tale behaviour is a single IP generating an unusual number of 404s
while probing many distinct paths - something a normal user never does.

* success = a path that answers with anything other than 404 (a "discovery").
* Variants: ``tool`` (gobuster User-Agent, fast) and ``stealth`` (browser
  User-Agent, slow, paths in random order to blend in).
"""
from __future__ import annotations

from typing import Any

from aegis.attacks import payloads as pl
from aegis.attacks.common import (
    DEFAULT_TARGET, AttackConfig, AttackResult, Shot, drive, enc_path, make_config, new_result,
)
from aegis.core.net import BROWSER_USER_AGENTS

FAMILY = "recon"

_VARIANTS: dict[str, dict[str, Any]] = {
    "tool": {"rate": 25.0, "concurrency": 8, "src_n": 1, "ua": "gobuster/3.6",
             "shuffle": False},
    "stealth": {"rate": 1.2, "concurrency": 1, "src_n": 1, "ua": BROWSER_USER_AGENTS[2],
                "shuffle": True},
}


def _classify(result: AttackResult, shot: Shot, status: int, headers: Any, text: str, elapsed: float) -> None:
    if status != 404:
        result.successes += 1
        found = result.details.setdefault("discovered", [])
        entry = f"{shot.meta['path']} ({status})"
        if entry not in found and len(found) < 100:
            found.append(entry)


async def run(target: str = DEFAULT_TARGET, **kwargs: Any) -> AttackResult:
    """Run a content-discovery scan against ``target`` (loopback only)."""
    variant = kwargs.get("variant") if kwargs.get("variant") in _VARIANTS else "tool"
    v = _VARIANTS[variant]
    kwargs["variant"] = variant

    cfg = make_config(FAMILY, target, kwargs, variant=variant, rate=v["rate"],
                      concurrency=v["concurrency"], src_n=v["src_n"], user_agent=v["ua"])
    result = new_result(cfg, "recon")

    custom = cfg.extra.get("paths")
    if custom:
        paths = ["/" + str(p).lstrip("/") for p in custom]
    else:
        paths = pl.build_recon_paths(cfg.payload_shard or 0, cfg.n_shards, cfg.seed, shuffle=v["shuffle"])
    result.details["wordlist_size"] = len(paths)

    def plan_factory(_cfg: AttackConfig):
        shots = [Shot("GET", enc_path(p), meta={"path": p}) for p in paths]
        if _cfg.duration is None:
            return shots
        repeats = max(1, int(_cfg.rate * _cfg.duration / max(1, len(shots))) + 1)
        return shots * repeats

    await drive(cfg, result, plan_factory(cfg), _classify)
    return result
