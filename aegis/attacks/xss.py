"""Cross-site scripting (XSS) simulator - OWASP A03, CWE-79, MITRE T1059.007.

XSS injects attacker JavaScript into a page so it runs in *other* users'
browsers (session theft, defacement, phishing). Two flavours are exercised
against the AEGIS Shop:

* **Reflected** - ``GET /search?q=<payload>`` echoes ``q`` straight back into
  the HTML. Success = the payload appears *verbatim* (un-escaped) in the
  response, which means a browser would execute it.
* **Stored** - ``POST /comment`` saves ``text``; ``GET /comments`` later shows
  every comment. Success = a posted payload is found verbatim on the comments
  page (it would then fire for every visitor).

Variants: ``classic`` (default), ``evasion`` (obfuscated vectors only),
``tool`` (fast, scanner User-Agent).
"""
from __future__ import annotations

from typing import Any

from yarl import URL

from aegis.attacks import payloads as pl
from aegis.attacks.common import (
    DEFAULT_TARGET, AttackConfig, AttackResult, Shot, detect_block, drive, enc, enc_raw, make_config,
    new_result, resolved_variant,
)
from aegis.core.net import make_session, truth_headers

FAMILY = "xss"

_VARIANTS: dict[str, dict[str, Any]] = {
    "classic": {"rate": 8.0, "concurrency": 4, "src_n": 2, "ua": None},
    "evasion": {"rate": 10.0, "concurrency": 4, "src_n": 2, "ua": None},
    "tool": {"rate": 40.0, "concurrency": 8, "src_n": 2, "ua": "XSStrike/3.1.5"},
}


def _classify(result: AttackResult, shot: Shot, status: int, headers: Any, text: str, elapsed: float) -> None:
    """Reflected XSS: the payload is echoed back unchanged -> it would execute."""
    if shot.meta.get("mode") != "reflected":
        return
    payload = shot.meta.get("payload") or ""
    if payload and payload in text:      # IPS refusals never reach here (drive() counts them as blocks)
        result.successes += 1
        result.details["reflected"] = result.details.get("reflected", 0) + 1
        samples = result.details.setdefault("reflected_samples", [])
        if len(samples) < 8 and payload not in samples:
            samples.append(payload)


async def _verify_stored(cfg: AttackConfig, result: AttackResult, posted: list[str]) -> None:
    """Fetch ``/comments`` once and see which posted payloads got stored verbatim."""
    if not posted:
        return
    headers = truth_headers(FAMILY, cfg.campaign or FAMILY, cfg.variant) if cfg.label else None
    session = make_session(cfg.src_ips[0], timeout=cfg.timeout, headers=headers)
    try:
        async with session.get(URL(cfg.target + "/comments", encoded=True), allow_redirects=False) as resp:
            status, blocked = resp.status, detect_block(resp.status, resp.headers)
            text = await resp.text(errors="replace")
    except Exception:
        return
    finally:
        await session.close()
    # Only the real comments page can prove a stored payload. The IPS refusal page must not be searched:
    # a short payload such as "</body>" is part of ANY html page (it once counted as a false success).
    if blocked or not 200 <= status < 300:
        result.details["stored_check_status"] = status
        return
    found = [p for p in dict.fromkeys(posted) if p and p in text]
    if found:
        result.details["stored_reflected"] = len(found)
        result.successes += len(found)


async def run(target: str = DEFAULT_TARGET, **kwargs: Any) -> AttackResult:
    """Run a cross-site-scripting campaign against ``target`` (loopback only)."""
    variant = resolved_variant(kwargs, _VARIANTS, "classic")
    v = _VARIANTS[variant]
    kwargs["variant"] = variant
    cfg = make_config(FAMILY, target, kwargs, variant=variant, rate=v["rate"],
                      concurrency=v["concurrency"], src_n=v["src_n"], user_agent=v["ua"])
    result = new_result(cfg, "xss")

    payloads = pl.build_xss_payloads(cfg.variant, cfg.payload_shard or 0, cfg.n_shards, cfg.seed)
    # Half the payloads are reflected (GET /search), half are stored (POST /comment).
    # `posted` = payloads THIS run really got stored (comment accepted by the shop). Checking the whole
    # dictionary instead would also "find" comments left by earlier runs and inflate the success count.
    posted: list[str] = []

    def classify(res: AttackResult, shot: Shot, status: int, headers: Any, text: str, elapsed: float) -> None:
        if shot.meta.get("mode") == "stored":
            if status < 400:                  # accepted by the shop (IPS refusals never reach here)
                posted.append(shot.meta.get("payload") or "")
            return
        _classify(res, shot, status, headers, text, elapsed)

    def build_shots() -> list[Shot]:
        shots: list[Shot] = []
        for i, (payload, raw) in enumerate(payloads):
            value = enc_raw(payload) if raw else enc(payload)
            if i % 2 == 0:
                shots.append(Shot("GET", f"/search?q={value}",
                                  meta={"mode": "reflected", "payload": payload}))
            else:
                body = f"author={enc('attacker')}&text={value}"
                shots.append(Shot("POST", "/comment", body=body,
                                  content_type="application/x-www-form-urlencoded",
                                  read_body=False, meta={"mode": "stored", "payload": payload}))
        return shots

    def plan_factory(_cfg: AttackConfig) -> list[Shot]:
        shots = build_shots()
        if _cfg.duration is None:
            return shots
        # duration-bounded run: repeat the payloads enough to fill the time budget
        repeats = max(1, int(_cfg.rate * _cfg.duration / max(1, len(shots))) + 1)
        return shots * repeats

    await drive(cfg, result, plan_factory(cfg), classify)
    await _verify_stored(cfg, result, posted)
    return result
