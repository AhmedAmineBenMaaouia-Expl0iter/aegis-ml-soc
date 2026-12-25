"""End-to-end demonstration: the same attacks against the lab, first in IDS mode, then in IPS mode.

    python -m aegis demo            (about 8 minutes)
    python -m aegis demo --fast     (about 4 minutes)

Cahier des charges §4.6: "lorsqu'une attaque est détectée par le modèle, le mécanisme IPS
intervient pour appliquer une mesure de protection adaptée". This script proves it with numbers:

  Phase 1 - IDS : the IDPS only watches. Attacks SUCCEED (login bypass, leaked rows, cracked
                  password ...) but every one is DETECTED and alerted (time-to-detect measured).
  Phase 2 - IPS : same attacks from fresh attacker IPs. They are DROPPED/BLOCKED, the targeted
                  account is locked, floods are rate-limited (time-to-block measured).
  Both phases   : benign users keep browsing; we measure false positives and collateral damage.

Ground truth comes from the X-Lab-Truth-* headers our own generators add (never used for detection).
The results are written to reports/demo/<timestamp>/ (Markdown + JSON) and printed.
"""
from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime

import aiohttp

from aegis.config import load_config, resolve_path
from aegis.core.net import attacker_ips, botnet_ips
from aegis.lab.scenario import _port_open, _spawn, _stop, _wait_port

# (attack name, kwargs) - counts/rates chosen so each attack lasts ~10-30 s
DEMO_ATTACKS: list[tuple[str, dict]] = [
    ("sqli", {"count": 60, "rate": 6, "variant": "classic"}),
    ("sqli", {"count": 40, "rate": 5, "variant": "evasion"}),
    ("xss", {"count": 40, "rate": 5, "variant": "classic"}),
    ("bruteforce", {"count": 220, "rate": 15, "variant": "fast"}),
    ("stuffing", {"count": 160, "rate": 8, "variant": "distributed"}),
    ("flood", {"duration": 15, "rate": 120, "variant": "dos"}),
    ("recon", {"count": 200, "rate": 20, "variant": "tool"}),
    ("portscan", {"variant": "fast"}),
    ("traversal", {"count": 40, "rate": 5}),
    ("cmdi", {"count": 40, "rate": 5}),
]
FAMILY = {"sqli": "sqli", "xss": "xss", "bruteforce": "brute_force", "stuffing": "credential_stuffing",
          "flood": "dos", "recon": "recon", "portscan": "port_scan", "traversal": "path_traversal",
          "cmdi": "cmd_injection"}


def _ips_for(name: str, kwargs: dict, phase_offset: int) -> list[str]:
    family = FAMILY[name]
    if name == "stuffing":
        return attacker_ips(family, 12, start=1 + phase_offset)
    if name == "flood" and kwargs.get("variant") == "ddos":
        return botnet_ips(30, start=1 + phase_offset * 3)
    used = {"sqli": 2, "xss": 1}.get(name, 1)
    return attacker_ips(family, used, start=1 + phase_offset + (10 if kwargs.get("variant") == "evasion" else 0))


async def _api(session: aiohttp.ClientSession, base: str, path: str, method: str = "GET", body: dict | None = None):
    headers = {"X-AEGIS-Request": "1"} if method != "GET" else {}
    async with session.request(method, base + path, json=body, headers=headers) as r:
        return await r.json(content_type=None)


def _label_counters(score: dict) -> dict[str, dict]:
    return {k: dict(v) for k, v in (score.get("per_label") or {}).items()}


def _delta(after: dict, before: dict, label: str) -> dict:
    a, b = after.get(label, {}), before.get(label, {})
    keys = ("requests", "inspected", "detected", "denied")
    return {k: int(a.get(k, 0)) - int(b.get(k, 0)) for k in keys}


async def _run_phase(phase: str, offset: int, target: str, soc: str, session: aiohttp.ClientSession,
                     attacks: list[tuple[str, dict]], benign_users: int, pause: float) -> dict:
    from aegis.attacks import run_attack
    from aegis.lab.benign import run_benign

    before = _label_counters(await _api(session, soc, "/api/scoreboard"))
    stop = asyncio.Event()
    benign = asyncio.create_task(run_benign(target, duration=10_000, users=benign_users, seed=offset + 7,
                                            label=True, stop_event=stop))
    await asyncio.sleep(pause)
    results = []
    for name, kw in attacks:
        campaign = f"demo-{phase}-{name}-{kw.get('variant', 'default')}"
        kwargs = dict(kw, label=True, campaign=campaign, seed=offset, src_ips=_ips_for(name, kw, offset))
        print(f"  [{phase}] {name:10s} {kw.get('variant', ''):12s} ...", end=" ", flush=True)
        t0 = time.time()
        try:
            res = await run_attack(name, target, **kwargs)
            print(f"{res.requests:4d} req, success={res.successes}, blocked={res.blocked} ({time.time() - t0:.0f}s)",
                  flush=True)
            results.append({"attack": name, "variant": kw.get("variant", "default"), "campaign": campaign,
                            "family": FAMILY[name], "requests": res.requests, "successes": res.successes,
                            "blocked": res.blocked, "errors": res.errors, "first_block_s": res.first_block_s,
                            "responses": {str(k): v for k, v in res.responses.items()},
                            "duration_s": round(res.duration_s, 2)})
        except Exception as exc:  # noqa: BLE001 - one broken attack must not kill the demo
            print(f"FAILED: {exc}", flush=True)
            results.append({"attack": name, "variant": kw.get("variant", "default"), "campaign": campaign,
                            "family": FAMILY[name], "error": str(exc)})
        await asyncio.sleep(pause)
    stop.set()
    benign_stats = await benign
    await asyncio.sleep(2.0)
    score = await _api(session, soc, "/api/scoreboard")
    after = _label_counters(score)
    camp = {c["campaign"]: c for c in score.get("campaigns", [])}
    for r in results:
        c = camp.get(r["campaign"], {})
        r.update({"detected": c.get("detected"), "time_to_detect_s": c.get("time_to_detect_s"),
                  "requests_before_detection": c.get("requests_before_detection"),
                  "time_to_block_s": c.get("time_to_block_s"), "inspected_by_idps": c.get("requests")})
    status = await _api(session, soc, "/api/status")
    return {"phase": phase, "attacks": results, "benign": _delta(after, before, "benign"),
            "benign_generator": {k: v for k, v in benign_stats.items() if k in ("requests", "blocked", "errors")},
            "status": {"detection_latency_ms": status.get("metrics", {}).get("detection_latency_ms"),
                       "blocked_ips": status.get("blocked_ips"), "models": status.get("detection")}}


def _fmt(v, suffix=""):
    return "–" if v is None else f"{v}{suffix}"


def _markdown(report: dict) -> str:
    ids, ips = report["phases"]["ids"], report["phases"]["ips"]
    lines = [f"# AEGIS demonstration report — {report['started']}", "",
             "Same attacks, first with the IDPS in **IDS** mode (detect only), then in **IPS** mode (detect + block), "
             "from fresh attacker IPs. Benign users browse during both phases.", "",
             "## Attacks", "",
             "| Attack | Variant | IDS: successes | IDS: detected / inspected | IDS: time to detect | "
             "IPS: successes | IPS: blocked / sent | IPS: time to block |",
             "|---|---|---|---|---|---|---|---|"]
    for a, b in zip(ids["attacks"], ips["attacks"]):
        lines.append(
            f"| {a['attack']} | {a['variant']} | {_fmt(a.get('successes'))} | "
            f"{_fmt(a.get('detected'))} / {_fmt(a.get('inspected_by_idps'))} | {_fmt(a.get('time_to_detect_s'), ' s')} | "
            f"{_fmt(b.get('successes'))} | {_fmt(b.get('blocked'))} / {_fmt(b.get('requests'))} | "
            f"{_fmt(b.get('time_to_block_s'), ' s')} |")
    lines += ["", "Port scans are seen by the honeyports and the flow sensor (no HTTP ground truth): see the alerts.", "",
              "## Benign traffic (false positives and collateral damage)", "",
              "| Phase | benign requests inspected | flagged as attack | false positive rate | refused by the IPS |",
              "|---|---|---|---|---|"]
    for p in (ids, ips):
        b = p["benign"]
        fpr = b["detected"] / b["inspected"] if b.get("inspected") else 0.0
        lines.append(f"| {p['phase'].upper()} | {b['inspected']} | {b['detected']} | {fpr:.2%} | {b['denied']} |")
    lat = ips["status"].get("detection_latency_ms") or {}
    lines += ["", f"Detection time per request (features + signatures + ML + anomaly): "
              f"p50 = {lat.get('p50')} ms, p95 = {lat.get('p95')} ms, p99 = {lat.get('p99')} ms.", ""]
    return "\n".join(lines)


async def _screenshots(session: aiohttp.ClientSession, soc: str, out, since_ts: float, real: bool = False,
                       lang: str | None = None) -> dict:
    """Capture every dashboard view while the IDPS still holds the demo's alerts (scripts/screenshots.py)."""
    import subprocess
    import sys

    extra = ["assistant_todo=#/assistant|click=.chat-quick button:nth-child(4)|wait=6"]
    if real:
        extra.append("traffic_real=#/traffic|scroll=#real-flows")
    try:   # detail page of an alert of THIS demo: SQL injection blocked by the IPS if possible
        alerts = (await _api(session, soc, "/api/alerts?limit=1000&order=recent")).get("alerts") or []
        alerts = sorted((a for a in alerts if (a.get("ts") or 0) >= since_ts), key=lambda a: a.get("id") or 0)
        for wanted in (lambda a: a.get("attack_type") == "sqli" and a.get("enforced"),
                       lambda a: a.get("attack_type") == "sqli",
                       lambda a: a.get("plane") == "http" and a.get("actions"),
                       lambda a: True):
            pick = next((a for a in alerts if wanted(a)), None)
            if pick is not None:
                extra.append(f"alert_detail=#/alerts/{pick['id']}")
                break
    except Exception as exc:  # noqa: BLE001 - screenshots are a bonus, never fail the demo
        print(f"[demo] could not pick an alert for the detail screenshot: {exc}", flush=True)
    script = resolve_path("scripts/screenshots.py")
    cmd = [sys.executable, str(script), "--url", soc, "--out", str(out), "--wait", "6", "--extra", *extra]
    if lang:
        cmd += ["--lang", lang]
    print("[demo] capturing the dashboard views ...", flush=True)
    proc = await asyncio.to_thread(subprocess.run, cmd, capture_output=True, text=True, timeout=600)
    print(proc.stdout.strip(), flush=True)
    return {"folder": str(out), "returncode": proc.returncode, "extra": extra}


async def run_demo(fast: bool = False, out_dir: str = "reports/demo", flows: bool = False,
                   benign_users: int = 25, real: bool = False, screenshots: bool = False,
                   lang: str | None = None) -> dict:
    cfg = load_config()
    gw = f"http://{cfg['idps']['host']}:{cfg['idps']['port']}"
    soc = f"http://{cfg['soc']['host']}:{cfg['soc']['port']}"
    for host, port in ((cfg["lab"]["host"], cfg["lab"]["port"]), (cfg["idps"]["host"], cfg["idps"]["port"]),
                       (cfg["soc"]["host"], cfg["soc"]["port"])):
        if _port_open(host, int(port)):
            raise RuntimeError(f"port {host}:{port} is already in use: stop the running AEGIS instance first")
    attacks = DEMO_ATTACKS
    if fast:
        attacks = [(n, {k: (max(10, v // 2) if k == "count" else (max(8, v // 2) if k == "duration" else v))
                        for k, v in kw.items()}) for n, kw in DEMO_ATTACKS]
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    t_demo = time.time()
    out = resolve_path(out_dir) / stamp
    out.mkdir(parents=True, exist_ok=True)
    procs = []
    try:
        print("[demo] starting the lab web shop and the IDPS (IDS mode) ...", flush=True)
        procs.append(_spawn(["-m", "aegis", "lab"], out / "lab.log"))
        await _wait_port(cfg["lab"]["host"], int(cfg["lab"]["port"]), name="lab app")
        args = ["-m", "aegis", "idps", "--mode", "ids"] + (["--flows"] if flows else []) + (["--real"] if real else [])
        procs.append(_spawn(args, out / "idps.log"))
        await _wait_port(cfg["soc"]["host"], int(cfg["soc"]["port"]), timeout=120, name="SOC")
        print(f"[demo] dashboard: {soc}  (open it to watch the alerts live)", flush=True)
        report = {"started": stamp, "fast": fast, "flows": flows, "real": real, "phases": {}}
        async with aiohttp.ClientSession() as session:
            print("[demo] PHASE 1 - IDS mode (detect only)", flush=True)
            report["phases"]["ids"] = await _run_phase("ids", 0, gw, soc, session, attacks, benign_users,
                                                       pause=3 if fast else 5)
            await _api(session, soc, "/api/mode", "POST", {"mode": "ips"})
            print("[demo] PHASE 2 - IPS mode (detect + prevent)", flush=True)
            report["phases"]["ips"] = await _run_phase("ips", 100, gw, soc, session, attacks, benign_users,
                                                       pause=3 if fast else 5)
            report["alerts"] = (await _api(session, soc, "/api/stats/summary?minutes=120"))
            if screenshots:
                report["screenshots"] = await _screenshots(session, soc, out / "screenshots", t_demo, real=real,
                                                           lang=lang)
    finally:
        for p in reversed(procs):
            _stop(p)
    (out / "demo_results.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    md = _markdown(report)
    (out / "demo_report.md").write_text(md, encoding="utf-8")
    print("\n" + md)
    print(f"[demo] report written to {out}")
    return report
