"""Build the AEGIS-Lab dataset by capturing labelled traffic in the lab.

    python -m aegis capture --duration 900 --users 60

What happens (cahier des charges §4.3 A - "dataset synthétique": normal traffic
generation, malicious traffic generation, attack simulation, feature extraction):

  process 1  lab web shop            127.0.0.1:8080   (the protected server)
  process 2  AEGIS IDPS, IDS mode    127.0.0.1:8000   capture ON: one JSON line per request,
                                                       with the 46 features computed at arrival
  process 3  flow sensor (Npcap)     loopback          one JSON line per network flow (73 features)
  this one   traffic generators      benign users for the whole run + scheduled attack campaigns,
                                     every request tagged with X-Lab-Truth-* ground-truth headers

The IDPS runs in IDS mode with no ML model: nothing is blocked, so attacks run to
completion and the captured traffic is what a real, unprotected server would see.
At the end the capture is turned into prepared datasets (aegis_lab_http, aegis_lab_flows).
"""
from __future__ import annotations

import asyncio
import json
import os
import signal
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from aegis.config import PROJECT_ROOT, load_config, resolve_path


def _port_open(host: str, port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex((host, port)) == 0


async def _wait_port(host: str, port: int, timeout: float = 60.0, name: str = "") -> None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        if _port_open(host, port):
            return
        await asyncio.sleep(0.3)
    raise RuntimeError(f"{name or 'service'} did not open {host}:{port} within {timeout:.0f}s")


def _spawn(args: list[str], log_path: Path) -> subprocess.Popen:
    """Start ``python -m aegis ...`` in its own process group (so it can receive Ctrl+Break)."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(log_path, "w", encoding="utf-8")
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
    env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
    return subprocess.Popen([sys.executable, *args], cwd=PROJECT_ROOT, stdout=fh, stderr=subprocess.STDOUT,
                            creationflags=flags, env=env)


def _stop(proc: subprocess.Popen | None, timeout: float = 15.0) -> None:
    """Graceful stop (Ctrl+Break / SIGINT so the process flushes its files), then terminate."""
    if proc is None or proc.poll() is not None:
        return
    try:
        if sys.platform == "win32":
            proc.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            proc.send_signal(signal.SIGINT)
        proc.wait(timeout=timeout)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def _count_jsonl(path: Path, key: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    if not path.exists():
        return counts
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                v = json.loads(line).get(key) or "unlabelled"
            except ValueError:
                continue
            counts[v] = counts.get(v, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: -kv[1]))


async def build_capture(duration: float = 900.0, users: int = 60, seed: int = 42, out_dir: str = "data/raw",
                        intensity: float = 1.0, flows: bool = True, prepare: bool = True) -> dict:
    from aegis.attacks.campaigns import build_campaign_schedule, run_schedule
    from aegis.lab.benign import run_benign

    cfg = load_config()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = resolve_path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    capture_path = out / f"capture_{stamp}.jsonl"
    flow_path = out / f"flows_{stamp}.jsonl"
    logs = out / "logs"
    gw_host, gw_port = cfg["idps"]["host"], int(cfg["idps"]["port"])
    app_host, app_port = cfg["lab"]["host"], int(cfg["lab"]["port"])
    for host, port, name in ((app_host, app_port, "lab app"), (gw_host, gw_port, "IDPS gateway")):
        if _port_open(host, port):
            raise RuntimeError(f"{name} port {host}:{port} is already in use - stop the running instance first")

    procs: list[subprocess.Popen] = []
    t_start = time.time()
    try:
        print(f"[capture] starting lab app on {app_host}:{app_port}", flush=True)
        app = _spawn(["-m", "aegis", "lab", "--host", app_host, "--port", str(app_port)], logs / f"lab_{stamp}.log")
        procs.append(app)
        await _wait_port(app_host, app_port, name="lab app")

        print(f"[capture] starting IDPS (IDS mode, capture -> {capture_path.name})", flush=True)
        idps = _spawn(["-m", "aegis", "idps", "--mode", "ids", "--no-ml", "--no-dashboard",
                       "--capture", str(capture_path)], logs / f"idps_{stamp}.log")
        procs.append(idps)
        await _wait_port(gw_host, gw_port, name="IDPS gateway")

        sensor = None
        if flows:
            print(f"[capture] starting flow sensor (-> {flow_path.name})", flush=True)
            sensor = _spawn(["-m", "aegis.idps.flow_sensor", "--seconds", str(int(duration + 20)), "--lab-filter",
                             "--out", str(flow_path)], logs / f"flows_{stamp}.log")
            procs.append(sensor)
            await asyncio.sleep(3.0)
            if sensor.poll() is not None:
                print("[capture] flow sensor exited early - see its log; continuing without flows", flush=True)
                sensor = None

        target = f"http://{gw_host}:{gw_port}"
        schedule = build_campaign_schedule(total_duration=duration, seed=seed, intensity=intensity)
        print(f"[capture] {len(schedule)} attack campaigns + {users} benign users for {duration:.0f}s "
              f"(ends ~{datetime.fromtimestamp(t_start + duration):%H:%M:%S})", flush=True)
        stop = asyncio.Event()
        benign_task = asyncio.create_task(run_benign(target, duration=duration, users=users, seed=seed, label=True,
                                                     intensity=intensity, stop_event=stop))
        attacks_task = asyncio.create_task(run_schedule(schedule, target, label=True, stop_event=stop))

        async def progress() -> None:
            while not stop.is_set():
                await asyncio.sleep(60)
                n = sum(1 for _ in open(capture_path, encoding="utf-8")) if capture_path.exists() else 0
                print(f"[capture] {time.time() - t_start:5.0f}s elapsed, {n} requests captured", flush=True)

        prog = asyncio.create_task(progress())
        try:
            await asyncio.wait_for(asyncio.shield(benign_task), timeout=duration + 30)
        except asyncio.TimeoutError:
            pass
        stop.set()
        attack_results = await asyncio.wait_for(attacks_task, timeout=120)
        benign_stats = await benign_task
        prog.cancel()
        await asyncio.sleep(2.0)                     # let the last answers reach the capture file
        if sensor is not None:                       # the flow sensor stops by itself and flushes its file
            print("[capture] waiting for the flow sensor to finish ...", flush=True)
            try:
                await asyncio.to_thread(sensor.wait, 90)
            except subprocess.TimeoutExpired:
                pass
    finally:
        for p in reversed(procs):
            _stop(p)

    req_counts = _count_jsonl(capture_path, "truth_label")
    flow_counts = _count_jsonl(flow_path, "src_ip") if flows else {}
    meta = {
        "created": stamp, "duration_s": duration, "users": users, "seed": seed, "intensity": intensity,
        "capture": str(capture_path.relative_to(PROJECT_ROOT)),
        "flows": str(flow_path.relative_to(PROJECT_ROOT)) if flows and flow_path.exists() else None,
        "requests_by_label": req_counts, "flows_captured": sum(flow_counts.values()),
        "benign": {k: v for k, v in benign_stats.items() if k != "source_ips"} if isinstance(benign_stats, dict) else str(benign_stats),
        "campaigns": [getattr(r, "summary", lambda: str(r))() for r in attack_results],
    }
    (out / f"capture_{stamp}.meta.json").write_text(json.dumps(meta, indent=2, default=str), encoding="utf-8")
    print(f"[capture] done: {sum(req_counts.values())} requests {req_counts}", flush=True)
    print(f"[capture] flows captured: {meta['flows_captured']}", flush=True)

    if prepare:
        from aegis.datasets.lab import prepare_lab_flows, prepare_lab_http
        captures = sorted(out.glob("capture_*.jsonl"))
        print(f"[capture] preparing aegis_lab_http from {len(captures)} capture file(s)", flush=True)
        prepare_lab_http(captures)
        flow_files = [p for p in sorted(out.glob("flows_*.jsonl")) if p.stat().st_size > 0]
        if flow_files:
            print(f"[capture] preparing aegis_lab_flows from {len(flow_files)} flow file(s)", flush=True)
            prepare_lab_flows(flow_files)
    return meta
