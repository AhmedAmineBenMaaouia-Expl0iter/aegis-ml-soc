"""Run the whole IDPS in one process: HTTP gateway + honeyports + flow sensor + SOC.

    python -m aegis idps --mode ips            # prevention on
    python -m aegis idps --mode ids            # detection only
    python -m aegis idps --capture data/raw/capture.jsonl --no-ml   # dataset capture
"""
from __future__ import annotations

import asyncio
import logging
import signal
import sys

from aiohttp import web

from aegis.config import load_config
from aegis.core.safety import assert_loopback_bind
from aegis.idps.gateway import create_gateway_app
from aegis.idps.honeyports import Honeyports
from aegis.idps.runtime import AegisRuntime

log = logging.getLogger("aegis.service")


async def serve(config: dict | None = None, *, mode: str | None = None, capture_path: str | None = None,
                load_models: bool = True, dashboard: bool = True, honeyports: bool = True,
                flow_sensor: bool | None = None, flow_capture_path: str | None = None,
                real_traffic: bool | None = None, real_iface: str | None = None, real_capture_path: str | None = None,
                ready: asyncio.Event | None = None, stop: asyncio.Event | None = None) -> None:
    cfg = config or load_config()
    runtime = AegisRuntime(cfg, mode=mode, load_models=load_models, capture_path=capture_path)
    runners: list[web.AppRunner] = []
    hp: Honeyports | None = None
    sensor = None
    real = None
    tasks: list[asyncio.Task] = []
    try:
        gw_host = assert_loopback_bind(cfg["idps"]["host"])
        gw = web.AppRunner(create_gateway_app(runtime), access_log=None)
        await gw.setup()
        await web.TCPSite(gw, gw_host, int(cfg["idps"]["port"])).start()
        runners.append(gw)

        if honeyports and cfg["idps"]["honeyports"].get("enabled", True):
            hp = Honeyports(runtime, cfg["idps"]["honeyports"]["host"], cfg["idps"]["honeyports"]["ports"])
            await hp.start()

        soc_url = None
        if dashboard:
            try:
                from aegis.soc.server import create_soc_app
                soc = web.AppRunner(create_soc_app(runtime), access_log=None)
                await soc.setup()
                soc_host = assert_loopback_bind(cfg["soc"]["host"])
                await web.TCPSite(soc, soc_host, int(cfg["soc"]["port"])).start()
                runners.append(soc)
                soc_url = f"http://{soc_host}:{cfg['soc']['port']}"
            except ImportError as exc:
                log.warning("SOC dashboard not available (%s)", exc)

        net = cfg.get("network", {})
        if flow_sensor if flow_sensor is not None else net.get("flow_sensor", False):
            try:
                from aegis.idps.flow_sensor import FlowSensor, lab_bpf
                loop = asyncio.get_running_loop()
                # lab_bpf(): loopback traffic minus our own internal hops (gateway -> app, SOC dashboard)
                sensor = FlowSensor(runtime.on_flow, iface=net.get("iface"), bpf=net.get("bpf") or lab_bpf(cfg),
                                    loop=loop, capture_path=flow_capture_path or net.get("capture_path"))
                if sensor.available():
                    sensor.start()
                    runtime.flow_sensor = sensor
                else:
                    log.warning("flow sensor unavailable (scapy/Npcap missing)")
                    sensor = None
            except Exception as exc:  # noqa: BLE001
                log.warning("flow sensor could not start: %s", exc)
                sensor = None

        if real_traffic if real_traffic is not None else net.get("real_traffic", False):
            try:
                from aegis.config import resolve_path
                from aegis.idps.realtraffic import RealTrafficSensor
                path = real_capture_path or net.get("real_capture_path")
                real = RealTrafficSensor(runtime.on_flow, iface=real_iface or net.get("real_iface"),
                                         loop=asyncio.get_running_loop(),
                                         capture_path=resolve_path(path) if path else None)
                real.start()
                runtime.real_sensor = real
            except Exception as exc:  # noqa: BLE001
                log.warning("real-traffic sensor could not start: %s", exc)
                real = None

        tasks.append(asyncio.create_task(runtime.run_periodic()))
        models = runtime.engine.describe()
        print("=" * 72)
        print(f" AEGIS IDPS v{runtime.version}  -  mode: {runtime.mode.upper()}")
        print(f" Gateway (protected entry point): http://{gw_host}:{cfg['idps']['port']}  ->  {cfg['idps']['upstream']}")
        if soc_url:
            print(f" SOC dashboard + API + AI assistant: {soc_url}")
        if hp:
            print(f" Honeyports: {hp.listening}")
        print(f" Lab flow sensor (loopback): {'ON' if runtime.flow_sensor else 'off'}"
              f" | REAL traffic sensor: {('ON - ' + real.iface_name) if real else 'off'}")
        http_m = (models.get("http") or {}).get("supervised")
        net_m = (models.get("network") or {}).get("supervised")
        print(f" HTTP model: {http_m['display_name'] if http_m else 'none (signatures only)'}"
              f" | network model: {net_m['display_name'] if net_m else 'none'} | signatures: {models['signatures']}")
        if runtime.capture:
            print(f" CAPTURE ON -> {runtime.capture.path}")
        print(" Press Ctrl+C to stop.")
        print("=" * 72, flush=True)
        if ready is not None:
            ready.set()
        if stop is not None:
            await stop.wait()
        else:
            while True:
                await asyncio.sleep(3600)
    finally:
        for t in tasks:
            t.cancel()
        for s in (sensor, real):
            if s is not None:
                try:
                    s.stop()
                except Exception:  # noqa: BLE001
                    log.debug("sensor stop failed", exc_info=True)
        if hp is not None:
            await hp.stop()
        for r in reversed(runners):
            await r.cleanup()
        runtime.close()


def run(**kwargs) -> None:
    """Blocking entry point with clean Ctrl+C handling (Windows friendly)."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    stop = None

    async def main() -> None:
        nonlocal stop
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        if sys.platform != "win32":
            for sig in (signal.SIGINT, signal.SIGTERM):
                loop.add_signal_handler(sig, stop.set)
        else:
            # Ctrl+Break (sent by `aegis capture` / `aegis demo` to stop child processes) -> clean shutdown,
            # so the capture files and the database are flushed and closed properly.
            signal.signal(signal.SIGBREAK, lambda *_: loop.call_soon_threadsafe(stop.set))
        await serve(stop=stop, **kwargs)

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nAEGIS stopped.")
