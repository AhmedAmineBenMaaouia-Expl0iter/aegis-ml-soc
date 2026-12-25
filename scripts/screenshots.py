"""Take screenshots of the SOC dashboard views (for the report), with headless Microsoft Edge.

    python scripts/screenshots.py [--url http://127.0.0.1:8800] [--out reports/screenshots]

The IDPS (python -m aegis idps ...) must be running. Edge runs headless with a THROWAWAY
profile folder (never your own browser profile) and is driven through the Chrome DevTools
Protocol (CDP) over a local WebSocket: navigate to a view, wait a few seconds for its data,
capture the page. (The simpler ``--screenshot`` flag waits for the page to become idle, which
never happens here: the dashboard keeps a live event stream open.)
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

import aiohttp

ROOT = Path(__file__).resolve().parent.parent
EDGE_CANDIDATES = [
    Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
    Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
]
VIEWS = ["overview", "alerts", "response", "traffic", "models", "scoreboard", "assistant"]


def find_edge() -> Path | None:
    for p in EDGE_CANDIDATES:
        if p.exists():
            return p
    found = shutil.which("msedge")
    return Path(found) if found else None


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _kill_profile_processes(profile: str) -> None:
    """Stop every Edge process started with our throwaway profile (and only those)."""
    try:
        import psutil
    except ImportError:
        return
    for p in psutil.process_iter(["name", "cmdline"]):
        try:
            if p.info["name"] and "msedge" in p.info["name"].lower() and profile in " ".join(p.info["cmdline"] or []):
                p.kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue


def parse_extra(spec: str, base: str) -> tuple[str, str, list[tuple[str, str]]]:
    """'name=#/route|scroll=CSS|click=CSS|wait=S' -> (name, url, [(step, arg), ...])."""
    name, rest = spec.split("=", 1)
    route, *steps = rest.split("|")
    actions = []
    for step in steps:
        kind, _, arg = step.partition("=")
        if kind not in ("scroll", "click", "wait") or not arg:
            raise ValueError(f"unknown step {step!r} in {spec!r} (scroll=CSS, click=CSS, wait=SECONDS)")
        actions.append((kind, arg))
    return name, f"{base}/{route}", actions


async def capture(edge: Path, shots: list[tuple[str, str, list]], out: Path, width: int, height: int, wait_s: float,
                  lang: str | None = None) -> int:
    port = free_port()
    profile = tempfile.mkdtemp(prefix="aegis-edge-")
    proc = subprocess.Popen([str(edge), "--headless=new", "--disable-gpu", "--no-first-run", "--hide-scrollbars",
                             f"--remote-debugging-port={port}", f"--user-data-dir={profile}",
                             f"--window-size={width},{height}", "about:blank"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    written = 0
    try:
        async with aiohttp.ClientSession() as session:
            targets = None
            for _ in range(100):                                   # wait for the DevTools endpoint
                try:
                    async with session.get(f"http://127.0.0.1:{port}/json/list") as r:
                        targets = await r.json()
                    if any(t.get("type") == "page" for t in targets):
                        break
                except aiohttp.ClientError:
                    pass
                await asyncio.sleep(0.2)
            page = next(t for t in (targets or []) if t.get("type") == "page")
            async with session.ws_connect(page["webSocketDebuggerUrl"], max_msg_size=0) as ws:
                counter = 0

                async def call(method: str, params: dict | None = None) -> dict:
                    nonlocal counter
                    counter += 1
                    my_id = counter
                    await ws.send_json({"id": my_id, "method": method, "params": params or {}})
                    while True:                                    # skip CDP events until our answer
                        msg = await ws.receive_json(timeout=120)
                        if msg.get("id") == my_id:
                            return msg.get("result", {})

                await call("Emulation.setDeviceMetricsOverride",
                           {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": False})
                if lang and shots:                                 # the dashboard reads its language at load
                    await call("Page.navigate", {"url": shots[0][1].split("#")[0]})
                    await asyncio.sleep(2)
                    await call("Runtime.evaluate", {"expression": f"localStorage.setItem('aegis.lang', {lang!r})"})
                    await call("Page.reload", {})
                    await asyncio.sleep(2)
                for name, url, actions in shots:
                    await call("Page.navigate", {"url": url})
                    await asyncio.sleep(wait_s)
                    for kind, arg in actions:                      # optional steps before the capture
                        if kind == "scroll":
                            await call("Runtime.evaluate", {"expression":
                                       f"document.querySelector({arg!r})?.scrollIntoView({{block: 'start'}})"})
                            await asyncio.sleep(1)
                        elif kind == "click":
                            await call("Runtime.evaluate", {"expression": f"document.querySelector({arg!r})?.click()"})
                        elif kind == "wait":
                            await asyncio.sleep(float(arg))
                    result = await call("Page.captureScreenshot", {"format": "png"})
                    path = out / f"soc_{name}.png"
                    path.write_bytes(base64.b64decode(result["data"]))
                    written += 1
                    print(f"OK  {path}", flush=True)
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
        _kill_profile_processes(profile)
        shutil.rmtree(profile, ignore_errors=True)
    return written


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://127.0.0.1:8800")
    ap.add_argument("--out", default=str(ROOT / "reports" / "screenshots"))
    ap.add_argument("--views", default=",".join(VIEWS))
    ap.add_argument("--extra", nargs="*", default=[],
                    help="extra shots 'name=#/route[|scroll=CSS][|click=CSS][|wait=S]', e.g. alert1=#/alerts/1, "
                         "flows=#/traffic|scroll=#real-flows")
    ap.add_argument("--lang", choices=["en", "fr"], default=None, help="dashboard language (default: as stored)")
    ap.add_argument("--width", type=int, default=1440)
    ap.add_argument("--height", type=int, default=900)
    ap.add_argument("--wait", type=float, default=5.0, help="seconds to let each view load its data")
    args = ap.parse_args(argv)
    edge = find_edge()
    if edge is None:
        print("Microsoft Edge not found", file=sys.stderr)
        return 2
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    base = args.url.rstrip("/")
    shots = [(v, f"{base}/#/{v}", []) for v in args.views.split(",") if v]
    shots += [parse_extra(e, base) for e in args.extra if "=" in e]
    n = asyncio.run(capture(edge, shots, out, args.width, args.height, args.wait, lang=args.lang))
    print(f"{n}/{len(shots)} screenshots written to {out}")
    return 0 if n == len(shots) else 1


if __name__ == "__main__":
    sys.exit(main())
