"""The HTTP sensor + inline IPS: a reverse proxy placed in front of the web application.

    client --> [AEGIS gateway 127.0.0.1:8000] --> lab web app 127.0.0.1:8080

Because every request physically goes THROUGH the gateway ("inline" deployment),
the IDPS can not only detect (IDS) but also refuse to forward a request, ban an
IP or slow it down (IPS). A passive sensor (e.g. a network tap/SPAN port, the
way Zeek or Snort in IDS mode work) can only alert.

Per request:
  1. precheck   - banned / rate-limited source? refuse immediately (cheap).
  2. read       - method, raw path, query, body (size-limited), headers.
  3. inspect    - features + signatures + ML + anomaly -> verdict -> alert -> playbook.
  4. forward    - or answer 403/423/429 with an X-Aegis-Action header.
  5. complete   - the response status feeds the behaviour features
                  (failed logins, 404s) used for the following requests.
"""
from __future__ import annotations

import html
import logging
import time

import aiohttp
from aiohttp import web
from multidict import CIMultiDict
from yarl import URL

from aegis.core.models import GatewayDecision, RequestEvent
from aegis.core.net import TRUTH_CAMPAIGN_HEADER, TRUTH_LABEL_HEADER, TRUTH_VARIANT_HEADER
from aegis.idps.runtime import AegisRuntime

log = logging.getLogger("aegis.gateway")

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "trailers",
              "transfer-encoding", "upgrade", "host", "content-length"}
KEEP_HEADERS = ("user-agent", "content-type", "content-length", "referer", "accept", "accept-language", "origin",
                "x-requested-with")
RUNTIME_KEY = web.AppKey("aegis_runtime", AegisRuntime)
CLIENT_KEY = web.AppKey("aegis_client", aiohttp.ClientSession)

_DENY_TEXT = {
    "blocked_ip": "Your address has been blocked by the AEGIS intrusion prevention system.",
    "rate_limited": "Too many requests: your address is being rate limited by AEGIS.",
    "account_locked": "This account is temporarily locked after suspicious login activity.",
    "inspect": "This request was identified as malicious and blocked by AEGIS.",
}


def _deny_response(decision: GatewayDecision) -> web.Response:
    text = _DENY_TEXT.get(decision.stage, decision.reason or "Request refused by AEGIS.")
    incident = f"<p>Incident reference: <b>#{decision.alert_id}</b></p>" if decision.alert_id else ""
    body = (f"<!doctype html><html><head><meta charset='utf-8'><title>{decision.status} - AEGIS</title></head>"
            f"<body style='font-family:sans-serif;max-width:40rem;margin:4rem auto'>"
            f"<h1>{decision.status} &mdash; request refused</h1><p>{html.escape(text)}</p>{incident}"
            f"<p style='color:#888'>AEGIS IDPS</p></body></html>")
    headers = {"X-Aegis-Action": decision.action_header or "dropped"}
    if decision.alert_id:
        headers["X-Aegis-Incident"] = str(decision.alert_id)
    if decision.status == 429:
        headers["Retry-After"] = "5"
    return web.Response(status=decision.status, text=body, content_type="text/html", headers=headers)


async def _handle(request: web.Request) -> web.StreamResponse:
    runtime = request.app[RUNTIME_KEY]
    now = time.time()
    src_ip = request.remote or "0.0.0.0"
    peer = request.transport.get_extra_info("peername") if request.transport else None
    src_port = int(peer[1]) if peer and len(peer) > 1 else 0

    # 1. cheap precheck (banned / rate limited)
    pre = runtime.precheck(src_ip, now)
    raw = request.raw_path                              # exactly as sent: "/search?q=%27%20OR..."
    path, _, query = raw.partition("?")
    if pre is not None:
        event = RequestEvent(src_ip=src_ip, src_port=src_port, method=request.method, path=path, query=query,
                             ts=now, truth_label=request.headers.get(TRUTH_LABEL_HEADER),
                             truth_campaign=request.headers.get(TRUTH_CAMPAIGN_HEADER),
                             truth_variant=request.headers.get(TRUTH_VARIANT_HEADER))
        runtime.complete_request(event, pre, pre.status)
        return _deny_response(pre)

    # 2. read the request (bounded)
    max_body = int(runtime.config["idps"]["max_body_bytes"])
    if request.content_length and request.content_length > max_body:
        return web.Response(status=413, text="Payload too large", headers={"X-Aegis-Action": "dropped"})
    body_bytes = await request.read() if request.body_exists else b""
    if len(body_bytes) > max_body:
        return web.Response(status=413, text="Payload too large", headers={"X-Aegis-Action": "dropped"})
    headers_lc = {k.lower(): v for k, v in request.headers.items() if k.lower() in KEEP_HEADERS}
    event = RequestEvent(
        src_ip=src_ip, src_port=src_port, method=request.method, path=path, query=query,
        body=body_bytes.decode("utf-8", errors="replace"), headers=headers_lc, ts=now,
        truth_label=request.headers.get(TRUTH_LABEL_HEADER), truth_campaign=request.headers.get(TRUTH_CAMPAIGN_HEADER),
        truth_variant=request.headers.get(TRUTH_VARIANT_HEADER),
    )

    # 3. inspect
    try:
        decision = runtime.inspect_request(event)
    except Exception:  # noqa: BLE001 - fail open (availability first) but make it visible
        log.exception("inspection failed - request forwarded uninspected")
        runtime.metrics.counters["inspection_errors"] += 1
        decision = GatewayDecision(forward=True)

    if not decision.forward:
        runtime.complete_request(event, decision, decision.status)
        return _deny_response(decision)

    # 4. forward to the protected application
    client = request.app[CLIENT_KEY]
    upstream = runtime.config["idps"]["upstream"].rstrip("/")
    fwd_headers = CIMultiDict()
    for k, v in request.headers.items():
        kl = k.lower()
        if kl in HOP_BY_HOP or kl.startswith("x-lab-"):
            continue
        fwd_headers.add(k, v)
    fwd_headers["X-Forwarded-For"] = src_ip
    t_up = time.perf_counter()
    try:
        async with client.request(request.method, URL(upstream + raw, encoded=True), headers=fwd_headers,
                                  data=body_bytes or None, allow_redirects=False) as resp:
            payload = await resp.read()
            upstream_ms = (time.perf_counter() - t_up) * 1000.0
            out_headers = CIMultiDict()
            for k, v in resp.headers.items():
                if k.lower() in HOP_BY_HOP:
                    continue
                out_headers.add(k, v)
            runtime.complete_request(event, decision, resp.status, len(payload), upstream_ms)
            return web.Response(status=resp.status, body=payload, headers=out_headers)
    except (aiohttp.ClientError, TimeoutError) as exc:
        runtime.metrics.counters["upstream_errors"] += 1
        runtime.complete_request(event, decision, 502)
        log.debug("upstream error: %s", exc)
        return web.Response(status=502, text="Bad gateway: the protected application did not answer.")


async def _on_startup(app: web.Application) -> None:
    rt = app[RUNTIME_KEY]
    timeout = aiohttp.ClientTimeout(total=float(rt.config["idps"].get("upstream_timeout_s", 15)))
    connector = aiohttp.TCPConnector(limit=400, limit_per_host=400, ttl_dns_cache=300)
    app[CLIENT_KEY] = aiohttp.ClientSession(connector=connector, timeout=timeout, auto_decompress=False,
                                            cookie_jar=aiohttp.DummyCookieJar())


async def _on_cleanup(app: web.Application) -> None:
    client = app.get(CLIENT_KEY)
    if client is not None:
        await client.close()


def create_gateway_app(runtime: AegisRuntime) -> web.Application:
    app = web.Application(client_max_size=int(runtime.config["idps"]["max_body_bytes"]) + 1024)
    app[RUNTIME_KEY] = runtime
    app.router.add_route("*", "/{tail:.*}", _handle)
    app.on_startup.append(_on_startup)
    app.on_cleanup.append(_on_cleanup)
    return app
