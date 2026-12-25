"""AEGIS SOC server: REST API + live event stream (SSE) + the single-page dashboard.

        analyst's browser  (http://127.0.0.1:8800)
              |   fetch() JSON  /  EventSource("/api/stream")  /  static UI files
              v
        [ SOC app (aiohttp) ] ---- reads / commands ----> AegisRuntime (the IDPS "brain")
                                                          same asyncio loop as the HTTP gateway

Routes
------
* ``/`` and ``/static/<file>``  the dashboard (HTML + vanilla JS + CSS, no CDN: works offline)
* ``/api/...``                  JSON REST API (alerts, IPS state, statistics, models, assistant ...)
* ``/api/stream``               Server-Sent Events: alerts reach the browser the moment they are raised
* ``/reports/...``              read-only figures / reports written by the ML engine (``reports/``)

Security model
--------------
The SOC can switch the IPS off, unblock an attacker and it DISPLAYS attacker payloads, so the console
must not become the weak spot of the security product. Threats and counter-measures:

1. Network exposure - the service binds to 127.0.0.1 only (``aegis.idps.service`` +
   ``aegis.core.safety.assert_loopback_bind``): nobody else on the LAN can reach the console.
2. DNS rebinding - a malicious web site makes its own host name resolve to 127.0.0.1; its JavaScript
   then talks to our loopback server while the browser believes it is "same-origin". The browser still
   sends ``Host: evil.example``: we only answer to ``127.0.0.1:<port>`` / ``localhost:<port>`` (HTTP 421).
3. CSRF (cross-site request forgery) - any page the analyst visits could make the browser send
   ``POST /api/mode {"mode": "ids"}`` to 127.0.0.1:8800. State-changing requests therefore need:
     * the custom header ``X-AEGIS-Request: 1``: an HTML form cannot set custom headers, and a
       cross-origin fetch() carrying one triggers a CORS pre-flight that we never approve (this server
       sends NO CORS headers, so the browser refuses to send the real request);
     * a JSON body (``Content-Type: application/json`` is not a "simple" cross-site content type);
     * a matching ``Origin`` header whenever the browser sends one;
   and every API request with ``Sec-Fetch-Site: cross-site`` / ``same-site`` (fetch metadata,
   sent by modern browsers) is refused outright.
4. XSS (cross-site scripting) - alert fields contain raw attacker payloads (``<script>``, SQL, prompt
   injections ...). The UI only inserts text with ``textContent`` (never HTML parsing) and a strict
   Content-Security-Policy forbids inline scripts and inline styles: even a UI bug could not run
   injected code. ``X-Content-Type-Options: nosniff`` stops browsers from "guessing" that a JSON or
   text response is HTML.
5. Click-jacking - ``X-Frame-Options: DENY`` + CSP ``frame-ancestors 'none'``: no other site can
   load the console in an invisible frame and trick the analyst into clicking "Unblock".
6. Path traversal on ``/reports`` - strict per-segment allow-list, then the resolved real path must
   still be inside ``reports/`` (defeats ``..``, encoded ``%2f``, backslashes, symlinks, Windows
   device names and alternate data streams).
7. Abuse of the AI assistant (API cost, data sent to a cloud provider, prompt injection hidden in
   payloads) - bounded inputs, the intent header is also required on the GET endpoints that make the
   assistant work, a concurrency limit and a timeout. The assistant never acts: it returns
   PROPOSALS that the analyst must approve in the UI, which then calls the normal endpoints
   (human-in-the-loop). Proposals are validated again here before reaching the browser.

What a production SOC would add (out of scope for this single-user loopback lab): authentication
(SSO + MFA), role-based access control (e.g. read-only analyst vs. responder vs. admin), TLS,
a tamper-proof audit trail of analyst actions, per-user rate limiting, and a hardened reverse proxy.
"""
from __future__ import annotations

import asyncio
import dataclasses
import inspect
import ipaddress
import json
import logging
import math
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

from aiohttp import web

from aegis.config import resolve_path
from aegis.core.taxonomy import ATTACK_INFO, MITRE_TECHNIQUES, SEVERITY_ORDER
from aegis.core.taxonomy import info as attack_info
from aegis.events.bus import EventBus
from aegis.features.http import FEATURE_DESCRIPTIONS

log = logging.getLogger("aegis.soc")

STATIC_DIR = Path(__file__).resolve().parent / "static"

# --------------------------------------------------------------------------- security headers
#: Content-Security-Policy of the dashboard: only our own files may run / load. No inline <script>,
#: no inline style="..." attributes, no eval(), no plugins, no framing, no <base> hijacking.
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
#: Even stricter policy for files under /reports: an SVG figure opened directly in a tab is rendered
#: as a document of our origin; ``sandbox`` turns it into an isolated, script-less opaque origin.
REPORTS_CSP = "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; frame-ancestors 'none'; sandbox"
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",             # never "sniff" JSON/text as HTML or script
    "Referrer-Policy": "no-referrer",                # alert URLs never leak to external sites (MITRE links)
    "X-Frame-Options": "DENY",                       # click-jacking (legacy header, CSP frame-ancestors is newer)
    "Cross-Origin-Opener-Policy": "same-origin",     # pages we link to cannot script our window
    "Cross-Origin-Resource-Policy": "same-origin",   # other sites cannot embed our API / images
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
}

# --------------------------------------------------------------------------- limits & vocabularies
INTENT_HEADER = "X-AEGIS-Request"                    # anti-CSRF header set by the dashboard's fetch()
STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
ALERT_STATUSES = ("new", "acknowledged", "closed", "false_positive")
PLANES = ("http", "network")
ALERT_ORDERS = ("recent", "severity")
LANGS = ("en", "fr")
PROPOSAL_ACTIONS = ("block_ip", "unblock_ip", "unlock_account", "set_mode_ips", "set_mode_ids",
                    "close_alert", "mark_false_positive")
MAX_MESSAGE_CHARS = 4000            # one chat message
MAX_HISTORY_ITEMS = 20              # previous turns sent back with a chat message
MAX_HISTORY_TEXT = 8000             # longer history texts are truncated (long incident reports)
MAX_NOTES_CHARS = 2000
MAX_REASON_CHARS = 300
MAX_USERNAME_CHARS = 128
MAX_PROPOSALS = 10
MAX_TIMELINE_POINTS = 720
MAX_SQLITE_ID = 2**63 - 1           # bigger ids would overflow SQLite integers (-> 404, not 500)
MAX_BODY_BYTES = 512 * 1024         # request bodies (aiohttp answers 413 above)
MAX_MODEL_CARD_BYTES = 5 * 1024 * 1024
DEFAULT_SSE_HEARTBEAT_S = 15.0
DEFAULT_MAX_SSE_CLIENTS = 25
DEFAULT_ASSISTANT_TIMEOUT_S = 300.0
ASSISTANT_CONCURRENCY = 3
ASSISTANT_UNAVAILABLE = ("The AI assistant is not available (module missing, misconfigured or failed to start). "
                         "The rest of the SOC works without it.")
TRAIN_HINT = ("No trained model for this plane yet. Train, compare and export the models with "
              "`python -m aegis ml study ...` (see `python -m aegis ml --help`), then restart the IDPS. "
              "Until then this plane relies on signatures and sensors only.")

#: Files under reports/ we agree to serve, with the Content-Type we force (never guessed from content).
REPORT_TYPES = {
    ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp",
    ".svg": "image/svg+xml",
    ".json": "application/json; charset=utf-8",
    ".md": "text/plain; charset=utf-8",              # rendered by the dashboard's safe Markdown renderer
    ".txt": "text/plain; charset=utf-8", ".csv": "text/plain; charset=utf-8",
}
FIGURE_TYPES = (".png", ".svg", ".jpg", ".jpeg", ".gif", ".webp")
STATIC_TYPES = {
    ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon",
}
_STATIC_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,80}")
_SAFE_SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\- ]{0,127}")
_WINDOWS_DEVICE = re.compile(r"(?i)^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$")
_LABEL_RE = re.compile(r"[a-z0-9_:\-]{1,64}")
_SHUTDOWN = object()                                  # sentinel pushed into SSE queues at shutdown

_AUTO = object()                                      # "create the assistant from the configuration"


@dataclasses.dataclass(frozen=True)
class SocSettings:
    """Per-application settings (resolved once, at creation)."""

    reports_dir: Path
    models_dir: Path
    configured_port: int
    extra_hosts: frozenset
    heartbeat_s: float
    max_sse_clients: int
    assistant_timeout_s: float


RUNTIME_KEY: web.AppKey[Any] = web.AppKey("aegis_soc_runtime")
SETTINGS_KEY: web.AppKey[SocSettings] = web.AppKey("aegis_soc_settings")
STREAMS_KEY: web.AppKey[set] = web.AppKey("aegis_soc_streams")
ASSISTANT_SEM_KEY: web.AppKey[asyncio.Semaphore] = web.AppKey("aegis_soc_assistant_sem")
STATIC_FILES_KEY: web.AppKey[dict] = web.AppKey("aegis_soc_static_files")


# =========================================================================== JSON helpers
class ApiError(Exception):
    """Raised by handlers; turned into ``{"error": message, "status": status}`` by the middleware."""

    def __init__(self, status: int, message: str, **extra: Any) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.extra = extra


def _json_default(obj: Any) -> Any:
    if isinstance(obj, (set, frozenset)):
        return sorted(obj, key=str)
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return dataclasses.asdict(obj)
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        return to_dict()
    item = getattr(obj, "item", None)                 # numpy scalars
    if callable(item):
        try:
            return item()
        except (TypeError, ValueError):
            pass
    return str(obj)


def _plain(obj: Any, depth: int = 0) -> Any:
    """Plain JSON values only; NaN / infinity become null (JSON has no NaN: browsers would reject it)."""
    if depth > 64:
        return None
    if obj is None or isinstance(obj, (bool, str, int)):
        return obj
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, dict):
        return {str(k): _plain(v, depth + 1) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [_plain(v, depth + 1) for v in obj]
    return _plain(_json_default(obj), depth + 1)


def dumps(obj: Any) -> str:
    """Serialize for the API (strict JSON: no NaN)."""
    try:
        return json.dumps(obj, default=_json_default, allow_nan=False, ensure_ascii=False)
    except ValueError:                                # NaN / inf somewhere: clean the whole tree
        return json.dumps(_plain(obj), allow_nan=False, ensure_ascii=False)


def _ok(data: Any, status: int = 200, headers: dict | None = None) -> web.Response:
    return web.Response(text=dumps(data), status=status, content_type="application/json", headers=headers)


def _error(status: int, message: str, headers: dict | None = None, **extra: Any) -> web.Response:
    body = {"error": message, "status": status}
    body.update(extra)
    return _ok(body, status=status, headers=headers)


def _reject_constant(name: str) -> None:
    raise ValueError(f"{name} is not allowed in JSON")


async def _read_json(request: web.Request) -> dict:
    """Read a bounded JSON object body (anything else is a 4xx)."""
    if request.content_type != "application/json":
        raise ApiError(415, "Content-Type must be application/json")
    raw = await request.read()                         # bounded by client_max_size (413 above)
    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):      # RecursionError: [[[[... nesting bombs
        raise ApiError(400, "invalid JSON body") from None
    if not isinstance(data, dict):
        raise ApiError(400, "the JSON body must be an object")
    return data


# =========================================================================== input validation
def _q_int(request: web.Request, name: str, default: int | None, lo: int, hi: int) -> int | None:
    raw = request.query.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        raise ApiError(400, f"query parameter '{name}' must be an integer") from None
    if not lo <= value <= hi:
        raise ApiError(400, f"query parameter '{name}' must be between {lo} and {hi}")
    return value


def _q_choice(request: web.Request, name: str, choices: tuple[str, ...]) -> str | None:
    raw = request.query.get(name)
    if raw is None or raw == "":
        return None
    if raw not in choices:
        raise ApiError(400, f"query parameter '{name}' must be one of {', '.join(choices)}")
    return raw


def _q_label(request: web.Request, name: str) -> str | None:
    raw = request.query.get(name)
    if raw is None or raw == "":
        return None
    if not _LABEL_RE.fullmatch(raw):
        raise ApiError(400, f"query parameter '{name}' is not a valid attack label")
    return raw


def _parse_ip(value: Any, what: str = "ip") -> str:
    """Validate an IP address (v4/v6) and return its canonical text form."""
    if not isinstance(value, str) or not value.strip() or len(value) > 64:
        raise ApiError(400, f"'{what}' must be an IP address")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise ApiError(400, f"'{what}' is not a valid IP address") from None


def _q_ip(request: web.Request, name: str) -> str | None:
    raw = request.query.get(name)
    if raw is None or raw.strip() == "":
        return None
    return _parse_ip(raw, name)


def _q_bool(request: web.Request, name: str) -> bool:
    return (request.query.get(name) or "").strip().lower() in ("1", "true", "yes", "on")


def _q_lang(request: web.Request) -> str | None:
    return _lang(request.query.get("lang"))


def _lang(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or value.lower() not in LANGS:
        raise ApiError(400, "'lang' must be 'en' or 'fr'")
    return value.lower()


def _path_id(request: web.Request) -> int:
    raw = request.match_info["id"]                    # the route regex guarantees digits
    if len(raw) > 19:                                 # > int64 (and Python refuses > 4300 digits)
        raise ApiError(404, "alert not found")
    value = int(raw)
    if value < 1 or value > MAX_SQLITE_ID:
        raise ApiError(404, f"alert #{value} not found")
    return value


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _optional_text(data: dict, key: str, max_len: int) -> str | None:
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ApiError(400, f"'{key}' must be a string")
    if len(value) > max_len:
        raise ApiError(400, f"'{key}' is too long (max {max_len} characters)")
    return value


# =========================================================================== middlewares & signals
def _local_port(request: web.Request) -> int | None:
    """Port of the socket that accepted this connection (works with any port, e.g. in tests)."""
    transport = request.transport
    if transport is None:
        return None
    sockname = transport.get_extra_info("sockname")
    if isinstance(sockname, (tuple, list)) and len(sockname) >= 2 and isinstance(sockname[1], int):
        return sockname[1]
    return None


def _allowed_hosts(request: web.Request, settings: SocSettings) -> frozenset:
    port = _local_port(request) or settings.configured_port
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
    if port == 80:                                    # browsers omit the default port
        hosts |= {"127.0.0.1", "localhost", "[::1]"}
    return frozenset(hosts) | settings.extra_hosts


def _is_public_asset(request: web.Request) -> bool:
    """The page itself and its static files may be loaded/navigated to from anywhere (no secrets in them)."""
    return request.method in ("GET", "HEAD") and (request.path == "/" or request.path.startswith("/static/"))


def _intent_problem(request: web.Request) -> str | None:
    """Anti-CSRF check for requests that change state or make the assistant work (None = OK)."""
    if request.headers.get(INTENT_HEADER) != "1":
        return (f"missing '{INTENT_HEADER}: 1' header (CSRF protection): this request must come from the "
                "AEGIS dashboard")
    origin = request.headers.get("Origin")
    host = (request.headers.get("Host") or "").strip().lower()
    if origin is not None and origin.strip().lower() != f"http://{host}":
        return "foreign Origin refused (CSRF protection): this request must come from the AEGIS dashboard itself"
    return None


def _require_intent(request: web.Request) -> None:
    problem = _intent_problem(request)
    if problem:
        raise ApiError(403, problem)


@web.middleware
async def _error_middleware(request: web.Request, handler):
    """Outermost layer: every API error becomes JSON; unexpected exceptions become a generic 500."""
    try:
        return await handler(request)
    except ApiError as exc:
        return _error(exc.status, exc.message, **exc.extra)
    except web.HTTPException as exc:
        if exc.status >= 400 and request.path.startswith("/api/"):
            headers = {"Allow": exc.headers["Allow"]} if "Allow" in exc.headers else None
            return _error(exc.status, exc.reason or "error", headers=headers)
        raise
    except asyncio.CancelledError:
        raise
    except Exception:  # noqa: BLE001 - never leak a stack trace to the browser
        log.exception("SOC request failed: %s %s", request.method, request.path)
        return _error(500, "internal error in the SOC server (details in the AEGIS logs)")


@web.middleware
async def _security_middleware(request: web.Request, handler):
    """Host allow-list (DNS rebinding), fetch metadata (cross-site) and anti-CSRF checks."""
    settings = request.app[SETTINGS_KEY]
    host = (request.headers.get("Host") or "").strip().lower()
    if host not in _allowed_hosts(request, settings):
        # DNS-rebinding protection: the browser believes it talks to "evil.example", we refuse to answer.
        log.warning("refused request with unexpected Host header %r (possible DNS rebinding)", host[:80])
        return _error(421, "unexpected Host header: the AEGIS SOC only answers to 127.0.0.1 / localhost "
                           "(DNS-rebinding protection)")
    site = request.headers.get("Sec-Fetch-Site")
    if site is not None and site not in ("same-origin", "none") and not _is_public_asset(request):
        # Fetch metadata: the browser tells us the request was initiated by ANOTHER site.
        return _error(403, "cross-site request refused (only the AEGIS dashboard may call this API)")
    if request.method in STATE_CHANGING_METHODS:
        problem = _intent_problem(request)
        if problem:
            log.warning("refused %s %s: %s", request.method, request.path, problem)
            return _error(403, problem)
    return await handler(request)


async def _on_response_prepare(request: web.Request, response: web.StreamResponse) -> None:
    """Add the security headers to EVERY response (pages, API, SSE, files, errors)."""
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)      # a handler may set a stricter value (/reports)
    response.headers["Server"] = "AEGIS-SOC"         # do not advertise library versions
    if request.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")   # alert data never cached on disk


async def _on_shutdown(app: web.Application) -> None:
    """End the live streams at once, otherwise aiohttp waits for them (they never end by themselves)."""
    for queue in list(app[STREAMS_KEY]):
        if queue.full():
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            queue.put_nowait(_SHUTDOWN)
        except asyncio.QueueFull:
            pass


# =========================================================================== small helpers
def _rt(request: web.Request) -> Any:
    return request.app[RUNTIME_KEY]


def _settings(request: web.Request) -> SocSettings:
    return request.app[SETTINGS_KEY]


async def _maybe_await(value: Any, timeout: float | None = None) -> Any:
    if inspect.isawaitable(value):
        return await asyncio.wait_for(value, timeout) if timeout else await value
    return value


async def _assistant_info(assistant: Any) -> dict | None:
    """``assistant.info()`` (sync or async), completed with the provider / model / cloud attributes."""
    if assistant is None:
        return None
    try:
        data = await _maybe_await(assistant.info(), 10.0)
        data = dict(data) if isinstance(data, dict) else {}
    except Exception as exc:  # noqa: BLE001 - a broken assistant must not break /api/status
        log.warning("assistant.info() failed: %s", exc)
        data = {"error": type(exc).__name__}
    data.setdefault("provider", getattr(assistant, "provider", None))
    data.setdefault("model", getattr(assistant, "model", None))
    data.setdefault("cloud", bool(getattr(assistant, "cloud", False)))
    data.setdefault("privacy_note", None)
    return data


def _read_model_card(models_dir: Path, plane: str) -> dict | None:
    path = models_dir / plane / "model_card.json"
    if not path.is_file():
        return None
    try:
        if path.stat().st_size > MAX_MODEL_CARD_BYTES:
            return {"error": "model card too large to display"}
        # parse_constant: the ML engine writes null for NaN, but be tolerant with hand-written cards
        data = json.loads(path.read_text(encoding="utf-8"), parse_constant=lambda _c: None)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return {"error": f"unreadable model card ({type(exc).__name__})"}
    return data if isinstance(data, dict) else {"error": "the model card is not a JSON object"}


def _list_reports(root: Path) -> tuple[dict, dict, list]:
    """Figures and Markdown reports found under reports/ (URLs for the Models page)."""
    figures: dict[str, list[str]] = {}
    studies: dict[str, list[str]] = {}
    datasets: list[str] = []

    def url(*parts: str) -> str:
        return "/reports/" + "/".join(quote(p) for p in parts)

    def safe(name: str) -> bool:
        return bool(_SAFE_SEGMENT.fullmatch(name)) and not name.endswith((".", " "))

    try:
        ml = root / "ml"
        if ml.is_dir():
            for ds in sorted(ml.iterdir())[:50]:
                if not ds.is_dir() or not safe(ds.name):
                    continue
                fig_dir = ds / "figures"
                if fig_dir.is_dir():
                    files = sorted(f.name for f in fig_dir.iterdir()
                                   if f.is_file() and f.suffix.lower() in FIGURE_TYPES and safe(f.name))
                    if files:
                        figures[ds.name] = [url("ml", ds.name, "figures", f) for f in files[:200]]
                md = sorted(f.name for f in ds.iterdir() if f.is_file() and f.suffix.lower() == ".md" and safe(f.name))
                if md:
                    studies[ds.name] = [url("ml", ds.name, f) for f in md[:50]]
        ds_dir = root / "datasets"
        if ds_dir.is_dir():
            datasets = [url("datasets", f.name) for f in sorted(ds_dir.iterdir())
                        if f.is_file() and f.suffix.lower() == ".md" and safe(f.name)][:100]
    except OSError as exc:
        log.warning("could not list reports in %s: %s", root, exc)
    return figures, studies, datasets


def _safe_report_path(root: Path, rel: str) -> Path:
    """Map a /reports/<rel> URL to a file INSIDE ``root`` or raise (403 = refused, 404 = absent)."""
    if not rel or len(rel) > 512:
        raise ApiError(404, "report file not found")
    # Backslashes (Windows separators), NUL, leftover %-escapes, ':' (drive letters, NTFS streams): refused.
    if any(ch in rel for ch in ("\\", "\x00", "%", ":")):
        raise ApiError(403, "invalid report path")
    parts = rel.split("/")
    for part in parts:
        # No empty segment, no '.'/'..', no hidden file, no trailing dot/space (Windows strips them),
        # no device name (CON, NUL, COM1 ...): only plain names made of safe characters.
        if (not _SAFE_SEGMENT.fullmatch(part) or part.endswith((".", " ")) or _WINDOWS_DEVICE.match(part)):
            raise ApiError(403, "invalid report path")
    try:
        resolved = root.joinpath(*parts).resolve(strict=True)   # follows symlinks...
    except (OSError, RuntimeError):
        raise ApiError(404, "report file not found") from None
    if not resolved.is_relative_to(root):                       # ...so check where we really landed
        raise ApiError(403, "path outside the reports folder")
    if resolved.suffix.lower() not in REPORT_TYPES:
        raise ApiError(403, "this file type is not served")
    if not resolved.is_file():
        raise ApiError(404, "report file not found")
    return resolved


def _repair_alert_ids(store: Any, alerts: list[dict]) -> list[dict]:
    """Fill ``id`` in alert documents that were stored before SQLite assigned it.

    ``EventStore.insert_alert`` serialises the alert BEFORE ``lastrowid`` is known, so the JSON kept
    in the database says ``"id": null`` until the alert is updated again (next housekeeping flush,
    ~1 s later, and only if something changed). The UI needs the id at once (links, status buttons):
    look it up by the columns that identify the row. Cheap: normally only the newest alerts qualify.
    """
    for alert in alerts:
        if alert.get("id") is None:
            try:
                row = store.conn.execute(
                    "SELECT id FROM alerts WHERE ts = ? AND src_ip = ? AND attack_type = ? AND plane = ? "
                    "ORDER BY id DESC LIMIT 1",
                    (alert.get("ts"), alert.get("src_ip"), alert.get("attack_type"), alert.get("plane", "http")),
                ).fetchone()
            except Exception:  # noqa: BLE001 - best effort, never break a listing
                row = None
            if row is not None:
                alert["id"] = int(row[0])
    return alerts


def _live_bucket_ts(rt: Any, now: float) -> float:
    """Start of the 10-s traffic bucket the runtime is currently filling (not yet in the database)."""
    last_flush = getattr(rt, "_last_bucket_flush", None)   # see AegisRuntime.housekeeping()
    ref = last_flush if isinstance(last_flush, (int, float)) else now
    return float(int(ref // 10) * 10)


def _sanitize_proposals(raw: Any, max_ttl: float) -> tuple[list[dict], int]:
    """Re-validate the assistant's proposals before they reach the analyst's buttons.

    Defence in depth against a confused or manipulated model (prompt injection in a payload):
    unknown actions, malformed IPs / alert ids, absurd TTLs are dropped.
    """
    if not isinstance(raw, list):
        return [], 0
    out: list[dict] = []
    rejected = 0
    for i, p in enumerate(raw):
        if len(out) >= MAX_PROPOSALS or not isinstance(p, dict) or p.get("action") not in PROPOSAL_ACTIONS:
            rejected += 1
            continue
        action = p["action"]
        target: Any = p.get("target")
        ttl = None
        try:
            if action in ("block_ip", "unblock_ip"):
                target = str(ipaddress.ip_address(str(target).strip()))
            elif action == "unlock_account":
                if not isinstance(target, str) or not 1 <= len(target.strip()) <= MAX_USERNAME_CHARS:
                    raise ValueError("bad username")
                target = target.strip()
            elif action in ("close_alert", "mark_false_positive"):
                if isinstance(target, bool):
                    raise ValueError("bad alert id")
                target = int(str(target).lstrip("#"))
                if not 1 <= target <= MAX_SQLITE_ID:
                    raise ValueError("bad alert id")
            else:                                        # set_mode_ips / set_mode_ids
                target = action.rsplit("_", 1)[-1]
            if action == "block_ip":
                ttl_raw = p.get("ttl_s")
                ttl = float(ttl_raw) if _is_number(ttl_raw) else None
                if ttl is not None and not 1 <= ttl <= max_ttl:
                    ttl = min(max(ttl, 60.0), max_ttl)
        except (TypeError, ValueError):
            rejected += 1
            continue
        out.append({"id": str(p.get("id") or f"p{i + 1}")[:64], "action": action, "target": target,
                    "reason": str(p.get("reason") or "")[:500], "ttl_s": ttl})
    return out, rejected


def _normalize_reply(result: Any, max_ttl: float) -> dict:
    """Assistant reply -> JSON dict (AssistantReply.to_dict(), a dataclass, a dict or plain text)."""
    if hasattr(result, "to_dict") and callable(result.to_dict):
        data = result.to_dict()
    elif dataclasses.is_dataclass(result) and not isinstance(result, type):
        data = dataclasses.asdict(result)
    elif isinstance(result, dict):
        data = dict(result)
    else:
        data = {"text": "" if result is None else str(result)}
    data = dict(data) if isinstance(data, dict) else {"text": str(data)}
    data["text"] = data.get("text") if isinstance(data.get("text"), str) else str(data.get("text") or "")
    proposals, rejected = _sanitize_proposals(data.get("proposals"), max_ttl)
    data["proposals"] = proposals
    if rejected:
        data["proposals_rejected"] = rejected
    calls = data.get("tool_calls")
    data["tool_calls"] = [c for c in calls if isinstance(c, dict)][:50] if isinstance(calls, list) else []
    return data


# =========================================================================== handlers: UI & files
async def handle_index(request: web.Request) -> web.StreamResponse:
    index = STATIC_DIR / "index.html"
    if not index.is_file():
        raise web.HTTPNotFound(text="dashboard files missing (aegis/soc/static/index.html)")
    return web.FileResponse(index, headers={"Content-Type": STATIC_TYPES[".html"], "Cache-Control": "no-cache"})


async def handle_static(request: web.Request) -> web.StreamResponse:
    # Allow-list built at startup: only files that physically sit in static/ can ever be served.
    path = request.app[STATIC_FILES_KEY].get(request.match_info["name"])
    if path is None:
        raise web.HTTPNotFound()
    return web.FileResponse(path, headers={"Content-Type": STATIC_TYPES[path.suffix.lower()],
                                           "Cache-Control": "no-cache"})


async def handle_report_file(request: web.Request) -> web.StreamResponse:
    # resolve() again per request: reports/ may be created (by a training run) after the SOC started
    path = _safe_report_path(_settings(request).reports_dir.resolve(), request.match_info["path"])
    return web.FileResponse(path, headers={"Content-Type": REPORT_TYPES[path.suffix.lower()],
                                           "Content-Security-Policy": REPORTS_CSP, "Cache-Control": "no-cache"})


# =========================================================================== handlers: status & mode
async def handle_status(request: web.Request) -> web.Response:
    rt = _rt(request)
    data = rt.status()
    data["assistant"] = await _assistant_info(rt.assistant)
    data["server_time"] = time.time()
    return _ok(data)


async def handle_mode(request: web.Request) -> web.Response:
    data = await _read_json(request)
    mode = data.get("mode")
    if not isinstance(mode, str) or mode.lower() not in ("ids", "ips"):
        raise ApiError(400, "'mode' must be 'ids' or 'ips'")
    new_mode = _rt(request).set_mode(mode.lower())
    log.warning("IDPS mode set to %s from the SOC dashboard", new_mode.upper())
    return _ok({"mode": new_mode})


async def handle_taxonomy(request: web.Request) -> web.Response:
    """Static vocabularies for the UI (attack names EN/FR, MITRE names, feature descriptions)."""
    return _ok({"attacks": ATTACK_INFO, "mitre": MITRE_TECHNIQUES, "severity_order": list(SEVERITY_ORDER),
                "statuses": list(ALERT_STATUSES), "planes": list(PLANES), "proposal_actions": list(PROPOSAL_ACTIONS),
                "features": {k: {"en": en, "fr": fr} for k, (en, fr) in FEATURE_DESCRIPTIONS.items()}})


# =========================================================================== handlers: alerts & actions
async def handle_alerts(request: web.Request) -> web.Response:
    limit = _q_int(request, "limit", 100, 1, 1000)
    store = _rt(request).store
    alerts = store.list_alerts(
        limit,
        since_id=_q_int(request, "since_id", None, 0, MAX_SQLITE_ID),
        severity=_q_choice(request, "severity", SEVERITY_ORDER),
        attack_type=_q_label(request, "type"),
        status=_q_choice(request, "status", ALERT_STATUSES),
        src_ip=_q_ip(request, "ip"),
        plane=_q_choice(request, "plane", PLANES),
        order=_q_choice(request, "order", ALERT_ORDERS) or "recent",
    )
    return _ok({"alerts": _repair_alert_ids(store, alerts), "count": len(alerts), "limit": limit})


async def handle_alert_detail(request: web.Request) -> web.Response:
    rt = _rt(request)
    alert_id = _path_id(request)
    alert = rt.store.get_alert(alert_id)
    if alert is None:
        raise ApiError(404, f"alert #{alert_id} not found")
    label = str(alert.get("attack_type") or "")
    known = ATTACK_INFO.get(label)
    out = dict(alert)
    out["id"] = alert_id                                              # see _repair_alert_ids()
    out["action_names"] = list(alert.get("actions") or [])           # playbook actions (names)
    out["actions"] = rt.store.list_actions(200, alert_id=alert_id)    # action records (what was done)
    out["attack_info"] = dict(known if known is not None else attack_info(label), label=label,
                              known=known is not None)
    techniques = [t for t in list(alert.get("mitre") or []) + list(out["attack_info"].get("mitre") or [])
                  if isinstance(t, str)]
    out["mitre_names"] = {t: MITRE_TECHNIQUES.get(t, t) for t in dict.fromkeys(techniques)}
    src = alert.get("src_ip")
    entry = rt.blocklist.get(src) if isinstance(src, str) and src else None
    out["source"] = {"ip": src, "blocked": entry.to_dict() if entry else None,
                     "rate_limited": bool(isinstance(src, str) and src and rt.ratelimiter.is_limited(src))}
    return _ok(out)


async def handle_alert_status(request: web.Request) -> web.Response:
    alert_id = _path_id(request)
    data = await _read_json(request)
    status = data.get("status")
    if status not in ALERT_STATUSES:
        raise ApiError(400, f"'status' must be one of {', '.join(ALERT_STATUSES)}")
    notes = _optional_text(data, "notes", MAX_NOTES_CHARS)
    updated = _rt(request).alerts.set_status(alert_id, status, notes)
    if updated is None:
        raise ApiError(404, f"alert #{alert_id} not found")
    updated["id"] = alert_id
    log.info("alert #%s set to %s by the analyst", alert_id, status)
    return _ok(updated)


async def handle_actions(request: web.Request) -> web.Response:
    limit = _q_int(request, "limit", 100, 1, 1000)
    target = request.query.get("target") or None
    if target is not None and len(target) > MAX_USERNAME_CHARS:
        raise ApiError(400, "query parameter 'target' is too long")
    actions = _rt(request).store.list_actions(limit, alert_id=_q_int(request, "alert_id", None, 1, MAX_SQLITE_ID),
                                              target=target)
    return _ok({"actions": actions, "count": len(actions)})


# =========================================================================== handlers: prevention state
async def handle_blocks(request: web.Request) -> web.Response:
    rt = _rt(request)
    now = time.time()
    return _ok({"blocked": [e.to_dict() for e in rt.blocklist.active(now)],
                "rate_limited": rt.ratelimiter.active(now),
                "locked_accounts": rt.accounts.active(now),
                "server_time": now, "mode": rt.mode,
                "default_ttl_s": rt.blocklist.default_ttl, "max_ttl_s": rt.blocklist.max_ttl,
                "enforcer": {"name": rt.enforcer.name, "dry_run": rt.enforcer.dry_run}})


async def handle_block(request: web.Request) -> web.Response:
    rt = _rt(request)
    data = await _read_json(request)
    ip = _parse_ip(data.get("ip"))
    ttl = data.get("ttl_s")
    if ttl is not None:
        if not _is_number(ttl) or not 1 <= ttl <= rt.blocklist.max_ttl:
            raise ApiError(400, f"'ttl_s' must be a number of seconds between 1 and {int(rt.blocklist.max_ttl)}")
        ttl = float(ttl)
    reason = _optional_text(data, "reason", MAX_REASON_CHARS) or "manual block by analyst"
    source = data.get("source", "manual")
    if source not in ("manual", "assistant"):            # "assistant" = AI proposal approved by the analyst
        raise ApiError(400, "'source' must be 'manual' or 'assistant'")
    try:
        entry = rt.manual_block(ip, ttl, reason=reason, source=source)
    except ValueError:
        raise ApiError(400, "'ip' is not a valid IP address") from None
    if entry is None:
        raise ApiError(409, f"{ip} is on the whitelist (protected source) and cannot be blocked")
    log.warning("manual block of %s (%s) from the SOC dashboard", ip, source)
    return _ok({"ok": True, "blocked": entry, "mode": rt.mode})


async def handle_unblock(request: web.Request) -> web.Response:
    rt = _rt(request)
    ip = _parse_ip(request.match_info["ip"])
    was_limited = rt.ratelimiter.is_limited(ip)
    removed = rt.manual_unblock(ip)                       # also lifts a rate limit
    if not removed and not was_limited:
        raise ApiError(404, f"{ip} is neither blocked nor rate limited")
    log.warning("%s unblocked from the SOC dashboard", ip)
    return _ok({"ok": True, "ip": ip, "unblocked": removed, "rate_limit_lifted": was_limited})


async def handle_unlock_account(request: web.Request) -> web.Response:
    username = request.match_info["username"]
    if not 1 <= len(username) <= MAX_USERNAME_CHARS:
        raise ApiError(400, "invalid username")
    if not _rt(request).unlock_account(username):
        raise ApiError(404, "this account is not locked")
    log.warning("account %r unlocked from the SOC dashboard", username)
    return _ok({"ok": True, "username": username})


# =========================================================================== handlers: statistics & traffic
async def handle_timeline(request: web.Request) -> web.Response:
    rt = _rt(request)
    minutes = _q_int(request, "minutes", 30, 1, 1440)
    bucket = _q_int(request, "bucket", 10, 10, 3600)
    bucket = (bucket // 10) * 10                          # the store keeps 10-second buckets
    span = minutes * 60
    if span / bucket > MAX_TIMELINE_POINTS:               # keep the chart readable / the payload small
        bucket = int(math.ceil(span / MAX_TIMELINE_POINTS / 10.0)) * 10
    now = time.time()
    last = int(now // bucket) * bucket
    n = max(1, span // bucket)
    first = last - (n - 1) * bucket
    stored = {int(r["t"]): r for r in rt.store.timeline(first, bucket)}
    points = []
    for k in range(n):                                    # fill gaps with zeros: one point per bucket
        t = first + k * bucket
        r = stored.get(t)
        points.append({"t": t, "total": int(r["total"]) if r else 0, "forwarded": int(r["forwarded"]) if r else 0,
                       "denied": int(r["denied"]) if r else 0, "attacks": int(r["attacks"]) if r else 0,
                       "flows": int(r["flows"]) if r else 0, "by_type": dict(r["by_type"]) if r else {}})
    # The bucket being filled right now is only written to the database every ~10 s: add it so the
    # chart reacts to an attack within seconds.
    live = rt.metrics.bucket
    live_t = int(_live_bucket_ts(rt, now) // bucket) * bucket
    if (live.get("total") or live.get("flows")) and first <= live_t <= last:
        p = points[(live_t - first) // bucket]
        for key in ("total", "forwarded", "denied", "attacks", "flows"):
            p[key] += int(live.get(key, 0))
        for label, count in dict(live.get("by_type", {})).items():
            p["by_type"][label] = p["by_type"].get(label, 0) + int(count)
        p["live"] = True
    return _ok({"bucket_s": bucket, "minutes": minutes, "from": first, "to": last + bucket,
                "server_time": now, "points": points})


async def handle_summary(request: web.Request) -> web.Response:
    rt = _rt(request)
    minutes = _q_int(request, "minutes", 60, 0, 10080)    # 0 = since the beginning
    now = time.time()
    since = None if minutes == 0 else now - minutes * 60
    data = rt.store.summary(since)
    data.update({"metrics": rt.metrics.snapshot(), "minutes": minutes, "since": since, "server_time": now,
                 "mode": rt.mode, "alerts_created": rt.alerts.created,
                 "blocked_ips": len(rt.blocklist.active(now)), "rate_limited_ips": len(rt.ratelimiter.active(now)),
                 "locked_accounts": len(rt.accounts.active(now))})
    return _ok(data)


async def handle_traffic(request: web.Request) -> web.Response:
    rt = _rt(request)
    limit = _q_int(request, "limit", 200, 1, 2000)
    ip = _q_ip(request, "ip")
    denied_only = _q_bool(request, "denied")
    items = []
    for r in reversed(rt.recent):                         # newest first; no await in the loop: consistent
        if ip and r.get("src_ip") != ip:
            continue
        if denied_only and not r.get("denied"):
            continue
        items.append(r)
        if len(items) >= limit:
            break
    return _ok({"requests": items, "count": len(items), "buffer": len(rt.recent), "server_time": time.time()})


async def handle_real_flows(request: web.Request) -> web.Response:
    """Recent flows of THIS PC's real traffic (metadata only), newest first.

    Real flows are never labelled benign: they are either inside the PC's learned normality
    baseline or flagged as anomalous / attack-like by the detectors."""
    rt = _rt(request)
    limit = _q_int(request, "limit", 200, 1, 2000)
    flagged_only = _q_bool(request, "flagged")
    flows = list(getattr(rt, "recent_flows", []) or [])
    items = []
    for f in reversed(flows):
        if flagged_only and not f.get("flagged"):
            continue
        items.append(f)
        if len(items) >= limit:
            break
    sensor = getattr(rt, "real_sensor", None)
    return _ok({"flows": items, "count": len(items), "buffer": len(flows),
                "sensor": bool(sensor), "flagged": sum(1 for f in flows if f.get("flagged")),
                "server_time": time.time()})


async def handle_ip(request: web.Request) -> web.Response:
    ip = _parse_ip(request.match_info["ip"])
    rt = _rt(request)
    data = rt.ip_activity(ip)
    _repair_alert_ids(rt.store, data.get("alerts") or [])
    return _ok(data)


async def handle_models(request: web.Request) -> web.Response:
    rt = _rt(request)
    settings = _settings(request)
    figures, studies, datasets = _list_reports(settings.reports_dir)
    return _ok({"http": _read_model_card(settings.models_dir, "http"),
                "network": _read_model_card(settings.models_dir, "network"),
                "engine": rt.engine.describe(),
                "figures": figures, "reports": {"ml": studies, "datasets": datasets},
                "train_hint": TRAIN_HINT})


async def handle_scoreboard(request: web.Request) -> web.Response:
    data = _rt(request).metrics.truth_report()
    data["server_time"] = time.time()
    return _ok(data)


# =========================================================================== handler: live stream (SSE)
async def handle_stream(request: web.Request) -> web.StreamResponse:
    """Server-Sent Events: one long HTTP response, one ``event:/data:`` block per bus message.

    Payload strings are JSON-encoded (``EventBus.to_sse``): JSON escapes line breaks, so an attacker
    payload containing "\\n\\nevent: ..." cannot forge extra SSE events.
    """
    rt = _rt(request)
    settings = _settings(request)
    streams = request.app[STREAMS_KEY]
    if len(streams) >= settings.max_sse_clients:
        raise ApiError(503, "too many live streams open - close other dashboard tabs")
    response = web.StreamResponse(headers={"Content-Type": "text/event-stream; charset=utf-8",
                                           "Cache-Control": "no-cache, no-store", "X-Accel-Buffering": "no"})
    queue = rt.bus.subscribe()
    streams.add(queue)
    try:
        await response.prepare(request)
        await response.write(b"retry: 3000\n\n")          # browser reconnection delay (ms)
        await response.write(EventBus.to_sse({"type": "hello", "ts": time.time(),
                                              "data": {"mode": rt.mode, "version": rt.version}}))
        while True:
            try:
                message = await asyncio.wait_for(queue.get(), timeout=settings.heartbeat_s)
            except asyncio.TimeoutError:
                # SSE comment line: keeps proxies from closing the idle connection and reveals dead
                # clients (the write fails) so their queue is released.
                await response.write(b": heartbeat\n\n")
                continue
            if message is _SHUTDOWN:
                break
            await response.write(EventBus.to_sse(message))
    except (ConnectionError, RuntimeError):
        pass                                               # the browser went away (tab closed, reload ...)
    finally:
        rt.bus.unsubscribe(queue)
        streams.discard(queue)
    return response


# =========================================================================== handlers: AI assistant
def _get_assistant(request: web.Request) -> Any:
    assistant = _rt(request).assistant
    if assistant is None:
        raise ApiError(503, ASSISTANT_UNAVAILABLE, available=False)
    return assistant


async def _run_assistant(request: web.Request, method: str, *args: Any, **kwargs: Any) -> dict:
    assistant = _get_assistant(request)
    fn = getattr(assistant, method, None)
    if not callable(fn):
        raise ApiError(501, f"this assistant does not implement {method}()")
    semaphore = request.app[ASSISTANT_SEM_KEY]
    if semaphore.locked():
        raise ApiError(429, "the AI assistant is already busy with other questions - retry in a moment")
    rt = _rt(request)
    async with semaphore:
        t0 = time.perf_counter()
        try:
            result = await _maybe_await(fn(*args, **kwargs), _settings(request).assistant_timeout_s)
        except asyncio.TimeoutError:
            raise ApiError(504, "the AI assistant did not answer in time") from None
        except asyncio.CancelledError:
            raise
        except ApiError:
            raise
        except Exception as exc:  # noqa: BLE001
            log.exception("assistant %s() failed", method)
            raise ApiError(502, f"the AI assistant failed ({type(exc).__name__})") from None
    reply = _normalize_reply(result, float(rt.blocklist.max_ttl))
    reply.setdefault("elapsed_ms", round((time.perf_counter() - t0) * 1000.0, 1))
    return reply


def _alert_must_exist(request: web.Request, alert_id: int) -> None:
    if _rt(request).store.get_alert(alert_id) is None:
        raise ApiError(404, f"alert #{alert_id} not found")


async def handle_assistant_chat(request: web.Request) -> web.Response:
    _get_assistant(request)
    data = await _read_json(request)
    message = data.get("message")
    if not isinstance(message, str) or not message.strip():
        raise ApiError(400, "'message' must be a non-empty string")
    if len(message) > MAX_MESSAGE_CHARS:
        raise ApiError(400, f"'message' is too long (max {MAX_MESSAGE_CHARS} characters)")
    history_raw = data.get("history")
    history: list[dict] = []
    if history_raw is not None:
        if not isinstance(history_raw, list):
            raise ApiError(400, "'history' must be a list")
        if len(history_raw) > MAX_HISTORY_ITEMS:
            raise ApiError(400, f"'history' may contain at most {MAX_HISTORY_ITEMS} items")
        for item in history_raw:
            if (not isinstance(item, dict) or item.get("role") not in ("user", "assistant")
                    or not isinstance(item.get("text"), str)):
                raise ApiError(400, "each history item must be {\"role\": \"user\"|\"assistant\", \"text\": string}")
            history.append({"role": item["role"], "text": item["text"][:MAX_HISTORY_TEXT]})
    alert_id = data.get("alert_id")
    if alert_id is not None:
        if isinstance(alert_id, bool) or not isinstance(alert_id, int) or not 1 <= alert_id <= MAX_SQLITE_ID:
            raise ApiError(400, "'alert_id' must be a positive integer or null")
        _alert_must_exist(request, alert_id)
    lang = _lang(data.get("lang"))
    reply = await _run_assistant(request, "chat", message.strip(), history=history, alert_id=alert_id, lang=lang)
    return _ok(reply)


async def handle_assistant_explain(request: web.Request) -> web.Response:
    _require_intent(request)            # GET, but it makes the (possibly paid, cloud) assistant work
    _get_assistant(request)
    alert_id = _path_id(request)
    lang = _q_lang(request)
    _alert_must_exist(request, alert_id)
    return _ok(await _run_assistant(request, "explain_alert", alert_id, lang=lang))


async def handle_assistant_report(request: web.Request) -> web.Response:
    _require_intent(request)
    _get_assistant(request)
    alert_id = _path_id(request)
    lang = _q_lang(request)
    _alert_must_exist(request, alert_id)
    return _ok(await _run_assistant(request, "incident_report", alert_id, lang=lang))


async def handle_assistant_summary(request: web.Request) -> web.Response:
    _require_intent(request)
    _get_assistant(request)
    minutes = _q_int(request, "minutes", 15, 1, 1440)
    lang = _q_lang(request)
    return _ok(await _run_assistant(request, "summarize", minutes, lang=lang))


async def handle_assistant_info(request: web.Request) -> web.Response:
    return _ok(await _assistant_info(_get_assistant(request)))


# =========================================================================== application factory
def _create_default_assistant(runtime: Any) -> Any:
    """Build the assistant from the configuration; any failure leaves the SOC usable without it."""
    try:
        from aegis.soc.assistant import create_assistant
    except Exception as exc:  # noqa: BLE001 - ImportError, or a bug inside the assistant package
        log.warning("AI assistant unavailable (import failed: %s)", exc)
        return None
    try:
        return create_assistant(runtime, runtime.config)
    except Exception as exc:  # noqa: BLE001
        log.warning("AI assistant unavailable (creation failed: %s)", exc)
        return None


def _static_files() -> dict[str, Path]:
    files: dict[str, Path] = {}
    if STATIC_DIR.is_dir():
        for p in STATIC_DIR.iterdir():
            if p.is_file() and p.suffix.lower() in STATIC_TYPES and _STATIC_NAME.fullmatch(p.name):
                files[p.name] = p
    return files


def create_soc_app(runtime: Any, *, assistant: Any = _AUTO, reports_dir: str | Path | None = None,
                   heartbeat_s: float | None = None) -> web.Application:
    """Build the SOC web application around a running :class:`~aegis.idps.runtime.AegisRuntime`.

    ``assistant``: by default the assistant is created from the configuration
    (``aegis.soc.assistant.create_assistant``); pass an object implementing the assistant interface
    to inject one (tests), or ``None`` to run without assistant. It is stored in ``runtime.assistant``.
    ``reports_dir`` / ``heartbeat_s`` override ``soc.reports_dir`` (default ``reports``) and
    ``soc.sse_heartbeat_s`` (default 15 s).
    """
    soc_cfg = dict(runtime.config.get("soc") or {})
    runtime.assistant = _create_default_assistant(runtime) if assistant is _AUTO else assistant

    settings = SocSettings(
        reports_dir=resolve_path(reports_dir or soc_cfg.get("reports_dir") or "reports").resolve(),
        models_dir=resolve_path(runtime.config.get("detection", {}).get("models_dir", "models")).resolve(),
        configured_port=int(soc_cfg.get("port", 8800)),
        extra_hosts=frozenset(str(h).strip().lower() for h in soc_cfg.get("allowed_hosts", []) or []),
        heartbeat_s=float(heartbeat_s or soc_cfg.get("sse_heartbeat_s") or DEFAULT_SSE_HEARTBEAT_S),
        max_sse_clients=int(soc_cfg.get("max_sse_clients") or DEFAULT_MAX_SSE_CLIENTS),
        assistant_timeout_s=float(soc_cfg.get("assistant_timeout_s") or DEFAULT_ASSISTANT_TIMEOUT_S),
    )

    app = web.Application(middlewares=[_error_middleware, _security_middleware], client_max_size=MAX_BODY_BYTES)
    app[RUNTIME_KEY] = runtime
    app[SETTINGS_KEY] = settings
    app[STREAMS_KEY] = set()
    app[ASSISTANT_SEM_KEY] = asyncio.Semaphore(ASSISTANT_CONCURRENCY)
    app[STATIC_FILES_KEY] = _static_files()
    app.on_response_prepare.append(_on_response_prepare)
    app.on_shutdown.append(_on_shutdown)

    r = app.router
    # dashboard
    r.add_get("/", handle_index)
    r.add_get("/static/{name}", handle_static)
    r.add_get("/reports/{path:.+}", handle_report_file)
    # status & configuration
    r.add_get("/api/status", handle_status)
    r.add_post("/api/mode", handle_mode)
    r.add_get("/api/taxonomy", handle_taxonomy)
    # alerts & actions
    r.add_get("/api/alerts", handle_alerts)
    r.add_get(r"/api/alerts/{id:\d+}", handle_alert_detail)
    r.add_post(r"/api/alerts/{id:\d+}/status", handle_alert_status)
    r.add_get("/api/actions", handle_actions)
    # prevention (IPS) state
    r.add_get("/api/blocks", handle_blocks)
    r.add_post("/api/blocks", handle_block)
    r.add_delete("/api/blocks/{ip}", handle_unblock)
    r.add_delete("/api/accounts/{username}/lock", handle_unlock_account)
    # statistics, traffic, models, lab scoring
    r.add_get("/api/stats/timeline", handle_timeline)
    r.add_get("/api/stats/summary", handle_summary)
    r.add_get("/api/traffic/recent", handle_traffic)
    r.add_get("/api/traffic/flows", handle_real_flows)
    r.add_get("/api/ip/{ip}", handle_ip)
    r.add_get("/api/models", handle_models)
    r.add_get("/api/scoreboard", handle_scoreboard)
    # live events
    r.add_get("/api/stream", handle_stream)
    # AI assistant
    r.add_post("/api/assistant/chat", handle_assistant_chat)
    r.add_get(r"/api/assistant/explain/{id:\d+}", handle_assistant_explain)
    r.add_get(r"/api/assistant/report/{id:\d+}", handle_assistant_report)
    r.add_get("/api/assistant/summary", handle_assistant_summary)
    r.add_get("/api/assistant/info", handle_assistant_info)
    return app
