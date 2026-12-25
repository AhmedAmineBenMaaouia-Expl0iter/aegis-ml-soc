"""Shared machinery for every attack simulator.

This module is the "engine room" of the red team. The individual attacks
(``sqli``, ``xss``, ...) only describe *what* requests to send and *how to
tell whether they worked*; everything tedious and safety-critical lives here:

* :class:`AttackResult` / :class:`AttackSpec` - the common result/record types.
* :func:`run_http_attack` - the generic driver that turns a stream of
  :class:`Shot` requests into HTTP traffic with correct **rate pacing**
  (token bucket), **concurrency**, **source-IP spoofing** (loopback only),
  optional **ground-truth labelling**, and robust bookkeeping (it never raises
  on a network error - it counts it).
* :func:`detect_block` - recognises the IPS answers (403/429/423 +
  ``X-Aegis-Action``) so an attack can measure *when* and *how often* it got
  blocked.

Safety: :func:`run_http_attack` validates the target URL
(:func:`assert_loopback_url`) and every source IP (:func:`assert_loopback_ip`)
before a single byte is sent. The whole lab is confined to loopback.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Awaitable, Callable, Iterable
from urllib.parse import quote

import aiohttp
from yarl import URL

from aegis.core.net import attacker_ips, botnet_ips, truth_headers, make_session
from aegis.core.safety import assert_loopback_ip, assert_loopback_url

DEFAULT_TARGET = "http://127.0.0.1:8000"

#: Hard safety caps for this single laptop (IDPS + app share the CPU).
MAX_RATE = 400.0            # requests / second for a single attack
MAX_SCAN_RATE = 500.0       # connection attempts / second for a port scan

#: IPS answers that mean "your request did not reach the application".
BLOCK_ACTIONS = {"blocked", "dropped", "rate_limited", "account_locked"}

#: The common keyword arguments understood by *every* attack (see the task spec).
COMMON_KWARGS = frozenset({
    "duration", "count", "rate", "concurrency", "src_ips", "seed", "label",
    "campaign", "variant", "payload_shard", "n_shards", "user_agent", "stop_event",
})

# Characters that are safe to leave untouched when sending an already-encoded
# ("raw") payload: percent (keep existing %XX), path/query punctuation and the
# SQL/shell metacharacters we *want* to reach the application. Space, '&', '#'
# and '+' are NOT listed, so they get percent-encoded and cannot break the URL.
_RAW_SAFE = "%/.:;|$()`'\"<>=*?~_-\\!,@"


def enc(value: str) -> str:
    """Percent-encode a value completely (for a normal, plaintext payload)."""
    return quote(str(value), safe="")


def enc_raw(value: str) -> str:
    """Encode only what would break the URL, preserving existing ``%XX`` and the
    SQL/shell metacharacters - used for payloads that are already obfuscated."""
    return quote(str(value), safe=_RAW_SAFE)


def enc_path(value: str) -> str:
    """Encode a URL path, keeping the slashes that make up the path."""
    return quote(str(value), safe="/._-~")


# ---------------------------------------------------------------------------
# Result + spec types
# ---------------------------------------------------------------------------
@dataclass
class AttackResult:
    """Outcome of one attack run - the red team's own report card.

    ``responses`` maps HTTP status code -> count. ``blocked`` counts answers
    that the IPS stopped (see :func:`detect_block`) plus connections reset
    after we had already been served. ``successes`` is attack-specific (logins
    bypassed, rows leaked, open ports, ...), detailed further in ``details``.
    """

    attack: str
    family: str = ""
    campaign: str = ""
    variant: str = "default"
    started: float = 0.0
    duration_s: float = 0.0
    requests: int = 0
    responses: dict[int, int] = field(default_factory=dict)
    blocked: int = 0
    errors: int = 0
    successes: int = 0
    first_block_s: float | None = None
    details: dict[str, Any] = field(default_factory=dict)

    # -- bookkeeping helpers ------------------------------------------------
    def record_response(self, status: int) -> None:
        self.responses[status] = self.responses.get(status, 0) + 1

    @property
    def total_responses(self) -> int:
        return sum(self.responses.values())

    @property
    def achieved_rate(self) -> float:
        return self.requests / self.duration_s if self.duration_s > 0 else 0.0

    def summary(self) -> str:
        """A one-line human summary for logs and the demo."""
        codes = ", ".join(f"{code}:{n}" for code, n in sorted(self.responses.items()))
        block = "never" if self.first_block_s is None else f"{self.first_block_s:.1f}s"
        tag = f"{self.attack}/{self.variant}"
        if self.campaign:
            tag += f" [{self.campaign}]"
        return (
            f"{tag}: {self.requests} req in {self.duration_s:.1f}s "
            f"(~{self.achieved_rate:.0f}/s) | responses {{{codes}}} | "
            f"success={self.successes} blocked={self.blocked} (first {block}) "
            f"errors={self.errors}"
        )


@dataclass
class AttackSpec:
    """Static description of an attack, registered in :data:`aegis.attacks.ATTACKS`."""

    name: str
    family: str                                   # taxonomy label (sqli, dos, ...)
    description: str                              # 1-2 English sentences
    run: Callable[..., Awaitable[AttackResult]]


@dataclass
class Shot:
    """One HTTP request the driver should send.

    ``path`` already contains the (encoded) query string. ``body`` is the raw
    request body (already encoded) for POSTs. ``meta`` is passed untouched to
    the attack's classifier, e.g. the payload or the credentials tried.
    """

    method: str
    path: str
    body: str | None = None
    content_type: str | None = None
    src_ip: str | None = None
    read_body: bool = True
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class AttackConfig:
    """Resolved, validated parameters for one attack run."""

    family: str
    target: str
    duration: float | None
    count: int | None
    rate: float
    concurrency: int
    src_ips: list[str]
    seed: int
    label: bool
    campaign: str
    variant: str
    payload_shard: int | None
    n_shards: int
    user_agent: str | None
    stop_event: asyncio.Event | None
    timeout: float
    extra: dict[str, Any]


# Signature of an attack's response classifier.
Classifier = Callable[[AttackResult, Shot, int, "aiohttp.typedefs.LooseHeaders", str, float], None]


def make_config(
    family: str,
    target: str,
    kwargs: dict[str, Any],
    *,
    variant: str,
    rate: float,
    concurrency: int,
    src_n: int,
    duration: float | None = None,
    user_agent: str | None = None,
    botnet: bool = False,
    timeout: float = 15.0,
) -> AttackConfig:
    """Merge per-variant defaults with the caller's overrides and *validate*.

    The explicit arguments (``rate``, ``concurrency``, ``src_n`` ...) are the
    defaults chosen by the attack for this variant; anything the caller passed
    in ``kwargs`` wins. This is also the single choke-point where the loopback
    safety guards run.
    """
    assert_loopback_url(target)
    target = target.rstrip("/")

    def pick(key: str, default: Any) -> Any:
        val = kwargs.get(key)
        return default if val is None else val

    src_ips = kwargs.get("src_ips")
    if src_ips is None:
        src_ips = botnet_ips(src_n) if botnet else attacker_ips(family, src_n)
    src_ips = [assert_loopback_ip(ip) for ip in src_ips]
    if not src_ips:
        raise ValueError("an attack needs at least one source IP")

    extra = {k: v for k, v in kwargs.items() if k not in COMMON_KWARGS}

    return AttackConfig(
        family=family,
        target=target,
        duration=pick("duration", duration),
        count=kwargs.get("count"),
        rate=float(pick("rate", rate)),
        concurrency=int(pick("concurrency", concurrency)),
        src_ips=src_ips,
        seed=int(pick("seed", 0)),
        label=bool(pick("label", False)),
        campaign=str(pick("campaign", family)),
        variant=str(pick("variant", variant)),
        payload_shard=kwargs.get("payload_shard"),
        n_shards=int(pick("n_shards", 1)),
        user_agent=pick("user_agent", user_agent),
        stop_event=kwargs.get("stop_event"),
        timeout=float(timeout),
        extra=extra,
    )


def new_result(cfg: AttackConfig, attack: str) -> AttackResult:
    return AttackResult(attack=attack, family=cfg.family, campaign=cfg.campaign, variant=cfg.variant)


# ---------------------------------------------------------------------------
# Rate limiting (token bucket)
# ---------------------------------------------------------------------------
class RateLimiter:
    """Token-bucket rate limiter.

    The bucket holds up to ``capacity`` tokens and refills at ``rate`` tokens
    per second. :meth:`acquire` removes one token, sleeping if the bucket is
    empty. A single producer calling :meth:`acquire` before each request paces
    the whole attack to ``rate`` requests per second (with a small startup
    burst of ``capacity`` requests).
    """

    def __init__(self, rate: float, capacity: float | None = None) -> None:
        self.rate = max(0.0, rate)
        self.capacity = capacity if capacity is not None else max(1.0, self.rate * 0.25)
        self.tokens = self.capacity
        self._loop = asyncio.get_event_loop()
        self._updated = self._loop.time()

    async def acquire(self) -> None:
        if self.rate <= 0:
            return
        while True:
            now = self._loop.time()
            self.tokens = min(self.capacity, self.tokens + (now - self._updated) * self.rate)
            self._updated = now
            if self.tokens >= 1.0:
                self.tokens -= 1.0
                return
            await asyncio.sleep((1.0 - self.tokens) / self.rate)


# ---------------------------------------------------------------------------
# Session pool (one aiohttp session per source IP)
# ---------------------------------------------------------------------------
class SessionPool:
    """Keeps one :class:`aiohttp.ClientSession` per spoofed source IP.

    Every session binds its TCP connections to a loopback source address, so
    the IDPS really sees distinct attackers. Ground-truth labels and the chosen
    User-Agent are attached as default headers shared by all requests.
    """

    def __init__(self, cfg: AttackConfig) -> None:
        self.cfg = cfg
        self._sessions: dict[str, aiohttp.ClientSession] = {}
        self._limit = max(cfg.concurrency + 8, 64)
        self._force_close = bool(cfg.extra.get("force_close", False))

        headers: dict[str, str] = {}
        if cfg.user_agent:
            headers["User-Agent"] = cfg.user_agent
        if cfg.label:
            headers.update(truth_headers(cfg.family, cfg.campaign or cfg.family, cfg.variant))
        self._headers = headers or None

    def get(self, src_ip: str) -> aiohttp.ClientSession:
        session = self._sessions.get(src_ip)
        if session is None:
            if self._force_close:
                # A fresh TCP connection per request (the "nokeepalive" flood).
                assert_loopback_ip(src_ip)
                connector = aiohttp.TCPConnector(
                    limit=self._limit, ssl=False, force_close=True, local_addr=(src_ip, 0)
                )
                session = aiohttp.ClientSession(
                    connector=connector,
                    timeout=aiohttp.ClientTimeout(total=self.cfg.timeout),
                    headers=self._headers,
                    cookie_jar=aiohttp.CookieJar(unsafe=True),
                )
            else:
                session = make_session(
                    src_ip, limit=self._limit, timeout=self.cfg.timeout, headers=self._headers
                )
            self._sessions[src_ip] = session
        return session

    async def close(self) -> None:
        for session in self._sessions.values():
            try:
                await session.close()
            except Exception:
                pass
        self._sessions.clear()


# ---------------------------------------------------------------------------
# Block / error detection
# ---------------------------------------------------------------------------
def detect_block(status: int, headers: "aiohttp.typedefs.LooseHeaders") -> bool:
    """True if this answer came from the IPS rather than the application.

    The gateway marks its interventions with ``X-Aegis-Action`` (blocked /
    dropped / rate_limited / account_locked). We also treat 429 and 423 as
    blocks. A plain 403 *without* the header (e.g. the app's ``/admin``) is
    NOT a block - it is a normal application answer.
    """
    try:
        action = (headers.get("X-Aegis-Action") or "").strip().lower()  # type: ignore[union-attr]
    except AttributeError:
        action = ""
    if action in BLOCK_ACTIONS:
        return True
    return status in (429, 423)


_CONN_DROP = (
    aiohttp.ClientConnectionError,
    aiohttp.ServerDisconnectedError,
    ConnectionResetError,
    ConnectionRefusedError,
)


def _is_conn_drop(exc: BaseException) -> bool:
    return isinstance(exc, _CONN_DROP)


# ---------------------------------------------------------------------------
# The generic HTTP attack driver
# ---------------------------------------------------------------------------
async def _as_aiter(plan: Iterable[Shot] | AsyncIterator[Shot]) -> AsyncIterator[Shot]:
    """Normalise a plan (list or async generator) to an async iterator."""
    if hasattr(plan, "__aiter__"):
        async for shot in plan:  # type: ignore[union-attr]
            yield shot
    else:
        for shot in plan:  # type: ignore[assignment]
            yield shot


async def drive(
    cfg: AttackConfig,
    result: AttackResult,
    plan: Iterable[Shot] | AsyncIterator[Shot],
    classify: Classifier | None = None,
    *,
    max_rate: float = MAX_RATE,
) -> AttackResult:
    """Execute a plan of :class:`Shot` requests and fill ``result``.

    One *producer* coroutine paces submissions with the token bucket and feeds
    a bounded queue; ``concurrency`` *worker* coroutines send the requests. The
    run stops on the first of: plan exhausted, ``count`` reached, ``duration``
    elapsed, or ``stop_event`` set. Network errors never propagate - they are
    counted (as a block if a connection drops after we were already served,
    otherwise as an error).
    """
    loop = asyncio.get_event_loop()
    rate = min(cfg.rate, max_rate)
    limiter = RateLimiter(rate)
    pool = SessionPool(cfg)
    stop = cfg.stop_event or asyncio.Event()
    cfg.stop_event = stop

    t0 = loop.time()
    result.started = time.time()
    deadline = t0 + cfg.duration if cfg.duration else None
    queue: asyncio.Queue[Shot | None] = asyncio.Queue(maxsize=max(2, cfg.concurrency * 2))
    lat_sum = 0.0
    lat_n = 0

    async def send(shot: Shot) -> None:
        nonlocal lat_sum, lat_n
        session = pool.get(shot.src_ip or cfg.src_ips[0])
        url = URL(cfg.target + shot.path, encoded=True)
        headers = {"Content-Type": shot.content_type} if shot.content_type else None
        data = shot.body.encode("utf-8") if shot.body is not None else None
        begin = loop.time()
        try:
            async with session.request(
                shot.method, url, data=data, headers=headers, allow_redirects=False
            ) as resp:
                status = resp.status
                text = await resp.text(errors="replace") if shot.read_body else ""
                elapsed = loop.time() - begin
                lat_sum += elapsed
                lat_n += 1
                result.record_response(status)
                if detect_block(status, resp.headers):
                    result.blocked += 1
                    if result.first_block_s is None:
                        result.first_block_s = loop.time() - t0
                elif classify is not None:
                    classify(result, shot, status, resp.headers, text, elapsed)
        except asyncio.CancelledError:
            raise
        except BaseException as exc:  # noqa: BLE001 - an attack must never crash on I/O
            if _is_conn_drop(exc) and result.total_responses > 0:
                # The IPS likely reset us after earlier success -> count as a block.
                result.blocked += 1
                if result.first_block_s is None:
                    result.first_block_s = loop.time() - t0
            else:
                result.errors += 1

    async def worker() -> None:
        while True:
            shot = await queue.get()
            try:
                if shot is None:
                    return
                if not stop.is_set():
                    await send(shot)
            finally:
                queue.task_done()

    workers = [asyncio.create_task(worker()) for _ in range(max(1, cfg.concurrency))]
    sent = 0
    try:
        async for shot in _as_aiter(plan):
            if stop.is_set():
                break
            if cfg.count is not None and sent >= cfg.count:
                break
            if deadline is not None and loop.time() >= deadline:
                break
            await limiter.acquire()
            if stop.is_set() or (deadline is not None and loop.time() >= deadline):
                break
            if shot.src_ip is None:
                shot.src_ip = cfg.src_ips[sent % len(cfg.src_ips)]
            result.requests += 1
            sent += 1
            await queue.put(shot)
    finally:
        for _ in workers:
            await queue.put(None)
        await asyncio.gather(*workers, return_exceptions=True)
        await pool.close()
        result.duration_s = loop.time() - t0

    result.details.setdefault("achieved_rate_rps", round(result.achieved_rate, 2))
    result.details.setdefault("avg_latency_ms", round(1000 * lat_sum / lat_n, 2) if lat_n else 0.0)
    return result


async def run_http_attack(
    attack: str,
    family: str,
    target: str,
    kwargs: dict[str, Any],
    *,
    variant: str,
    rate: float,
    concurrency: int,
    src_n: int,
    plan_factory: Callable[[AttackConfig], Iterable[Shot] | AsyncIterator[Shot]],
    classify: Classifier | None = None,
    duration: float | None = None,
    user_agent: str | None = None,
    botnet: bool = False,
    timeout: float = 15.0,
    max_rate: float = MAX_RATE,
) -> AttackResult:
    """Build the config, the result and run the driver - used by most attacks."""
    cfg = make_config(
        family, target, kwargs, variant=variant, rate=rate, concurrency=concurrency,
        src_n=src_n, duration=duration, user_agent=user_agent, botnet=botnet, timeout=timeout,
    )
    result = new_result(cfg, attack)
    plan = plan_factory(cfg)
    await drive(cfg, result, plan, classify, max_rate=max_rate)
    return result


def resolved_variant(kwargs: dict[str, Any], allowed: dict[str, Any], default: str) -> str:
    """Pick the requested variant if known, else the default."""
    requested = kwargs.get("variant")
    if requested in allowed:
        return requested
    return default
