"""Benign traffic simulator: the legitimate users of AEGIS Shop (the "benign" class).

Why this module matters
-----------------------
A supervised IDS learns the boundary between "normal" and "attack". If the
normal traffic of the training set is poor (always the same three pages, no
typos, no special characters, perfectly regular timing), the model learns a
trivial boundary and then raises false positives on real users - the main
reason why IDS projects fail in production (alert fatigue). This simulator
therefore produces *varied* and *realistic* legitimate traffic:

* one asyncio task per simulated person, each with its own source IP
  (127.0.x.y, see :mod:`aegis.core.net`), its own HTTP session (cookies,
  keep-alive connections, browser cache) and a real browser User-Agent;
  bots use honest bot User-Agents;
* browser-like requests: ``Accept``/``Accept-Language``/``Referer``/``Origin``
  headers, static assets (CSS, JS, logo, favicon) loaded with the first page
  and then served from the cache (with ``If-None-Match`` revalidations ->
  ``304``), Post/Redirect/Get after forms;
* human timing: "think times" drawn from a log-normal distribution (median
  2-5 s, long right tail - humans sometimes read a page for a minute), visits
  separated by longer pauses;
* several behaviour PROFILES (see :data:`PROFILES`): shoppers, account
  holders, reviewers, API clients, uptime monitor, crawler, office workers
  behind one NAT address, fast "power users";
* HARD NEGATIVES: benign requests that superficially look like attacks
  (``men's shoes``, ``union jack flag``, ``AT&T charger``, ``I <3 it``,
  failed logins caused by typos, several accounts logging in from one office
  IP, bursts of clicks, benign 404s...). See :mod:`aegis.lab.catalog`.

Query strings are encoded in three styles, like in the real world: HTML form
submission (``men%27s+shoes``), JavaScript ``encodeURIComponent``
(``men's%20shoes``) and Python clients (yarl: ``men's+shoes``). Mixing them
prevents the model from learning an *encoding shortcut* such as "a raw quote
means attack".

Labelling
---------
With ``label=True`` every request carries the lab ground truth headers
(``X-Lab-Truth-Label: benign``, ``X-Lab-Truth-Campaign: benign-<profile>-<k>``,
``X-Lab-Truth-Variant: <profile>``). The IDPS gateway records them in the
capture file and strips them before forwarding: they are NEVER features.
The campaign is stable per simulated person, so dataset splits can group by
it (no person in both train and test). Office workers share the campaign of
their office (``benign-office_nat-<office>``): they share one IP, hence
entangled behaviour features, so they must stay in the same split.

IPS reactions
-------------
``403`` (IP blocked), ``429`` (rate limited) and ``423`` (account locked)
answers are counted as ``blocked``; the person backs off (exponentially, or
as long as ``Retry-After`` says) and then continues. Connection errors are
counted, never raised.

Usage::

    python -m aegis.lab.benign --target http://127.0.0.1:8000 --duration 600 --users 40 --label
"""
from __future__ import annotations

import argparse
import asyncio
import html
import json
import logging
import math
import random
import re
import string
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Mapping
from urllib.parse import quote, urlencode, urljoin

import aiohttp
import yarl
from multidict import CIMultiDict

from aegis.config import load_config
from aegis.core.net import (
    BROWSER_USER_AGENTS,
    benign_bot_ip,
    benign_nat_ip,
    benign_user_ips,
    make_session,
    truth_headers,
)
from aegis.core.safety import assert_loopback_url
from aegis.lab import catalog
from aegis.lab.accounts import LAB_USERS, LabUser

log = logging.getLogger("aegis.lab.benign")

__all__ = [
    "PROFILES", "BOT_PROFILES", "DEFAULT_PROFILE_WEIGHTS", "BLOCKED_STATUSES", "SimPerson",
    "build_population", "run_benign", "main",
]

#: Behaviour profiles of the benign population.
PROFILES = ("shopper", "account", "commenter", "api_client", "monitor", "crawler", "office_nat", "power_user")
#: Profiles that are programs, not humans (bot User-Agent, IP in 127.0.9.x, no think time).
BOT_PROFILES = frozenset({"api_client", "monitor", "crawler"})
#: Default share of each profile in the population (``users`` persons in total).
DEFAULT_PROFILE_WEIGHTS: dict[str, float] = {
    "shopper": 0.34, "account": 0.14, "commenter": 0.12, "api_client": 0.05, "monitor": 0.03,
    "crawler": 0.04, "office_nat": 0.20, "power_user": 0.08,
}
#: Answers of the IPS (or of the shop) meaning "you are blocked": back off.
BLOCKED_STATUSES = frozenset({403, 423, 429})

REQUEST_TIMEOUT_S = 10.0
STOP_GRACE_S = 3.0
PROGRESS_EVERY_S = 15.0
MAX_USERS = 1000
MAX_BACKOFF_S = 300.0

BOT_USER_AGENTS: dict[str, list[str]] = {
    "monitor": ["AegisUptimeMonitor/1.0", "AegisUptimeMonitor/1.0 (+https://example.org/uptime)"],
    "crawler": ["ExampleSearchBot/2.1 (+https://example.org/bot)",
                "AegisSiteIndexer/0.9 (+https://example.org/indexer)"],
    "api_client": ["ShopSync/3.2 (+https://example.org/shopsync)", "InventoryBridge/1.4 python-aiohttp",
                   "PriceWatch/2.0 (+https://example.org/pricewatch)"],
}

_ACCEPT = {
    "document": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "style": "text/css,*/*;q=0.1",
    "script": "*/*",
    "image": "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
    "json": "application/json, text/plain, */*",
    "any": "*/*",
}
_ASSETS = (("/static/style.css", "style"), ("/static/app.js", "script"), ("/static/logo.svg", "image"))
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_JS_SAFE = "-_.!~*'()"          # characters encodeURIComponent() leaves as they are
_PRODUCT_LINK_RE = re.compile(r'href="/product\?id=(\d+)')
_RESULT_LINK_RE = re.compile(r'href="(/product\?id=\d+&amp;q=[^"<>]*)"')     # search results carry the query
_HREF_RE = re.compile(r'href="(/[^"#]*)"')
_MAX_AGE_RE = re.compile(r"max-age=(\d+)")
# The crawler only follows links that match the shop's own URL patterns. Links
# found in user-generated content (reviews may contain attack payloads stored
# by the attack simulators!) are therefore never requested under a "benign"
# label - that would poison the dataset.
_CRAWLABLE_RES = [re.compile(p) for p in (
    r"^/$", r"^/(about|contact|comments|cart|login|products)$", r"^/products\?page=\d{1,4}$",
    r"^/products\?category=[A-Za-z]{1,30}(&page=\d{1,4})?$", r"^/product\?id=\d{1,6}$", r"^/comments\?page=\d{1,4}$",
    r"^/search\?q=[A-Za-z0-9+]{1,60}$", r"^/download\?file=[A-Za-z0-9_\-]+(/[A-Za-z0-9_\-]+)*\.[a-z]{2,4}$",
    r"^/robots\.txt$",
)]
_NEWSLETTER_CAMPAIGNS = ["winter-sale", "black-friday", "new-arrivals", "back-to-school", "spring-collection"]


# ---------------------------------------------------------------------------
# Population
# ---------------------------------------------------------------------------
@dataclass
class SimPerson:
    """One simulated person (or bot) of the benign population."""

    index: int
    profile: str
    src_ip: str
    user_agent: str
    accept_language: str
    campaign: str                       # ground-truth campaign (dataset grouping key)
    account: LabUser | None = None      # shop account this person logs in with
    office: int | None = None           # office index for office_nat persons
    think_median_s: float = 3.0         # median think time between two clicks
    nickname: str = "Anonymous"         # name used when posting reviews

    @property
    def is_bot(self) -> bool:
        return self.profile in BOT_PROFILES


def _check_weights(profile_weights: Mapping[str, float] | None) -> dict[str, float]:
    if profile_weights is None:
        return dict(DEFAULT_PROFILE_WEIGHTS)
    unknown = set(profile_weights) - set(PROFILES)
    if unknown:
        raise ValueError(f"unknown profile(s) {sorted(unknown)}; valid profiles: {', '.join(PROFILES)}")
    weights = {p: float(w) for p, w in profile_weights.items()}
    if any(not w >= 0 for w in weights.values()):          # also rejects NaN
        raise ValueError("profile weights must be >= 0")
    weights = {p: w for p, w in weights.items() if w > 0}
    if not weights:
        raise ValueError("at least one profile needs a positive weight")
    return weights


def _apportion(total: int, weights: dict[str, float]) -> dict[str, int]:
    """Split ``total`` persons between profiles proportionally (largest remainder method)."""
    scale = total / sum(weights.values())
    quotas = {p: w * scale for p, w in weights.items()}
    counts = {p: math.floor(q) for p, q in quotas.items()}
    remaining = total - sum(counts.values())
    by_remainder = sorted(weights, key=lambda p: (-(quotas[p] - counts[p]), PROFILES.index(p)))
    for p in by_remainder[:remaining]:
        counts[p] += 1
    return {p: counts.get(p, 0) for p in PROFILES}


def _office_sizes(n: int, rng: random.Random) -> list[int]:
    """Group ``n`` office workers into offices of 5-10 persons (fewer if n < 5)."""
    sizes: list[int] = []
    while n > 0:
        if n <= 10:
            sizes.append(n)
            break
        size = rng.randint(5, 10)
        if n - size < 5:
            size = n - 5
        sizes.append(size)
        n -= size
    return sizes


def _nickname(account: LabUser | None, rng: random.Random) -> str:
    if account is not None and rng.random() < 0.5:
        first, _, last = account.username.partition(".")
        return f"{first.title()} {last[:1].upper()}." if last else first.title()
    return rng.choice(catalog.COMMENT_AUTHORS)


def build_population(users: int = 40, *, seed: int = 7,
                     profile_weights: Mapping[str, float] | None = None) -> list[SimPerson]:
    """Deterministic population of ``users`` simulated persons.

    ``profile_weights`` gives the share of each profile; when given it REPLACES
    the defaults (profiles not listed get nobody), e.g. ``{"shopper": 1}``.
    Office workers are grouped into offices of 5-10 persons sharing one NAT IP.
    """
    if not 1 <= users <= MAX_USERS:
        raise ValueError(f"users must be between 1 and {MAX_USERS}")
    counts = _apportion(users, _check_weights(profile_weights))
    rng = random.Random(f"aegis-benign-population:{seed}")
    profiles = [p for p in PROFILES for _ in range(counts[p])]
    rng.shuffle(profiles)

    office_members = [i for i, p in enumerate(profiles) if p == "office_nat"]
    office_of: dict[int, int] = {}
    members = iter(office_members)
    for office, size in enumerate(_office_sizes(len(office_members), rng)):
        for _ in range(size):
            office_of[next(members)] = office

    n_individual = sum(1 for p in profiles if p not in BOT_PROFILES and p != "office_nat")
    human_ips = iter(benign_user_ips(n_individual)) if n_individual else iter(())
    accounts = list(LAB_USERS)
    rng.shuffle(accounts)
    persons: list[SimPerson] = []
    n_bots = n_humans = 0
    for i, profile in enumerate(profiles):
        if profile in BOT_PROFILES:
            n_bots += 1
            if n_bots > 250:
                raise ValueError("too many bots for the 127.0.9.0/24 plan")
            persons.append(SimPerson(
                index=i, profile=profile, src_ip=benign_bot_ip(n_bots),
                user_agent=rng.choice(BOT_USER_AGENTS[profile]), accept_language="en-US,en;q=0.8",
                campaign=f"benign-{profile}-{i}", think_median_s=0.0, nickname="bot"))
            continue
        account = accounts[n_humans % len(accounts)]
        n_humans += 1
        if profile == "office_nat":
            office = office_of[i]
            src_ip, campaign = benign_nat_ip(office + 1), f"benign-office_nat-{office}"
        else:
            office = None
            src_ip, campaign = next(human_ips), f"benign-{profile}-{i}"
        persons.append(SimPerson(
            index=i, profile=profile, src_ip=src_ip, user_agent=rng.choice(BROWSER_USER_AGENTS),
            accept_language=rng.choice(catalog.ACCEPT_LANGUAGES), campaign=campaign, account=account,
            office=office, think_median_s=round(rng.uniform(2.0, 5.0), 2), nickname=_nickname(account, rng)))
    return persons


# ---------------------------------------------------------------------------
# Run context, statistics, control-flow exceptions
# ---------------------------------------------------------------------------
class _Stats:
    """Counters returned by :func:`run_benign`."""

    def __init__(self) -> None:
        self.requests = 0
        self.blocked = 0
        self.errors = 0
        self.internal_errors = 0
        self.by_status: Counter[int] = Counter()
        self.by_profile: Counter[str] = Counter()
        self.error_types: Counter[str] = Counter()
        self.source_ips: set[str] = set()

    def response(self, person: SimPerson, status: int) -> None:
        self.requests += 1
        self.by_status[status] += 1
        self.by_profile[person.profile] += 1
        self.source_ips.add(person.src_ip)
        if status in BLOCKED_STATUSES:
            self.blocked += 1

    def error(self, exc: BaseException) -> None:
        self.errors += 1
        self.error_types[type(exc).__name__] += 1


@dataclass
class _RunContext:
    base: str
    stop: asyncio.Event
    intensity: float
    label: bool
    stats: _Stats = field(default_factory=_Stats)
    warned: set[str] = field(default_factory=set)


class _Stopped(Exception):
    """The run is over: unwind the current visit."""


class _Blocked(Exception):
    """The IPS (or the shop) answered 403 / 423 / 429."""

    def __init__(self, status: int, retry_after: float | None) -> None:
        super().__init__(f"blocked with HTTP {status}")
        self.status = status
        self.retry_after = retry_after


class _TransportError(Exception):
    """Connection refused / reset / timeout (already counted in the stats)."""


@dataclass
class _Response:
    status: int
    url: str
    body: bytes
    headers: CIMultiDict

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    @property
    def is_html(self) -> bool:
        return "text/html" in self.headers.get("Content-Type", "")

    def json(self) -> Any:
        try:
            return json.loads(self.body)
        except ValueError:
            return {}


def _retry_after(value: str | None) -> float | None:
    try:
        return max(0.0, float(value)) if value else None
    except ValueError:                       # HTTP-date form: ignore
        return None


# ---------------------------------------------------------------------------
# Browser: the HTTP layer of one person
# ---------------------------------------------------------------------------
class _Browser:
    """Headers, cookies (via the session), cache, redirects, labels and statistics of one person."""

    def __init__(self, person: SimPerson, session: aiohttp.ClientSession, ctx: _RunContext,
                 rng: random.Random) -> None:
        self.person = person
        self.session = session
        self.ctx = ctx
        self.rng = rng
        self.truth = truth_headers("benign", person.campaign, variant=person.profile) if ctx.label else {}
        self.current_url: str | None = None
        self.cache: dict[str, tuple[str | None, float]] = {}       # asset path -> (etag, expires)
        self.favicon_done = False
        self.ok_responses = 0                                      # answers that were not "blocked"

    def url(self, path: str, params: Mapping[str, Any] | None, style: str) -> yarl.URL:
        """Absolute URL. ``style``: form (HTML form), js (encodeURIComponent) or raw (yarl)."""
        if not params:
            return yarl.URL(self.ctx.base + path, encoded=True)     # path (+query) used as written in a link
        items = [(str(k), str(v)) for k, v in params.items()]
        if style == "raw":
            return yarl.URL(self.ctx.base + path).with_query(items)
        if style == "js":
            query = "&".join(f"{quote(k, safe=_JS_SAFE)}={quote(v, safe=_JS_SAFE)}" for k, v in items)
        else:
            query = urlencode(items)                                # quote_plus, like a browser form
        return yarl.URL(f"{self.ctx.base}{path}?{query}", encoded=True)

    def headers(self, kind: str, *, referer: str | None, method: str,
                extra: Mapping[str, str] | None = None) -> dict[str, str]:
        h = {"Accept": _ACCEPT[kind]}
        if referer:
            h["Referer"] = referer
        if not self.person.is_bot:
            if kind == "document":
                h.update({"Upgrade-Insecure-Requests": "1", "Sec-Fetch-Dest": "document",
                          "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Site": "same-origin" if referer else "none",
                          "Sec-Fetch-User": "?1"})
            elif kind == "json":
                h.update({"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": "same-origin"})
            else:
                h.update({"Sec-Fetch-Dest": kind if kind in ("style", "script", "image") else "empty",
                          "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Site": "same-origin"})
            if method == "POST":
                h["Origin"] = self.ctx.base
        if extra:
            h.update(extra)
        h.update(self.truth)                   # ground truth on EVERY request (label mode)
        return h

    async def request(self, method: str, path: str, *, params: Mapping[str, Any] | None = None,
                      style: str = "form", data: Any = None, json_body: Any = None, kind: str = "document",
                      referer: str | None = None, extra_headers: Mapping[str, str] | None = None) -> _Response:
        """Send one request, following redirects by hand (each hop is a counted, labelled request)."""
        url = self.url(path, params, style)
        hdrs = self.headers(kind, referer=referer, method=method, extra=extra_headers)
        for _hop in range(6):
            if self.ctx.stop.is_set():
                raise _Stopped()
            try:
                async with self.session.request(method, url, data=data, json=json_body, headers=hdrs,
                                                allow_redirects=False) as resp:
                    body = await resp.read()
                    status = resp.status
                    rheaders = CIMultiDict(resp.headers)
                    final_url = str(resp.url)
            except (aiohttp.ClientError, TimeoutError, OSError) as exc:
                self.ctx.stats.error(exc)
                raise _TransportError(f"{type(exc).__name__}: {exc}") from exc
            self.ctx.stats.response(self.person, status)
            if status in BLOCKED_STATUSES:
                raise _Blocked(status, _retry_after(rheaders.get("Retry-After")))
            self.ok_responses += 1
            location = rheaders.get("Location")
            if status not in _REDIRECT_STATUSES or not location:
                return _Response(status, final_url, body, rheaders)
            url = yarl.URL(urljoin(final_url, location), encoded=True)
            if status == 303 or (status in (301, 302) and method == "POST"):
                method, data, json_body = "GET", None, None     # browsers turn the redirected POST into a GET
            hdrs = self.headers(kind, referer=referer, method=method)
        return _Response(status, final_url, body, rheaders)

    async def load_assets(self, page_url: str) -> None:
        """Static files of a page: downloaded once, then from the cache (sometimes revalidated -> 304)."""
        now = asyncio.get_running_loop().time()
        todo: list[tuple[str, str, str | None]] = []
        for path, kind in _ASSETS:
            etag, expires = self.cache.get(path, (None, 0.0))
            if now < expires and self.rng.random() > 0.04:      # fresh copy in cache (4%: user pressed F5)
                continue
            todo.append((path, kind, etag))
        if not self.favicon_done:
            self.favicon_done = True
            todo.append(("/favicon.ico", "image", None))
        if todo:
            await _gather_all(*(self._asset(p, k, e, page_url) for p, k, e in todo))

    async def _asset(self, path: str, kind: str, etag: str | None, page_url: str) -> None:
        r = await self.request("GET", path, kind=kind, referer=page_url,
                               extra_headers={"If-None-Match": etag} if etag else None)
        if r.status in (200, 304):
            m = _MAX_AGE_RE.search(r.headers.get("Cache-Control", ""))
            max_age = float(m.group(1)) if m else 300.0
            self.cache[path] = (r.headers.get("ETag") or etag, asyncio.get_running_loop().time() + max_age)


async def _gather_all(*aws: Awaitable[Any]) -> list[Any]:
    """Run concurrently (like a browser loading several resources) and re-raise the first error."""
    results = await asyncio.gather(*aws, return_exceptions=True)
    for r in results:
        if isinstance(r, BaseException):
            raise r
    return results


# ---------------------------------------------------------------------------
# Actor: what a person does (navigation helpers shared by all profiles)
# ---------------------------------------------------------------------------
def _password_typo(password: str, rng: random.Random) -> str:
    """A realistic wrong password: swapped/missing/doubled character, caps lock, extra key..."""
    for _ in range(10):
        kind = rng.randrange(6)
        i = rng.randrange(len(password))
        if kind == 0 and i + 1 < len(password):
            typo = password[:i] + password[i + 1] + password[i] + password[i + 2:]
        elif kind == 1:
            typo = password[:i] + password[i + 1:]
        elif kind == 2:
            typo = password[:i] + password[i] + password[i:]
        elif kind == 3:
            typo = password.swapcase()                             # caps lock was on
        elif kind == 4:
            typo = password + rng.choice(string.digits)
        else:
            typo = catalog.make_typo(password, rng)
        if typo != password and typo:
            return typo
    return password + "1"


def _token(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(string.ascii_letters + string.digits + "-_") for _ in range(n))


class _Actor:
    """Navigation helpers of one simulated person (pages, forms, XHR, think times)."""

    def __init__(self, person: SimPerson, browser: _Browser, ctx: _RunContext, rng: random.Random) -> None:
        self.person = person
        self.b = browser
        self.ctx = ctx
        self.rng = rng
        self.logged_in = False
        self.account_locked_until = 0.0
        self.block_streak = 0                    # consecutive blocks without a normal answer in between
        self.error_streak = 0                    # same for connection errors
        self.ok_at_last_block = -1
        self.ok_at_last_error = -1
        self.known_ids: list[int] = []
        self.state: dict[str, Any] = {}          # bots keep their progress here (crawler frontier...)

    # -- time ------------------------------------------------------------------
    async def sleep(self, seconds: float) -> None:
        """Sleep, but wake up immediately when the run stops (then raise :class:`_Stopped`)."""
        if seconds > 0 and not self.ctx.stop.is_set():
            try:
                async with asyncio.timeout(seconds):
                    await self.ctx.stop.wait()
            except TimeoutError:
                return
        if self.ctx.stop.is_set():
            raise _Stopped()

    def think_time(self, scale: float = 1.0) -> float:
        """Log-normal think time: median = person's median x scale, long right tail."""
        median = max(0.2, self.person.think_median_s * scale)
        t = self.rng.lognormvariate(math.log(median), 0.6)
        return min(max(t, 0.3), 60.0) / self.ctx.intensity

    async def think(self, scale: float = 1.0) -> None:
        await self.sleep(self.think_time(scale))

    # -- navigation --------------------------------------------------------------
    def form_style(self) -> str:
        r = self.rng.random()
        if self.person.profile == "power_user":
            return "js" if r < 0.6 else "form"
        return "js" if r < 0.2 else "form"

    async def _document(self, method: str, path: str, *, params: Mapping[str, Any] | None = None,
                        data: Any = None, style: str | None = None, via_link: bool = True) -> _Response:
        referer = self.b.current_url if via_link else None
        r = await self.b.request(method, path, params=params, data=data, style=style or self.form_style(),
                                 kind="document", referer=referer)
        self.b.current_url = r.url
        if r.is_html:
            ids = [int(x) for x in _PRODUCT_LINK_RE.findall(r.text)]
            if ids:
                self.known_ids = ids
            if not self.person.is_bot:
                await self.b.load_assets(r.url)
        return r

    async def view(self, path: str, params: Mapping[str, Any] | None = None, *, style: str | None = None,
                   via_link: bool = True) -> _Response:
        """Open a page (link click, or typed URL/bookmark when ``via_link=False``)."""
        return await self._document("GET", path, params=params, style=style, via_link=via_link)

    async def submit(self, path: str, fields: Mapping[str, str]) -> _Response:
        """Submit an HTML form with POST (application/x-www-form-urlencoded)."""
        return await self._document("POST", path, data=dict(fields))

    async def xhr(self, method: str, path: str, params: Mapping[str, Any] | None = None, *,
                  json_body: Any = None, style: str = "raw") -> _Response:
        """A JavaScript fetch() / API call (JSON)."""
        return await self.b.request(method, path, params=params, style=style, json_body=json_body, kind="json",
                                    referer=None if self.person.is_bot else self.b.current_url)

    def pick_product(self) -> int:
        if self.known_ids and self.rng.random() < 0.85:
            return self.rng.choice(self.known_ids)
        return self.rng.randint(1, catalog.N_PRODUCTS)

    # -- shop actions ------------------------------------------------------------
    async def login(self, *, allow_typos: bool = True) -> bool:
        """Log in with the person's own account, sometimes after 1-2 honest mistakes (401)."""
        account = self.person.account
        if account is None:
            return False
        if self.logged_in:
            return True
        if asyncio.get_running_loop().time() < self.account_locked_until:
            return False
        await self.view("/login")
        await self.think(1.3)                    # typing username + password
        attempts: list[tuple[str, str]] = []
        if allow_typos:
            r = self.rng.random()
            for _ in range(1 if r < 0.20 else 2 if r < 0.27 else 0):
                if self.rng.random() < 0.15:     # used the e-mail address or a capitalised name
                    attempts.append((self.rng.choice([account.email, account.username.title()]), account.password))
                else:
                    attempts.append((account.username, _password_typo(account.password, self.rng)))
        for username, password in attempts:
            await self.submit("/login", {"username": username, "password": password})
            await self.think(0.8)
        r = await self.submit("/login", {"username": account.username, "password": account.password})
        self.logged_in = r.status == 200
        return self.logged_in

    async def logout(self) -> None:
        if self.logged_in:
            await self.submit("/logout", {})
            self.logged_in = False

    async def search(self, phrase: str | None = None, *, style: str | None = None) -> _Response:
        await self.think(0.6)                    # typing the query
        q = phrase if phrase is not None else catalog.search_phrase(self.rng)
        self.state["last_query"] = q
        return await self.view("/search", {"q": q}, style=style)

    async def search_session(self) -> list[str]:
        """1-3 searches, later ones often refining the previous query.

        Returns the result links of the last search (``/product?id=N&q=<query>``).
        """
        found: list[str] = []
        for i in range(self.rng.choice((1, 1, 2, 2, 3))):
            previous = self.state.get("last_query")
            phrase = catalog.refine_search(previous, self.rng) if i and previous else None
            page = await self.search(phrase)
            found = [html.unescape(x) for x in _RESULT_LINK_RE.findall(page.text)] if page.is_html else []
            await self.think(0.8)
            if found and self.rng.random() < 0.5:
                break                            # found something interesting: stop searching
        return found

    async def add_to_cart(self, product_id: int | None = None) -> _Response:
        qty = self.rng.choice((1, 1, 1, 1, 2, 2, 3))
        return await self.xhr("POST", "/api/cart",
                              json_body={"product_id": product_id or self.pick_product(), "qty": qty})

    async def checkout(self) -> _Response:
        customer = self.rng.choice(catalog.FAKE_CUSTOMERS)
        if self.person.account is not None and self.logged_in:
            email = self.person.account.email
        else:
            email = customer["name"].lower().replace(" ", ".").replace("'", "") + "@example.org"
        fields = {"name": customer["name"], "email": email, "address": customer["address"],
                  "city": customer["city"], "zip": customer["zip"], "country": customer["country"],
                  "shipping": self.rng.choice(("standard", "standard", "express", "pickup")),
                  "payment": self.rng.choice(("cod", "transfer")), "notes": self.rng.choice(catalog.ORDER_NOTES)}
        await self.think(2.0)                    # filling the checkout form
        return await self.submit("/checkout", fields)

    async def download(self) -> _Response:
        name = self.rng.choice(catalog.DOWNLOADABLE_FILES)
        return await self.b.request("GET", f"/download?file={name}", kind="any", referer=self.b.current_url)

    async def contact(self) -> None:
        await self.view("/contact")
        await self.think(3.0)
        subject, message = self.rng.choice(catalog.CONTACT_MESSAGES)
        customer = self.rng.choice(catalog.FAKE_CUSTOMERS)
        email = self.person.account.email if self.person.account else "visitor@example.org"
        await self.submit("/contact", {"name": customer["name"], "email": email, "subject": subject,
                                       "message": message})

    async def ping_tool(self) -> None:
        """Legitimate use of the diagnostics page by staff (dots, digits: hard negative for cmdi)."""
        await self.view("/tools/ping")
        await self.think(1.0)
        await self.view("/tools/ping", {"host": self.rng.choice(catalog.PING_HOSTS)})


# ---------------------------------------------------------------------------
# Profiles
# ---------------------------------------------------------------------------
def _zipf_page(rng: random.Random, max_page: int = 30) -> int:
    """Listing page number: page 1 most of the time, sometimes much further (heavy tail)."""
    return max(1, min(max_page, int(rng.paretovariate(1.3))))


async def _shopper_visit(a: _Actor) -> None:
    """home -> product listings -> product pages -> search -> cart (API) -> sometimes checkout."""
    r = a.rng.random()
    if r < 0.08:                         # came from a newsletter link (UTM tracking parameters)
        await a.view("/product", {"id": a.pick_product(), "utm_source": "newsletter", "utm_medium": "email",
                                  "utm_campaign": a.rng.choice(_NEWSLETTER_CAMPAIGNS)}, via_link=False)
    elif r < 0.11:                       # came from an ad (long random click id: high entropy, benign)
        await a.view("/", {"gclid": _token(a.rng, 40)}, via_link=False)
    else:
        await a.view("/", via_link=False)
    await a.think()
    for i in range(a.rng.choice((1, 1, 2, 2, 3))):
        if a.rng.random() < 0.3:
            await a.view("/products", {"category": a.rng.choice(catalog.CATEGORIES)})
        else:
            await a.view("/products", {"page": _zipf_page(a.rng)} if i else None)
        await a.think(0.8)
    last = None
    for _ in range(a.rng.randint(1, 4)):
        last = a.pick_product()
        await a.view("/product", {"id": last})
        await a.think(1.2)
    if a.rng.random() < 0.8:
        found = await a.search_session()
        if found and a.rng.random() < 0.7:
            for link in a.rng.sample(found, min(len(found), a.rng.choice((1, 1, 2)))):
                await a.view(link)               # click a result: the link carries the query
                last = int(link.split("=", 1)[1].split("&", 1)[0])
                await a.think()
    if last is not None and a.rng.random() < 0.6:
        await a.add_to_cart(last)
        await a.think(0.6)
        if a.rng.random() < 0.4:
            await a.xhr("GET", "/api/cart")
        await a.view("/cart")
        await a.think()
        if a.rng.random() < 0.45:
            if a.person.account is not None and not a.logged_in and a.rng.random() < 0.5:
                await a.login()
                await a.view("/cart")
            await a.checkout()
            await a.think()
    if a.rng.random() < 0.08:
        await a.download()
        await a.think()
    if a.rng.random() < 0.04:
        await a.contact()
    if a.rng.random() < 0.15:
        await a.view("/comments")
        await a.think(1.5)


async def _account_visit(a: _Actor) -> None:
    """Log in with the right password (sometimes after typos), check the account, log out."""
    await a.view("/", via_link=False)
    await a.think(0.7)
    if not await a.login():
        await a.view("/products")
        await a.think()
        return
    await a.think(0.6)
    await a.view("/account")
    await a.think()
    for _ in range(a.rng.randint(0, 3)):
        if a.rng.random() < 0.4:
            await a.view("/products", {"page": _zipf_page(a.rng)})
        else:
            await a.view("/product", {"id": a.pick_product()})
        await a.think()
    if a.rng.random() < 0.4:
        await a.search_session()
    role = a.person.account.role if a.person.account else "customer"
    if role == "admin" and a.rng.random() < 0.7:
        await a.view("/admin")                   # a legitimate administrator visiting /admin
        await a.think(1.5)
    if role in ("staff", "admin") and a.rng.random() < 0.35:
        await a.ping_tool()
        await a.think()
    if a.rng.random() < 0.25:
        await a.view("/comments")
        await a.think(1.5)
    if a.rng.random() < 0.7:
        await a.logout()


async def _commenter_visit(a: _Actor) -> None:
    """Read reviews and post one or two (sometimes with harmless markup, emojis, URLs...)."""
    page = await a.view("/comments", via_link=False)
    await a.think(2.0)
    if 'href="/comments?page=2"' in page.text and a.rng.random() < 0.3:   # only if there is a page 2
        await a.view("/comments", {"page": 2})
        await a.think(1.5)
    if a.rng.random() < 0.4:
        await a.view("/product", {"id": a.pick_product()})
        await a.think(1.2)
        await a.view("/comments")
    for _ in range(a.rng.choice((1, 1, 1, 2, 2, 3))):
        await a.think(2.5)                       # writing the review
        await a.submit("/comment", {"author": a.person.nickname, "text": catalog.comment_text(a.rng)})
        await a.think(1.0)
    if a.rng.random() < 0.3:
        await a.view("/products")
        await a.think()


async def _office_visit(a: _Actor) -> None:
    """Office worker behind the shared NAT IP: mostly logs in, else shops or reviews."""
    r = a.rng.random()
    if r < 0.55:
        await _account_visit(a)
    elif r < 0.85:
        await _shopper_visit(a)
    else:
        await _commenter_visit(a)


async def _power_user_visit(a: _Actor) -> None:
    """Fast clicker: bursts of 5-15 requests in a few seconds (tabs opened at once, quick paging)."""
    await a.view("/", via_link=False)
    if a.person.account is not None and a.rng.random() < 0.35:
        await a.login(allow_typos=a.rng.random() < 0.5)
    for _ in range(a.rng.randint(2, 3)):
        n, done, page = a.rng.randint(5, 15), 0, a.rng.randint(1, 5)
        while done < n:
            r = a.rng.random()
            if r < 0.28:
                await a.view("/products", {"page": page})
                page += 1
                done += 1
            elif r < 0.50:                       # middle-click: several product tabs at once
                k = min(n - done, a.rng.randint(2, 5))
                await _gather_all(*(a.view("/product", {"id": a.pick_product()}) for _ in range(k)))
                done += k
            elif r < 0.75:
                page_ = await a.view("/search", {"q": catalog.search_phrase(a.rng)})
                done += 1
                links = [html.unescape(x) for x in _RESULT_LINK_RE.findall(page_.text)][:3]
                if links and done < n:           # opens the first results in new tabs
                    await _gather_all(*(a.view(link) for link in links))
                    done += len(links)
            elif r < 0.90:
                await a.add_to_cart()
                done += 1
            else:
                await a.view("/product", {"id": a.pick_product()})
                done += 1
            await a.sleep(a.rng.uniform(0.15, 0.7) / a.ctx.intensity)
        await a.think(2.0)
    if a.rng.random() < 0.3:
        await a.view("/cart")
        await a.think()
        if a.rng.random() < 0.5:
            await a.checkout()


async def _api_client_loop(a: _Actor) -> None:
    """Partner integration polling the JSON API every 1-3 s (benign but frequent)."""
    st = a.state
    st.setdefault("page", 1)
    limit = st.setdefault("limit", a.rng.choice((20, 50, 100)))
    while True:
        r = await a.xhr("GET", "/api/products", {"page": st["page"], "limit": limit})
        data = r.json() if r.status == 200 else {}
        pages = data.get("pages") if isinstance(data, dict) else None
        st["page"] = st["page"] % pages + 1 if isinstance(pages, int) and pages > 0 else 1
        if a.rng.random() < 0.35:
            await a.xhr("GET", "/api/status")
        if a.rng.random() < 0.15:
            await a.xhr("GET", f"/api/products/{a.rng.randint(1, catalog.N_PRODUCTS)}")
        await a.sleep(a.rng.uniform(1.0, 3.0) / a.ctx.intensity)


async def _monitor_loop(a: _Actor) -> None:
    """Uptime monitor: GET /health at a very regular interval (2-5 s), sometimes /api/status or HEAD /."""
    interval = a.state.setdefault("interval", a.rng.uniform(2.0, 5.0))
    while True:
        r = a.rng.random()
        if r < 0.85:
            await a.b.request("GET", "/health", kind="any")
        elif r < 0.95:
            await a.b.request("GET", "/api/status", kind="json")
        else:
            await a.b.request("HEAD", "/", kind="document")
        await a.sleep(interval * a.rng.uniform(0.95, 1.05) / a.ctx.intensity)


def _parse_robots(text: str) -> list[str]:
    """Disallowed path prefixes for ``User-agent: *`` (enough for our own site)."""
    rules: list[str] = []
    applies = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, value = (x.strip() for x in line.split(":", 1))
        if key.lower() == "user-agent":
            applies = value == "*"
        elif key.lower() == "disallow" and applies and value:
            rules.append(value)
    return rules


def _crawlable(link: str) -> bool:
    return any(rx.match(link) for rx in _CRAWLABLE_RES)


async def _crawler_loop(a: _Actor) -> None:
    """Polite crawler: robots.txt, breadth-first link following at 1-3 req/s, some stale links (404)."""
    st = a.state
    if not st.get("frontier"):
        robots = await a.b.request("GET", "/robots.txt", kind="any")
        st["disallow"] = _parse_robots(robots.text) if robots.status == 200 else []
        st["frontier"] = deque(["/"])
        st["seen"] = {"/"}
    frontier: deque[str] = st["frontier"]
    seen: set[str] = st["seen"]
    while frontier:
        path = frontier.popleft()
        if any(path.startswith(rule) for rule in st["disallow"]):
            continue
        if a.rng.random() < 0.03:                # stale link from an old index: benign 404
            frontier.appendleft(path)            # (the real link is visited next time)
            path = (a.rng.choice(catalog.STALE_PATHS) if a.rng.random() < 0.6
                    else f"/product?id={catalog.N_PRODUCTS + a.rng.randint(1, 500)}")
        r = await a.b.request("GET", path, kind="document")
        if r.status == 200 and r.is_html:
            links = [link for link in dict.fromkeys(html.unescape(x) for x in _HREF_RE.findall(r.text))
                     if link not in seen and _crawlable(link)]
            a.rng.shuffle(links)
            for link in links:
                if len(seen) >= 20_000:
                    break
                seen.add(link)
                frontier.append(link)
        await a.sleep(a.rng.uniform(1 / 3, 1.0) / a.ctx.intensity)
    await a.sleep(30.0 / a.ctx.intensity)        # whole site visited: pause, then start a new crawl


_VISITS: dict[str, Callable[[_Actor], Awaitable[None]]] = {
    "shopper": _shopper_visit, "account": _account_visit, "commenter": _commenter_visit,
    "office_nat": _office_visit, "power_user": _power_user_visit,
}
_BOT_LOOPS: dict[str, Callable[[_Actor], Awaitable[None]]] = {
    "api_client": _api_client_loop, "monitor": _monitor_loop, "crawler": _crawler_loop,
}


# ---------------------------------------------------------------------------
# Person life cycle and the public entry points
# ---------------------------------------------------------------------------
def _backoff_after_block(a: _Actor, exc: _Blocked) -> float:
    """Pause after a 403/423/429: Retry-After if given, else exponential (20 s, 40 s, 80 s... max 300 s)."""
    if a.b.ok_responses != a.ok_at_last_block:     # normal answers since the last block: new streak
        a.block_streak = 0
    a.block_streak += 1
    a.ok_at_last_block = a.b.ok_responses
    loop_time = asyncio.get_running_loop().time()
    if exc.status == 423:                          # our account is locked: stop logging in for a while
        a.account_locked_until = loop_time + 300.0 / a.ctx.intensity
        a.logged_in = False
    if exc.retry_after is not None:
        base = exc.retry_after
    else:
        base = {429: 5.0, 423: 10.0}.get(exc.status, 20.0)
        base *= 2 ** min(a.block_streak - 1, 6)
    return max(1.0, min(MAX_BACKOFF_S, base) * a.rng.uniform(0.8, 1.2) / a.ctx.intensity)


async def _run_person(a: _Actor, initial_delay: float) -> None:
    """Life of one person: visits separated by pauses (humans) or an endless loop (bots)."""
    ctx = a.ctx
    try:
        await a.sleep(initial_delay)
    except _Stopped:
        return
    while not ctx.stop.is_set():
        try:
            if a.person.is_bot:
                await _BOT_LOOPS[a.person.profile](a)
            else:
                await _VISITS[a.person.profile](a)
                pause = a.rng.lognormvariate(math.log(15.0 if a.person.profile == "power_user" else 20.0), 0.8)
                await a.sleep(min(pause, 120.0) / ctx.intensity)
        except _Stopped:
            return
        except _Blocked as exc:
            try:
                await a.sleep(_backoff_after_block(a, exc))
            except _Stopped:
                return
        except _TransportError:
            if a.b.ok_responses != a.ok_at_last_error:
                a.error_streak = 0
            a.error_streak += 1
            a.ok_at_last_error = a.b.ok_responses
            try:
                await a.sleep(min(30.0, 2 ** min(a.error_streak, 5)) * a.rng.uniform(0.5, 1.0) / ctx.intensity)
            except _Stopped:
                return
        except Exception as exc:                  # noqa: BLE001 - a bug must not kill the whole run
            ctx.stats.internal_errors += 1
            key = f"{a.person.profile}:{type(exc).__name__}"
            if key not in ctx.warned:
                ctx.warned.add(key)
                log.warning("benign %s #%d: unexpected %r", a.person.profile, a.person.index, exc, exc_info=True)
            try:
                await a.sleep(2.0)
            except _Stopped:
                return


async def _forward_stop(external: asyncio.Event, internal: asyncio.Event) -> None:
    await external.wait()
    internal.set()


async def _report_progress(ctx: _RunContext) -> None:
    while True:
        await asyncio.sleep(PROGRESS_EVERY_S)
        s = ctx.stats
        log.info("benign traffic: %d responses, %d blocked, %d connection errors", s.requests, s.blocked, s.errors)


def _ip_key(ip: str) -> tuple[int, ...]:
    return tuple(int(x) for x in ip.split("."))


async def run_benign(target: str = "http://127.0.0.1:8000", duration: float | None = 60.0, users: int = 40, *,
                     seed: int = 7, label: bool = False, intensity: float = 1.0,
                     stop_event: asyncio.Event | None = None,
                     profile_weights: dict[str, float] | None = None) -> dict:
    """Simulate ``users`` legitimate persons browsing ``target`` for ``duration`` seconds.

    Args:
        target: base URL, normally the IDPS gateway (loopback only).
        duration: run time in seconds; ``None`` or ``<= 0`` = until ``stop_event`` is set.
        users: number of simulated persons (bots included).
        seed: population and behaviour seed (same seed -> same persons and choices).
        label: add the ``X-Lab-Truth-*`` ground-truth headers to every request.
        intensity: speed factor; think times and polling intervals are divided by it.
        stop_event: optional event that ends the run early when set.
        profile_weights: share of each profile (replaces :data:`DEFAULT_PROFILE_WEIGHTS`).

    Returns:
        Statistics: ``requests`` (HTTP answers received, redirect hops and static
        files included), ``by_status``, ``by_profile``, ``blocked`` (403/423/429
        answers), ``errors`` (connection errors/timeouts), ``error_types``,
        ``internal_errors`` (bugs, should be 0), ``source_ips`` (IPs that got an
        answer), ``population``, ``persons``, ``duration_s``...
    """
    assert_loopback_url(target)
    if not intensity > 0:
        raise ValueError("intensity must be > 0")
    persons = build_population(users, seed=seed, profile_weights=profile_weights)
    stop = asyncio.Event()
    ctx = _RunContext(base=target.rstrip("/"), stop=stop, intensity=float(intensity), label=label)
    loop = asyncio.get_running_loop()
    started = loop.time()
    limited = duration is not None and 0 < duration < math.inf
    timer = loop.call_later(duration, stop.set) if limited else None
    helpers = [asyncio.create_task(_report_progress(ctx))]
    if stop_event is not None:
        helpers.append(asyncio.create_task(_forward_stop(stop_event, stop)))
    sessions: list[aiohttp.ClientSession] = []
    tasks: list[asyncio.Task] = []
    start_window = min(3.0, max(0.5, duration / 5)) if limited else 3.0
    try:
        for person in persons:
            rng = random.Random(f"aegis-benign:{seed}:{person.index}")
            session = make_session(person.src_ip, limit=6, timeout=REQUEST_TIMEOUT_S,
                                   headers={"User-Agent": person.user_agent,
                                            "Accept-Language": person.accept_language})
            sessions.append(session)
            actor = _Actor(person, _Browser(person, session, ctx, rng), ctx, rng)
            delay = rng.uniform(0, 1.0 if person.is_bot else start_window) / ctx.intensity
            tasks.append(asyncio.create_task(_run_person(actor, delay), name=f"benign-{person.campaign}"))
        log.info("benign traffic: %d persons -> %s for %s s (label=%s)", len(persons), ctx.base,
                 duration if limited else "unlimited", label)
        await stop.wait()
        if tasks:
            _done, pending = await asyncio.wait(tasks, timeout=STOP_GRACE_S)
            for task in pending:
                task.cancel()
    finally:
        stop.set()
        if timer is not None:
            timer.cancel()
        for task in tasks + helpers:
            task.cancel()
        await asyncio.gather(*tasks, *helpers, return_exceptions=True)
        await asyncio.gather(*(s.close() for s in sessions), return_exceptions=True)
    s = ctx.stats
    population = Counter(p.profile for p in persons)
    return {
        "target": ctx.base,
        "duration_s": round(loop.time() - started, 2),
        "persons": len(persons),
        "population": {p: population[p] for p in PROFILES if population[p]},
        "label": label,
        "seed": seed,
        "intensity": ctx.intensity,
        "requests": s.requests,
        "by_status": dict(sorted(s.by_status.items())),
        "by_profile": {p: s.by_profile[p] for p in PROFILES if population[p]},
        "blocked": s.blocked,
        "errors": s.errors,
        "error_types": dict(s.error_types),
        "internal_errors": s.internal_errors,
        "source_ips": sorted(s.source_ips, key=_ip_key),
    }


def _parse_profile_weights(text: str | None) -> dict[str, float] | None:
    if not text:
        return None
    weights: dict[str, float] = {}
    for item in text.split(","):
        name, _, value = item.partition("=")
        weights[name.strip()] = float(value) if value.strip() else 1.0
    return weights


def main(argv: list[str] | None = None) -> int:
    """Command line: ``python -m aegis.lab.benign --target URL --duration S --users N [--label]``."""
    idps = load_config()["idps"]
    parser = argparse.ArgumentParser(description="AEGIS benign traffic simulator (legitimate users, loopback only)")
    parser.add_argument("--target", default=f"http://{idps['host']}:{idps['port']}",
                        help="base URL, normally the IDPS gateway (default: %(default)s)")
    parser.add_argument("--duration", type=float, default=60.0, help="seconds, 0 = until Ctrl+C (default: 60)")
    parser.add_argument("--users", type=int, default=40, help="simulated persons, bots included (default: 40)")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--label", action="store_true", help="add X-Lab-Truth-* ground-truth headers")
    parser.add_argument("--intensity", type=float, default=1.0, help="speed factor (2 = twice as fast)")
    parser.add_argument("--profiles", default=None,
                        help="profile weights replacing the defaults, e.g. 'shopper=3,crawler=1,monitor=1'")
    parser.add_argument("--quiet", action="store_true", help="only print the final statistics")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING if args.quiet else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        stats = asyncio.run(run_benign(args.target, args.duration, args.users, seed=args.seed, label=args.label,
                                       intensity=args.intensity,
                                       profile_weights=_parse_profile_weights(args.profiles)))
    except KeyboardInterrupt:
        print("interrupted")
        return 130
    print(json.dumps(stats, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
