"""Tests of the lab: the vulnerable AEGIS Shop, its catalogue and the benign traffic simulator.

Everything runs in-process on 127.0.0.1 with a free port and a temporary database.
"""
from __future__ import annotations

import asyncio
import html
import os
import random
import socket
import sqlite3
import subprocess
import time
from collections import Counter

import aiohttp
import pytest
import yarl
from aiohttp import web

from aegis.core.net import TRUTH_CAMPAIGN_HEADER, TRUTH_LABEL_HEADER, TRUTH_VARIANT_HEADER
from aegis.core.safety import UnsafeTargetError
from aegis.lab import catalog
from aegis.lab.accounts import LAB_USERS, USERS_BY_NAME
from aegis.lab.benign import BOT_PROFILES, PROFILES, _crawlable, _parse_robots, build_population, run_benign
from aegis.lab.target_app import (
    ROBOTS_TXT,
    SHOP_STATE,
    VIRTUAL_FS,
    FakeShell,
    create_app,
    run,
    runner_url,
    start_app,
    stop_app,
)

FAKE_ID = "uid=33(www-data) gid=33(www-data) groups=33(www-data)"


@pytest.fixture
async def shop(tmp_path):
    """(base URL, ShopState) of a fresh shop listening on a free loopback port."""
    runner = await start_app("127.0.0.1", 0, tmp_path / "shop.db")
    try:
        yield runner_url(runner), runner.app[SHOP_STATE]
    finally:
        await stop_app(runner)


@pytest.fixture
async def client():
    async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as session:
        yield session


async def fetch(client: aiohttp.ClientSession, method: str, url: str | yarl.URL, **kwargs) -> tuple[int, str]:
    async with client.request(method, url, **kwargs) as resp:
        return resp.status, (await resp.read()).decode("utf-8", "replace")


# ---------------------------------------------------------------------------
# Web shop: pages and navigation
# ---------------------------------------------------------------------------
PAGES_200 = [
    "/", "/products", "/products?page=2", "/products?category=Kitchen&page=2", "/products?sort=price_desc",
    "/product?id=1", "/search", "/search?q=mug", "/login", "/comments", "/about", "/contact", "/cart",
    "/robots.txt", "/health", "/static/style.css", "/static/app.js", "/static/logo.svg", "/favicon.ico",
    "/api/products", "/api/products/1", "/api/cart", "/api/status", "/download?file=catalog.txt",
    "/download?file=price-list.csv", "/download?file=manuals/warranty.txt", "/tools/ping",
    "/tools/ping?host=127.0.0.1",
]


async def test_pages_answer(shop, client):
    url, _ = shop
    for path in PAGES_200:
        status, _ = await fetch(client, "GET", url + path)
        assert status == 200, path
    expected = {"/does-not-exist": 404, "/admin": 403, "/backup": 403, "/product?id=999999": 404,
                "/products?page=9999": 404, "/products?category=Nope": 404, "/download?file=nope.txt": 404,
                "/api/products/abc": 400, "/api/products/999999": 404, "/static/nope.css": 404}
    for path, code in expected.items():
        status, _ = await fetch(client, "GET", url + path)
        assert status == code, path
    async with client.get(url + "/account", allow_redirects=False) as resp:
        assert resp.status == 302 and resp.headers["Location"] == "/login"
    status, body = await fetch(client, "GET", url + "/health")
    assert (status, body) == (200, "ok")
    _, robots = await fetch(client, "GET", url + "/robots.txt")
    assert "Disallow: /admin" in robots and "Disallow: /backup" in robots


async def test_pages_link_to_each_other(shop, client):
    url, st = shop
    _, home = await fetch(client, "GET", url + "/")
    for link in ('href="/products"', 'href="/product?id=', 'href="/search?q=', 'href="/comments"', 'href="/login"',
                 'href="/static/style.css"', 'href="/download?file='):
        assert link in home, link
    _, listing = await fetch(client, "GET", url + "/products")
    assert 'href="/products?page=2"' in listing and listing.count('href="/product?id=') >= 24
    assert 3000 <= st.n_products <= 5000


async def test_static_files_are_cacheable(shop, client):
    url, _ = shop
    async with client.get(url + "/static/style.css") as resp:
        etag = resp.headers["ETag"]
        assert "max-age" in resp.headers["Cache-Control"]
    async with client.get(url + "/static/style.css", headers={"If-None-Match": etag}) as resp:
        assert resp.status == 304


async def test_lab_truth_headers_are_ignored(shop, client):
    url, _ = shop
    plain = await fetch(client, "GET", url + "/product?id=7")
    labelled = await fetch(client, "GET", url + "/product?id=7",
                           headers={TRUTH_LABEL_HEADER: "sqli", TRUTH_CAMPAIGN_HEADER: "x", TRUTH_VARIANT_HEADER: "y"})
    assert plain == labelled


# ---------------------------------------------------------------------------
# Web shop: the vulnerabilities
# ---------------------------------------------------------------------------
async def test_login_bypass_and_normal_login(shop, client):
    url, _ = shop
    status, body = await fetch(client, "POST", url + "/login", data={"username": "alice", "password": "wrong"})
    assert status == 401 and "Invalid credentials" in body

    async with client.post(url + "/login", data={"username": "admin' --", "password": "whatever"}) as resp:
        body = await resp.text()
        assert resp.status == 200 and "Welcome, admin" in body
        assert "session" in resp.cookies
    status, _ = await fetch(client, "GET", url + "/admin")
    assert status == 200                                  # the bypass gave a real admin session

    status, body = await fetch(client, "POST", url + "/login", data={"username": "x'", "password": "y"})
    assert status == 500 and "Database error" in body     # error-based SQLi leak

    client.cookie_jar.clear()
    status, body = await fetch(client, "POST", url + "/login", data={"username": "alice", "password": "taylor"})
    assert status == 200 and "Welcome, alice" in body
    status, body = await fetch(client, "GET", url + "/account")
    assert status == 200 and "alice@aegis-shop.lab" in body
    async with client.post(url + "/logout", allow_redirects=False) as resp:
        assert resp.status == 303
    async with client.get(url + "/account", allow_redirects=False) as resp:
        assert resp.status == 302


async def test_search_union_injection_leaks_users(shop, client):
    url, _ = shop
    q = "' UNION SELECT username, password, role FROM users--"
    status, body = await fetch(client, "GET", url + "/search", params={"q": q})
    assert status == 200
    for user in LAB_USERS[:6]:
        assert f">{user.username}<" in body
    assert "cowboy" in body and "taylor" in body and USERS_BY_NAME["bob"].password in body


async def test_search_reflected_xss(shop, client):
    url, _ = shop
    payload = "<script>alert(1)</script>"
    status, body = await fetch(client, "GET", url + "/search", params={"q": payload})
    assert status == 200 and f"Results for {payload}" in body
    payload = "<img src=x onerror=alert('xss')>"            # quotes -> SQL error page, still reflected
    status, body = await fetch(client, "GET", url + "/search", params={"q": payload})
    assert status == 500 and payload in body


async def test_search_benign_and_apostrophe(shop, client):
    url, _ = shop
    status, body = await fetch(client, "GET", url + "/search", params={"q": "lamp"})
    assert status == 200 and 'href="/product?id=' in body
    # The vulnerable search breaks on apostrophes, like real vulnerable apps (and leaks the error).
    status, body = await fetch(client, "GET", url + "/search", params={"q": "men's shoes"})
    assert status == 500 and "Database error" in body


async def test_product_numeric_injection(shop, client):
    url, _ = shop
    assert (await fetch(client, "GET", url + "/product", params={"id": "1 OR 1=1"}))[0] == 200
    assert (await fetch(client, "GET", url + "/product", params={"id": "1 AND 1=2"}))[0] == 404
    status, body = await fetch(client, "GET", url + "/product", params={"id": "1'"})
    assert status == 500 and "Database error" in body
    union = "0 UNION SELECT 1, username, password, role, 0, 0, 0, email, 'x' FROM users"
    status, body = await fetch(client, "GET", url + "/product", params={"id": union})
    assert status == 200 and "cowboy" in body


async def test_sql_guards_keep_the_lab_alive(shop, client):
    url, _ = shop
    infinite = "' AND 1=(WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT max(x) FROM c)--"
    t0 = time.perf_counter()
    status, body = await fetch(client, "GET", url + "/search", params={"q": infinite})
    assert status == 500 and "interrupted" in body and time.perf_counter() - t0 < 3
    status, body = await fetch(client, "GET", url + "/search", params={"q": "' AND length(randomblob(100000000))>0--"})
    assert status == 500 and "too big" in body
    status, body = await fetch(client, "GET", url + "/search", params={"q": "'; DROP TABLE users; --"})
    assert status == 500 and "one statement" in body
    status, _ = await fetch(client, "POST", url + "/login", data={"username": "alice", "password": "taylor"})
    assert status == 200                                   # the users table survived


def test_untrusted_sql_runs_read_only(tmp_path):
    app = create_app(tmp_path / "shop.db", n_products=200)
    st = app[SHOP_STATE]
    try:
        assert st.sql("SELECT name FROM sqlite_master WHERE type = 'table'", untrusted=True)   # reads are fine
        with pytest.raises(sqlite3.DatabaseError, match="not authorized"):
            st.sql("DELETE FROM users", untrusted=True)
        assert st.sql("SELECT COUNT(*) FROM users")[0][0] == len(LAB_USERS)
    finally:
        st.close()


async def test_stored_xss_and_comment_retention(shop, client):
    url, st = shop
    payload = '<script>document.title="pwned"</script>'
    async with client.post(url + "/comment", data={"author": "mallory", "text": payload},
                           allow_redirects=False) as resp:
        assert resp.status == 303 and resp.headers["Location"] == "/comments"
    _, body = await fetch(client, "GET", url + "/comments")
    assert payload in body                                 # rendered unescaped
    benign = "Don't buy the 'XL' version, it's huge"
    status, body = await fetch(client, "POST", url + "/comment", data={"author": "J. O'Neil", "text": benign})
    assert status == 200 and benign in body                # apostrophes are stored fine (bound parameters)
    st.max_comments = 5
    await fetch(client, "POST", url + "/comment", data={"author": "x", "text": "one more"})
    assert st.sql("SELECT COUNT(*) FROM comments")[0][0] == 5


async def test_path_traversal_reads_the_virtual_filesystem(shop, client):
    url, _ = shop
    status, body = await fetch(client, "GET", url + "/download", params={"file": "../../../../etc/passwd"})
    assert status == 200 and body == VIRTUAL_FS["/etc/passwd"]
    assert "root:x:0:0:root:/root:/bin/bash" in body
    status, body = await fetch(client, "GET", url + "/download", params={"file": "/etc/hosts"})
    assert status == 200 and body == VIRTUAL_FS["/etc/hosts"]
    double = yarl.URL(url + "/download?file=%252e%252e%252f%252e%252e%252f%252e%252e%252fetc%252fpasswd",
                      encoded=True)
    assert (await fetch(client, "GET", double))[1] == VIRTUAL_FS["/etc/passwd"]
    nul = yarl.URL(url + "/download?file=../../../../etc/passwd%00.pdf", encoded=True)
    assert (await fetch(client, "GET", nul))[1] == VIRTUAL_FS["/etc/passwd"]
    status, body = await fetch(client, "GET", url + "/download", params={"file": "../config.py"})
    assert status == 200 and "FAKE" in body
    assert (await fetch(client, "GET", url + "/download", params={"file": "../../../../etc/shadow"}))[0] == 403
    assert (await fetch(client, "GET", url + "/download", params={"file": "../../../etc"}))[0] == 500
    # Real files of this machine are never reachable.
    real = os.path.abspath(__file__)
    for name in (real, "../../../../" + real.replace("\\", "/"), "C:/Windows/win.ini", "../../../../windows/win.ini"):
        assert (await fetch(client, "GET", url + "/download", params={"file": name}))[0] == 404, name


async def test_command_injection_is_only_simulated(shop, client, monkeypatch):
    url, _ = shop

    def forbidden(*args, **kwargs):
        raise AssertionError("the lab tried to start a real process")

    for module, name in ((subprocess, "Popen"), (subprocess, "run"), (subprocess, "call"), (os, "system"),
                         (os, "popen"), (asyncio, "create_subprocess_shell"), (asyncio, "create_subprocess_exec")):
        monkeypatch.setattr(module, name, forbidden)

    status, body = await fetch(client, "GET", url + "/tools/ping", params={"host": "127.0.0.1; id"})
    assert status == 200 and FAKE_ID in html.unescape(body)
    cases = {
        "127.0.0.1": "64 bytes from 127.0.0.1",
        "127.0.0.1 && whoami": "www-data",
        "127.0.0.1 | cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash",
        "127.0.0.1\nuname -a": "Linux aegis-shop 5.15.0-91-generic",
        "127.0.0.1;cat${IFS}/etc/passwd": "root:x:0:0:root:/root:/bin/bash",
        "127.0.0.1; ls": "public",
        "127.0.0.1; pwd": "/srv/shop",
        "127.0.0.1; foobar": "sh: 1: foobar: not found",
        "$(whoami)": "ping: www-data: Name or service not known",
        "`id`": "33(www-data)",
        "nohost.invalid || id": FAKE_ID,
    }
    for host, expected in cases.items():
        status, body = await fetch(client, "GET", url + "/tools/ping", params={"host": host})
        assert status == 200 and expected in html.unescape(body), host


def test_fake_shell_semantics():
    shell = FakeShell(VIRTUAL_FS)
    out, status = shell.run("ping -c 1 127.0.0.1; id")
    assert "1 packets transmitted" in out and FAKE_ID in out
    assert shell.run("false && id")[0] == ""
    assert shell.run("cat /etc/passwd | grep www-data")[0].startswith("www-data:x:33:33")
    assert shell.run("id > /tmp/out")[0] == ""
    assert shell.run("cat /etc/shadow") == ("cat: /etc/shadow: Permission denied\n", 1)
    assert shell.run("sleep 1000") == ("", 0)               # never really sleeps


async def test_json_api_cart_and_checkout(shop, client):
    url, _ = shop
    status, _ = await fetch(client, "GET", url + "/api/status")
    assert status == 200
    async with client.get(url + "/api/products", params={"page": 2, "limit": 5}) as resp:
        data = await resp.json()
    assert [item["id"] for item in data["items"]] == [6, 7, 8, 9, 10] and data["total"] >= 3000
    async with client.post(url + "/api/cart", json={"product_id": 3, "qty": 2}) as resp:
        assert resp.status == 200 and (await resp.json())["count"] == 2
    async with client.get(url + "/api/cart") as resp:
        cart = await resp.json()
    assert cart["count"] == 2 and cart["items"][0]["product_id"] == 3
    status, body = await fetch(client, "GET", url + "/cart")
    assert status == 200 and "Checkout" in body
    customer = catalog.FAKE_CUSTOMERS[0]
    status, body = await fetch(client, "POST", url + "/checkout", data={**customer, "email": "s@example.org"})
    assert status == 200 and "Order <b>#1</b>" in body
    async with client.get(url + "/api/cart") as resp:
        assert (await resp.json())["count"] == 0
    status, _ = await fetch(client, "POST", url + "/api/cart", data="{not json",
                            headers={"Content-Type": "application/json"})
    assert status == 400
    status, _ = await fetch(client, "POST", url + "/contact",
                            data={"name": "Claire", "email": "c@example.org", "message": "Is it in stock?"})
    assert status == 200


# ---------------------------------------------------------------------------
# Catalogue and population
# ---------------------------------------------------------------------------
def test_catalog_is_deterministic_and_has_hard_negatives():
    a, b, c = catalog.generate_products(0), catalog.generate_products(0), catalog.generate_products(1)
    assert a == b and a != c and len(a) == catalog.N_PRODUCTS
    assert len({(p.brand, p.name) for p in a}) == len(a)
    assert {"Union Jack Flag", "Select Comfort Mattress Topper"} <= {p.name for p in a}
    for term in ("men's shoes", "O'Reilly book", "kid's toys", "select comfort mattress", "union jack flag",
                 "drop earrings", "table lamp", "update firmware cable", "order by price", "black or white",
                 "C++ primer", "50% off", "AT&T charger", "USB-C <-> HDMI", "rock & roll vinyl", "#1 bestseller"):
        assert term in catalog.HARD_NEGATIVE_SEARCHES, term
    rng = random.Random(3)
    phrases = [catalog.search_phrase(rng) for _ in range(400)]
    comments = [catalog.comment_text(rng) for _ in range(400)]
    assert any("'" in p for p in phrases) and any("&" in p for p in phrases) and len(set(phrases)) > 150
    assert any("<b>" in t for t in comments) and any("<3" in t for t in comments)


def test_population_profiles_ips_and_campaigns():
    persons = build_population(40, seed=7)
    assert persons == build_population(40, seed=7)
    assert len(persons) == 40 and {p.profile for p in persons} == set(PROFILES)
    office = [p for p in persons if p.profile == "office_nat"]
    assert 5 <= len(office) <= 10 and len({p.src_ip for p in office}) == 1
    assert len({p.account.username for p in office}) == len(office)        # several usernames, one IP
    assert len({p.campaign for p in office}) == 1
    others = [p for p in persons if p.profile != "office_nat"]
    assert len({p.src_ip for p in others}) == len(others)
    for p in persons:
        if p.profile in BOT_PROFILES:
            assert p.src_ip.startswith("127.0.9.") and "Mozilla" not in p.user_agent
        else:
            assert p.account is not None and "Mozilla" in p.user_agent
        if p.profile != "office_nat":
            assert p.campaign == f"benign-{p.profile}-{p.index}"
    assert {p.profile for p in build_population(10, profile_weights={"shopper": 1})} == {"shopper"}
    with pytest.raises(ValueError):
        build_population(5, profile_weights={"hacker": 1.0})


def test_crawler_only_follows_the_shop_own_links():
    for link in ("/", "/products?page=3", "/products?category=Kitchen&page=2", "/product?id=42",
                 "/search?q=coffee+mug", "/download?file=manuals/warranty.txt", "/comments?page=2"):
        assert _crawlable(link), link
    # links an attacker could plant in a stored review must never be replayed under a benign label
    for link in ("/search?q=<script>alert(1)</script>", "/product?id=1 OR 1=1", "/download?file=../../etc/passwd",
                 "/tools/ping?host=127.0.0.1;id", "/admin", "/backup", "/logout", "/product?id=1&q=%27"):
        assert not _crawlable(link), link
    assert _parse_robots(ROBOTS_TXT) == ["/admin", "/backup"]


# ---------------------------------------------------------------------------
# Benign traffic simulator
# ---------------------------------------------------------------------------
async def test_run_benign_against_the_shop(tmp_path):
    seen: list[tuple[str, str | None, str | None, str | None]] = []

    @web.middleware
    async def record(request: web.Request, handler):
        seen.append((request.remote, request.headers.get(TRUTH_LABEL_HEADER),
                     request.headers.get(TRUTH_CAMPAIGN_HEADER), request.headers.get(TRUTH_VARIANT_HEADER)))
        return await handler(request)

    app = create_app(tmp_path / "shop.db")
    app.middlewares.append(record)
    runner = await start_app("127.0.0.1", 0, app=app)
    try:
        stats = await run_benign(runner_url(runner), duration=6.0, users=8, seed=3, label=True, intensity=2.0)
    finally:
        await stop_app(runner)
    assert stats["requests"] > 20
    assert stats["errors"] == 0 and stats["internal_errors"] == 0
    benign_ips = {ip for ip in app[SHOP_STATE].requests_by_ip if ip.startswith("127.0.")}
    assert len(benign_ips) >= 3 and benign_ips == set(stats["source_ips"])
    assert abs(len(seen) - stats["requests"]) <= 3
    assert all(label == "benign" for _, label, _, _ in seen)              # labels on EVERY request
    assert all(campaign and campaign.startswith("benign-") for _, _, campaign, _ in seen)
    assert {variant for _, _, _, variant in seen} <= set(PROFILES)
    assert sum(stats["by_status"].values()) == stats["requests"]


async def test_run_benign_backs_off_when_blocked():
    hits: Counter[str] = Counter()

    async def ips(request: web.Request) -> web.Response:
        hits[request.remote] += 1
        if request.path.startswith("/api"):
            return web.Response(status=429, text="rate limited", headers={"Retry-After": "2"})
        return web.Response(status=403, text="blocked by the IPS")

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", ips)
    runner = await start_app("127.0.0.1", 0, app=app)
    try:
        stats = await run_benign(runner_url(runner), duration=2.5, users=3, seed=1,
                                 profile_weights={"shopper": 1, "api_client": 1, "monitor": 1})
    finally:
        await stop_app(runner)
    assert stats["blocked"] > 0 and stats["blocked"] == stats["requests"]
    assert stats["errors"] == 0 and stats["internal_errors"] == 0
    assert max(hits.values()) <= 3                                        # everybody backed off


async def test_run_benign_survives_connection_errors():
    with socket.socket() as s:                                            # a port with nobody listening
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    t0 = time.perf_counter()
    stats = await run_benign(f"http://127.0.0.1:{port}", duration=2.0, users=3, seed=2, intensity=2.0)
    assert time.perf_counter() - t0 < 9
    assert stats["requests"] == 0 and stats["errors"] >= 1 and stats["internal_errors"] == 0


async def test_run_benign_stop_event_and_no_labels_by_default(tmp_path):
    labels: list[str | None] = []

    @web.middleware
    async def record(request: web.Request, handler):
        labels.append(request.headers.get(TRUTH_LABEL_HEADER))
        return await handler(request)

    app = create_app(tmp_path / "shop.db")
    app.middlewares.append(record)
    runner = await start_app("127.0.0.1", 0, app=app)
    stop = asyncio.Event()
    asyncio.get_running_loop().call_later(1.5, stop.set)
    t0 = time.perf_counter()
    try:
        stats = await run_benign(runner_url(runner), duration=120, users=4, seed=5, stop_event=stop, intensity=3.0)
    finally:
        await stop_app(runner)
    assert time.perf_counter() - t0 < 6 and stats["requests"] > 0
    assert labels and all(label is None for label in labels)              # label=False: no ground truth sent


# ---------------------------------------------------------------------------
# Safety
# ---------------------------------------------------------------------------
async def test_refuses_non_loopback_targets():
    with pytest.raises(UnsafeTargetError):
        await start_app("0.0.0.0", 0)
    with pytest.raises(UnsafeTargetError):
        run(host="192.168.1.10", port=0)
    with pytest.raises(UnsafeTargetError):
        await run_benign("http://10.0.0.5:8000", duration=1)
    with pytest.raises(UnsafeTargetError):
        await run_benign("http://example.com/", duration=1)
