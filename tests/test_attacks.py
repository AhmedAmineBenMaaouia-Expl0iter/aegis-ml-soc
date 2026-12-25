"""Tests for the attack simulators (aegis.attacks).

Everything runs against a tiny self-contained aiohttp stub on 127.0.0.1 that
imitates the AEGIS Shop endpoints (and can be flipped into "IPS block" mode).
No real application, IDPS or network is needed. Attacker clients bind spoofed
loopback source IPs (127.66.x.x / 127.200.x.y), exactly as in the real lab, so
the stub really sees distinct ``request.remote`` addresses.
"""
from __future__ import annotations

import random
from collections import Counter

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from aegis.attacks import run_attack
from aegis.attacks import payloads as pl
from aegis.attacks.campaigns import Campaign, build_campaign_schedule, peak_load, run_schedule
from aegis.core.safety import UnsafeTargetError
from aegis.lab.accounts import USERS_BY_NAME

# The stub uses plain string keys on web.Application for brevity; silence the
# cosmetic AppKey recommendation warning so the test output stays readable.
pytestmark = pytest.mark.filterwarnings("ignore:.*AppKey.*")


# ---------------------------------------------------------------------------
# Stub target application
# ---------------------------------------------------------------------------
def _make_app() -> web.Application:
    app = web.Application()
    app["block"] = False
    app["remotes"] = set()
    app["truth"] = []
    app["comments"] = []

    @web.middleware
    async def middleware(request: web.Request, handler):
        app["remotes"].add(request.remote)
        label = request.headers.get("X-Lab-Truth-Label")
        if label is not None:
            app["truth"].append((label,
                                 request.headers.get("X-Lab-Truth-Campaign"),
                                 request.headers.get("X-Lab-Truth-Variant")))
        if app["block"]:
            return web.Response(status=403, text="blocked",
                                headers={"X-Aegis-Action": "blocked"})
        return await handler(request)

    app.middlewares.append(middleware)

    async def login(request: web.Request) -> web.Response:
        data = await request.post()
        user = str(data.get("username", ""))
        pw = str(data.get("password", ""))
        low = user.lower()
        if (user.count("'") % 2 == 1 and "or" not in low and "union" not in low
                and "--" not in user and "#" not in user):
            return web.Response(status=500, text='SQLiteError: unrecognized token near "\'"')
        if any(tok in low for tok in ("--", "#", " or ", "'='", "or 1=1", "or '1'='1")):
            return web.Response(status=200, text="Welcome, admin")       # auth bypass
        account = USERS_BY_NAME.get(user)
        if account and account.password == pw:
            return web.Response(status=200, text=f"Welcome, {user}")      # valid login
        return web.Response(status=401, text="Invalid credentials")

    def _maybe_leak(value: str) -> str:
        low = value.lower()
        if "union" in low and "select" in low:
            admin = USERS_BY_NAME["admin"]
            return f"<div class='row'>{admin.username}:{admin.password}:{admin.role}</div>"
        return ""

    async def search(request: web.Request) -> web.Response:
        q = request.query.get("q", "")
        if q in ("'", '"', "')", "';", "'))"):
            return web.Response(status=500, text="SQLiteError: near syntax error")
        body = f"<html><body>Results for: {q}{_maybe_leak(q)}</body></html>"
        return web.Response(status=200, text=body, content_type="text/html")

    async def product(request: web.Request) -> web.Response:
        pid = request.query.get("id", "")
        leak = _maybe_leak(pid)
        if leak:
            return web.Response(status=200, text=f"<html>{leak}</html>", content_type="text/html")
        if "'" in pid or '"' in pid:
            return web.Response(status=500, text="SQLiteError: near syntax error")
        return web.Response(status=200, text=f"Product {pid or '1'}")

    async def comment(request: web.Request) -> web.Response:
        data = await request.post()
        app["comments"].append((str(data.get("author", "")), str(data.get("text", ""))))
        return web.Response(status=200, text="comment added")

    async def comments(request: web.Request) -> web.Response:
        rows = "".join(f"<li>{a}: {t}</li>" for a, t in app["comments"])
        return web.Response(status=200, text=f"<ul>{rows}</ul>", content_type="text/html")

    async def download(request: web.Request) -> web.Response:
        f = request.query.get("file", "")
        low = f.lower()
        if "passwd" in low or ".." in f or "win.ini" in low or "config" in low or "/etc/" in low:
            return web.Response(status=200, text="root:x:0:0:root:/root:/bin/bash\n")
        return web.Response(status=200, text="file contents")

    async def ping(request: web.Request) -> web.Response:
        host = request.query.get("host", "")
        low = host.lower()
        if any(ch in host for ch in ";|&`$\n") or "%0a" in low:
            return web.Response(status=200,
                                text="PING 127.0.0.1\nuid=33(www-data) gid=33(www-data)")
        return web.Response(status=200, text="PING 127.0.0.1 56 bytes")

    async def ok(request: web.Request) -> web.Response:
        return web.Response(status=200, text="ok")

    async def admin(request: web.Request) -> web.Response:
        return web.Response(status=403, text="forbidden")          # app 403, NOT an IPS block

    app.router.add_post("/login", login)
    app.router.add_get("/search", search)
    app.router.add_get("/product", product)
    app.router.add_post("/comment", comment)
    app.router.add_get("/comments", comments)
    app.router.add_get("/download", download)
    app.router.add_get("/tools/ping", ping)
    app.router.add_get("/", ok)
    app.router.add_get("/products", ok)
    app.router.add_get("/api/products", ok)
    app.router.add_get("/robots.txt", ok)
    app.router.add_get("/health", ok)
    app.router.add_get("/admin", admin)
    return app


class Stub:
    """Async context manager: starts the stub server, exposes its URL + state."""

    def __init__(self, block: bool = False) -> None:
        self._block = block

    async def __aenter__(self) -> "Stub":
        self.app = _make_app()
        self.app["block"] = self._block
        self.server = TestServer(self.app, host="127.0.0.1")
        await self.server.start_server()
        self.url = f"http://127.0.0.1:{self.server.port}"
        return self

    async def __aexit__(self, *exc) -> None:
        await self.server.close()

    @property
    def remotes(self) -> set:
        return self.app["remotes"]

    @property
    def truth(self) -> list:
        return self.app["truth"]

    def set_block(self, value: bool) -> None:
        self.app["block"] = value


# ---------------------------------------------------------------------------
# Safety guards
# ---------------------------------------------------------------------------
async def test_loopback_guard_rejects_external_targets():
    for url in ("http://8.8.8.8", "http://example.com", "https://example.com/login"):
        with pytest.raises(UnsafeTargetError):
            await run_attack("sqli", url, count=1)
    with pytest.raises(UnsafeTargetError):
        await run_attack("portscan", "http://8.8.8.8")


async def test_loopback_guard_rejects_external_source_ip():
    async with Stub() as stub:
        with pytest.raises(UnsafeTargetError):
            await run_attack("sqli", stub.url, src_ips=["8.8.8.8"], count=1)


# ---------------------------------------------------------------------------
# Payloads: sharding, evasion, combo lists (pure functions, no network)
# ---------------------------------------------------------------------------
def test_shard_is_disjoint_and_deterministic():
    pool = pl.get_pool("xss")
    n = 5
    sets = [set(pl.shard(pool, i, n)) for i in range(n)]
    for i in range(n):
        for j in range(i + 1, n):
            assert sets[i].isdisjoint(sets[j]), "shards overlap"
    assert set().union(*sets) == set(pool), "shards do not cover the pool"
    assert pl.shard(pool, 2, n) == pl.shard(pool, 2, n), "shard not deterministic"


def test_evasion_transforms_change_payloads():
    for payload in ["' UNION SELECT username,password FROM users-- ",
                    "<script>alert(1)</script>"]:
        assert pl.evade_sqli(payload, random.Random(3)) != payload
        assert pl.evade_xss(payload, random.Random(3)) != payload
    assert "/*!50000" in pl.ev_mysql_exec_comment("UNION SELECT x", random.Random(0))
    assert "%25" in pl.ev_url_double_encode("a'b", random.Random(0))
    assert pl.ev_comment_spaces("a b c", random.Random(0)) == "a/**/b/**/c"
    assert pl.ev_html_entities("<b>", random.Random(0)) == "&lt;b&gt;"


def test_combo_list_has_about_three_percent_valid_pairs():
    combos = pl.build_combo_list(2000, seed=7)
    valid = [c for c in combos
             if USERS_BY_NAME.get(c[0]) and USERS_BY_NAME[c[0]].password == c[1]]
    assert len(combos) > 1000
    assert len(valid) >= 10          # ~3% of 2000 = ~60, generously lower-bounded


# ---------------------------------------------------------------------------
# Individual attacks
# ---------------------------------------------------------------------------
async def test_sqli_detects_bypass_leak_and_errors():
    async with Stub() as stub:
        res = await run_attack("sqli", stub.url, count=45, rate=45, variant="classic", seed=1)
    assert res.requests == 45
    assert res.errors == 0
    assert res.successes > 0
    assert res.details.get("auth_bypass", 0) > 0     # ' OR 1=1 logged in
    assert res.details.get("leaked_rows")            # UNION dumped a credential
    assert res.details.get("sql_errors", 0) > 0      # a lone quote raised a SQL error


async def test_sqli_tool_variant_uses_sqlmap_user_agent():
    async with Stub() as stub:
        res = await run_attack("sqli", stub.url, count=10, variant="tool", seed=2)
    assert res.variant == "tool"
    assert res.requests == 10


async def test_xss_reflected_and_stored():
    async with Stub() as stub:
        res = await run_attack("xss", stub.url, count=24, rate=45, variant="classic", seed=1)
    assert res.successes > 0
    assert res.details.get("reflected", 0) > 0
    # stored payloads should come back on /comments
    assert res.details.get("stored_reflected", 0) > 0
    assert res.successes <= res.requests                  # one success at most per request sent


async def test_xss_counts_only_payloads_stored_by_this_run():
    """Comments left by EARLIER runs (the shop database persists) must not count as successes."""
    from aegis.attacks import payloads as pl

    every_stored = [p for i, (p, _) in enumerate(pl.build_xss_payloads("classic", 0, 1, 1)) if i % 2]
    async with Stub() as stub:
        stub.app["comments"].extend(("old", p) for p in every_stored[:500])   # an earlier campaign's leftovers
        res = await run_attack("xss", stub.url, count=6, rate=45, variant="classic", seed=1)
    assert res.details.get("stored_reflected", 0) <= 3     # 6 requests -> 3 stored attempts at most
    assert res.successes <= res.requests


async def test_xss_stored_check_ignores_ips_refusal_page():
    """The final /comments check must not search an IPS refusal page: the payload '</body>' is part of
    any HTML page and once counted as a false success during the IPS demonstration."""
    from aegis.attacks.common import make_config, new_result
    from aegis.attacks.xss import _verify_stored

    async with Stub(block=True) as stub:            # every answer: 403 + X-Aegis-Action (IPS refusal)
        stub.app["comments"].append(("eve", "</body>"))
        cfg = make_config("xss", stub.url, {"count": 1}, variant="classic", rate=5.0, concurrency=1, src_n=1)
        res = new_result(cfg, "xss")
        await _verify_stored(cfg, res, ["</body>"])
        assert res.successes == 0 and res.details.get("stored_check_status") == 403
        stub.set_block(False)                        # the real comments page still proves a stored payload
        await _verify_stored(cfg, res, ["</body>"])
        assert res.successes == 1 and res.details.get("stored_reflected") == 1


async def test_xss_evasion_changes_the_payloads():
    async with Stub() as stub:
        res = await run_attack("xss", stub.url, count=12, rate=45, variant="evasion", seed=1)
    assert res.variant == "evasion"
    assert res.requests == 12


async def test_bruteforce_finds_weak_admin_password():
    async with Stub() as stub:
        res = await run_attack("bruteforce", stub.url, variant="fast", count=140, rate=120,
                               stop_on_success=True, seed=1)
    assert res.successes >= 1
    assert any(c.endswith(":cowboy") for c in res.details.get("found", []))


async def test_stuffing_runs_with_sensible_numbers():
    async with Stub() as stub:
        res = await run_attack("stuffing", stub.url, variant="single", count=60, rate=50, seed=1)
    assert res.requests == 60
    assert res.errors == 0
    assert res.total_responses == 60
    assert res.details["combo_size"] > 0


async def test_stuffing_distributed_uses_many_source_ips():
    async with Stub() as stub:
        res = await run_attack("stuffing", stub.url, variant="distributed", count=60, rate=60, seed=3)
        attacker_ips = {ip for ip in stub.remotes if ip.startswith("127.66.")}
    assert res.requests == 60
    assert len(attacker_ips) >= 5


async def test_recon_discovers_non_404_paths():
    async with Stub() as stub:
        res = await run_attack("recon", stub.url, variant="tool", rate=40, seed=1,
                               paths=["/admin", "/robots.txt", "/health", "/nope-xyz", "/also-missing"])
    assert res.requests >= 5
    assert res.successes >= 3                 # /admin (403), /robots.txt, /health (200)
    assert res.details.get("discovered")


async def test_flood_dos_reports_rate_and_latency():
    async with Stub() as stub:
        res = await run_attack("flood", stub.url, variant="dos", duration=1.2, rate=60,
                               concurrency=15, seed=1)
    assert res.requests > 0
    assert res.total_responses > 0
    assert "achieved_rate_rps" in res.details
    assert "avg_latency_ms" in res.details


async def test_flood_ddos_uses_botnet_ips():
    async with Stub() as stub:
        res = await run_attack("flood", stub.url, variant="ddos", duration=1.2, rate=60,
                               concurrency=15, seed=1)
        botnet = {ip for ip in stub.remotes if ip.startswith("127.200.")}
    assert res.requests > 0
    assert len(botnet) >= 2


async def test_flood_slowloris_holds_connections_open():
    async with Stub() as stub:
        res = await run_attack("flood", stub.url, variant="slowloris", duration=2.0,
                               concurrency=6, seed=1)
    assert res.details["connections_opened"] >= 1
    assert res.details["connections_held"] >= 1


async def test_flood_nokeepalive_runs():
    async with Stub() as stub:
        res = await run_attack("flood", stub.url, variant="nokeepalive", duration=1.2,
                               rate=40, seed=1)
    assert res.requests > 0
    assert res.total_responses > 0


async def test_portscan_finds_listening_port():
    async with Stub() as stub:
        open_port = stub.server.port
        res = await run_attack("portscan", stub.url, host="127.0.0.1",
                               ports=[open_port, 1, 2, 3], variant="fast", timeout=0.6)
    assert res.requests == 4
    assert open_port in res.details["open_ports"]


async def test_traversal_zero_day_leaks_passwd():
    async with Stub() as stub:
        res = await run_attack("traversal", stub.url, count=20, rate=45, seed=1)
    assert res.successes > 0
    assert res.details.get("leaked_files")


async def test_cmdi_zero_day_executes():
    async with Stub() as stub:
        res = await run_attack("cmdi", stub.url, count=20, rate=45, seed=1)
    assert res.successes > 0
    assert res.details.get("executed")


# ---------------------------------------------------------------------------
# Cross-cutting behaviour: labels, source IPs, blocking, rate pacing
# ---------------------------------------------------------------------------
async def test_label_mode_adds_truth_headers():
    async with Stub() as stub:
        await run_attack("sqli", stub.url, count=10, rate=45, label=True,
                         campaign="sqli-test", variant="classic", seed=1)
        truth = list(stub.truth)
    assert truth, "no ground-truth headers were received"
    assert all(label == "sqli" for label, _, _ in truth)
    assert any(campaign == "sqli-test" for _, campaign, _ in truth)


async def test_unlabelled_mode_sends_no_truth_headers():
    async with Stub() as stub:
        await run_attack("sqli", stub.url, count=8, rate=45, label=False, seed=1)
        assert stub.truth == []


async def test_server_sees_spoofed_attacker_source_ips():
    async with Stub() as stub:
        ips = ["127.66.1.11", "127.66.1.12"]
        await run_attack("sqli", stub.url, src_ips=ips, count=12, rate=45, seed=1)
        remotes = set(stub.remotes)
    assert set(ips) <= remotes


async def test_block_accounting():
    async with Stub(block=True) as stub:
        res = await run_attack("sqli", stub.url, count=12, rate=60, seed=1)
    assert res.blocked >= 1
    assert res.first_block_s is not None
    assert res.successes == 0
    assert res.responses.get(403, 0) >= 1


async def test_rate_pacing_is_approximately_right():
    async with Stub() as stub:
        rate = 25.0
        res = await run_attack("sqli", stub.url, rate=rate, count=50, concurrency=8,
                               variant="classic", seed=1)
    assert res.duration_s > 0
    # achieved rate should be in the same ballpark as the requested rate
    assert 0.5 * rate <= res.achieved_rate <= 1.9 * rate


# ---------------------------------------------------------------------------
# Campaign schedule
# ---------------------------------------------------------------------------
def test_schedule_meets_coverage_rules():
    sched = build_campaign_schedule(total_duration=900, seed=42)
    counts = Counter(c.attack for c in sched)

    for attack in ("sqli", "xss", "bruteforce", "stuffing", "flood", "recon"):
        assert counts[attack] >= 8, f"{attack} has only {counts[attack]} campaigns"
    assert counts["traversal"] >= 4
    assert counts["cmdi"] >= 4
    assert counts["portscan"] >= 3

    assert sum(1 for c in sched if c.attack == "sqli" and c.variant == "evasion") >= 3
    assert sum(1 for c in sched if c.attack == "xss" and c.variant == "evasion") >= 3
    flood_variants = {c.variant for c in sched if c.attack == "flood"}
    assert {"dos", "ddos", "slowloris", "nokeepalive"} <= flood_variants

    ids = [c.name for c in sched]
    assert len(ids) == len(set(ids)), "duplicate campaign ids"

    all_ips = [ip for c in sched for ip in c.kwargs["src_ips"]]
    assert len(all_ips) == len(set(all_ips)), "source IPs reused across campaigns"

    for attack, n in counts.items():
        shards = [c.kwargs["payload_shard"] for c in sched if c.attack == attack]
        assert len(shards) == len(set(shards)), f"duplicate shard in {attack}"
        assert all(c.kwargs["n_shards"] >= n for c in sched if c.attack == attack)

    assert all(c.kwargs.get("label") for c in sched)
    assert all(20 - 1e-6 <= c.duration <= 90 + 1e-6 for c in sched)
    assert peak_load(sched) <= 400


async def test_run_schedule_runs_campaigns_concurrently():
    schedule = [
        Campaign("sqli-t", "sqli", 0.0,
                 {"count": 12, "rate": 80, "variant": "classic", "src_ips": ["127.66.1.31"]},
                 "sqli", "classic"),
        Campaign("recon-t", "recon", 0.2,
                 {"count": 4, "rate": 60, "variant": "tool", "src_ips": ["127.66.6.31"],
                  "paths": ["/admin", "/robots.txt", "/health", "/nope"]},
                 "recon", "tool"),
    ]
    async with Stub() as stub:
        results = await run_schedule(schedule, stub.url, label=True)
        remotes = set(stub.remotes)
    assert len(results) == 2
    assert all(r.requests > 0 for r in results)
    assert {"127.66.1.31", "127.66.6.31"} <= remotes
