"""Tests of the IDPS core: features, signatures, prevention primitives, response engine,
ML loading/explanations, runtime and the inline gateway (IDS vs IPS)."""
from __future__ import annotations

import asyncio
import copy

import joblib
import numpy as np
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from aegis.config import DEFAULTS
from aegis.core.models import RequestEvent
from aegis.core.net import make_session, truth_headers
from aegis.detection.ml import PlaneDetector
from aegis.detection.signatures import SignatureEngine
from aegis.events.store import EventStore
from aegis.features.http import FEATURE_NAMES, FeatureExtractor, compute_payload_features
from aegis.idps.gateway import create_gateway_app
from aegis.idps.honeyports import Honeyports
from aegis.idps.runtime import AegisRuntime
from aegis.prevention import AccountGuard, BlockList, RateLimiter, ResponseEngine
from aegis.prevention.enforcers import InlineEnforcer, IptablesEnforcer, WindowsFirewallEnforcer

FORM = {"content-type": "application/x-www-form-urlencoded"}


# --------------------------------------------------------------------------- features
def test_payload_features_decode_and_hard_negatives():
    sqli = compute_payload_features(RequestEvent("127.66.1.1", "GET", "/product", "id=1%20OR%201%3D1"))
    assert sqli["sql_tautology"] == 1.0
    evasive = compute_payload_features(RequestEvent("127.66.1.1", "GET", "/search",
                                                    "q=%27/*!50000UNION*/%20SELECT%20password%20FROM%20users"))
    assert evasive["n_sql_keywords"] >= 3                    # union, select, from survive the MySQL comment trick
    xss = compute_payload_features(RequestEvent("127.66.2.1", "GET", "/search", "q=%26lt%3Bscript%26gt%3Balert(1)"))
    assert xss["n_xss_keywords"] >= 2                         # HTML entities are decoded too
    benign = compute_payload_features(RequestEvent("127.0.1.1", "GET", "/search", "q=salt+and+pepper"))
    assert benign["sql_tautology"] == 0 and benign["n_xss_keywords"] == 0
    assert set(FEATURE_NAMES[:30]) == set(benign)


def test_behaviour_windows_and_failed_logins():
    fx = FeatureExtractor()
    t0 = 10_000.0
    for i in range(12):
        ev = RequestEvent("127.66.3.1", "POST", "/login", body=f"username=admin&password=p{i}", headers=FORM, ts=t0 + i)
        f = fx.extract(ev)
        fx.observe_response(ev, 401)
    assert f["w60_login_attempts"] == 12 and f["w60_login_failures"] == 11 and f["w60_distinct_usernames"] == 1
    assert f["w10_req_count"] == 11                           # t0+1 .. t0+11 are inside the 10 s window
    ev = RequestEvent("127.66.3.1", "GET", "/", ts=t0 + 200)
    f = fx.extract(ev)
    assert f["w60_req_count"] == 1 and f["w60_login_failures"] == 0


# --------------------------------------------------------------------------- signatures
def test_signatures_match_and_miss_obfuscation():
    from aegis.config import resolve_path
    eng = SignatureEngine.from_file(resolve_path("config/signatures.yaml"))
    hit = eng.match(RequestEvent("1.2.3.4", "GET", "/search", "q=%27%20UNION%20SELECT%201,2,3--"))
    assert {h["id"] for h in hit} >= {"SIG-1001"}
    assert not eng.match(RequestEvent("1.2.3.4", "GET", "/search", "q=men%27s+shoes"))
    # comment-obfuscated UNION/**/SELECT slips past the naive rule (that is the point of the ML layer)
    assert not [h for h in eng.match(RequestEvent("1.2.3.4", "GET", "/s", "q=1%20UNION/**/SELECT%202")) if h["id"] == "SIG-1001"]
    ua = eng.match(RequestEvent("1.2.3.4", "GET", "/", headers={"user-agent": "sqlmap/1.8.3#stable"}))
    assert ua and ua[0]["label"] == "recon"


# --------------------------------------------------------------------------- prevention primitives
def test_blocklist_ttl_escalation_whitelist():
    bl = BlockList(default_ttl=100, max_ttl=1000, escalation=2, whitelist=["10.0.0.0/8"])
    e1 = bl.block("127.66.1.1", now=0)
    assert e1.ttl_s == 100 and bl.is_blocked("127.66.1.1", now=50) and not bl.is_blocked("127.66.1.1", now=101)
    e2 = bl.block("127.66.1.1", now=200)
    assert e2.ttl_s == 200 and e2.offense == 2                 # repeat offender: longer ban
    assert bl.block("10.1.2.3") is None                         # whitelisted
    assert bl.block("not-an-ip") is None


def test_rate_limiter_and_accounts():
    rl = RateLimiter(rate=1, burst=2, ttl_s=60)
    assert rl.allow("1.1.1.1", now=0)                           # not limited
    rl.limit("1.1.1.1", now=0)
    assert [rl.allow("1.1.1.1", now=0.0) for _ in range(3)] == [True, True, False]
    assert rl.allow("1.1.1.1", now=1.5)                         # refilled
    ag = AccountGuard(lock_s=30)
    ag.lock("admin", now=0)
    assert ag.is_locked("admin", now=10) and not ag.is_locked("admin", now=31)


def test_enforcers_dry_run_and_injection_safety():
    win = WindowsFirewallEnforcer(dry_run=True).on_block("203.0.113.7")
    assert win["dry_run"] and "remoteip=203.0.113.7" in win["command"]
    assert "-s 203.0.113.7" in IptablesEnforcer(dry_run=True).on_block("203.0.113.7")["command"]
    assert InlineEnforcer().on_block("127.66.1.1")["applied"]
    with pytest.raises(ValueError):
        WindowsFirewallEnforcer(dry_run=True).on_block("1.2.3.4 & calc.exe")


def test_response_engine_ids_vs_ips():
    cfg = copy.deepcopy(DEFAULTS["prevention"])
    mk = lambda: ResponseEngine(cfg, BlockList(), RateLimiter(), AccountGuard(), InlineEnforcer())  # noqa: E731
    ips = mk()
    drop, header, acts, names = ips.decide(src_ip="127.66.1.1", label="sqli", mode="ips", now=1)
    assert drop and header == "dropped" and not acts and "drop_request" in names   # 1st offense: drop only
    drop, header, acts, _ = ips.decide(src_ip="127.66.1.1", label="sqli", mode="ips", now=2)
    assert drop and header == "blocked" and acts[0].action == "block_ip" and ips.blocklist.is_blocked("127.66.1.1", 3)
    ids = mk()
    for t in (1, 2, 3):
        drop, header, acts, _ = ids.decide(src_ip="127.66.1.2", label="sqli", mode="ids", now=t)
        assert not drop
    assert not ids.blocklist.is_blocked("127.66.1.2", 4)
    bf = mk()
    _, _, acts, _ = bf.decide(src_ip="127.66.3.1", label="brute_force", mode="ips", username="admin", now=1)
    assert {a.action for a in acts} == {"lock_account", "block_ip"} and bf.accounts.is_locked("admin", 2)


# --------------------------------------------------------------------------- ML loading & explanation
def _fake_models(tmp_path):
    """Train tiny models on synthetic HTTP features and export them in the aegis-model/1 format."""
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    rng = np.random.default_rng(0)
    n = 600
    X = rng.normal(0, 1, size=(n, len(FEATURE_NAMES))).astype("float32")
    X[:, FEATURE_NAMES.index("w60_login_failures")] = 0
    y = np.zeros(n, dtype=int)
    X[400:, FEATURE_NAMES.index("w60_login_failures")] = rng.uniform(8, 30, 200)
    y[400:] = 1
    clf = RandomForestClassifier(n_estimators=20, random_state=0).fit(X, y)
    iso = IsolationForest(random_state=0).fit(X[:400])
    baseline = {f: float(np.median(X[:400, i])) for i, f in enumerate(FEATURE_NAMES)}
    thr = float(np.quantile(-iso.score_samples(X[:400]), 0.99))
    folder = tmp_path / "models" / "http"
    folder.mkdir(parents=True)
    joblib.dump({"format": "aegis-model/1", "kind": "supervised", "plane": "http", "name": "rf", "display_name": "RF",
                 "estimator": clf, "feature_names": FEATURE_NAMES, "classes": ["benign", "brute_force"],
                 "threshold": 0.5, "baseline": baseline}, folder / "best_model.joblib")
    joblib.dump({"format": "aegis-model/1", "kind": "anomaly", "plane": "http", "name": "iforest",
                 "estimator": iso, "feature_names": FEATURE_NAMES, "threshold": thr, "baseline": baseline},
                folder / "anomaly_model.joblib")
    return tmp_path / "models"


def test_plane_detector_predict_and_explain(tmp_path):
    cfg = copy.deepcopy(DEFAULTS)
    cfg["detection"]["models_dir"] = str(_fake_models(tmp_path))
    det = PlaneDetector.from_config(cfg, "http")
    assert det.available and det.anomaly_available
    feats = {f: 0.0 for f in FEATURE_NAMES}
    feats["w60_login_failures"] = 25.0
    label, conf, proba = det.predict(feats)
    assert label == "brute_force" and conf > 0.5 and set(proba) == {"benign", "brute_force"}
    expl = det.explain(feats, "brute_force", top_k=3)
    assert expl and expl[0]["feature"] == "w60_login_failures" and expl[0]["description"]
    weird = {f: 40.0 for f in FEATURE_NAMES}
    weird["w60_login_failures"] = 0.0
    score, thr, is_anom = det.anomaly(weird)
    assert is_anom and score >= thr


# --------------------------------------------------------------------------- runtime + gateway (integration)
def _runtime(tmp_path, mode="ips", models_dir=None):
    cfg = copy.deepcopy(DEFAULTS)
    cfg["store"] = {"db_path": str(tmp_path / "aegis.db"), "alerts_jsonl": str(tmp_path / "alerts.jsonl"),
                    "actions_jsonl": str(tmp_path / "actions.jsonl")}
    cfg["detection"]["models_dir"] = str(models_dir or (tmp_path / "no-models"))
    return AegisRuntime(cfg, mode=mode)


async def _upstream_app() -> TestServer:
    async def handler(request: web.Request) -> web.Response:
        if request.path == "/login" and request.method == "POST":
            data = await request.post()
            ok = data.get("password") == "cowboy" or "'" in str(data.get("username", ""))
            return web.Response(status=200 if ok else 401, text="Welcome" if ok else "Invalid credentials")
        return web.Response(text=f"ok {request.path_qs}")
    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handler)
    server = TestServer(app, host="127.0.0.1")
    await server.start_server()
    return server


async def _gateway(runtime: AegisRuntime, upstream: TestServer) -> TestServer:
    runtime.config["idps"]["upstream"] = str(upstream.make_url("")).rstrip("/")
    gw = TestServer(create_gateway_app(runtime), host="127.0.0.1")
    await gw.start_server()
    return gw


async def test_gateway_ids_mode_forwards_and_alerts(tmp_path):
    up = await _upstream_app()
    rt = _runtime(tmp_path, mode="ids")
    gw = await _gateway(rt, up)
    try:
        async with make_session("127.66.1.10") as s:
            async with s.get(str(gw.make_url("/search")) + "?q=%27%20UNION%20SELECT%201,2,3--",
                             headers=truth_headers("sqli", "sqli-test")) as r:
                assert r.status == 200                         # IDS: forwarded...
            async with s.get(str(gw.make_url("/search?q=shoes"))) as r:
                assert r.status == 200
        rt.housekeeping()
        alerts = rt.store.list_alerts()
        assert alerts and alerts[0]["attack_type"] == "sqli" and alerts[0]["src_ip"] == "127.66.1.10"
        assert not alerts[0]["enforced"]                       # ...but alerted, actions only recommended
        assert rt.metrics.truth["sqli"]["detected"] == 1
    finally:
        await gw.close()
        await up.close()
        rt.close()


async def test_gateway_ips_mode_drops_then_blocks(tmp_path):
    up = await _upstream_app()
    rt = _runtime(tmp_path, mode="ips")
    gw = await _gateway(rt, up)
    try:
        url = str(gw.make_url("/search")) + "?q=%27%20UNION%20SELECT%20username,password,role%20FROM%20users--"
        async with make_session("127.66.1.20") as s:
            async with s.get(url) as r:
                assert r.status == 403 and r.headers["X-Aegis-Action"] == "dropped"
            async with s.get(url) as r:
                assert r.status == 403 and r.headers["X-Aegis-Action"] == "blocked"
            async with s.get(str(gw.make_url("/"))) as r:          # even a clean request: the IP is banned
                assert r.status == 403 and r.headers["X-Aegis-Action"] == "blocked"
        async with make_session("127.0.1.5") as s:                 # other users are unaffected
            async with s.get(str(gw.make_url("/search?q=men%27s+shoes"))) as r:
                assert r.status == 200
        assert rt.blocklist.is_blocked("127.66.1.20") and not rt.blocklist.is_blocked("127.0.1.5")
        rt.housekeeping()
        assert any(a["action"] == "block_ip" for a in rt.store.list_actions())
        assert rt.manual_unblock("127.66.1.20") and not rt.blocklist.is_blocked("127.66.1.20")
    finally:
        await gw.close()
        await up.close()
        rt.close()


async def test_gateway_ml_brute_force_locks_account(tmp_path):
    up = await _upstream_app()
    rt = _runtime(tmp_path, mode="ips", models_dir=_fake_models(tmp_path))
    # the toy anomaly model was fitted on random noise, so it would flag every real request;
    # this test is about the supervised brute-force path
    rt.engine.anomaly_enabled = False
    gw = await _gateway(rt, up)
    statuses = []
    try:
        async with make_session("127.66.3.7") as s:
            for i in range(40):
                async with s.post(str(gw.make_url("/login")), data={"username": "admin", "password": f"guess{i}"}) as r:
                    statuses.append(r.status)
        assert 401 in statuses and (403 in statuses or 423 in statuses)
        first_refused = next(i for i, st in enumerate(statuses) if st in (403, 423))
        assert first_refused < 25                               # stopped long before trying many passwords
        assert rt.accounts.is_locked("admin")
        rt.housekeeping()
        alert = rt.store.list_alerts(attack_type="brute_force")[0]
        assert alert["explanation"] and alert["explanation"][0]["feature"].startswith("w60_")
    finally:
        await gw.close()
        await up.close()
        rt.close()


async def test_honeyports_detect_and_block(tmp_path):
    rt = _runtime(tmp_path, mode="ips")
    hp = Honeyports(rt, "127.0.0.1", [0])          # port 0: OS picks a free port
    hp.ports = []
    server = await asyncio.start_server(hp._make_handler(2222), "127.0.0.1", 0)  # noqa: SLF001
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port, local_addr=("127.66.7.9", 0))
        banner = await asyncio.wait_for(reader.read(100), 3)
        writer.close()
        assert banner.startswith(b"SSH-2.0")                  # first contact: the decoy answers
        await asyncio.sleep(0.05)
        assert rt.blocklist.is_blocked("127.66.7.9")           # ...and the scanner is banned
        reader, writer = await asyncio.open_connection("127.0.0.1", port, local_addr=("127.66.7.9", 0))
        second = await asyncio.wait_for(reader.read(100), 3)
        writer.close()
        assert second == b""                                   # next connection: closed at once
        rt.housekeeping()
        assert rt.store.list_alerts(attack_type="port_scan")
    finally:
        server.close()
        await server.wait_closed()
        rt.close()


def test_event_store_roundtrip(tmp_path):
    from aegis.core.models import Alert
    st = EventStore(tmp_path / "s.db")
    a = Alert(ts=1.0, src_ip="127.66.1.1", attack_type="sqli", severity="high", confidence=0.9)
    st.insert_alert(a)
    a.count = 5
    st.update_alert(a)
    assert st.get_alert(a.id)["count"] == 5
    assert st.summary()["by_type"]["sqli"]["hits"] == 5
    assert st.set_alert_status(a.id, "acknowledged")["status"] == "acknowledged"
    st.close()
