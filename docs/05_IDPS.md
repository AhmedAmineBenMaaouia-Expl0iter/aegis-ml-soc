# AEGIS — The IDPS framework

> **Cahier des charges §4.2**: present the IDPS framework (architecture, components, detection
> mechanisms, prevention / mitigation, why this framework, comparison with Snort, Suricata and Zeek).
> **§4.6**: integrate the best model in the IDPS, with an IDS mode (detect, alert, log) and an IPS
> mode (block, filter, isolate).
>
> Audience: you know TCP/IP and Python. After reading this you should be able to follow one request
> through the code, explain every field of an alert, and defend the design choices.

Related documents: [README](../README.md) · [00_JOURNAL](00_JOURNAL.md) (how and why it was built) ·
[01_ARCHITECTURE](01_ARCHITECTURE.md) (short overview). Settings: [config/aegis.yaml](../config/aegis.yaml);
every key not in that file keeps its default from `DEFAULTS` in [aegis/config.py](../aegis/config.py).

**About numbers.** This document explains *how* AEGIS works. It quotes no detection rate, accuracy or
latency measurement: those come from the training runs and the demonstration. See
`reports/ml/<dataset>/report.md` (written by `python -m aegis ml study ...`) and
`reports/demo/<timestamp>/demo_report.md` (written by `python -m aegis demo`). The numbers that *do*
appear below (ports, thresholds, TTLs, window sizes) are the configuration defaults.

---

## Contents

1. [IDS vs IPS, and how AEGIS does both](#1-ids-vs-ips-and-how-aegis-does-both)
2. [Architecture](#2-architecture)
3. [Sensors](#3-sensors)
4. [Feature extraction](#4-feature-extraction)
5. [Detection engine](#5-detection-engine)
6. [Alerts and aggregation](#6-alerts-and-aggregation)
7. [Response engine (the "P" in IDPS)](#7-response-engine-the-p-in-idps)
8. [Event store: SQLite + JSON Lines](#8-event-store-sqlite--json-lines)
9. [Life of an HTTP request, step by step](#9-life-of-an-http-request-step-by-step)
10. [Life of a network flow](#10-life-of-a-network-flow)
11. [Measuring the detection time](#11-measuring-the-detection-time)
12. [Model loading safety](#12-model-loading-safety)
13. [Fail-open design](#13-fail-open-design)
14. [Why this design](#14-why-this-design)
15. [Comparison with Snort, Suricata and Zeek](#15-comparison-with-snort-suricata-and-zeek)
16. [When to use what, and combining AEGIS with them](#16-when-to-use-what-and-combining-aegis-with-them)
17. [Limitations (honest list)](#17-limitations-honest-list)
18. [IPS demonstration procedure](#18-ips-demonstration-procedure)
19. [Glossary](#19-glossary)

---

## 1. IDS vs IPS, and how AEGIS does both

### 1.1 The two ideas

| | IDS — Intrusion **Detection** System | IPS — Intrusion **Prevention** System |
|---|---|---|
| Job | detect, alert, log | detect **and** stop (drop, block, throttle, isolate) |
| Position | *passive*: receives a **copy** of the traffic (SPAN port, network TAP, mirror) | *inline*: the traffic **goes through** it |
| Effect on traffic | none | every packet / request waits for the verdict |
| Cost of a false positive | one useless alert for an analyst | a legitimate user is **blocked** |
| Cost of a crash / overload | loss of visibility | possible loss of service (unless it fails open) |
| Can it stop the *first* malicious packet? | no, it sees it after the fact | yes |

An **IDPS** combines both: the same detection, plus a switch that decides whether the counter-measures
are applied or only reported.

### 1.2 One runtime, two modes

Everything is driven by one object, `AegisRuntime` in [aegis/idps/runtime.py](../aegis/idps/runtime.py).
Its attribute `mode` is `"ids"` or `"ips"`. The mode can be set:

* in the configuration: `idps.mode` (default `ips`, see [config/aegis.yaml](../config/aegis.yaml));
* on the command line: `python -m aegis idps --mode ids` or `--mode ips`;
* live, from the SOC dashboard (mode switch, with a confirmation dialog) which calls `POST /api/mode`
  → `AegisRuntime.set_mode()`; it takes effect on the next request, no restart;
* by the AI assistant, which can only **propose** `set_mode_ips` / `set_mode_ids`; the analyst approves
  the proposal in the dashboard.

**Detection is identical in both modes.** Only the *response* changes:

| Step | IDS mode | IPS mode |
|---|---|---|
| Precheck: banned IP? rate-limited IP? (`AegisRuntime.precheck`) | skipped | `403` (banned) / `429` (rate-limited) before the request is even read |
| Locked account (`AccountGuard.is_locked`) | not checked | `423 Locked` for a login to that account |
| Playbook `drop_request` | only listed in the alert's `actions` | the request is refused with `403` |
| Playbook `block_ip`, `rate_limit`, `lock_account` | stored as a **recommended** action (`enforced: false`, `details.recommended: true`), at most once per (target, action) per 5 min | applied (ban, token bucket, lock) and stored with `enforced: true` |
| `alert.enforced` | `false` | `true` from the first hit the playbook handles (set even while `block_ip` still waits for `block_after`) |
| Honeyport hit from a banned IP | the decoy answers anyway | the connection is closed at once |

So **IDS mode is a dry run of the IPS**: the analyst sees exactly what the IPS *would* have done. This is
how a real IPS is introduced in production: run it in detection mode, check the false positives, then
switch prevention on. The de-duplication of recommendations is done by `ResponseEngine._recommend_once`
in [aegis/prevention/response.py](../aegis/prevention/response.py) (window = `prevention.offense_window_s`,
300 s).

### 1.3 Where each sensor sits on the IDS / IPS spectrum

| Sensor | Position | Detection (IDS) | Prevention (IPS) |
|---|---|---|---|
| HTTP gateway (`aegis/idps/gateway.py`) | **inline** reverse proxy | every request | drop the request, refuse banned / rate-limited IPs, lock accounts |
| Honeyports (`aegis/idps/honeyports.py`) | decoy services (deception) | any connection = port scan | ban the scanner (on the gateway and every decoy) |
| Lab flow sensor (`aegis/idps/flow_sensor.py`) | **passive** packet capture on loopback | every finished flow | no per-packet drop (flows are judged after they end); ban of the offender at the gateway |
| Real-traffic sensor (`aegis/idps/realtraffic.py`) | **passive** capture of this PC's Wi-Fi / Ethernet | every finished flow | ban of the remote IP recorded (enforced only by the gateway and decoys); with the `windows` enforcer a firewall command is generated, dry-run by default: see §7.6 and §17 |

---

## 2. Architecture

### 2.1 Deployment view (who talks to whom)

```
  simulated clients, all on loopback 127.0.0.0/8 (aegis/core/net.py)
  benign users 127.0.1.x-127.0.4.x  |  attackers 127.66.F.x (F = attack family)  |  botnet 127.200.x.y
        |  HTTP                                              |  TCP connections to decoy ports
        v                                                    v
  +---------------------------------+             +----------------------------------+
  | [1] gateway 127.0.0.1:8000      |             | [2] honeyports on 127.0.0.1      |
  |     AEGIS inline reverse proxy  |             |     2121 2222 2323 4444 5901     |
  |     = HTTP sensor + IPS         |             |     6380 9201 27018              |
  +---------------------------------+             +----------------------------------+
        |  forwarded only if not refused
        v
  +---------------------------------+   copy of loopback packets  +----------------------------------+
  | lab web shop 127.0.0.1:8080     | - - - - - - - - - - - - - > | [3] lab flow sensor              |
  | (deliberately vulnerable)       |      (Npcap, read-only)     |     Npcap loopback adapter       |
  +---------------------------------+                             +----------------------------------+

  this PC's real Wi-Fi / Ethernet traffic - - - - - - - - - - - > [4] real-traffic sensor
                                                                     (passive, flow metadata only)

  analyst's browser ------> SOC 127.0.0.1:8800  (dashboard + REST API + live stream + local AI assistant)
```

[1] to [4] and the SOC all run **in one Python process** (`python -m aegis idps`, see
[aegis/idps/service.py](../aegis/idps/service.py)), on **one asyncio event loop**: the runtime needs no
locks, and the SOC reads the very same objects the IPS uses. The packet-capture sensors run their
sniffer in a background thread and hand finished flows to the event loop with
`loop.call_soon_threadsafe`.

Every server binds to loopback only (`assert_loopback_bind` in [aegis/core/safety.py](../aegis/core/safety.py));
the attack tools refuse any target outside `127.0.0.0/8`.

### 2.2 Processing pipeline (inside `AegisRuntime`)

```
 [1] gateway ---RequestEvent---> FeatureExtractor.extract (46 features) ---> DetectionEngine.inspect_http --+
                                                                                                            |
 [2] honeyports ---(src ip, port)---> AegisRuntime.on_honeyport ---> fixed rule: "port_scan" ---------------+
                                                                                                            |
 [3]/[4] flow sensors ---FlowEvent (73 CIC features)---> AegisRuntime.on_flow ---> DetectionEngine.inspect_flow
                                                                                                            |
                                                                                                            v
                                       Verdict = label, confidence, severity, sources, ml_proba, anomaly_score,
                                                 signature_hits, latency_ms
                                                                                                            |
                         AlertManager.raise_alert  (one alert per source IP + attack type + plane, 60 s) <--+
                             |                                    |
                             v                                    v
                 ResponseEngine.decide                   EventStore: data/aegis.db (SQLite)
                 (playbook of the label)                         logs/alerts.jsonl, logs/actions.jsonl
                             |                                    |
                             v                                    v
         BlockList / RateLimiter / AccountGuard / Enforcer     EventBus --SSE--> SOC dashboard
                             |
                             v
      GatewayDecision: forward | 403 dropped / blocked | 423 account locked | 429 rate limited
```

### 2.3 Components

| Component | File(s) | Role | Key functions / classes |
|---|---|---|---|
| Runtime ("brain") | [aegis/idps/runtime.py](../aegis/idps/runtime.py) | glues sensors, detection, alerts, response, metrics | `AegisRuntime.precheck`, `inspect_request`, `complete_request`, `on_honeyport`, `on_flow`, `flow_offender`, `set_mode`, `manual_block`, `housekeeping`; `Metrics` |
| HTTP sensor + inline IPS | [aegis/idps/gateway.py](../aegis/idps/gateway.py) | reverse proxy :8000 → shop :8080 | `_handle`, `_deny_response`, `create_gateway_app` |
| Deception sensor | [aegis/idps/honeyports.py](../aegis/idps/honeyports.py) | 8 decoy TCP services, most with a fake service banner | `Honeyports.start`, `BANNERS` |
| Lab flow sensor | [aegis/idps/flow_sensor.py](../aegis/idps/flow_sensor.py) + [aegis/features/flow.py](../aegis/features/flow.py) | Npcap loopback capture → CIC-style flows | `FlowSensor`, `parse_frame`, `lab_bpf`, `FlowMeter` |
| Real-traffic sensor | [aegis/idps/realtraffic.py](../aegis/idps/realtraffic.py) | this PC's adapter → flows + process / DNS / TLS SNI context | `RealTrafficSensor`, `ConnectionTable`, `parse_dns_answers`, `parse_tls_sni`, `read_os_dns_cache` |
| Service | [aegis/idps/service.py](../aegis/idps/service.py) | starts everything, prints the banner, clean shutdown | `serve`, `run` |
| Features | [aegis/features/http.py](../aegis/features/http.py), [aegis/features/flow_schema.py](../aegis/features/flow_schema.py) | 46 HTTP features, 73 flow features | `FeatureExtractor`, `model_ready` |
| Signatures | [aegis/detection/signatures.py](../aegis/detection/signatures.py) + [config/signatures.yaml](../config/signatures.yaml) | regex rules (Snort/Suricata idea) | `SignatureEngine.match`, `views` |
| Model access | [aegis/detection/ml.py](../aegis/detection/ml.py) + [aegis/ml/export.py](../aegis/ml/export.py) | load verified models, predict, explain | `PlaneDetector.from_config`, `predict`, `anomaly`, `explain`; `load_plane`, `classify` |
| Fusion | [aegis/detection/engine.py](../aegis/detection/engine.py) | one verdict from 3 detectors | `DetectionEngine.inspect_http`, `inspect_flow`, `explain` |
| Alerts | [aegis/events/alerts.py](../aegis/events/alerts.py) | aggregation (anti alert-fatigue) | `AlertManager.raise_alert`, `flush` |
| Response | [aegis/prevention/](../aegis/prevention/) | playbooks, bans, rate limits, locks, firewall commands | `ResponseEngine.decide`, `BlockList`, `RateLimiter`, `AccountGuard`, `make_enforcer` |
| Store | [aegis/events/store.py](../aegis/events/store.py), [aegis/events/bus.py](../aegis/events/bus.py) | SQLite + JSONL, live event bus | `EventStore.insert_alert`, `insert_action`; `EventBus.publish` |
| SOC | [aegis/soc/server.py](../aegis/soc/server.py), [aegis/soc/assistant/](../aegis/soc/assistant/) | dashboard, REST API, local AI assistant | `/api/status`, `/api/mode`, `/api/blocks`, `/api/scoreboard`, `/api/stream` |
| Taxonomy | [aegis/core/taxonomy.py](../aegis/core/taxonomy.py) | labels, default severities, MITRE ATT&CK / OWASP / CWE | `info`, `ATTACK_INFO` |

---

## 3. Sensors

### 3.1 The inline HTTP gateway ([aegis/idps/gateway.py](../aegis/idps/gateway.py))

An `aiohttp` reverse proxy listening on `127.0.0.1:8000` (`idps.port`) that forwards to
`idps.upstream = http://127.0.0.1:8080`, the lab shop. Users and attackers are supposed to reach the shop
**only** through it, exactly like a WAF or a load balancer in front of a web application. Because the
request physically passes through, AEGIS can refuse it: that is what makes it a true IPS.

What it does for every request (handler `_handle`):

1. **Precheck** (cheap, before reading the body): `runtime.precheck(src_ip)`. IPS mode only.
2. **Read**, bounded: method, the **raw** path and query as sent (`request.raw_path`, still URL-encoded,
   so encoding tricks are visible to the detectors), the body (at most `idps.max_body_bytes` = 64 KB;
   bigger bodies get `413 Payload too large`), and a few headers (`KEEP_HEADERS`: user-agent,
   content-type, referer, ...). The username of a login is extracted from `POST /login` bodies
   (`extract_username` in [aegis/core/textutil.py](../aegis/core/textutil.py)).
3. **Inspect**: `runtime.inspect_request(event)` → `GatewayDecision`.
4. **Refuse or forward**. A refusal is an HTML page with headers `X-Aegis-Action`
   (`dropped`, `blocked`, `rate_limited`, `account_locked`) and `X-Aegis-Incident: <alert id>`; `429`
   also carries `Retry-After: 5`. When forwarding, hop-by-hop headers are removed, `X-Forwarded-For` is set,
   and the lab ground-truth headers (`X-Lab-*`) are **stripped**: the shop never sees them, and they are
   never used as features.
5. **Complete**: `runtime.complete_request(event, decision, status)`: the response status (401 failed
   login, 404 ...) is fed back to the behaviour windows of the source IP (see §4), metrics are updated,
   and the request is added to the "recent traffic" buffer of the SOC (5,000 entries).

The `X-Aegis-Action` header is also how the attack simulators measure *when* they got blocked
(`first_block_s` in [aegis/attacks/common.py](../aegis/attacks/common.py)).

### 3.2 Honeyports ([aegis/idps/honeyports.py](../aegis/idps/honeyports.py))

Decoy TCP services on ports that look like real ones (`idps.honeyports.ports`):

| Port | Banner sent (from `BANNERS`) |
|---|---|
| 2121 | FTP `220 (vsFTPd 3.0.5)` |
| 2222 | SSH `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10` |
| 2323 | telnet-style `Ubuntu 22.04.4 LTS` + `login:` |
| 4444 | none |
| 5901 | VNC `RFB 003.008` |
| 6380 | Redis `-NOAUTH Authentication required.` |
| 9201 | HTTP `401 Unauthorized` (Elasticsearch-like) |
| 27018 | none |

Principle: **nothing legitimate ever connects to these ports**, so any connection is a strong sign of
scanning, with almost no false positives and no packet capture. `AegisRuntime.on_honeyport` raises a
`port_scan` alert (plane `network`, source `honeyport`):

* confidence = `min(0.99, 0.9 + 0.03 × (distinct decoy ports hit in 60 s − 1))`;
* severity `high` from 3 distinct decoy ports in 60 s, otherwise `medium`;
* playbook `port_scan` = `block_ip` with `block_after: 1`, so in IPS mode the scanner is banned at the
  first touch.

Deception detail: the decoy **answers once** with its banner (so the scanner believes the service is
real), then, in IPS mode, every later connection from the banned IP is closed immediately. The ban also
applies to the HTTP gateway, so a scanner that comes back to attack the shop is refused at the door.

### 3.3 Lab flow sensor ([aegis/idps/flow_sensor.py](../aegis/idps/flow_sensor.py))

Enabled with `python -m aegis idps --flows` (or `network.flow_sensor: true`). It reads loopback packets
through the Npcap adapter `\Device\NPF_Loopback` (works without administrator rights) and turns them into
**flows** with the same 73 features as the CIC-IDS2017/2018 datasets, so the network model trained on
those datasets can judge live lab traffic.

* **BPF filter** (`lab_bpf()`): `host 127.0.0.1 and (tcp or udp or icmp) and not port 8080 and not port 8800`.
  The two excluded ports are AEGIS's own internal hops (gateway → shop, analyst → SOC), not client traffic.
  In addition, flows *initiated* by `127.0.0.1` are ignored by the runtime (`network.ignore_initiators`).
* **Header-only capture** (`snaplen` 256 bytes): payload lengths come from the IP header, so copying
  whole 64 KB loopback segments is unnecessary.
* **Fast parsing** (`parse_frame`): a few `struct` reads instead of full scapy dissection.
* **Flow meter** ([aegis/features/flow.py](../aegis/features/flow.py), `FlowMeter`): reproduces the
  CICFlowMeter rules of the "improved" datasets (120 s flow cut, FIN/RST termination, flows of 1 packet
  dropped). Live-only additions: a terminated flow is emitted after 1 s of silence, any flow after 30 s
  of silence, so alerts are not delayed for minutes.
* **Safety**: the sensor only listens and refuses non-loopback adapters (`_assert_loopback_iface`).

### 3.4 Real-traffic sensor ([aegis/idps/realtraffic.py](../aegis/idps/realtraffic.py))

Enabled with `python -m aegis idps --real` (or `network.real_traffic: true`; adapter `network.real_iface`,
default: the one holding the default route, e.g. "Wi-Fi"). It is a subclass of `FlowSensor` that watches
**this PC's real traffic** (browser, updates, chat apps ...), like the network sensor of a real SOC on a
SPAN port. Filter `ip and (tcp or udp or icmp)`, `snaplen` 1600 bytes.

The same flow meter produces the same 73 features, and each flow is **enriched for the analyst** (this
context goes in `FlowEvent.meta`, it is **never** a model feature):

* **process** that owns the connection (`ConnectionTable`, polling `psutil.net_connections` every second,
  no admin rights needed);
* **server name** behind the remote IP: from DNS answers seen on the wire (`parse_dns_answers`), from the
  TLS *Server Name Indication* of HTTPS ClientHello messages (`parse_tls_sni`), and from the Windows DNS
  client cache, copied every 60 s (`read_os_dns_cache`, read-only, for connections opened before the
  sensor started);
* **direction** (`outbound` / `inbound`) and `remote_ip`. For an outbound flow the suspect is the remote
  server, not our own address: `AegisRuntime.flow_offender` returns `meta["remote_ip"]` (e.g. a
  command-and-control server).

**Privacy**: only metadata is kept (who talked to whom, when, how much, which program, which domain).
Packet contents are never stored; at most the first 1600 bytes of a packet are read in memory to find a
DNS answer or a TLS SNI. Nothing leaves the PC. To record a baseline for training:
`python -m aegis real --minutes 120 --out data/raw/real/flows_<name>.jsonl`.

### 3.5 Flow replay ([aegis/idps/flow_replay.py](../aegis/idps/flow_replay.py))

Not a sensor of live traffic but worth knowing: it replays held-out **test** rows of a prepared dataset
as `FlowEvent`s (source `replay:<dataset>`), through exactly the same path as live flows
(`on_flow` → network detector → alert → IPS). Attacks such as a real botnet or infiltration cannot be
reproduced on one laptop; replay shows them end to end. The synthetic addresses it uses (10.x, 172.16.x,
192.168.10.50) are only Python objects: nothing is ever sent to them.

---

## 4. Feature extraction

The detectors never see raw text: they see numbers. **The same code computes the features for training
and for live detection** (the gateway itself writes the training dataset in capture mode,
[aegis/idps/capture.py](../aegis/idps/capture.py)), so there is no "training / serving skew".

**HTTP plane — 46 features** ([aegis/features/http.py](../aegis/features/http.py), `FeatureExtractor`):

* **30 payload features** ("what does this request look like?"): lengths, number of parameters, URL
  encodings and double encoding, quotes, comment tokens, semicolons, parentheses, `<` `>`, shell
  metacharacters, character ratios, Shannon entropy, SQL keywords, SQL tautology pattern, XSS indicators,
  HTML tags, `is_login`, `is_static`. The text is first decoded like the target application would
  (URL-decoding up to 3 times, HTML entities; for the SQL / XSS keyword counters, SQL comments are
  replaced by a space, e.g. `UNION/**/SELECT` → `union select`, `normalize_for_keywords` in
  [aegis/core/textutil.py](../aegis/core/textutil.py)).
* **16 behaviour features** ("what has this source IP been doing lately?"): sliding windows of **10 s and
  60 s per source IP**: request count, distinct paths, mean / std of inter-arrival times, login attempts,
  login failures, distinct usernames, failure ratio, 4xx and 404 counts, error ratio, POST ratio, mean
  payload length. Each counter is updated in O(1) when a request enters or leaves a window, so the cost
  stays constant during a flood.

The behaviour features are what make brute force, credential stuffing, floods and web scans visible:
one login request is innocent, "30 failed logins in 15 s from the same IP" is not. Note the timing: a
request's behaviour features use the responses to the *previous* requests (its own answer is not known
yet); `complete_request` → `FeatureExtractor.observe_response` feeds the status back afterwards.

Deliberately **not** features: IP address, port, timestamp, User-Agent string, and the `X-Lab-Truth-*`
headers. A model could learn shortcuts from them ("127.66.x.x is an attacker") that do not generalise.

**Network plane — 73 CICFlowMeter features** ([aegis/features/flow_schema.py](../aegis/features/flow_schema.py),
`FLOW_FEATURES`): durations, packet counts and sizes per direction, inter-arrival times, TCP flags,
header lengths, initial windows, active / idle times, etc. Identifiers (IPs, source port, timestamp) are
excluded. Before inference, live flows go through `model_ready()`, which cleans them **exactly** like the
training data was cleaned (non-finite → 0, impossible negative values → 0).

---

## 5. Detection engine

[aegis/detection/engine.py](../aegis/detection/engine.py) fuses **three complementary detectors** into
**one verdict** per request (and two detectors per flow).

### 5.1 Signatures — known patterns

[aegis/detection/signatures.py](../aegis/detection/signatures.py) loads the rules of
[config/signatures.yaml](../config/signatures.yaml). A rule = `id`, `msg`, `label`, `severity`, `field`,
`pattern` (Python regular expression, case-insensitive), `mitre`, `confidence`. Each rule is matched
against one normalised **view** of the request (`SignatureEngine.views`):

* `request`: URL-decoded (×3) path + query + body;
* `path`: URL-decoded path;
* `user_agent`: the User-Agent header.

The rule set has 12 rules: SQL injection (SIG-1001 to 1006: `UNION SELECT`, tautology, quote + comment,
stacked query, time-based blind, schema enumeration), XSS (SIG-2001 to 2004: `<script`, event handlers,
`javascript:`, `document.cookie`), reconnaissance (SIG-3001 scanner User-Agents, SIG-3002 probes for
`.env`, `.git/`, `phpmyadmin` ...). It is **deliberately small and naive**: no SQL-comment stripping, no
HTML-entity decoding, and **no rule for path traversal or command injection**. It plays the role of a
classic signature-only IDS in the experiments and shows what signatures miss (obfuscation, unknown
families, behavioural attacks), i.e. why the two other detectors exist.

### 5.2 Supervised model — known attack classes

Loaded from `models/http/best_model.joblib` (HTTP plane) and `models/network/best_model.joblib` (network
plane) by `PlaneDetector.from_config` ([aegis/detection/ml.py](../aegis/detection/ml.py)). The model is the
one chosen by the ML study ([aegis/ml/selection.py](../aegis/ml/selection.py): hard constraints FPR ≤ 1 %
and p99 single-sample CPU latency ≤ 5 ms, then best macro-F1 over attack classes — all measured on the
**validation** split; ties broken by detection rate, then latency; the test split only reports). Which
model won, and its scores, are in `reports/ml/aegis_lab_http/report.md` and `reports/ml/cic_combined/report.md`,
and in the SOC "Models" page (it reads `models/<plane>/model_card.json`). Deployed on 2026-12-19: **MLP**
(web plane, exact three-way validation tie with the RBF and Linear SVMs, fastest) and **LightGBM** (network
plane), each re-fitted with its tuned hyper-parameters (`--params-from`) after `scripts/reselect.py`
corrected the earlier test-based choice.

* HTTP classes: `benign`, `sqli`, `xss`, `brute_force`, `credential_stuffing`, `dos`, `recon`. The
  families `path_traversal` and `cmd_injection` are **never shown** to the supervised model: they are the
  zero-day test ([aegis/core/taxonomy.py](../aegis/core/taxonomy.py), `HTTP_ZERO_DAY_ATTACKS`).
* Network classes: `benign`, `dos`, `ddos`, `port_scan`, `brute_force`, `web_attack`, `botnet`,
  `infiltration` (CIC-IDS2017 / CSE-CIC-IDS2018 "improved"; flows labelled "Attempted" are kept apart in
  their own `attempted` split with their real class and are never relabelled benign,
  [aegis/datasets/attempted.py](../aegis/datasets/attempted.py)).

**Decision rule** (identical in training and in the IDPS: `decide` and `attack_probability` in
[aegis/ml/evaluate.py](../aegis/ml/evaluate.py), used through `classify` in
[aegis/ml/export.py](../aegis/ml/export.py)):

```
P(attack) = 1 - P(benign)
attack  if P(attack) >= threshold        then: type = the most probable ATTACK class
benign  otherwise
```

Why not simply take the most probable class (argmax)? Example with illustrative probabilities:
`benign 0.45, sqli 0.30, xss 0.25`. Argmax says "benign", yet the model gives 55 % to "some attack".
The rule above says "attack, of type sqli" at threshold 0.5. It also gives one knob, the threshold, to
control the false-positive rate. The threshold is stored in the model file; it was tuned on the
**validation** split by `tune_attack_threshold`: the smallest value ≥ 0.5 whose validation FPR is
≤ 0.8 % (80 % of the 1 % target, a safety margin), else ≤ 1 %, accepted only if the model keeps at least
90 % of its macro-F1; otherwise 0.5. It can be overridden with `detection.ml_threshold`.

The confidence of an ML attack verdict is `P(attack)`; the top-3 class probabilities are kept in the
alert (`details.ml_top3`).

### 5.3 Anomaly model — the unknown

`models/<plane>/anomaly_model.joblib`: an **unsupervised** novelty detector (chosen by the ML study among
Isolation Forest, One-Class SVM, Local Outlier Factor, k-Means distance, DBSCAN novelty and a PyTorch
autoencoder, [aegis/ml/zoo.py](../aegis/ml/zoo.py)) trained on **normal traffic only**. Score =
`-score_samples(x)` (higher = more unusual); anomaly if `score >= threshold`, the threshold being the
99th percentile of the scores of benign **validation** rows (1 % target, `calibrate_anomaly_threshold`).
It can be overridden with `detection.anomaly_threshold`.

It is consulted **only when the signatures and the supervised model both say benign** (cheaper, and it
does not override a precise class with a vague "anomaly"). Its alert label is `anomaly` ("possible
zero-day, needs analyst review"); confidence grows with the distance above the threshold:
`min(0.99, 0.5 + 0.5 × (1 − exp(−(score − threshold) / |threshold|)))`.

### 5.4 Per-PC normality model for real flows

Flows from the real-traffic sensor (source `real:<iface>`) first go through the supervised network model
like any flow. If it says benign, they are compared with **this PC's own normal behaviour**:
`models/real/anomaly_model.joblib`, when it exists (`DetectionEngine.inspect_flow` picks it instead of the
network anomaly model; the alert source is `anomaly:pc-baseline`).

That model is built by [aegis/ml/realbaseline.py](../aegis/ml/realbaseline.py)
(`python -m aegis.ml.realbaseline`) from the dataset `pc_real_flows` (`python -m aegis dataset real`):

* the recording is **unlabeled**: AEGIS never claims this traffic is benign; unsupervised detectors are
  robust to a small share of bad flows in it and learn "what is normal *for this machine*";
* time-aware split, no leakage: fit on the first 70 % of the recording, calibrate the threshold on the
  next 15 % for a 1 % alert rate, measure on the last 15 %;
* detection measured on attack flows the detectors never saw (CIC test / attempted / zero-day splits,
  AEGIS lab attack flows);
* selected: among detectors whose real-traffic alert rate stays ≤ 2 × the target, the best mean
  detection over attack sets.

The report `reports/ml/pc_real_flows/report.md` also shows the share of this PC's real flows that the
deployed supervised network model flags: its real-world false-alarm rate (domain shift from datasets
recorded years ago on other networks).

### 5.5 Fusion: one label, one confidence, one severity

`DetectionEngine.inspect_http`, in pseudo-code:

```
hits = signatures.match(request)                       # possibly empty
ml_label, p_attack, proba = http_model.predict(features)   # if a model is loaded
label = "benign"
if ml_label != "benign":
    label, conf = ml_label, p_attack;                  sources += ["ml"]
if hits:
    top = the hit with the highest (severity, confidence)
    sources += ["signature:<id>" for each hit]
    if label == "benign":        label, conf = top.label, top.confidence
    elif top.label == label:     conf = min(0.999, 1 - (1 - conf) * (1 - top.confidence))
    # else: the ML label is kept; the signature ids stay in `sources` as evidence
if label == "benign" and an anomaly model is loaded:
    if anomaly_score >= threshold:  label, conf = "anomaly", f(score - threshold);  sources += ["anomaly"]
severity = default severity of the label (taxonomy), one level lower if conf < 0.6 (never below "low")
```

* **Agreement boosts confidence** ("noisy-OR" of two independent detectors): e.g. ML 0.90 and a
  signature 0.95 give `1 − 0.10 × 0.05 = 0.995`.
* **Default severities** ([aegis/core/taxonomy.py](../aegis/core/taxonomy.py)): `cmd_injection` and `ddos`
  critical; `sqli`, `brute_force`, `credential_stuffing`, `dos`, `path_traversal`, `web_attack`, `botnet`,
  `infiltration` high; `xss`, `port_scan`, `anomaly` medium; `recon` low.
* `inspect_flow` is the same without signatures: supervised network model, then (if benign) the anomaly
  model (the per-PC one for real flows).
* Each label also carries MITRE ATT&CK techniques (e.g. `sqli` → T1190), the OWASP Top 10 category and
  the CWE, which the alert and the dashboard show.

### 5.6 Explanations by occlusion

An analyst must know *why* the model raised an alert. `explain` in [aegis/ml/export.py](../aegis/ml/export.py)
works with **any** model (trees, SVM, neural network):

1. score the request: `P(attack)` (supervised) or the anomaly score (anomaly label);
2. for each feature *j*, build a copy of the request where feature *j* is replaced by its **normal value**
   (the median over benign training rows, stored in the model file as `baseline`);
3. `contribution(j) = score(original) − score(copy j)`: if "normalising" a feature makes the request look
   much less malicious, that feature is a reason for the alert;
4. keep the top `detection.explain_top_k` = 5 positive contributions, with their value, their normal
   value and a human description (English and French for HTTP features, `FEATURE_DESCRIPTIONS`;
   English for flow features, `FLOW_FEATURE_DESCRIPTIONS` in `aegis/datasets/cic.py`).

Cost: one batched prediction of *d* rows (46 for HTTP, 73 for flows). It is therefore computed **once per
new alert** (not for every aggregated hit, see `AegisRuntime._aggregates`) and **outside** the measured
detection time. Signature-only alerts get no occlusion explanation: the matched rule (`id`, `msg`,
`match`) is the explanation.

Limit to keep in mind: occlusion changes one feature at a time, so two correlated features (e.g.
`w60_login_failures` and `w60_fail_ratio`) may share or hide each other's credit. It is a local,
approximate explanation, not a proof.

### 5.7 The three detectors side by side

| | Signatures | Supervised ML | Anomaly model |
|---|---|---|---|
| Knows | the patterns someone wrote | the attack classes it was trained on | what normal traffic looks like |
| Strong at | exact known payloads, near-zero false positives | obfuscated variants, behavioural attacks (brute force, floods, scans) | unknown families (zero-day candidates) |
| Blind to | anything not written: obfuscation, new families, behaviour | classes never seen in training | gives no attack type; more false positives |
| Output | rule id + matched text | class + probabilities + occlusion explanation | anomaly score vs threshold + explanation |
| Maintenance | write / update rules | retrain on new labelled data | retrain on fresh normal traffic |

---

## 6. Alerts and aggregation

[aegis/events/alerts.py](../aegis/events/alerts.py). During a flood the detectors may flag thousands of
requests per minute; one alert per request would drown the analyst ("alert fatigue"). Like Suricata's
thresholding, `AlertManager.raise_alert` groups hits with the **same (source IP, attack type, plane)** seen
within `alerts.aggregation_window_s` = 60 s (counted from the alert's `last_seen`) into **one alert** whose
`count` grows; `confidence` and `severity` keep their maximum, `sources` and `signature_hits` are merged.
An alert the analyst closed or marked `false_positive` is never extended: the next hit opens a new one.
Database updates of growing alerts are batched (`flush`, about once per second from `housekeeping`) to
keep the request path fast.

An alert (`Alert` in [aegis/core/models.py](../aegis/core/models.py)) contains: `id`, `ts` / `last_seen`,
`src_ip`, `attack_type`, `severity`, `confidence`, `plane` (`http` / `network`), `sources`, `count`, `dst`,
`method` / `path` / `query` / `body` / `user_agent` / `username` (truncated, never interpreted), `request_id`,
`signature_hits`, `mitre`, `explanation`, `actions`, `enforced`, `mode`, `status` (`new`, `acknowledged`,
`closed`, `false_positive`), `notes`, `truth_label` (lab ground truth, demo scoring only) and `details`
(ML label and top-3 probabilities, anomaly score and threshold, `detection_ms`; for flows also the 5-tuple,
process, server name, direction).

---

## 7. Response engine (the "P" in IDPS)

[aegis/prevention/](../aegis/prevention/). `ResponseEngine.decide` ([response.py](../aegis/prevention/response.py))
is called for every malicious verdict with the source IP, the label, the mode, the plane and the targeted
username. It returns: drop the current request or not, the `X-Aegis-Action` header, the new actions to
store, and the playbook action names for the alert.

### 7.1 Playbooks

A playbook = the list of actions for one label (`prevention.playbooks` in `DEFAULTS`):

| Label | Actions | `block_after` | Notes |
|---|---|---|---|
| `sqli` | drop_request, block_ip | 2 | |
| `xss` | drop_request, block_ip | 3 | |
| `brute_force` | drop_request, block_ip, lock_account | 1 | |
| `credential_stuffing` | drop_request, block_ip | 1 | many IPs, few tries each: ban at first detection |
| `dos` | rate_limit, block_ip | 3 | throttle first, ban if it continues |
| `recon` | drop_request, block_ip | 5 | ban TTL 600 s (`block_ttl_s`) |
| `port_scan` | block_ip | 1 | honeyports |
| `path_traversal` | drop_request, block_ip | 2 | |
| `cmd_injection` | drop_request, block_ip | 1 | |
| `anomaly` | drop_request, block_ip | 5 | uncertain: tolerant before banning |
| `ddos` | rate_limit, block_ip | 3 | network plane |
| `web_attack` | block_ip | 3 | network plane |
| `botnet` | block_ip | 1 | network plane |
| `infiltration` | block_ip | 1 | network plane |

A label without a playbook falls back to the `anomaly` playbook. Optional per-playbook keys:
`block_ttl_s`, `rate`, `burst`, `rate_limit_ttl_s`, `lock_s`. `drop_request` only exists on the HTTP plane
(a finished flow cannot be "dropped").

### 7.2 Graduated response

Every malicious event appends a timestamp to the **offense list of its source IP**; `offenses(ip)` counts
those of the last `prevention.offense_window_s` = 300 s, **all attack types and planes together** (a
scanner caught by a honeyport that then attacks the shop accumulates offenses). `block_ip` applies only
when that count reaches the playbook's `block_after`. Hence the graduation:

* one suspicious request → this request is dropped, nothing else (a false positive costs one request);
* repeated malicious behaviour → temporary ban;
* floods → rate limit before ban (a rate limit keeps the service usable if the detection was wrong);
* password attacks → the account is also protected.

### 7.3 Escalating bans ([blocklist.py](../aegis/prevention/blocklist.py))

The fail2ban idea: bans are **temporary** (an attacker's IP may later belong to someone else: DHCP, NAT,
mobile networks) but **repeat offenders get longer bans**:

```
TTL = min(max_block_ttl_s, base_ttl × escalation_factor ^ (number of bans of this IP in the last 24 h))
      base_ttl = playbook block_ttl_s or prevention.block_ttl_s (900 s); factor 2.0; max 86,400 s
```

With the defaults: 1st ban 15 min, 2nd 30 min, 3rd 1 h, 4th 2 h, 5th 4 h, 6th 8 h, 7th 16 h, then 24 h.
Manual bans by the analyst (source `manual` or `assistant`) use the TTL they chose, without escalation.
`prevention.whitelist` (IPs or networks, e.g. `"10.0.0.0/8"`) can never be banned. Expired bans are purged
by `housekeeping` and recorded as `unblock_ip` actions with reason "ban expired".

### 7.4 Token-bucket rate limiting ([ratelimit.py](../aegis/prevention/ratelimit.py))

Each limited IP gets a bucket of `burst` = 10 tokens refilled at `rate` = 5 tokens per second; a request
takes one token; an empty bucket means `429 Too Many Requests` with `Retry-After: 5`. The limit lasts
`ttl_s` = 300 s. So a flooder is held to about 5 requests per second after an initial burst of 10, while a
human (who rarely exceeds that) barely notices. The check happens in `precheck`, before the request is read.

### 7.5 Account lock ([accounts.py](../aegis/prevention/accounts.py))

Banning the IP is not enough against password guessing from many addresses (botnets rotate IPs). The
`brute_force` playbook therefore also locks the **targeted account** for `prevention.account_lock_s` =
300 s: logins to that account get `423 Locked` whatever the source. Cost: the real user is locked out for
those minutes (and an attacker could abuse it to lock someone out), which is why the lock is short and
the SOC is alerted. The analyst can unlock from the dashboard (`DELETE /api/accounts/<user>/lock`).

### 7.6 Firewall enforcers and their command-injection safety ([enforcers.py](../aegis/prevention/enforcers.py))

*Where* a ban is enforced (`prevention.firewall.enforcer`):

| Enforcer | What it does |
|---|---|
| `inline` (default) | the AEGIS gateway and honeyports refuse the banned IP themselves |
| `windows` | in addition to the inline refusal (the gateway always checks the `BlockList`), builds `netsh advfirewall firewall add rule name=AEGIS-BLOCK-<ip> dir=in action=block remoteip=<ip>` |
| `iptables` | in addition to the inline refusal, builds `iptables -I INPUT -s <ip> -j DROP -m comment --comment AEGIS` |

The OS enforcers run in **dry-run by default** (`dry_run: true`): the exact command is stored in the
action and shown in the SOC, but not executed. Executing needs administrator rights and changes the
machine's security settings, so it is an explicit opt-in. Note also that Windows Firewall never filters
loopback traffic, which is why the lab relies on inline enforcement.

The enforcers are written so that an attacker cannot inject a command through them:

* the IP is validated with `ipaddress.ip_address()` (`_validated`) before it goes anywhere near a command
  line: `"1.2.3.4; shutdown /s"` is not an IP address and raises an error;
* commands are **argument lists** passed to `subprocess.run(cmd)` **without a shell**: even a strange
  string would be one argument, never parsed by `cmd.exe` or `sh`.

### 7.7 Analyst controls (human in the loop)

From the SOC: block / unblock an IP (`POST /api/blocks`, `DELETE /api/blocks/<ip>`, which also lifts a
rate limit), unlock an account, close an alert or mark it as a false positive, switch the mode. The local
AI assistant (a language-understanding model trained on this PC plus an expert system, no cloud AI) only
**proposes** such actions; the proposals are re-validated by the server (`_sanitize_proposals`: allowed
actions only, valid IPs, bounded TTL) and executed only when the analyst clicks. This is also the defence
against prompt injection hidden in attack payloads that the assistant reads.

---

## 8. Event store: SQLite + JSON Lines

[aegis/events/store.py](../aegis/events/store.py) keeps what a SIEM would keep:

* **SQLite** `data/aegis.db` (WAL mode): table `alerts` (indexed columns + the full JSON document),
  table `actions` (every enforced or recommended action, linked by `alert_id`), table `traffic`
  (10-second buckets: total, forwarded, denied, attacks, flows, per-type counts). The dashboard and the
  assistant query it.
* **JSON Lines** `logs/alerts.jsonl` and `logs/actions.jsonl`: one JSON document per line, the format log
  shippers (Filebeat, Wazuh agent, Splunk Universal Forwarder, Fluent Bit ...) ingest natively, the same
  idea as Suricata's `eve.json`. Each line has an ISO `@timestamp` and an `event` object borrowed from the
  Elastic Common Schema vocabulary (`kind`: `alert` / `event`, `module`: `aegis`, `category`:
  `intrusion_detection` / `intrusion_prevention`).

Shape of an `alerts.jsonl` line (values elided):

```json
{"ts": "...", "src_ip": "...", "attack_type": "sqli", "severity": "high", "confidence": "...",
 "plane": "http", "sources": ["ml", "signature:SIG-1001"], "count": 1, "last_seen": "...",
 "dst": "/search", "method": "GET", "path": "/search", "query": "...", "body": "", "user_agent": "...",
 "username": null, "request_id": "...", "explanation": [{"feature": "...", "value": "...",
 "baseline": "...", "contribution": "...", "description": "...", "description_fr": "..."}],
 "signature_hits": [{"id": "SIG-1001", "msg": "...", "match": "..."}], "mitre": ["T1190"], "actions": [],
 "enforced": false, "mode": "ips", "status": "new", "notes": "", "truth_label": "...",
 "details": {"ml_label": "...", "ml_top3": "...", "anomaly_score": null, "anomaly_threshold": null,
 "detection_ms": "..."}, "id": "...", "@timestamp": "...",
 "event": {"kind": "alert", "module": "aegis", "category": "intrusion_detection"}}
```

Important detail for SIEM ingestion: an alert line is written **once, when the alert is created**. Its
later growth (`count`, `last_seen`, attached `actions`, `enforced`, analyst `status`) is kept in SQLite and
exposed by the REST API, not re-written to the file. In a SIEM, join `alerts.jsonl` and `actions.jsonl` on
`alert_id`, or poll `/api/alerts` for the current state.

Live updates reach the dashboard through the `EventBus` ([bus.py](../aegis/events/bus.py)) and Server-Sent
Events (`/api/stream`): a slow browser loses its oldest events, never slows down the IDPS.

---

## 9. Life of an HTTP request, step by step

Example: an attacker at `127.66.1.1` sends `GET /search?q=%27%20UNION%20SELECT%20...` to the gateway,
IDPS in **IPS** mode.

1. **Accept** — `gateway._handle` gets the connection; `src_ip = 127.66.1.1`.
2. **Precheck** — `AegisRuntime.precheck`: is the IP in the `BlockList`? Is it under a token bucket with no
   token left? If so: `403` / `429` now, without reading the body; the request is counted but **not
   inspected**.
3. **Read** — raw path `/search`, raw query `q=%27%20UNION%20SELECT...` (still encoded), body (≤ 64 KB),
   kept headers. A `RequestEvent` is built (with the username if it is `POST /login`).
4. **Features** — `FeatureExtractor.extract`: decode, compute the 30 payload features (quotes, SQL keywords,
   ...); update this IP's 10 s / 60 s windows and read the 16 behaviour features.
5. **Detection** — `DetectionEngine.inspect_http`: signature SIG-1001 matches `UNION SELECT` in the
   decoded `request` view; the supervised model returns its class probabilities; if both say "sqli" the confidence
   is combined; the anomaly model is skipped (already an attack). Verdict: `sqli`, severity `high`.
   The time of steps 4 + 5 is stored as `verdict.latency_ms`.
6. **Account lock check** — (IPS) not a login, nothing to do.
7. **Alert** — `_raise_http_alert`: MITRE techniques of the label + those of the matching rules; if no open
   alert exists for (127.66.1.1, sqli, http) in the last 60 s, a new alert is stored (SQLite + JSONL +
   live event) **with** its occlusion explanation; otherwise the existing alert's `count` grows.
8. **Response** — `ResponseEngine.decide` with the `sqli` playbook. The IP's offense count in the last 5 min
   is now 1: `drop_request` applies, `block_ip` waits for 2.
9. **Refuse** — `403`, `X-Aegis-Action: dropped`, `X-Aegis-Incident: <alert id>`. The shop never sees the
   request.
10. **Complete** — `complete_request`: status 403 goes back to the behaviour windows, counters, the
    "recent traffic" buffer, the lab scoreboard (`truth_label` from the headers, if present), and the
    optional dataset capture.

What happens next with the same attacker:

| Request | What AEGIS does | Answer |
|---|---|---|
| 1st | detected, new alert, playbook: drop (offenses 1 < 2) | `403`, `X-Aegis-Action: dropped` |
| 2nd (within 5 min) | detected, same alert (`count` 2), offenses 2 ≥ 2 → `BlockList.block` for 15 min (1st ban), `block_ip` action stored | `403`, `X-Aegis-Action: blocked` |
| 3rd, 4th ... | refused at the precheck, not inspected | `403`, `X-Aegis-Action: blocked` |
| after 15 min | `housekeeping` purges the ban (`unblock_ip`, "ban expired") | a new ban within 24 h lasts 30 min |

The same three requests in **IDS** mode: all forwarded (the injection reaches the vulnerable shop and
works), one alert with `count` 3, a `block_ip` **recommendation** stored at the 2nd request, and
`enforced: false`.

Other paths: a brute-force login is detected from its behaviour features (several failures from one IP),
dropped, the IP banned (`block_after: 1`) and the targeted account locked (`423` for anyone else trying it);
a flood gets a token bucket (`429`) then a ban at the 3rd offense.

---

## 10. Life of a network flow

1. **Packet** — the Npcap adapter delivers the first bytes of a packet to the sniffer thread; `parse_frame`
   extracts the header fields (`PacketInfo`).
2. **Flow meter** — `FlowMeter.add_packet` updates the bidirectional flow of its 5-tuple. The flow ends on
   FIN/RST (+1 s of silence), after 30 s of silence, or after 120 s.
3. **Event** — the finished flow becomes a `FlowEvent` with 73 features (+ `meta` context for real
   traffic) and is scheduled on the event loop (`call_soon_threadsafe(runtime.on_flow, event)`).
4. **Filter** — flows initiated by `127.0.0.1` (AEGIS itself) are ignored.
5. **Detection** — `DetectionEngine.inspect_flow`: supervised network model, then anomaly model (the per-PC
   one for `real:` flows when available).
6. **Alert** — offender = `flow_offender(flow)` (the initiator, or the remote server of an outbound real
   flow); alert on plane `network` with the 5-tuple, protocol, and for real traffic the process, server
   name and direction; explanation for new alerts.
7. **Response** — playbook of the label: no drop (the flow is already over), `rate_limit` / `block_ip` for
   the offender. With the inline enforcer the ban applies to the gateway and the honeyports; with an OS
   enforcer the firewall command is produced (dry-run by default).

The last 5,000 real flows are also kept in memory (`AegisRuntime.recent_flows`: process, server name,
direction, packets, bytes, label, anomaly score). They are shown in the SOC **Traffic** view, panel
*This PC: real network flows* (`GET /api/traffic/flows?limit&flagged`), and the local AI assistant
summarises them when asked about this PC's real network activity. A real flow that is not flagged keeps the
label `unlabeled`: it is shown as "within PC baseline", never as "benign".

---

## 11. Measuring the detection time

The cahier des charges asks for the **detection time**. AEGIS measures it at two levels.

**In the running IDPS** (`AegisRuntime.inspect_request`):

```python
t0 = time.perf_counter()
features = self.extractor.extract(event)
verdict  = self.engine.inspect_http(event, features)
verdict.latency_ms = (time.perf_counter() - t0) * 1000.0     # features + all detectors
```

* It covers feature extraction + signatures + supervised model + anomaly model (when consulted). It does
  **not** include network transfer, reading the body, the explanation, alert storage or the shop's own
  response time (measured separately as `upstream_ms`).
* The last 5,000 values are kept in `Metrics.latency_ms`; `/api/status` → `metrics.detection_latency_ms`
  gives mean, p50, p95, p99 (shown on the dashboard). Each alert keeps its own `details.detection_ms` and
  each entry of the recent-traffic list its `latency_ms`.
* Requests refused at the precheck are not inspected, so they are not in these statistics.

**In the ML study** ([aegis/ml/evaluate.py](../aegis/ml/evaluate.py)): `measure_single_latency` times
`predict_proba` (or `score_samples`) on the CPU, **one row per call, one thread**, exactly how the gateway
scores a request, and reports p50 / p95 / p99. Model selection requires p99 ≤ 5 ms (`--max-latency-ms`).
Batch throughput (µs per sample) is reported too. Results: `reports/ml/<dataset>/report.md`.

**Time-to-detect / time-to-block** (campaign level, lab scoreboard, `Metrics.truth_report`): for each attack
campaign tagged with ground-truth headers, `time_to_detect_s` = first detected request − first request,
`requests_before_detection`, and `time_to_block_s` = first refused request − first request. Behavioural
attacks need a few requests before their windows look abnormal; these numbers show how many. They are in
the dashboard's scoreboard and in the demo report.

---

## 12. Model loading safety

Model files are `joblib` files, i.e. Python **pickles**: loading a pickle can execute arbitrary code. A
tampered `best_model.joblib` would be a code-execution backdoor in the security product itself. Defences
([aegis/ml/export.py](../aegis/ml/export.py)):

1. **When exporting** (`export_plane` → `save_artifact`): each artifact is written to a temporary file then
   atomically renamed (`os.replace`: the IDPS never reads a half-written file); its size and **SHA-256**
   are recorded in `models/<plane>/model_card.json` under `files.supervised` / `files.anomaly`.
2. **When loading** (`load_plane(plane, verify=True)`, called by `PlaneDetector.from_config`): the card is
   read (plain JSON, safe); for each artifact the file's SHA-256 is computed (`sha256_file`, 1 MB blocks)
   and compared with the card **before** `joblib.load`. Mismatch → `ValueError`, the pickle is never
   opened.
3. After loading, the object must be a dict with `format == "aegis-model/1"`, otherwise it is refused.
4. If anything fails for a plane, `PlaneDetector.from_config` logs `could not load the <plane> models` and
   the IDPS runs **without** that plane's models (fail-open for availability, see §13); for HTTP the
   signatures keep working. The startup banner shows it (`HTTP model: none (signatures only)`), and so
   does the SOC Models page.

Artifacts are also made CPU-ready at export (XGBoost switched to `device="cpu"`, PyTorch models folded into
numpy, `n_jobs=1`): the IDPS needs no GPU.

Limits (honest): the hash sits next to the model, so it protects against corruption and naive tampering,
not against someone able to rewrite both files. A model file present without a recorded hash (no card, or
no `files` entry) is loaded unchecked. Production would sign the card with a key kept off the sensor, refuse
unsigned models, or use a non-executable format (e.g. ONNX).

---

## 13. Fail-open design

An inline IPS is on the critical path: if it breaks, the application breaks. AEGIS chooses
**availability first** inside the process: an internal error never blocks legitimate traffic, but it is
always made visible.

| Failure | Behaviour | Where |
|---|---|---|
| exception during inspection | request **forwarded uninspected**, counter `inspection_errors`, error logged | `gateway._handle` |
| model missing, tampered or unloadable | plane runs without that model; HTTP keeps signatures | `PlaneDetector.from_config` |
| `config/signatures.yaml` missing | no signature layer | `AegisRuntime.__init__` |
| Npcap / scapy missing, sensor fails to start | warning, IDPS runs without that sensor | `service.serve` |
| honeyport port already in use | that decoy is skipped | `Honeyports.start` |
| error in a flow callback | capture continues: in the IDPS `on_flow` runs on the event loop, where asyncio logs the exception; a failed hand-over to the loop is counted (`callback_errors`) | `FlowSensor._emit` |
| error in periodic housekeeping | logged, loop continues | `run_periodic` |
| explanation fails | empty explanation, alert still raised | `PlaneDetector.explain` |
| a dashboard tab reads too slowly | its oldest live events are dropped | `EventBus.publish` |

Deliberate exceptions:

* **Body > 64 KB → `413`**, in both modes. A body the IDPS cannot inspect is refused rather than forwarded
  uninspected (otherwise padding a payload past the limit would be a trivial evasion).
* **Shop unreachable → `502`.**
* **The AEGIS process itself stops** → `127.0.0.1:8000` stops answering, so the shop is unreachable
  through it. Fail-open protects against errors *inside* the IDPS, not against its disappearance: real
  inline devices add hardware bypass NICs or a high-availability pair for that (Suricata's NFQUEUE mode
  has a similar `fail-open` option when its queue is full).

Fail-open is a policy choice, not a universal truth: a bank may prefer fail-closed (refuse when unsure).
In AEGIS the choice is fixed in the code; making it a configuration option would be a natural extension.

---

## 14. Why this design

**Why build an IDPS instead of only configuring Suricata?** The cahier des charges asks to integrate *our*
best ML model in the IDPS, in IDS and IPS modes. Snort, Suricata and Zeek do not run a scikit-learn /
XGBoost / PyTorch model on each request in their decision path. Building the framework in Python gave:

* **One feature code for training and serving** (the gateway writes the training dataset itself): no
  training / serving skew, the classic cause of models that work in a notebook and fail in production.
* **Behaviour features need the response**: failed logins are seen in the answer (status), which a
  reverse proxy observes naturally.
* **Real prevention on Windows without admin rights**: Windows Firewall ignores loopback, and an inline
  network IPS on Windows needs a packet-diversion driver and admin rights. An application-level proxy just
  refuses the request.
* **Explainability and SOC in the same process**: every verdict carries its evidence; the dashboard and the
  assistant read the same objects the IPS uses.
* **Transparency for learning**: every step is readable Python, with the design reasons in docstrings.

**Why these choices inside the framework?**

* **Inline gateway** (like a WAF, or Suricata in IPS mode) rather than a passive tap: only inline deployment
  allows real prevention. Price: speed and fail-open become mandatory (§11, §13).
* **Hybrid detection**: each detector covers another's blind spot (§5.7). This is also what modern
  commercial products do (signatures + ML + behaviour).
* **Behaviour windows per IP**: the only way to see brute force, stuffing, floods and scans at the HTTP layer.
* **Decision rule `P(attack) ≥ threshold`** with a threshold tuned for a false-positive budget, and
  **selection under constraints** (FPR, latency) rather than "best accuracy": an IPS false positive is a
  blocked customer.
* **Graduated, reversible responses** (drop → temporary ban → escalation; rate limit before ban for floods;
  short account locks): limits the damage of false positives, the main fear of any IPS operator.
* **IDS mode as a dry run** of the same playbooks: safe introduction of prevention.
* **Deception (honeyports)**: very cheap, almost no false positives, complements ML.
* **Per-PC normality model, unlabeled**: public datasets come from other networks and years; real traffic
  is never assumed benign.
* **Security of the security tool**: loopback binding, verified model loading, no shell in firewall
  commands, SOC hardened against XSS/CSRF/DNS rebinding (see the header of
  [aegis/soc/server.py](../aegis/soc/server.py)), human approval of every AI proposal.

Inspirations: Suricata (signatures, thresholding, EVE JSON logs, inline mode), Zeek (rich context:
processes, DNS, TLS SNI; behaviour over payload), fail2ban (escalating temporary bans), WAFs such as
ModSecurity with the OWASP Core Rule Set (reverse-proxy position, HTTP normalisation).

---

## 15. Comparison with Snort, Suricata and Zeek

Snort (created in 1998 by Martin Roesch, now maintained by Cisco Talos) and Suricata (Open Information
Security Foundation, first released around 2010) are network IDS/IPS engines driven by rules. Zeek
(formerly Bro, created by Vern Paxson in the 1990s, renamed in 2018) is a network security *monitor*: it
turns traffic into rich logs and runs detection scripts. AEGIS is an educational, ML-centred IDPS
protecting one web application and one PC.

| Criterion | Snort | Suricata | Zeek | AEGIS |
|---|---|---|---|---|
| **What it is** | network IDS/IPS | network IDS/IPS + network security monitoring | network security monitor (traffic analysis framework) | application-level IDPS (HTTP reverse proxy) + deception + flow sensors, with a SOC |
| **Detection approach** | rule matching on reassembled, normalised traffic | rule matching + protocol-anomaly events | event-driven scripts on parsed protocol events | 3 detectors fused per request: rules, supervised ML, anomaly model; ML (+ per-PC anomaly) per flow; honeyports |
| **Signatures vs behaviour vs ML** | signatures first (Snort rule language, flowbits, thresholds) | signatures first (largely Snort-compatible rules + its own keywords, Lua), some behaviour via thresholds and flow tracking | behaviour first (scripts, e.g. scan or SSH-guessing detection, Intel framework for indicators); has a signature framework but it is secondary | ML first: supervised classes + unsupervised anomaly; a deliberately small signature set; behaviour features per IP |
| **Inline IPS** | yes (inline mode through DAQ modules; rule actions such as drop / reject / block) | yes (NFQUEUE, AF_PACKET inline, Netmap, WinDivert on Windows; `drop` / `reject` rules) | no: passive by design; can trigger *reactive* blocking on other devices (NetControl framework) | yes for HTTP (refuse request, ban IP, token bucket, account lock); flows: ban after the fact; OS firewall rules in dry-run |
| **Protocol analysis depth** | deep: stream reassembly, normalisation (`http_inspect`), many protocol inspectors, application identification (OpenAppID) | deep: port-independent protocol detection, many application-layer parsers (HTTP/1 and 2, TLS, DNS, SMB, SSH ...), file extraction | deepest for *logging*: dozens of analysers producing structured logs (`conn`, `http`, `dns`, `ssl`, `files`, `x509` ...), custom parsers (Spicy) | HTTP request only (method, raw path, query, body ≤ 64 KB, a few headers); flows as 73 CIC statistics; DNS and TLS SNI only to name servers |
| **Encrypted traffic** | sees TLS metadata, not HTTPS payloads (unless decrypted elsewhere) | same; TLS logging, JA3/JA4 fingerprints | same; rich TLS / certificate logs | the gateway would see clear HTTP if it terminated TLS (not implemented in the lab: plain HTTP); real sensor sees SNI only |
| **Implementation & performance** | C++ (Snort 3, multi-threaded; Snort 2 was C, one packet thread per process); multi-gigabit with enough cores and fast capture | C with Rust protocol parsers, multi-threaded; fast capture (AF_PACKET, PF_RING, DPDK), multi-gigabit | C++ core + interpreted Zeek scripts; scaled out as a cluster (manager, proxies, many workers) | Python + asyncio, one process, one event loop; sniffers in threads. Built for a lab / small application; no throughput benchmark; per-request detection time measured (§11) |
| **Zero-day capability** | weak: needs a rule (some generic rules and protocol anomalies help) | weak to medium: same + app-layer anomaly events | medium: behaviour scripts and logs support hunting for the unknown, but someone must write the logic | designed for it: anomaly model trained on normal traffic, evaluated on families never shown to the supervised model (results: `reports/ml/aegis_lab_http/report.md`); comes with more false positives and no attack type |
| **Explainability** | very high: rule id, message, matched content, references in the rule | very high: same + rich EVE context (HTTP, TLS, flow, optional payload) | very high for context (every connection logged); a notice says which script fired | rule hits + ML class probabilities + occlusion top-5 features with value vs normal value + anomaly score vs threshold + MITRE / OWASP / CWE; ML explanation is approximate (§5.6) |
| **Maintenance** | rule updates (Talos: community, registered, subscriber sets), tuning and suppression | rule updates (Emerging Threats Open / Pro, `suricata-update`), tuning | scripts and packages (`zkg`), intelligence feeds; needs scripting skills | retrain models when traffic changes (needs labelled data for the supervised model, normal traffic for the anomaly model), recalibrate thresholds, re-export with new model card; edit `signatures.yaml` |
| **Output** | text alerts, unified2 (Snort 2); JSON logger among others (Snort 3) | EVE JSON (`eve.json`): alerts, flows, HTTP, DNS, TLS, files, drops ... | many structured logs (TSV or JSON) | SQLite + `alerts.jsonl` / `actions.jsonl` + REST API + live stream |
| **Typical deployment** | perimeter IPS inline, or IDS on a SPAN / TAP; inside Cisco firewalls; pfSense package | same + NSM sensor feeding a SIEM; Security Onion, SELKS, OPNsense / pfSense | passive sensor on a TAP / SPAN for visibility, forensics, threat hunting; often next to Suricata (e.g. Security Onion) | in front of one web application (like a WAF) + on one PC; teaching and lab experiments |
| **Licence / ecosystem** | open source (GPLv2), large community, commercial rules | open source (GPLv2), large community, commercial rules | open source (BSD), research and NSM community | project code; no rule ecosystem |

**Reading the table honestly.** On raw throughput, protocol coverage, maturity and rule ecosystems, AEGIS
does not compete with these engines and is not meant to. Its value is elsewhere: application-layer
behaviour (sessions of failed logins, floods, forced browsing) seen from the inline HTTP position, ML
classes and anomaly detection integrated in the decision path, explanations for each alert, graduated
playbooks, and a SOC around them. The closest production equivalent of the AEGIS gateway is a **WAF**
(e.g. ModSecurity or Coraza with the OWASP Core Rule Set) extended with ML and behaviour features.

---

## 16. When to use what, and combining AEGIS with them

### 16.1 When to use each

* **Suricata**: the default open-source choice today for a network IDS/IPS on real links: multi-threaded,
  inline-capable, maintained rule sets, excellent JSON logs. Use it at the perimeter and between zones.
* **Snort**: same family; natural choice in Cisco environments or with a Talos subscription; Snort 3 is
  multi-threaded like Suricata. Good for learning the rule language that Suricata also largely understands.
* **Zeek**: when the goal is **visibility, forensics and threat hunting** rather than blocking: what talked
  to what, which domains, which certificates, which files. Almost always deployed *with* an IDS, not
  instead of one.
* **AEGIS (or a WAF + ML)**: when you protect a **specific web application** and need behaviour-aware,
  application-level detection, explanations for analysts, graduated responses, and a platform to
  experiment with ML models. Not as a replacement for a network IDS.

### 16.2 A layered architecture

```
 Internet ---> firewall ---> Suricata (inline IPS, network rules) ---> AEGIS gateway (HTTP: ML + behaviour + playbooks) ---> web app
                                     |                                          |
                 SPAN / TAP ---> Zeek (connection, DNS, TLS, HTTP logs)         |
                                     |                                          |
                          eve.json   |   Zeek logs                alerts.jsonl / actions.jsonl
                                     v                                          v
                         +--------------------------------------------------------------+
                         |  SIEM (Elastic, Wazuh, Splunk ...): correlation by IP / time |
                         +--------------------------------------------------------------+
```

Each layer catches what the others miss: Suricata stops known network threats on every protocol before
they reach the server; AEGIS handles application-layer behaviour and unknown requests; Zeek records
everything for investigation; the SIEM correlates.

### 16.3 Suricata EVE JSON vs AEGIS `alerts.jsonl`

Both are JSON Lines, so the same shipper (Filebeat, Wazuh agent, Fluent Bit ...) can send both to a SIEM.
Field correspondence for an alert:

| Meaning | Suricata EVE (`event_type: "alert"`) | AEGIS `alerts.jsonl` |
|---|---|---|
| time | `timestamp` | `@timestamp` (and `ts`, epoch seconds) |
| kind of record | `event_type` | `event.kind` / `event.category` |
| source address | `src_ip`, `src_port` | `src_ip` (the offender; port not kept) |
| destination | `dest_ip`, `dest_port` | `dst` (`/path` for HTTP, `ip:port` for flows) |
| rule / detector | `alert.signature_id`, `alert.signature` | `signature_hits[].id`, `.msg`; `sources` (`ml`, `anomaly`, `anomaly:pc-baseline`, `signature:<id>`, `honeyport`) |
| category | `alert.category` (from the rule's classtype) | `attack_type` (AEGIS taxonomy) |
| severity | `alert.severity` (integer, 1 = highest) | `severity` (`info` < `low` < `medium` < `high` < `critical`) |
| blocked? | `alert.action` (`allowed` / `blocked`) | `enforced`, `mode`, and the linked lines of `actions.jsonl` |
| HTTP context | `http.hostname`, `http.url`, `http.http_method`, `http.http_user_agent` | `method`, `path`, `query`, `user_agent`, `body` (truncated) |
| ATT&CK | rule `metadata` (when the rule provides it) | `mitre` |
| flow correlation | `flow_id`, optional `community_id` | `request_id` (HTTP), `details.flow_id` (flows) |
| not in EVE | | `confidence`, `explanation`, `details.ml_top3`, `details.anomaly_score`, `count` |

A small ingest pipeline would map both to one schema (for ECS: `source.ip`, `destination.ip`, `rule.id`,
`rule.name`, `event.severity` as a number, `threat.technique.id`). Remember §8: an AEGIS alert line is
written at creation; the final `count` and actions come from SQLite / the API / `actions.jsonl`.

### 16.4 Integration ideas (not implemented)

* **Suricata as a fourth detector**: tail `eve.json` and turn each alert into an AEGIS alert with source
  `suricata:<sid>`, so the response engine and the SOC handle it like the others.
* **AEGIS decisions feeding other tools**: export the active `BlockList` as an IP list for the firewall or
  for Suricata IP reputation; give AEGIS offenders to Zeek's Intel framework so they are watched on every
  protocol.
* **Flow correlation**: compute the Community ID of each AEGIS flow (the hash Suricata and Zeek both
  support), so the same connection can be followed across the three tools.
* **Porting AEGIS rules**: the AEGIS signatures are plain regular expressions; for example SIG-1001 could be
  written for Suricata as
  `alert http any any -> any any (msg:"AEGIS SIG-1001 SQL injection: UNION SELECT"; flow:established,to_server; http.uri; content:"union"; nocase; pcre:"/union\s+(all\s+)?select/i"; classtype:web-application-attack; sid:9001001; rev:1;)`
  (`drop` instead of `alert` in IPS mode). This covers the URI only: AEGIS's `request` view also includes
  the body, which would need a second rule on `http.request_body`. The other direction is limited: Suricata keywords such as
  `flowbits` or byte tests have no equivalent in AEGIS's simple rule format.
* **Zeek logs as ML input**: not directly. The AEGIS network model expects the 73 CICFlowMeter features;
  Zeek's `conn.log` has far fewer fields. Using Zeek would mean building a dataset from Zeek features and
  retraining.

---

## 17. Limitations (honest list)

* **Performance**: one Python process, one event loop, ML inference on the request path. Suitable for the
  lab, not for a busy production site. There is no throughput benchmark; detection time per request is
  measured (§11).
* **HTTP only, inline; no TLS termination** in the lab (plain HTTP on loopback). Other protocols are only
  seen as flows, after the fact.
* **Flow-level prevention is coarse**: a flow is judged when it ends, so the first malicious flow always
  passes; the response is a ban of the offender. On real traffic, the inline enforcer cannot block this
  PC's Wi-Fi traffic (only the gateway and decoys use the blocklist); with the `windows` enforcer an OS
  firewall rule is produced, in dry-run by default. Setting `dry_run: false` would apply the command to **any** banned IP, including the synthetic
  addresses of replayed dataset flows: keep dry-run in the lab.
* **State in memory**: bans, rate limits, account locks, offense counters and aggregation windows are lost
  at restart and not shared between instances (no high availability).
* **IP-based response**: NAT and shared addresses can cause collateral bans (mitigated by short TTLs, the
  whitelist and manual unblock); botnets rotate addresses (mitigated by account locks).
* **Account lock can be abused** to lock a real user out for 5 minutes.
* **Model integrity** relies on a hash stored next to the model (§12).
* **Lab realism**: the HTTP model is trained on traffic generated in the lab; its behaviour on another
  application or real users is unknown until measured (that is why the per-PC real-traffic study exists for
  the network plane).
* **SIEM output**: `alerts.jsonl` records alerts at creation, not their later updates (§8).

---

## 18. IPS demonstration procedure

### 18.1 One command: `python -m aegis demo`

[aegis/demo.py](../aegis/demo.py) (`run_demo`) runs **the same attacks twice**: first with the IDPS in IDS
mode (attacks succeed but are detected), then in IPS mode (attacks are stopped), with benign users browsing
during both phases. It answers cahier des charges §4.6 with measurements instead of screenshots.

```powershell
# stop any running AEGIS instance first: the demo refuses to start if 8080, 8000 or 8800 is in use
.\.venv\Scripts\python.exe -m aegis demo                  # full run ("about 8 minutes" per aegis/demo.py)
.\.venv\Scripts\python.exe -m aegis demo --fast           # halved counts and durations ("about 4 minutes")
.\.venv\Scripts\python.exe -m aegis demo --flows          # also start the lab flow sensor (Npcap)
.\.venv\Scripts\python.exe -m aegis demo --users 40 --out reports/demo
# lab + real-traffic sensors, and screenshots of every dashboard view at the end (French UI):
.\.venv\Scripts\python.exe -m aegis demo --flows --real --screenshots --lang fr
```

`--screenshots` runs [scripts/screenshots.py](../scripts/screenshots.py) (headless Edge, throwaway
profile) while the IDPS still holds the demo's state: the 7 views, the detail of an SQL-injection alert of
THIS run (blocked by the IPS if possible), the assistant answering "Que dois-je faire ?" and, with
`--real`, the real-flows panel. They land in `reports/demo/<timestamp>/screenshots/`.

Reference run (2026-12-19 04:49, deployed MLP + One-Class SVM): every web attack detected from its first
request, all refused in IPS mode (exceptions explained in `rapport/sections/04_6_integration.md`), benign
false-positive rate 0.57 % (IDS) / 0.27 % (IPS), detection time p50 0.95 ms, p99 2.52 ms for the whole
chain.

What the script does:

1. Checks that ports 8080, 8000 and 8800 are free.
2. Starts the lab shop (`python -m aegis lab`) and the IDPS in **IDS** mode (`python -m aegis idps --mode ids`,
   plus `--flows` if asked) as child processes; their logs go to `lab.log` and `idps.log` in the report
   folder. The IDPS loads whatever models are in `models/` (if none, it runs with signatures only: check
   the `HTTP model:` line of `idps.log`).
3. **Phase 1, IDS**: starts the benign users (25 by default, labelled), then runs each attack of
   `DEMO_ATTACKS` with ground-truth headers and a campaign name `demo-ids-<attack>-<variant>`, pausing 5 s
   between attacks (3 s with `--fast`):

   | Attack | Variant | Parameters |
   |---|---|---|
   | sqli | classic | 60 requests, 6/s |
   | sqli | evasion | 40 requests, 5/s |
   | xss | classic | 40 requests, 5/s |
   | bruteforce | fast | 220 requests, 15/s |
   | stuffing | distributed | 160 requests, 8/s, 12 source IPs |
   | flood | dos | 15 s at 120 requests/s |
   | recon | tool | 200 requests, 20/s |
   | portscan | fast | TCP connect scan of 127.0.0.1 (well-known ports, the honeyports, 8000 / 8080, 2000-2400) |
   | traversal | default | 40 requests, 5/s |
   | cmdi | default | 40 requests, 5/s |

4. Switches the running IDPS to **IPS** through the SOC API (`POST /api/mode`), exactly like the dashboard
   switch.
5. **Phase 2, IPS**: the same attacks from **fresh attacker IPs** (so phase 1 leaves no ban behind),
   campaigns `demo-ips-...`.
6. Around each phase it reads the lab scoreboard (`/api/scoreboard`, before and after) and the status
   (`/api/status`, after); after phase 2 it reads the alert summary (`/api/stats/summary?minutes=120`),
   stops the child processes cleanly (Ctrl+Break, so files and database are flushed), and writes the
   report.

### 18.2 What the report contains

Folder `reports/demo/<YYYYmmdd_HHMMSS>/`:

* **`demo_report.md`**
  * *Attacks* table, one row per attack: IDS successes; IDS detected / inspected; IDS time to detect;
    IPS successes; IPS blocked / sent; IPS time to block. Port scans are seen by the honeyports and the flow
    sensor (no HTTP ground truth): look at their alerts.
  * *Benign traffic* table per phase: benign requests inspected, flagged as attack, **false-positive rate**,
    and **refused by the IPS** (collateral damage).
  * Detection time per request (features + signatures + ML + anomaly): p50, p95, p99 in ms.
* **`demo_results.json`**: everything above plus, per attack, the HTTP status distribution, errors, the
  client-side `first_block_s`, `requests_before_detection`, the benign generator's own counters, the IDPS
  status (blocked IPs, loaded models) and the alert summary (by type, severity, top sources, number of
  actions).
* **`lab.log`, `idps.log`**: the logs of the two child processes.

How to read it: in IDS mode, attacks are expected to **succeed** (the shop is vulnerable on purpose) while
being **detected**; in IPS mode, successes should fall and blocked requests rise; the benign table shows
what prevention costs legitimate users. "Inspected" excludes requests refused at the door (banned IPs), so
detection rates are computed on what the detectors actually saw. Compare `time_to_detect` of injection
attacks (one request is enough) with behavioural ones (brute force, flood: windows must fill first).

### 18.3 Manual demonstration (for an oral presentation)

```powershell
# terminal 1 - the protected application
.\.venv\Scripts\python.exe -m aegis lab
# terminal 2 - the IDPS + SOC, detection only
.\.venv\Scripts\python.exe -m aegis idps --mode ids --flows
#   open http://127.0.0.1:8800
# terminal 3 - legitimate background traffic
.\.venv\Scripts\python.exe -m aegis benign --duration 600 --users 30
# terminal 4 - attacks (sources 127.66.F.x, loopback only)
.\.venv\Scripts\python.exe -m aegis attack sqli --count 30
.\.venv\Scripts\python.exe -m aegis attack bruteforce --variant fast
.\.venv\Scripts\python.exe -m aegis attack portscan
```

1. In IDS mode, show an alert: label, confidence, severity, sources, matched signature, ML probabilities,
   occlusion explanation, MITRE mapping, and the **recommended** actions. The attack tool's summary shows
   successes.
2. Switch to IPS with the dashboard's mode switch. Re-run the same attacks: the tool now reports blocked
   requests and the time of the first block; the dashboard shows enforced actions, the banned IPs with
   their TTL, the locked account.
3. One request seen from the client side (`curl.exe`, not the PowerShell `curl` alias):

   ```powershell
   curl.exe -i "http://127.0.0.1:8000/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
   ```

   IDS mode: the shop answers (reflected XSS). IPS mode: `403` with `X-Aegis-Action: dropped` and
   `X-Aegis-Incident: <alert id>`. This request comes from `127.0.0.1` (you): the `xss` playbook bans after
   3 offenses in 5 minutes, so repeating it would ban your own address from the shop for 15 minutes;
   unblock it from the dashboard if that happens.
4. Show the scoreboard (per-label detection and false-positive rates, time to detect / block per campaign)
   and `logs/alerts.jsonl` as the SIEM-ready output.

---

## 19. Glossary

| Term | Meaning |
|---|---|
| Inline / passive | in the traffic path (can block) / receiving a copy (can only alert) |
| SPAN / TAP | switch port mirroring / hardware device copying traffic to a passive sensor |
| Flow | bidirectional conversation identified by (src IP, src port, dst IP, dst port, protocol) |
| BPF | Berkeley Packet Filter: a small filter program run by the capture driver |
| Playbook | list of counter-measures applied for one attack type |
| Offense window | period (300 s) over which malicious events of an IP are counted before a ban |
| Token bucket | rate limiter: tokens refill at a fixed rate, each request spends one |
| TTL | time-to-live of a ban, a rate limit or a lock |
| Fail-open / fail-closed | on internal error, let traffic through / block it |
| FPR | false-positive rate: share of benign traffic flagged as attack |
| Occlusion | explanation method: replace one feature by its normal value and see how the score changes |
| Model card | `model_card.json`: metrics, thresholds and SHA-256 of the model files |
| SIEM | Security Information and Event Management: central log collection and correlation |
| EVE JSON | Suricata's JSON Lines event log (`eve.json`) |
| Honeyport | decoy port: any connection to it is suspicious by definition |
