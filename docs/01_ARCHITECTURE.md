# AEGIS — Architecture

## 1. The big picture

```
                      ┌──────────────────────────── AEGIS (one Python process) ─────────────────────────────┐
 benign users  ──┐    │                                                                                       │
 (127.0.1.x)     │    │  HTTP SENSOR + INLINE IPS            DETECTION ENGINE            RESPONSE ENGINE (IPS)  │
                 ├───▶│  gateway 127.0.0.1:8000  ──event──▶  1 signatures         ──▶   playbooks:             │──▶ lab web shop
 attackers    ───┤    │  (reverse proxy)          features   2 supervised ML              drop / block IP /      │    127.0.0.1:8080
 (127.66.x.x)    │    │                                       3 anomaly model             rate-limit / lock acct │    (deliberately
 botnet       ───┘    │  HONEYPORTS 2121,2222,…  ──────────▶  (port_scan)                 firewall rule (dry)   │     vulnerable)
 (127.200.x.x)        │  FLOW SENSOR (Npcap)     ──flows───▶  network model                                    │
                      │                                              │                                         │
                      │                     ALERTS (aggregated) ─────┴──▶ SQLite + JSONL (SIEM-ready)           │
                      │                              │                                                         │
                      │  SOC  127.0.0.1:8800:  REST API + live stream (SSE) + dashboard + AI analyst assistant │
                      └───────────────────────────────────────────────────────────────────────────────────────┘
```

Offline (training) side:

```
lab capture (gateway JSONL) ─┐
CIC-IDS2017 improved ────────┼─▶ aegis.datasets (clean, label, split) ─▶ data/prepared/<name>/*.parquet
CSE-CIC-IDS2018 improved ────┤                                                │
NSL-KDD ─────────────────────┘                                                ▼
                       aegis.ml (GPU + CPU): 9 supervised + 6 unsupervised models, HPO, metrics,
                       cross-dataset tests, cyber-aware selection ─▶ models/<plane>/*.joblib + model_card.json
                                                                   └▶ reports/ml/<dataset>/ (tables, figures)
```

## 2. Components

| Package | Role | Key ideas |
|---|---|---|
| `aegis/core` | shared types, config, safety | loopback-only guard; IP plan; MITRE/OWASP/CWE taxonomy |
| `aegis/lab` | controlled environment | vulnerable shop (real SQLi/XSS; *simulated* traversal and command injection — nothing ever executes); realistic benign users with hard negatives |
| `aegis/attacks` | red team | SQLi, XSS, brute force, credential stuffing, HTTP flood / DDoS / slowloris, web recon, port scan, path traversal, command injection; evasion variants; campaign schedule |
| `aegis/features` | feature extraction | HTTP: 46 features (payload + 10 s/60 s behaviour windows, O(1) per request). Network: 73 CICFlowMeter features + a live flow meter |
| `aegis/datasets` | data preparation | prepared-dataset contract (parquet splits + dataset card); group/temporal splits; zero-day & evasion test sets |
| `aegis/ml` | ML engine | model zoo (CPU/GPU), Optuna HPO, metrics incl. latency, cross-dataset reliability, cyber-aware selection, export |
| `aegis/detection` | live detection | signatures, model loading, fusion, occlusion explanations |
| `aegis/prevention` | IPS | blocklist (TTL + escalation + whitelist), token bucket, account locks, enforcers, playbooks |
| `aegis/events` | SIEM-like store | SQLite + JSONL, alert aggregation (anti alert-fatigue), event bus |
| `aegis/idps` | runtime & sensors | gateway (inline), honeyports (deception), flow sensor, capture, service |
| `aegis/soc` | SOC | REST API, live dashboard, AI analyst assistant (offline expert system or Claude) |

## 3. Life of a request (HTTP plane)

1. **Precheck** — is the source banned or rate-limited? → `403 blocked` / `429` immediately.
2. **Read** — method, *raw* path and query (as sent, still URL-encoded), body (≤ 64 KB), a few headers.
3. **Features** — decode (URL ×3, HTML entities, SQL comments) then compute payload features;
   update the source IP's sliding windows and read behaviour features.
4. **Detection** — signatures → supervised model → (if both say benign) anomaly model. Fusion gives
   one verdict: label, confidence, severity, sources, explanation.
5. **Alert** — aggregated per (source IP, attack type) within 60 s; explanation computed once.
6. **Response** — the playbook of the label decides: drop, ban after *N* offenses, rate-limit, lock account.
   In IDS mode actions are recorded as *recommended* only.
7. **Forward or refuse** — `403 dropped/blocked`, `423 account_locked`, or forward to the app.
8. **Complete** — the answer's status (401 = failed login, 404 …) feeds the behaviour windows
   used for the next requests; metrics; optional capture line for the dataset.

The **detection time** reported by the dashboard is step 3 + 4 (features + all detectors).

## 4. Why these design choices

* **Inline gateway** (like a WAF / Suricata in IPS mode) rather than a passive tap: only inline
  deployment allows real prevention. Cost: the IDPS becomes part of the critical path, so it must
  be fast and must *fail open* on internal errors (availability first) — which the gateway does.
* **Hybrid detection**: signatures are precise but blind to new attacks; supervised ML learns
  attack *classes* (including behavioural ones no single-request rule can see); anomaly detection
  covers the unknown. Each layer covers another's blind spot.
* **Behaviour windows per IP** turn "one innocent-looking login" into "30 failed logins in 15 s
  from the same IP" — the only way to see brute force, stuffing, floods and scans.
* **Graduated, reversible responses** (drop → temporary ban with escalation) limit the damage of
  false positives, a major concern for any IPS.
* **Ground truth headers** (`X-Lab-Truth-*`) are added only by our own generators, stripped by the
  gateway, never used as features: they label the dataset and score the demo live.

## 5. Security of AEGIS itself

* Everything binds to `127.0.0.1`; attack tools refuse non-loopback targets (`aegis/core/safety.py`).
* The vulnerable shop never touches the real disk for downloads and never executes commands.
* Firewall enforcers validate IPs and pass argument lists (no shell) — no command injection.
* SOC dashboard: no `innerHTML` with data (XSS-safe), CSP, anti-CSRF header, Host allow-list
  (DNS rebinding), loopback only. Production would add authentication/RBAC and TLS.
* AI assistant: read-only tools, proposals approved by a human, attacker strings marked untrusted
  (prompt-injection defence).
