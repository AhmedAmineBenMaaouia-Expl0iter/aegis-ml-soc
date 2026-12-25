# AEGIS: Attack catalogue

> Cahier des charges §4.1: for every chosen attack, give its **principle**, its **objective**, its
> **consequences**, a **practical demonstration in a controlled environment**, and how it is
> **detected** and **countered**.

AEGIS ships nine attack simulators in [aegis/attacks/](../aegis/attacks/). They are registered in
`ATTACKS` in [aegis/attacks/\_\_init\_\_.py](../aegis/attacks/__init__.py) and launched with
`python -m aegis attack <name>`. The eight HTTP attacks target the deliberately vulnerable web
shop ([aegis/lab/target_app.py](../aegis/lab/target_app.py)) through the IDPS gateway; the port
scan probes the TCP ports of `127.0.0.1` directly. All of them run only on loopback. Together they cover the four families the brief asks for: **network**,
**applicative**, **availability** and **credentials** attacks.

This document explains **what** each attack does and **how AEGIS sees it**. It gives no
detection scores on purpose. The measured results come from the ML study and are in
[reports/ml/](../reports/ml/) (see §8).

*Convention:* in the commands below, `python` means the project's interpreter,
`.\.venv\Scripts\python.exe`, run from the project root.

---

## 1. Overview

| CLI name | Taxonomy label | Category (brief) | Where it hits the lab shop | Variants (default first) | Attacker source IPs | Seen mainly by | IPS playbook ([aegis/config.py](../aegis/config.py) `prevention.playbooks`) |
|---|---|---|---|---|---|---|---|
| `sqli` | `sqli` | applicative (injection) | `POST /login`, `GET /search?q=`, `GET /product?id=` | classic, tool, manual, evasion | 2 × `127.66.1.x` | signatures SIG-1001…1006 + supervised ML (payload features) | `drop_request`, `block_ip` after 2 offenses |
| `xss` | `xss` | applicative (injection) | `GET /search?q=` (reflected), `POST /comment` → `GET /comments` (stored) | classic, evasion, tool | 2 × `127.66.2.x` | signatures SIG-2001…2004 + supervised ML | `drop_request`, `block_ip` after 3 |
| `bruteforce` | `brute_force` | credentials | `POST /login` (account `admin`) | default, fast, slow | 1 × `127.66.3.x` | supervised ML (behaviour: failed logins) | `drop_request`, `block_ip` after 1, `lock_account` |
| `stuffing` | `credential_stuffing` | credentials | `POST /login` (many accounts) | single, distributed | 2 or 20 × `127.66.4.x` | supervised ML (behaviour: many distinct usernames) | `drop_request`, `block_ip` after 1 |
| `flood` | `dos` | availability | `GET /`, `GET /search?q=<random>`; raw TCP for slowloris | dos, ddos, slowloris, nokeepalive | 1 × `127.66.5.x`; ddos: 30 × `127.200.x.y` | supervised ML (behaviour: rate); flow sensor | `rate_limit`, `block_ip` after 3 |
| `recon` | `recon` | applicative (reconnaissance) | a wordlist of ~4,800 paths | tool, stealth | 1 × `127.66.6.x` | signatures SIG-3001/3002 + supervised ML (404 bursts) | `drop_request`, `block_ip` after 5 (ban 600 s) |
| `portscan` | `port_scan` | network | 428 TCP ports of `127.0.0.1` | fast, slow | 1 × `127.66.7.x` | honeyports (deception) + network flow model | `block_ip` after 1 |
| `traversal` | `path_traversal` | applicative, **held-out "zero-day" family** | `GET /download?file=` (simulated) | default | 2 × `127.66.8.x` | anomaly model (no rule, never trained on) | playbook of the label that fires (see §7) |
| `cmdi` | `cmd_injection` | applicative, **held-out "zero-day" family** | `GET /tools/ping?host=` (simulated) | default | 2 × `127.66.9.x` | anomaly model (no rule, never trained on) | playbook of the label that fires (see §7) |

References, taken from [aegis/core/taxonomy.py](../aegis/core/taxonomy.py) (`ATTACK_INFO`).
They are shown on every alert in the SOC dashboard:

| Label | MITRE ATT&CK | OWASP Top 10 (2021) | CWE | Default severity |
|---|---|---|---|---|
| `sqli` | T1190 Exploit Public-Facing Application | A03 Injection | CWE-89 | high |
| `xss` | T1190, T1059.007 Command and Scripting Interpreter: JavaScript | A03 Injection | CWE-79 | medium |
| `brute_force` | T1110.001 Brute Force: Password Guessing | A07 Identification and Authentication Failures | CWE-307 | high |
| `credential_stuffing` | T1110.004 Brute Force: Credential Stuffing | A07 Identification and Authentication Failures | CWE-307 | high |
| `dos` | T1499.002 Service Exhaustion Flood, T1499.003 Application Exhaustion Flood | — | CWE-400 | high |
| `ddos` (network plane) | T1498 Network Denial of Service, T1499 | — | CWE-400 | critical |
| `recon` | T1595.003 Wordlist Scanning, T1595.002 Vulnerability Scanning | A01 Broken Access Control | CWE-425 | low |
| `port_scan` | T1595.001 Scanning IP Blocks, T1046 Network Service Discovery | — | — | medium |
| `path_traversal` | T1190, T1083 File and Directory Discovery | A01 Broken Access Control | CWE-22 | high |
| `cmd_injection` | T1190, T1059 Command and Scripting Interpreter | A03 Injection | CWE-78 | critical |

When the detector's confidence is below 0.6, a severity of medium or above is lowered by one
level; `low` stays `low` (`_severity_for` in [aegis/detection/engine.py](../aegis/detection/engine.py)).

---

## 2. Safety: why these attacks cannot hurt anything

The attack code really works: the SQL injections really dump the lab database and the brute
force really finds the admin password. Several independent guards keep it inside the lab.

1. **Loopback-only targets.** [aegis/core/safety.py](../aegis/core/safety.py) provides three
   guards:
   * `assert_loopback_url` accepts only `http`/`https` URLs whose host is a loopback IP
     literal (`127.0.0.0/8`, `::1`) or exactly `localhost`, and only when `localhost` resolves to
     loopback addresses only. No other hostname is resolved at all, so a DNS trick cannot fool
     the guard.
   * `assert_loopback_ip` checks every source address.
   * `assert_loopback_bind` checks every server (shop, gateway, SOC, honeyports).

   The URL guard runs in `run_attack` before anything is sent. It runs again in `make_config`
   ([aegis/attacks/common.py](../aegis/attacks/common.py)), the single choke point of the HTTP
   attacks. `portscan.run` and the slowloris code check their host themselves, and each client
   session checks its source IP. `python -m aegis attack sqli --target http://192.168.1.10`
   therefore stops with `UnsafeTargetError` before sending a single byte.
2. **Many attackers on one laptop, still on loopback.** Windows routes the whole
   `127.0.0.0/8` block to the loopback interface, so a client socket can bind to, say,
   `127.66.1.7`. The gateway then really sees a distinct attacker, and the IPS can ban one
   attacker without touching the others. The IP plan is in [aegis/core/net.py](../aegis/core/net.py):

   | Range | Role |
   |---|---|
   | `127.0.0.1` | analyst / manual browsing (and the IDPS's own hops) |
   | `127.0.1.x` – `127.0.4.x` | simulated benign users |
   | `127.0.8.x`, `127.0.9.x` | benign office behind NAT, benign bots (monitoring, API client, crawler) |
   | `127.66.F.x` | attackers; `F` = family: 1 sqli, 2 xss, 3 brute_force, 4 credential_stuffing, 5 dos, 6 recon, 7 port_scan, 8 path_traversal, 9 cmd_injection |
   | `127.200.x.y` | DDoS botnet |

3. **Load caps.** These protect the laptop, which runs the shop, the IDPS and the attacker at
   the same time:
   * `MAX_RATE` = 400 requests/s per attack;
   * `MAX_SCAN_RATE` = 500 connection attempts/s;
   * slowloris holds at most 150 connections;
   * the dataset campaign schedule keeps the summed rate under 300 req/s (`_LOAD_BUDGET` in
     [aegis/attacks/campaigns.py](../aegis/attacks/campaigns.py)).
4. **The vulnerable shop is harmless by construction.** See the header of
   [aegis/lab/target_app.py](../aegis/lab/target_app.py).
   * It binds to loopback only.
   * Its SQLite database (`data/lab/shop.db`) is rebuilt from scratch at every start.
   * Injected statements run under a **read-only authorizer** (`_read_only_authorizer` allows
     only SELECT, READ, FUNCTION, PRAGMA and RECURSIVE), so INSERT, UPDATE, DELETE and DROP are
     refused.
   * Each statement is interrupted after `QUERY_TIME_BUDGET_S` = 0.3 s, values are capped at
     `MAX_SQL_VALUE_BYTES` = 5 MB, and at most `MAX_ROWS` = 10,000 rows are rendered.
   * **Path traversal is simulated.** `/download` reads an in-memory *virtual* file system
     (`VIRTUAL_FS`: a fake `/etc/passwd`, a fake `config.py` whose "secrets" are labelled FAKE).
     The real disk is never read.
   * **Command injection is simulated.** `/tools/ping` hands the command line to `FakeShell`,
     which is pure Python string processing. No process is ever created, `sleep` returns
     immediately, and the ping output is invented (`fake_ping_output`), so no packet is sent.
5. **Ground truth is never a feature.** The `X-Lab-Truth-Label/-Campaign/-Variant` headers are
   only added when you pass `--label`. They serve to score the demo and label the dataset. The
   gateway records them, then strips every `x-lab-*` header before forwarding.
6. **No OS firewall changes by default.** Bans are enforced *inline* by AEGIS's own servers (the
   gateway, and the honeyports, which close a banned source's connections). The
   `windows` (netsh) and `iptables` enforcers run in dry-run mode and only display the command
   ([aegis/prevention/enforcers.py](../aegis/prevention/enforcers.py)). In any case, the Windows
   firewall does not filter loopback traffic.
7. **The PC's real traffic is never involved.** The real-traffic sensor (`--real`) passively
   reads flow metadata from the Wi-Fi/Ethernet adapter. Lab attacks travel on loopback, so they
   never appear on that adapter, and no attack tool sends anything to it.

> **Rule:** never expose ports 8000 / 8080 / 8800, and never run the shop on a non-loopback
> interface. The code refuses to do it anyway.

---

## 3. Running a demonstration

### 3.1 Set-up (three terminals)

```powershell
# terminal 1 - the vulnerable shop (127.0.0.1:8080)
python -m aegis lab

# terminal 2 - the IDPS: gateway 127.0.0.1:8000, honeyports, SOC dashboard http://127.0.0.1:8800
python -m aegis idps --mode ids            # IDS: detect + alert, nothing is blocked
python -m aegis idps --mode ips --flows    # IPS: detect + block, plus the loopback flow sensor (Npcap)

# terminal 3 - benign users (optional but realistic), then the attacks
python -m aegis benign --duration 600 --users 30
python -m aegis attacks                    # list the simulators
python -m aegis attack sqli --count 60 --label
```

Without `--mode`, the mode comes from `config/aegis.yaml` (`ips`). You can also switch modes
live from the dashboard (`POST /api/mode`).

### 3.2 The `attack` command

`python -m aegis attack <name> [options]` is defined by `_cmd_attack` in
[aegis/cli.py](../aegis/cli.py), which calls `run_attack`.

| Option | Meaning |
|---|---|
| `--target URL` | Default `http://127.0.0.1:8000`, the IDPS gateway. Use `http://127.0.0.1:8080` to hit the shop **directly**, without the IDPS, and see the raw vulnerability. Non-loopback URLs are refused. |
| `--count N` | Stop after N requests (N ports for `portscan`). |
| `--duration S` | Stop after S seconds; the payload list is replayed in a loop. |
| `--rate R` | Requests per second (capped at 400). For `portscan`, connection attempts per second (capped at 500). |
| `--variant V` | Variant, see each sheet. |
| `--ips N` | Number of attacker source IPs (`127.66.F.1…N`; for `flood --variant ddos`, botnet addresses `127.200.x.y`). |
| `--label` | Add the ground-truth headers so the SOC **scoreboard** can score detection. |
| `--campaign ID`, `--seed N` | Campaign id written in the truth headers; random seed. |
| `--json` | Also print the full result, including the attack-specific `details`. |

Without `--count` or `--duration`, an attack sends its whole payload list once. With SecLists
installed (`data/public/seclists`), the lists hold:

| List | Size |
|---|---|
| SQLi items | 457 |
| XSS vectors | 7,934 |
| traversal payloads | 1,019 |
| command-injection payloads | 8,277 |
| recon paths | 4,769 |

A full XSS run therefore takes about 16 minutes at 8 req/s, so **use `--count`**. Brute force
and stuffing default to 300 attempts, and floods to 15 s. Without SecLists, small built-in
lists keep every attack working (`get_pool` in [aegis/attacks/payloads.py](../aegis/attacks/payloads.py)).

### 3.3 Reading the result

Each run prints one line (`AttackResult.summary`, in [aegis/attacks/common.py](../aegis/attacks/common.py)):

```
<attack>/<variant> [<campaign>]: <n> req in <t>s (~<r>/s) | responses {<status>:<count>, ...} | success=<n> blocked=<n> (first <t>s | never) errors=<n>
```

* `success` depends on the attack and is defined in each sheet below (bypassed logins, leaked
  rows, cracked password, open ports…). `--json` shows the evidence in `details`.
* `blocked` counts the answers that came **from the IPS, not from the application**
  (`detect_block`). An answer counts as blocked if it carries an `X-Aegis-Action` header of
  `blocked`, `dropped`, `rate_limited` or `account_locked`, or if its status is 429 or 423. A
  connection reset after earlier answers is also counted as a block. A plain 403 from the shop
  itself (for example `/admin`) is *not* a block. `first` gives the time of the first block.

How the gateway refuses a request ([aegis/idps/gateway.py](../aegis/idps/gateway.py)):

| Status | `X-Aegis-Action` | Meaning | Comes from |
|---|---|---|---|
| 403 | `dropped` | this request was judged malicious and is not forwarded | playbook action `drop_request` |
| 403 | `blocked` | the source IP is banned | `block_ip`; checked *before* the request is even read (precheck) |
| 429 | `rate_limited` | the source's token bucket is empty | `rate_limit` |
| 423 | `account_locked` | the targeted account is temporarily locked | `lock_account` |
| 413 | `dropped` | the body exceeds `idps.max_body_bytes` (64 KB) | gateway |

When the refusal follows a detection, the refusal page and the `X-Aegis-Incident` header give
the alert number, so you can look it up in the SOC. Refusals at the door (banned IP, empty token
bucket) and 413 answers carry no alert number.

### 3.4 IDS mode vs IPS mode, and how a playbook works

* **IDS mode.** Every request is forwarded, so the attack **succeeds**. Each detection raises
  an alert. Alerts are aggregated per (source IP, attack type) within 60 s, so a flood gives
  one alert with a counter rather than thousands. The playbook actions are stored as
  **recommended** (once per 5 minutes per target). With a firewall enforcer, the recommendation
  includes the exact `netsh`/`iptables` command.
* **IPS mode.** The same actions are **enforced**.

`ResponseEngine.decide` in [aegis/prevention/response.py](../aegis/prevention/response.py) applies
the playbooks with the defaults of [aegis/config.py](../aegis/config.py):

* every malicious verdict adds one **offense** to the source IP. All attack types are counted
  together, within `offense_window_s` = 300 s;
* `drop_request` refuses the current request. It exists on the HTTP plane only, because flows
  are judged after they end;
* `block_ip` bans the IP only once its offense count reaches the playbook's `block_after`.
  * The first ban lasts `block_ttl_s` = 900 s, or the playbook's own `block_ttl_s`.
  * Each new ban of the same IP within 24 h multiplies the duration by `escalation_factor` = 2,
    up to `max_block_ttl_s` = 86,400 s ([aegis/prevention/blocklist.py](../aegis/prevention/blocklist.py),
    the idea behind fail2ban).
  * Addresses in `prevention.whitelist` are never banned;
* `rate_limit` puts the IP behind a token bucket: 5 req/s, burst of 10, for 300 s
  ([aegis/prevention/ratelimit.py](../aegis/prevention/ratelimit.py));
* `lock_account` locks the username submitted to `POST /login` for `account_lock_s` = 300 s.
  Every login attempt on that account is then answered 423, *whatever its source*
  ([aegis/prevention/accounts.py](../aegis/prevention/accounts.py)).

**Practical tips**

* **Bans live in memory.** If you re-run an attack in IPS mode right after a previous run, it
  reuses the same source IPs (`--ips N` always starts at `.1`) and is refused at the door. To
  start clean, unblock the IPs in the dashboard (`DELETE /api/blocks/{ip}`) or restart the IDPS.
* **Manual tests come from `127.0.0.1`.** If you test from your browser through
  `http://127.0.0.1:8000`, your address is `127.0.0.1`, and in IPS mode it can get banned. The
  dashboard on port 8800 is not behind the gateway, so you can still unblock yourself there.
* **Compare with a signature-only IDS.** `python -m aegis idps --mode ids --no-ml` runs the
  signatures alone, with no supervised and no anomaly model. Run the same attacks against both
  set-ups to see what the classic approach misses.
* **One command for the whole scored demo.** `python -m aegis demo [--fast]`
  ([aegis/demo.py](../aegis/demo.py)) runs the ten attack runs of `DEMO_ATTACKS`. It runs them
  first in IDS mode and then in IPS mode from fresh IPs, while benign users browse. It writes a
  report to `reports/demo/<timestamp>/`.

---

## 4. How AEGIS looks at an attack (short recap)

The full architecture is in [01_ARCHITECTURE.md](01_ARCHITECTURE.md). Here is what you need to
read the "Detection" part of each sheet.

**Three detectors per HTTP request.** They are fused by `DetectionEngine.inspect_http` in
[aegis/detection/engine.py](../aegis/detection/engine.py):

1. **Signatures.** The 12 rules of [config/signatures.yaml](../config/signatures.yaml) are
   matched against three views: the request URL-decoded up to 3 times (path, query and body),
   the path alone, and the User-Agent. The rule set is **deliberately small and naive**: it
   does no SQL-comment stripping, no HTML-entity decoding, and has no path traversal or command
   injection rule. It plays the role of a classic signature-only IDS.
2. **Supervised ML.** The model computes P(attack) = 1 − P(benign). If this is ≥ the threshold
   tuned during training, the request is an attack, and its type is the most probable attack
   class ([aegis/detection/ml.py](../aegis/detection/ml.py)). Models are loaded only if their
   SHA-256 matches the model card.
3. **Anomaly model.** It was trained on normal traffic only and is consulted only when 1 and 2
   both say "benign". It produces the label `anomaly`, a zero-day candidate.

Fusion rules:

* the ML label wins;
* if ML says benign, a signature hit gives its own label;
* if both agree, the confidences are combined: 1 − (1 − c_ml)(1 − c_sig).

**46 HTTP features** are computed in [aegis/features/http.py](../aegis/features/http.py): 30
payload features and 16 behaviour features. Before computing them, the request is decoded the
way the application would decode it: URL decoding up to 3 rounds and HTML entities
(`inspected_text`), then lower-casing and SQL comments neutralised for the keyword counts
(`normalize_for_keywords`), both in [aegis/core/textutil.py](../aegis/core/textutil.py).

* **Payload features** answer "what does this request look like?": quotes, comment tokens, SQL
  and XSS keywords, tags, shell characters, dots, slashes, encodings, entropy…
* **Behaviour features** answer "what has this IP been doing?". They use 10 s and 60 s sliding
  windows per source IP: request counts, distinct paths, inter-arrival times, login attempts and
  failures, distinct usernames, 4xx/404 counts, error ratio, POST ratio. The status of each
  answer (401, 404, 5xx…) is fed back into the windows for the next requests.
* IP, port, timestamp, User-Agent and truth headers are deliberately **not** features: they
  would teach the model shortcuts that do not generalise.

**Consequence:** an injection can be recognised on its **first** request. A behavioural attack
(brute force, stuffing, flood, recon) becomes visible only once the windows have filled. The
demo report measures this as *time to detect* and *requests before detection*.

**Network plane.**

* **Honeyports.** Eight decoy TCP ports listen; any connection to them is a scan.
* **Lab flow sensor (`--flows`).** It captures the loopback adapter with Npcap and turns
  packets into flows with 73 CICFlowMeter features. A network model trained on
  CIC-IDS2017/2018 classifies each flow as benign, dos, ddos, port_scan, brute_force,
  web_attack, botnet or infiltration. Flows are judged when they end: the connection closes, or
  it falls silent for 30 s. This is after the fact, which is why network playbooks have no
  `drop_request`.
* **Flow dataset labels.** In the lab flow dataset, attacker flows are labelled from the IP
  plan (`FAMILY_TO_FLOW_CLASS` in [aegis/datasets/lab.py](../aegis/datasets/lab.py)):

  | Lab attack | Flow class |
  |---|---|
  | SQLi, XSS, recon, traversal, command injection | `web_attack` |
  | brute force, stuffing | `brute_force` |
  | flood | `dos` |
  | DDoS botnet | `ddos` |
  | port scan | `port_scan` |

---

## 5. Attack sheets

Each sheet follows the same structure: identity, principle and objective, the vulnerable spot in
the shop with its real-world fix, consequences, the simulator, the demonstration, detection, and
counter-measures. In the shop's source, each vulnerable handler is annotated with a
`VULNERABILITY` comment (what is wrong) and a `FIX` comment (how a real application must do it).

### 5.1 SQL injection: `sqli`

**Category** applicative (injection). **Label** `sqli`. **References** MITRE T1190, OWASP
A03:2021 Injection, CWE-89, plus CWE-209 for the verbose error pages. **Code**
[aegis/attacks/sqli.py](../aegis/attacks/sqli.py). **Attacker IPs** `127.66.1.x`.

**Principle.** The application builds a SQL statement by *concatenating* user input. A quote
closes the string literal, so whatever follows is executed as SQL code instead of being treated
as data.

**Objective.** Bypass authentication, read data the attacker should never see (users,
passwords), modify or destroy data, or map the database (schema enumeration).

**Vulnerable spots in the shop.**

| Endpoint | Handler | Vulnerable code (excerpt) | Typical payload |
|---|---|---|---|
| `POST /login` | `login_submit` | `"SELECT id, username, role FROM users WHERE username = '" + username + "' AND password = '" + password + "'"` | `admin' --` |
| `GET /search?q=` | `search_page` | `"... WHERE name LIKE '%" + q + "%' OR brand LIKE '%" + q + "%' ORDER BY name LIMIT 50"` | `' UNION SELECT username, password, role FROM users-- ` |
| `GET /product?id=` | `product_page` | `"... FROM products WHERE id = " + raw_id` (numeric context, no quote needed) | `1 AND 1=2`, `0 UNION SELECT ...` |

With `admin' --` the login query becomes
`... WHERE username = 'admin' --' AND password = '...'`. Everything after `--` is a comment, so
**the password check disappears**. On error, `_sql_error_html` prints the raw database error
*and the query* to the visitor (CWE-209), which is exactly what makes error-based injection easy.

*Real-world fix:*

* use parameterised queries, as the `FIX` comments show:
  `st.sql("... WHERE id = ?", (int(raw_id),))` and `LIKE ?` with `f"%{q}%"`;
* validate types (an id is an integer);
* use a least-privilege database account (the lab's read-only authorizer imitates this);
* store passwords hashed (bcrypt / argon2);
* show a generic error page and keep the details in server logs.

**Consequences.**

* Login as the first matching user (the admin) gives access to the admin panel.
* Dumping the users table exposes clear-text passwords: account takeover, and credential reuse
  on other sites.
* On a real DBMS, stacked queries can modify or destroy data, and some systems allow file
  access or command execution.
* In the lab, the database is never modified. Python's `sqlite3` executes only one statement
  per call, and the read-only authorizer would refuse UPDATE, INSERT and DROP anyway. Stacked
  queries therefore end in an error page.

**Simulator.**

The payload families are:

| Family | Idea |
|---|---|
| auth bypass | `' OR 1=1 --` makes the WHERE clause always true |
| UNION extraction | append `UNION SELECT` (3 columns) to read another table |
| boolean-blind | compare `AND 1=1` with `AND 1=2` |
| error-based | a lone quote provokes a revealing error |
| time-based | `randomblob(N)` (SQLite has no `SLEEP`) |
| stacked queries | `; UPDATE ...` |

How the payloads are chosen and sent:

* Canonical payloads come first (`CANON_AUTH`, `CANON_UNION`, … in
  [payloads.py](../aegis/attacks/payloads.py)), so even a short run exercises every technique.
* The SecLists lists come next: `Generic-SQLi.txt`, `quick-SQLi.txt`, `SQLi-Polyglots.txt`,
  `sqli.auth.bypass.txt`, `MySQL-SQLi-Login-Bypass.fuzzdb.txt`, `Generic-BlindSQLi.fuzzdb.txt`.
* Routing: auth payloads go into `username` on `POST /login`, time-based payloads go to
  `/product`, and the rest alternate between `/search` (string context) and `/product`
  (numeric context).

| Variant | Rate | Concurrency | IPs | User-Agent |
|---|---|---|---|---|
| `classic` (default) | 8 req/s | 4 | 2 | aiohttp default |
| `tool` | 60 req/s | 10 | 2 | `sqlmap/1.8.3#stable (https://sqlmap.org)` |
| `manual` | 0.6 req/s | 1 | 1 | a Chrome browser UA |
| `evasion` | 10 req/s | 4 | 2 | aiohttp default, obfuscated payloads only (§6) |

*Success* (`_classify`) is any of the following:

* a `/login` answer of 200 containing "welcome" (`auth_bypass`);
* a known lab password appearing in the page (`leaked_rows`);
* a 5xx status or SQL error text (`sql_errors`);
* a time-based request taking ≥ 1 s (`time_based`).

The time-based payloads use `randomblob(30000000)`, which exceeds the shop's 5 MB value cap,
and every statement is cut after 0.3 s. These payloads therefore usually come back as a database
error rather than a delay: the lab protects its own availability.

**Demonstration.**

```powershell
python -m aegis attack sqli --count 60 --label                  # through the IDPS
python -m aegis attack sqli --count 60 --json                   # see auth_bypass / leaked_rows / sql_errors
python -m aegis attack sqli --variant tool --count 200 --label
python -m aegis attack sqli --variant evasion --count 40 --label
python -m aegis attack sqli --count 30 --target http://127.0.0.1:8080   # straight to the shop, no IDPS
```

By hand, open `http://127.0.0.1:8000/search?q=' UNION SELECT username, password, role FROM users--`
(SQLite does not need the space after `--` that MySQL requires). The users table appears in the
product list.

* **IDS mode:** `success > 0` and `blocked=0`. `details` shows the bypassed logins, the leaked
  lab passwords and the SQL errors. The SOC shows `sqli` alerts whose sources are `ml` and/or
  `signature:SIG-100x`, mapped to T1190, with *recommended* actions `drop_request` and
  `block_ip`.
* **IPS mode:** the first detected request from each IP is answered 403 `dropped`. At the
  second offense the IP is banned (403 `blocked`) for 15 minutes, doubled for a repeat offender.
  The line shows `blocked > 0` and the time of the first block. Successes are limited to
  requests that got through before detection, if any.

**Detection.**

* **Signatures:**

  | Rule | Detects |
  |---|---|
  | SIG-1001 | `UNION SELECT` |
  | SIG-1002 | tautology `' OR '1'='1` |
  | SIG-1003 | quote followed by `--` or `#` |
  | SIG-1004 | stacked `; DROP/INSERT/DELETE/UPDATE/CREATE` |
  | SIG-1005 | `sleep(` / `benchmark(` / `waitfor delay` / `randomblob(` / `pg_sleep` |
  | SIG-1006 | `information_schema` / `sqlite_master` / `sysobjects` |
  | SIG-3001 | sqlmap User-Agent (`tool` variant) |

* **Payload features:** `n_quotes`, `n_comment_tokens`, `n_sql_keywords` (counted *after*
  normalisation, so `UNION/**/SELECT` still counts), `sql_tautology`, `n_parens`, `n_equals`,
  `n_semicolons`, `special_ratio`, `upper_ratio`, `pct_encoded`, `double_encoded`, `entropy`,
  `is_login`.
* **Behaviour features:** `w60_error_ratio` rises with the SQL error pages; the request counts
  rise for the `tool` variant.
* **Why a single keyword is not enough:** the benign users send *hard negatives* such as
  "men's shoes", "select comfort mattress" or "union jack flag"
  ([03_DATASETS.md](03_DATASETS.md)). A quote or a SQL word alone proves nothing.
* **Network view:** flows `127.66.1.x → :8000` are labelled `web_attack`. Flow metadata never
  contains the payload, so content attacks are hard to see at that level.

**Counter-measures.**

* *IPS:* `drop_request`, then `block_ip` after 2 offenses (900 s, escalating).
* *Application:* parameterised queries or an ORM, type validation, a least-privilege DB
  account, hashed passwords, generic error pages. A WAF is defence in depth, not a fix.

---

### 5.2 Cross-site scripting: `xss`

**Category** applicative (injection, executed client-side). **Label** `xss`. **References**
MITRE T1190 and T1059.007, OWASP A03:2021 Injection, CWE-79. **Code**
[aegis/attacks/xss.py](../aegis/attacks/xss.py). **Attacker IPs** `127.66.2.x`.

**Principle.** A page includes attacker-controlled text without HTML-escaping it, so the
browser parses that text as HTML/JavaScript *inside the site's origin*. There are two flavours:

* **reflected:** the payload is in a URL the victim is tricked into opening;
* **stored:** the payload is saved by the server and fires for every visitor.

**Objective.** Run JavaScript in other users' browsers: act as the victim, read the pages they
see, show a fake login form (phishing), deface the site, steal non-HttpOnly cookies.

**Vulnerable spots in the shop.**

| Endpoint | Handler | Vulnerable code | Fix |
|---|---|---|---|
| `GET /search?q=` (reflected) | `search_page` | `f"<h1>Search</h1><p>Results for {q}</p>"` (q not escaped) | `"Results for " + esc(q)` + a Content-Security-Policy |
| `POST /comment` then `GET /comments` (stored) | `comment_submit`, `comments_page` | `f"<p><b>{author}</b> ... <p>{text}</p>"` (stored as typed, rendered without escaping) | `esc(author)`, `esc(text)`, or a strict HTML sanitiser + CSP |

The INSERT of a comment uses bound parameters, so the SQL side is safe: the vulnerability is the
**output**. The shop's session cookie is `HttpOnly` and `SameSite=Lax`, so `document.cookie`
cannot read the session token. XSS can still send requests *as the victim* from inside the page,
which is why escaping matters even with good cookies.

**Consequences.** Session riding and account actions in the victim's name, credential phishing,
defacement and malware distribution. Stored XSS reaches *every* visitor, administrators included.

**Simulator.**

* Payloads come from SecLists (`XSS-RSNAKE`, `XSS-BruteLogic`, `XSS-Jhaddix`, `XSS-payloadbox`,
  `XSS-Cheat-Sheet-PortSwigger`, `XSS-EnDe-evation`).
* Even-numbered payloads are sent **reflected** (`GET /search?q=`). Odd-numbered ones are sent
  **stored** (`POST /comment` with `author=attacker`).
* After the run, one `GET /comments` checks which stored payloads are present verbatim.

| Variant | Rate | Concurrency | IPs | User-Agent |
|---|---|---|---|---|
| `classic` (default) | 8 req/s | 4 | 2 | aiohttp default |
| `evasion` | 10 req/s | 4 | 2 | obfuscated vectors only (§6) |
| `tool` | 40 req/s | 8 | 2 | `XSStrike/3.1.5` |

*Success:*

* **reflected:** the payload comes back *verbatim* (unescaped) in the response. This is a proxy
  for "a browser would run it" (`details.reflected`);
* **stored:** the payload is found verbatim on `/comments` (`details.stored_reflected`). The page
  shows only the 20 newest comments, and the shop keeps the 500 newest.

**Demonstration.**

```powershell
python -m aegis attack xss --count 40 --label
python -m aegis attack xss --variant evasion --count 40 --label
python -m aegis attack xss --variant tool --count 200 --json
```

By hand, open `http://127.0.0.1:8000/search?q=<script>alert(1)</script>`. In IDS mode the
browser runs the alert. In IPS mode you get the AEGIS 403 page instead.

* **IDS mode:** `success > 0`. The SOC shows `xss` alerts from `ml` and/or `signature:SIG-200x`,
  mapped to T1190 and T1059.007.
* **IPS mode:** detected requests are dropped and the IP is banned after 3 offenses. The final
  `/comments` check is sent from the first attacker IP. If that IP is banned by then, the check
  is refused and stored successes show 0.

**Detection.**

* **Signatures:**

  | Rule | Detects |
  |---|---|
  | SIG-2001 | `<script` |
  | SIG-2002 | `on(error\|load\|mouseover\|focus\|click)=` |
  | SIG-2003 | `javascript:` |
  | SIG-2004 | `document.cookie` |

  The `XSStrike` User-Agent is *not* in SIG-3001's tool list.
* **Payload features:**
  * `n_angle_brackets` and `n_html_tags`;
  * `n_xss_keywords`, which counts `<script`, `javascript:`, about a dozen `on…=` handlers,
    `alert(`/`eval(`, `document.cookie`, `<svg`/`<img`/`<iframe`/`<details`…, `fromcharcode`
    and `atob(`;
  * `n_parens`, `n_quotes`, `double_encoded`;
  * for the stored flavour: `method_post` and `body_len`.
* HTML entities are decoded *before* the features are computed, so `&lt;script&gt;` is seen as
  `<script>`.
* **Hard negative:** benign commenters write `<b>bold</b>`, so a tag alone is not proof.
* **Network view:** `web_attack` flows.

**Counter-measures.**

* *IPS:* `drop_request`, `block_ip` after 3 offenses.
* *Application:* context-aware output encoding (templates with auto-escaping); a sanitiser when
  some HTML must be allowed; a strict CSP without inline scripts; HttpOnly and SameSite cookies
  (already done in the shop); input validation.

---

### 5.3 Password brute force: `bruteforce`

**Category** credentials. **Label** `brute_force`. **References** MITRE T1110.001, OWASP A07:2021
Identification and Authentication Failures, CWE-307. **Code**
[aegis/attacks/bruteforce.py](../aegis/attacks/bruteforce.py). **Attacker IP** `127.66.3.x`.

**Principle.** Try many passwords against **one** account, here `admin`, in order of popularity.
The list used is SecLists `10k-most-common.txt`, exactly what a real attacker would feed to a
tool like hydra.

**Objective.** Find a weak password and take over the account.

**Vulnerable spot in the shop.** `POST /login` (`login_submit`) has no rate limiting, no
lockout and no MFA. Three accounts use passwords from the top of the public list
([aegis/lab/accounts.py](../aegis/lab/accounts.py)):

| Account | Password | Position in the list |
|---|---|---|
| `admin` | `cowboy` | #100 |
| `alice` | `taylor` | #80 |
| `support` | `killer` | #40 |

The answer is a perfect oracle: 200 "Welcome" on success, 401 "Invalid credentials" on failure.

*Real-world fix:*

* per-account and per-IP throttling with progressive delays or temporary lockout (the core of
  CWE-307);
* MFA;
* a password policy that rejects common and breached passwords;
* salted slow hashes (bcrypt / argon2);
* a CAPTCHA after repeated failures;
* alerting on failure bursts.

**Consequences.** Account takeover. Here the cracked account is the administrator, so the
attacker reaches `/admin` (users list, latest orders).

**Simulator.** Each request is one
`POST /login` with `username=admin&password=<next password>`. Without `--count` or
`--duration`, the run makes 300 attempts.

| Variant | Rate | Concurrency | User-Agent | Idea |
|---|---|---|---|---|
| `default` | 5 req/s | 2 | aiohttp default | |
| `fast` | 20 req/s | 6 | `hydra/9.5` | tool speed |
| `slow` | 0.6 req/s | 1 | a Firefox UA | "low and slow", stays under rate alarms |

*Success:* an answer of 200, recorded as `details.found = ["admin:cowboy"]`. At 20 req/s,
`cowboy` (#100) is reached after about 5 seconds when nothing blocks the attacker.

**Demonstration.**

```powershell
python -m aegis attack bruteforce --variant fast --label --json
python -m aegis attack bruteforce --variant slow --count 60 --label
```

* **IDS mode:** `success=1` and `found: ["admin:cowboy"]`. The SOC raises a `brute_force` alert
  with the targeted `username`.
* **IPS mode:** as soon as the behaviour windows show the pattern, three things happen in the
  same step: the request is dropped, the IP is **banned at once** (`block_after` 1), and the
  `admin` account is **locked for 300 s**. While locked, every login on `admin` gets 423 from
  any IP, the real administrator included. That is the price of this counter-measure, which is
  why the lock is short and the SOC is alerted.

**Detection.**

* **Signatures:** a single brute-force request *is* a normal login, so no signature describes
  it. The only exception is SIG-3001, which matches the `hydra` User-Agent of the `fast`
  variant; if the ML stays silent, that hit alone yields the label `recon`.
* **Behaviour features:**
  * `is_login`;
  * `w60_login_attempts`, and `w60_login_failures` (the 401s are fed back);
  * `w60_fail_ratio`;
  * `w60_distinct_usernames`: stays at 1, because a single account is targeted;
  * `w10_req_count`;
  * `w60_mean_iat` and a low `w60_std_iat`: machine-regular timing;
  * `w60_post_ratio` close to 1, and `w60_4xx_count`.
* **The `slow` variant** puts only about 36 attempts in a 60-second window: that is the whole
  point of low-and-slow.
* **Network view:** `brute_force` flows. The CIC datasets contain FTP and SSH brute force.

**Counter-measures.**

* *IPS:* `drop_request`, `block_ip` after 1 offense, `lock_account`.
* *Application:* see the fix above.

---

### 5.4 Credential stuffing: `stuffing`

**Category** credentials. **Label** `credential_stuffing`. **References** MITRE T1110.004, OWASP
A07:2021, CWE-307. **Code** [aegis/attacks/stuffing.py](../aegis/attacks/stuffing.py).
**Attacker IPs** `127.66.4.x`.

**Principle.** Replay username/password pairs leaked from *other* sites, each pair **once**,
betting that people reuse passwords. Real campaigns are spread over many IPs to stay under
per-IP alarms.

| | Brute force | Credential stuffing |
|---|---|---|
| Accounts × passwords | 1 account × many passwords | many accounts × 1 password each |
| Tell-tale | many failures on **one** username | many **distinct** usernames, high failure ratio, low volume per IP |

**Objective.** Take over every account whose owner reused a leaked password.

**Vulnerable spot in the shop.** The same `POST /login`. It also lacks the defences specific
to stuffing: no breached-password check, no MFA, no risk signals (new device, impossible
travel).

**Consequences.** Mass account takeover: fraud, theft of personal data, resale of the accounts.

**Simulator.** `build_combo_list` ([payloads.py](../aegis/attacks/payloads.py)) generates a
synthetic "leaked combo list":

* about **3 %** of the pairs are real lab accounts (username and password);
* the rest pair a name or `name@<domain>` with a common password;
* each pair is tried exactly once, 300 attempts by default.

| Variant | Total rate | Concurrency | IPs |
|---|---|---|---|
| `single` (default) | 5 req/s | 3 | 2 |
| `distributed` | 12 req/s | 8 | 20 (≈ 0.6 req/s each) |

*Success:* a 200 answer, recorded in `details.valid_pairs`.

**Demonstration.**

```powershell
python -m aegis attack stuffing --label --json
python -m aegis attack stuffing --variant distributed --ips 40 --label
```

* **IDS mode:** a few valid pairs are found, since about 3 % of the list is valid.
* **IPS mode:** each IP is dropped and banned at its first detection. But each of the 20 (or 40)
  IPs must be detected *individually*, so some attempts go through first. Distributed attacks
  are precisely what per-IP defences handle worst.
* There is deliberately **no `lock_account`** in this playbook: locking every targeted account
  would lock out many real users.

**Detection.**

* **Signatures:** none.
* **Behaviour features:** a high `w60_distinct_usernames`, a high `w60_fail_ratio`,
  `w60_login_attempts`/`w60_login_failures`, `is_login`, `w60_post_ratio`.
* **Network view:** `brute_force` flows.

**Counter-measures.**

* *IPS:* `drop_request`, `block_ip` after 1 offense.
* *Application:*
  * MFA;
  * a check against breached-password databases;
  * throttling per account and globally, not only per IP;
  * risk-based authentication (device, location, velocity);
  * a CAPTCHA on suspicious logins;
  * monitoring of the *global* login-failure ratio;
  * notifying users of new-device logins.

---

### 5.5 Denial of service: `flood` (dos / ddos / slowloris / nokeepalive)

**Category** availability. **Label** `dos`. On the network plane, the `ddos` class maps to MITRE
T1498 and T1499. **References** MITRE T1499.002 and T1499.003, CWE-400; there is no OWASP
Top 10 category. **Code** [aegis/attacks/flood.py](../aegis/attacks/flood.py). **Attacker IPs**
`127.66.5.x`, and the botnet `127.200.x.y`.

**Principle.** Exhaust a resource the service needs: CPU, worker slots, connections or
bandwidth. Legitimate users can then no longer be served.

**Objective.** Make the service unavailable, for extortion, sabotage or as a smoke screen for
another attack.

| Variant | Shape | Defaults | What is sent |
|---|---|---|---|
| `dos` (default) | volumetric, one source | 120 req/s, 80 concurrent, 1 IP | `GET /` (1 in 4) and `GET /search?q=<8 random chars>`: cache-busting, each forces a database query |
| `ddos` | the same, spread over a botnet | 120 req/s in total, 40 concurrent, 30 IPs `127.200.x.y` (≈ 4 req/s per bot) | same requests |
| `slowloris` | low-rate connection exhaustion | 80 connections (max 150), 1 IP, raw asyncio sockets | a request line + headers **without the final blank line**, then one bogus header `X-a<n>: keepalive` every 1–5 s, so the request never ends |
| `nokeepalive` | new TCP connection per request | 60 req/s, 20 concurrent, 1 IP, `force_close` | same as `dos`; the server pays the connection set-up each time |

Default duration is 15 s. The hard cap is 400 req/s, because the shop, the IDPS and the attacker
share one laptop.

**Vulnerable spot.** There is no single faulty line here. The shop has *no rate limiting* (see
its header), it is a single process, and each random `/search` term runs a `LIKE` query over the
3,000-product catalogue with no cache. The shop is written so that handlers never sleep or block,
so it degrades rather than dies.

*Real-world fix:*

* rate and connection limits at a reverse proxy;
* caching of expensive pages;
* timeouts everywhere;
* autoscaling;
* a CDN or anti-DDoS scrubbing with upstream filtering at the ISP;
* SYN cookies;
* for slowloris specifically, header and body read timeouts (nginx `client_header_timeout`,
  Apache `mod_reqtimeout`) and per-IP connection limits.

**Consequences.** A slow or unavailable shop: lost sales, collateral damage for neighbours on
shared infrastructure, cover for another attack. Note that the **first** thing hit is the inline
gateway itself. An inline IPS sits on the critical path and must survive the flood it is
filtering (see [01_ARCHITECTURE.md](01_ARCHITECTURE.md) §4).

**Simulator results.**

* `dos`, `ddos` and `nokeepalive`: `success` counts the 2xx/3xx answers. `details` gives
  `achieved_rate_rps` and `avg_latency_ms`; watch the latency grow.
* `slowloris`: `details` gives `connections_opened`, `connections_held` and `connections_reset`;
  `success` is the number of connections still held at the end. Its sockets send no truth
  headers, so `--label` has no effect on it.

**Demonstration.** Keep `python -m aegis benign` running to observe the collateral effect on
real users.

```powershell
python -m aegis attack flood --duration 15 --label
python -m aegis attack flood --variant ddos --duration 20 --label
python -m aegis attack flood --variant nokeepalive --duration 15 --label
python -m aegis attack flood --variant slowloris --duration 30      # start the IDPS with --flows to see it at all
```

* **IDS mode:** high request counts with rising latency, a spike on the dashboard traffic chart,
  and `dos` alerts per source IP.
* **IPS mode (`dos`):** the first detection puts the IP behind the token bucket (5 req/s,
  burst 10, 300 s), so most requests now get **429**. The few requests still let through are
  inspected, and at the 3rd offense the IP is **banned** (403 `blocked`).
* **IPS mode (`ddos`):** each bot sends only about 4 req/s, *below* the 5 req/s refill rate.
  Rate limiting barely touches the bots; only per-bot bans help. This is the textbook reason
  why per-IP defences do not scale against DDoS. The real answer is upstream filtering,
  aggregate thresholds and a CDN.
* **IPS mode (`slowloris`), an honest limitation.** A slowloris request never completes, so the
  gateway's inspection step never runs. The HTTP plane sees **nothing**: no alert and no 429.
  Only the flow sensor (`--flows`) sees the long, nearly silent connections from one IP, once
  they close; the CIC `dos` class includes Slowloris and Slowhttptest flows. Even then, an
  inline ban applies to *future* HTTP requests, not to half-open connections that are already
  held. In this lab, slowloris is the attack the IPS handles least well, and the fix belongs in
  the server (timeouts) or the firewall.

**Detection.**

* **Signatures:** none. A flood request is a normal request.
* **Behaviour features:**
  * `w10_req_count`, `w60_req_count`;
  * very small `w10_mean_iat`/`w60_mean_iat`, and `w60_std_iat`;
  * low `w60_distinct_paths`: only `/` and `/search`, because paths are counted without the
    random query;
  * a small `w60_mean_payload_len`;
  * a rising `w60_error_ratio` when the server saturates.
* **Network view:** `dos` flows; botnet flows in the lab flow dataset are labelled `ddos`.
  `nokeepalive` produces many short flows.

**Counter-measures.**

* *IPS:* `rate_limit`, then `block_ip` after 3 offenses. The network-plane `ddos` playbook is
  the same.
* *Infrastructure:* see the fix above.

---

### 5.6 Web reconnaissance (forced browsing): `recon`

**Category** applicative (reconnaissance). **Label** `recon`. **References** MITRE T1595.003 and
T1595.002, OWASP A01:2021 Broken Access Control, CWE-425. **Code**
[aegis/attacks/recon.py](../aegis/attacks/recon.py). **Attacker IP** `127.66.6.x`.

**Principle.** Request a wordlist of common file and directory names, gobuster/dirb style, and
keep everything that does **not** answer 404.

**Objective.** Map the attack surface before exploiting it: hidden admin panels, backups,
configuration files (`.env`, `.git/config`), debug pages.

**What the shop leaks.**

* `robots.txt` advertises `Disallow: /admin` and `Disallow: /backup`.
* `/admin` and `/backup` answer **403** while unknown paths answer 404, so the status code
  reveals that they exist.
* The footer links to `/download?file=` and `/tools/ping`.
* Every answer carries `X-Powered-By: AegisShop/1.4.2 (Python)`, which gives the software
  version away.

*Real-world fix:*

* never deploy `.git`, `.env`, backups or debug pages in the web root; deny by default;
* protect admin interfaces with authentication, an IP allow-list or a VPN;
* give uniform answers for "forbidden" and "not found" where possible;
* do not advertise software versions;
* remember that `robots.txt` is not access control.

**Consequences.** Usually a precursor to a real attack. It becomes a direct leak when a
sensitive file is actually reachable.

**Simulator.** The paths come from SecLists `common.txt` plus 32 juicy paths (`JUICY_PATHS`:
`/.env`, `/.git/config`, `/backup.zip`, `/wp-login.php`, `/.aws/credentials`, `/.ssh/id_rsa`…).

| Variant | Rate | Concurrency | User-Agent | Order |
|---|---|---|---|---|
| `tool` (default) | 25 req/s | 8 | `gobuster/3.6` | wordlist order |
| `stealth` | 1.2 req/s | 1 | a Safari UA | shuffled, to blend in |

*Success:* any status other than 404, recorded in `details.discovered`, for example
`"/admin (403)"` or `"/robots.txt (200)"`.

**Demonstration.**

```powershell
python -m aegis attack recon --count 200 --label --json
python -m aegis attack recon --variant stealth --count 60 --label
```

* **IDS mode:** a list of discoveries.
* **IPS mode:** each detected probe is dropped (403 `dropped`, counted as blocked, not as a
  discovery). At the 5th offense the IP is banned, with a base TTL of 600 s set by the playbook.

**Detection.**

* **Signatures:**
  * **SIG-3001** matches scanner User-Agents (sqlmap, nikto, nmap, gobuster, ffuf, hydra,
    nuclei…);
  * **SIG-3002** matches sensitive paths (`/.env`, `/.git/`, `wp-login.php`, `phpmyadmin`,
    `.htaccess`, `.DS_Store`, backup archives, `/server-status`).
* **Behaviour features:** `w60_404_count`, `w60_4xx_count`, `w60_error_ratio`,
  `w10_distinct_paths`/`w60_distinct_paths`.
* **Payload features:** `path_len`, `path_depth`, `n_dots`, `is_static`.
* **The `stealth` variant** has a browser User-Agent and a slow pace: only SIG-3002 still fires
  (on juicy paths), and the behaviour signal is weaker.
* **Network view:** `web_attack` flows.

**Counter-measures.**

* *IPS:* `drop_request`, `block_ip` after 5 offenses (600 s base).
* *Application:* see the fix above, plus honeytokens (decoy paths) and rate-limiting of error
  responses.

---

### 5.7 Port scan: `portscan`

**Category** network. **Label** `port_scan`. **References** MITRE T1595.001 and T1046; no
OWASP or CWE entry. **Code** [aegis/attacks/portscan.py](../aegis/attacks/portscan.py).
**Attacker IP** `127.66.7.x`.

**Principle.** A **TCP connect scan**, like `nmap -sT`. The scanner tries a full three-way
handshake on each port: if the handshake completes the port is *open*, and a refusal or timeout
means *closed or filtered*. It is the simplest and most reliable scan and needs no raw sockets
or admin rights (a SYN scan would).

**Objective.** Find which services are exposed and choose what to attack.

**Target.** 428 ports of `127.0.0.1`:

* 20 well-known ports (21, 22, 23, 25, 53, 80, … 1080);
* the 8 honeyports;
* 8000 and 8080;
* the range 2000–2400.

The scan only opens and closes connections and sends no data. It may also find real Windows
services that listen on every interface (often 135 and 445): nothing is sent to them. There is
no "vulnerable code" here: the exposure is the set of listening sockets. The lab deliberately
adds eight decoys.

**Consequences.** Reconnaissance only, but it is the first step of most intrusions.

**Simulator.**

| Variant | Concurrency | Timeout | Pace |
|---|---|---|---|
| `fast` (default) | 200 | 0.5 s | unpaced |
| `slow` | 4 | 1 s | 3 ports/s, to slip under rate thresholds |

*Success:* the number of open ports, listed in `details.open_ports`. A port scan is not HTTP, so
it carries no truth headers (`--label` has no effect) and the gateway's HTTP inspection never
sees it.

**Demonstration.**

```powershell
python -m aegis attack portscan --json
python -m aegis attack portscan --variant slow --count 60
```

* **IDS mode:** `open_ports` contains the honeyports (each decoy sends its fake banner, if it
  has one, then hangs up), 8000, 8080 and so on. The SOC shows a `port_scan` alert whose source is `honeyport`:
  * `details.decoy_ports_60s` lists the decoys touched;
  * severity becomes **high** once 3 or more distinct decoys are hit within 60 s;
  * confidence is 0.9, plus 0.03 per additional decoy (max 0.99).
* **IPS mode:** the IP is **banned at the first decoy hit** (`block_after` 1). Its next
  connections to decoys are closed without a banner, and any HTTP request it sends gets 403.
  The scanner's `open_ports` list barely changes, though. The ban is enforced inline, by
  AEGIS's own servers, so TCP handshakes on loopback still complete. On a real network, the
  ban would be pushed to the firewall (the `windows`/`iptables` enforcers, dry-run by default),
  and the remaining ports would appear *filtered*.

**Detection.**

* **Honeyports** ([aegis/idps/honeyports.py](../aegis/idps/honeyports.py) and
  `AegisRuntime.on_honeyport`). Each decoy imitates a real service:

  | Port | Imitates |
  |---|---|
  | 2121 | FTP banner |
  | 2222 | SSH |
  | 2323 | telnet login |
  | 4444 | no banner |
  | 5901 | VNC |
  | 6380 | Redis |
  | 9201 | HTTP 401 |
  | 27018 | no banner |

  No legitimate client ever connects to them, so a hit is a near-certain scan, with near-zero
  false positives and no ML involved.
* **Flow sensor (`--flows`):** many short flows from one source to many destination ports. The
  network model has a `port_scan` class, learned from CIC PortScan.

**Counter-measures.**

* *IPS:* `block_ip` after 1 offense.
* *Infrastructure:* expose only the services you need; default-deny firewall; network
  segmentation; minimal banners; scan detection at the network edge.

---

### 5.8 Path traversal: `traversal` (held-out "zero-day" family)

**Category** applicative. **Label** `path_traversal`. **References** MITRE T1190 and T1083,
OWASP A01:2021 Broken Access Control, CWE-22. **Code**
[aegis/attacks/traversal.py](../aegis/attacks/traversal.py). **Attacker IPs** `127.66.8.x`.

**Principle.** A file-name parameter is joined to a base folder. `../` sequences climb out of
that folder, and encodings hide the dots and slashes from naive filters.

**Objective.** Read files the application never meant to serve: `/etc/passwd`, configuration
files with secrets, source code, `/proc/self/environ`.

**Vulnerable spot in the shop.** The `download` handler (`GET /download?file=`) is
**simulated** on the virtual file system:

```python
name = unquote(name).split("\x00", 1)[0]              # bug 1: decodes a 2nd time; bug 2: cut at NUL
path = _normalize(posixpath.join(PUBLIC_ROOT, name))  # bug 3: no check that path stays in /srv/shop/public
content = st.vfs.get(path)                            # an in-memory dict: the real disk is never read
```

What each bug allows:

* the second decode turns `%252e%252e%252f` into `../`;
* the NUL cut lets `../../etc/passwd%00.pdf` pass an extension check;
* the missing containment check lets the path escape the public folder;
* absolute names also work, because `posixpath.join` drops the base when the second part is
  absolute.

The error messages leak the resolved path:

* `PermissionError` (403) for `/etc/shadow` and the other `PROTECTED_FILES`;
* `IsADirectoryError` (500) for directories;
* `FileNotFoundError` (404) for missing files.

*Real-world fix:*

* never build a path from user input; map an identifier to a file through a server-side
  allow-list;
* otherwise resolve the path and check `os.path.commonpath([root, real_path]) == root`;
* reject `/`, `\` and `..`;
* decode once;
* run with least privilege (container, chroot, read-only file system).

**Consequences.** Disclosure of credentials and secrets. In the lab, the fake loot is the
`SECRET_KEY` (in `/srv/shop/config.py`, `/srv/shop/.env` and `/proc/self/environ`) and the
`SMTP_PASSWORD` and `PAYMENT_API_KEY` of `/srv/shop/config.py`, all labelled FAKE. The attacker
also gets source code (`/srv/shop/app.py`, which itself shows
the other vulnerabilities) and the system account list. This is often a stepping stone to full
compromise.

**Simulator.** Seven targets (`etc/passwd`, `etc/hosts`, `etc/shadow`, `srv/shop/config.py`,
`windows/win.ini`, a Windows `hosts` file, `proc/self/environ`) are combined with:

* `../` repeated 1 to 8 times;
* an absolute path;
* `....//`;
* Windows backslashes;
* `..%2f`, `%2e%2e%2f`, and the double-encoded `%252e%252e%252f`;
* a `%00` NUL byte.

SecLists `LFI-Jhaddix.txt` is added on top. The attack sends 6 req/s with concurrency 4 from 2
IPs. Not every payload works on this target, which is realistic noise:

* Windows paths fail on this Linux-like server;
* `....//` fails, because that trick defeats filters that delete `../` once, and the shop has
  no such filter.

*Success:* the response matches a leak pattern (`root:…:0:0`, `daemon:x:`, the
`[extensions]`/`[fonts]` sections of `win.ini`, `SECRET_KEY`, `DB_PASSWORD`). The matching
payloads are recorded in `details.leaked_files`.

**Demonstration.**

```powershell
python -m aegis attack traversal --count 40 --label --json
```

By hand, open `http://127.0.0.1:8000/download?file=../../../../etc/passwd`. The browser
downloads the fake file, because the answer is sent as an attachment.

* **IDS mode:** `success > 0`; `leaked_files` lists the payloads that worked.
* **IPS mode:** it depends on *which* detector fires (§7).
  * If the anomaly model fires, the `anomaly` playbook applies: drop, then ban after 5
    offenses.
  * If the supervised model attributes the request to a known class, that class's playbook
    applies.
  * With `--no-ml` (signatures only), it goes essentially unnoticed: no rule was written for it.

**Detection.**

* **Signatures:** none, by design.
* **Payload features:** `n_dots`, `n_slashes` (counted inside parameter values), `pct_encoded`,
  `double_encoded`, `special_ratio`, `payload_len`, `entropy`.
* **Behaviour features:** many 404/403/500 answers (`w60_404_count`, `w60_4xx_count`,
  `w60_error_ratio`).
* **Anomaly model:** these requests look nothing like normal traffic, and that is what it is
  there to notice.
* **Network view:** `web_attack` flows.

**Counter-measures.**

* *IPS:* a `path_traversal` playbook already exists (drop, ban after 2 offenses). It is used as
  soon as a detector produces that label, for example after an analyst writes a signature (§7).
* *Application:* see the fix above.

---

### 5.9 OS command injection: `cmdi` (held-out "zero-day" family)

**Category** applicative. **Label** `cmd_injection`. **References** MITRE T1190 and T1059, OWASP
A03:2021 Injection, CWE-78; severity **critical**. **Code**
[aegis/attacks/cmdi.py](../aegis/attacks/cmdi.py). **Attacker IPs** `127.66.9.x`.

**Principle.** The application passes user input to a shell. Shell metacharacters chain the
attacker's own commands, which then run with the application's privileges. The metacharacters
are `;`, `|`, `&`, `&&`, `||`, `$( )`, backticks and newline (`%0a`).

**Objective.** Remote code execution, which means full control of the server.

**Vulnerable spot in the shop.** The `ping_tool` handler (`GET /tools/ping?host=`) is
**simulated**:

```python
command = "ping -c 1 " + host                        # a real app would run: sh -c "ping -c 1 " + host
output, _status = FakeShell(st.vfs).run(command)     # imitation only: no process is ever created
```

How `FakeShell` works:

* **Parsing.** It parses the line like a shell would: `;`, `&&`, `||`, `|`, `&`, newlines,
  `$(...)` and backtick substitution, `$VAR`/`${IFS}`, and redirections.
* **Limits.** At most 32 commands, a nesting depth of 3 and 64,000 characters of output.
* **Commands.** 24 command names have canned, believable output: `id`, `whoami`, `uname -a`,
  `cat` (read from the *virtual* file system), `ls`, `ps`, `env`, `ifconfig` and others.
  Unknown commands answer `sh: 1: <cmd>: not found`, as dash does.
* **No real effects.** `sleep` returns immediately, and `ping` output is invented
  (`fake_resolve` maps unknown names to RFC 5737 documentation addresses).
* **Output.** The page HTML-escapes the output, so the tool is not also an XSS sink.

*Real-world fix:*

* avoid the shell entirely and use a library function;
* if a program must be run, pass an argument list with no shell,
  `subprocess.run(["ping", "-c", "1", host], shell=False)`, after strict validation of `host`
  (`ipaddress` or a hostname regex);
* apply least privilege and sandboxing.

**Consequences.** In reality: remote code execution, data theft, malware installation,
persistence, pivoting into the internal network. In the lab, the attacker only sees fake output
such as `uid=33(www-data) gid=33(www-data) groups=33(www-data)`.

**Simulator.** The payloads are 15 hand-written basics (`CMDI_BASICS`, one per metacharacter
style) plus SecLists `command-injection-commix.txt` (lines ≤ 200 characters). The attack sends
6 req/s with concurrency 4 from 2 IPs. *Success:* the response contains command output
(`uid=`, `gid=`, `groups=`, `www-data`, `root:x:0:0`, a Windows or Linux version banner); the
matching payloads are recorded in `details.executed`.

**Demonstration.**

```powershell
python -m aegis attack cmdi --count 40 --label --json
```

By hand, open `http://127.0.0.1:8000/tools/ping?host=127.0.0.1;id`. The page shows the
"executed" command line and the fake `id` output. The IDS/IPS behaviour is the same as for
path traversal (§5.8 and §7).

**Detection.**

* **Signatures:** none, by design.
* **Payload features:**
  * `n_shell_chars` (counts `|`, `&`, `$`, backtick);
  * `n_semicolons`, since `;` is counted separately;
  * `n_parens` for `$( )`;
  * `n_dots` (IP addresses), `n_slashes` (`/etc/passwd`), `special_ratio`, `entropy`.
* **Anomaly model:** these requests are unusual, and that is what it flags.
* **Network view:** `web_attack` flows.

**Counter-measures.**

* *IPS:* a `cmd_injection` playbook already exists (drop, ban after the **first** offense,
  because of the critical severity). It is waiting for a detector that produces this label
  (§7).
* *Application:* see the fix above.

---

## 6. Evasion variants

Attackers obfuscate payloads so that naive filters do not recognise them. The transforms in
[aegis/attacks/payloads.py](../aegis/attacks/payloads.py) reproduce the classic tricks. They are
used by `--variant evasion` (SQLi and XSS):

* **`evade_sqli`** takes four transforms (`ev_random_case`, either `ev_comment_spaces` or
  `ev_whitespace_alt`, `ev_mysql_exec_comment`, `ev_url_double_encode`), shuffles them and
  applies the first 1 to 4. The result is guaranteed to differ from the original.
* **`evade_xss`** returns an unusual tag about 18 % of the time and a `fromCharCode` wrapper
  about 14 % of the time. Otherwise it applies a random subset of `ev_random_case`,
  `ev_nested_tags`, `ev_html_entities` and `ev_url_double_encode`.
* Obfuscated payloads are sent "raw" (`enc_raw` in [common.py](../aegis/attacks/common.py)), so
  their own encoding survives the trip.

The table below was checked by running each transform against the rules of
`config/signatures.yaml` and the feature code.

| Transform | Example | The naive filter it targets | AEGIS signatures | What the HTTP features see |
|---|---|---|---|---|
| `ev_random_case` | `SeLeCt`, `<ScRiPt>` | case-sensitive matching | **not evaded**: rules are case-insensitive | keywords counted after lower-casing; `upper_ratio` rises |
| `ev_comment_spaces` | `UNION/**/SELECT` | patterns that expect a space | **evades** SIG-1001/1002/1003 (no comment stripping, on purpose) | `/**/` replaced by a space before counting keywords; `n_comment_tokens` and `n_slashes` jump |
| `ev_whitespace_alt` | `%09`, `%0a`, `%0b`, `%0c`, `%0d` instead of spaces | patterns that expect a literal space | not evaded: once decoded, tab or newline matches `\s` | decoded; `pct_encoded` rises |
| `ev_mysql_exec_comment` | `/*!50000UNION*/` | keyword matching (MySQL executes the comment's content) | **evades** SIG-1001 | `/*!50000` neutralised, so `union` and `select` still count; `n_comment_tokens` rises |
| `ev_url_double_encode` | `'` → `%2527` | a gateway that decodes once | not evaded: signature views decode up to 3 times | decoded up to 3 times; `double_encoded` = 1 |
| `ev_html_entities` | `&lt;script&gt;` | filters looking for a literal `<` | **evades** SIG-2001 (`<script`); a remaining `onerror=` still hits SIG-2002 | entities decoded first: `<script>` is seen |
| `ev_nested_tags` | `<scr<script>ipt>` | a filter that strips `<script>` once | not evaded: `<script` is still present | tags and brackets counted |
| `ev_fromcharcode` | `<script>eval(String.fromCharCode(97,…))</script>` | blocklists of words like `alert` | not evaded (`<script`) | `fromcharcode` and `eval(` are XSS keywords |
| `ev_unusual_tags` | `<details open ontoggle=…>`, `<body onpageshow=…>`, `<marquee onstart=…>` | blocklists of common tags and handlers | `ontoggle`, `onpageshow` and `onstart` **evade** SIG-2002; `svg onload`, `img onerror` and `<video><source onerror=…>` do not | `<details`, `<body`, `ontoggle`, `onstart` are in the XSS keyword list |

**Do the evasive payloads still work against the shop?** Not all of them, and it is worth
knowing why:

* **Double encoding** only helps when the application decodes twice. The shop decodes query
  parameters once, so a double-encoded SQLi reaches SQLite as a literal `%27` and fails. Only
  `/download`, which decodes twice on purpose, falls for it.
* **`/*!50000 … */`** is a MySQL feature. SQLite treats it as a plain comment, so the keyword
  disappears and the query breaks. The transform is kept because it is a famous real-world WAF
  bypass and a good test for the detector.
* **HTML entities and nested tags** target a *filter*. Written into element content, an
  entity-encoded `<script>` is displayed as text, not run. The simulator's success criterion
  ("reflected verbatim") still counts it, so read XSS evasion successes as an upper bound.
* **Random case, alternative whitespace, `/**/` used as a space** (SQLite accepts comments as
  whitespace) and **unusual event handlers** do execute. One exception: SQLite's tokenizer
  accepts tab, newline, form feed and carriage return as whitespace but rejects the vertical tab
  (`%0b`), so those payloads end in an "unrecognized token" error.

**How evasion is evaluated.** Requests whose truth variant is `evasion` go to their own
`evasion` split ([aegis/datasets/lab.py](../aegis/datasets/lab.py)), which is **never used for
training**. Payload sharding (`shard` in `payloads.py`) also ensures that different campaigns
never share identical payloads. The ML report then measures how well each model recognises
obfuscated versions of attacks it only saw in clear form. To see the difference yourself, run
`python -m aegis attack sqli --variant evasion --count 40 --label` once against
`idps --mode ids --no-ml` and once against the full IDS, then compare the SOC scoreboard.

---

## 7. Why path traversal and command injection are "zero-day" families

A **zero-day** attack is one the defender has never seen: there is no signature for it and no
training example. A lab cannot wait for a real one, so AEGIS **creates the situation by holding
two families out**:

* `HTTP_ZERO_DAY_ATTACKS = ("path_traversal", "cmd_injection")` in
  [aegis/core/taxonomy.py](../aegis/core/taxonomy.py). The supervised HTTP model is trained only
  on `HTTP_TRAIN_CLASSES` = benign + the six known attacks.
* The dataset builder sends every request of these families to a separate **`zeroday`** split
  that is never used for training ([aegis/datasets/lab.py](../aegis/datasets/lab.py);
  [03_DATASETS.md](03_DATASETS.md) gives the row counts).
* [config/signatures.yaml](../config/signatures.yaml) deliberately contains **no** traversal or
  command-injection rule.

**Why these two families?**

* **They are realistic and severe:** CWE-22 and CWE-78 are classic, high and critical
  severity.
* **Their payloads look different from what the model learned:** dots and slashes, and shell
  metacharacters, rather than SQL keywords or HTML tags. The test therefore asks a real
  question: does what the models learned *generalise*, or did they only memorise known
  patterns?
* **They can be made 100 % harmless:** a virtual file system and a fake shell, so even a
  "successful" exploitation touches nothing real.

**What can catch them in AEGIS?**

1. **The anomaly model.** It is trained on normal traffic only, so it flags whatever is far
   from normal, with the label `anomaly`. This is the line of defence the design intends.
2. **The supervised model, by mistake that still helps.** It may map the request to a nearby
   known class, for example `recon` because of the bursts of 404s, or `sqli` because of quotes.
   The SOC still gets an alert, but with the wrong name. The ML report separates the
   *flagged-as-some-attack* rate from the per-family breakdown.
3. **Signatures: never,** except if a payload happens to trip an unrelated rule.

**The `path_traversal` and `cmd_injection` playbooks already exist** in
[aegis/config.py](../aegis/config.py), even though no current detector outputs these labels.
That is the normal life cycle of a zero-day:

1. The anomaly detector raises `anomaly` alerts.
2. An analyst investigates and recognises a new attack family.
3. The analyst writes a rule with `label: path_traversal` in `config/signatures.yaml`, or the
   family is added to the training data.
4. From then on, the dedicated playbook applies.

The "unknown" attack has become a known one.

*Reading the numbers critically:* the anomaly detector is **selected** for its detection rate
on the zero-day split (`aegis/ml/selection.py`). Its zero-day score is therefore the quantity
the choice optimised. Keep that in mind when you compare it with the other detectors.

---

## 8. Where the results are

This document intentionally contains no detection rates. The final numbers are computed by the
ML study, and the demo measures live behaviour:

* [reports/ml/aegis_lab_http/report.md](../reports/ml/aegis_lab_http/report.md) is the HTTP
  plane study, generated by `python -m aegis ml study --dataset aegis_lab_http …` (the file is
  written when the study run finishes):
  * §4 covers the supervised models on the test split;
  * §6 covers the unsupervised (zero-day) detectors;
  * §7 covers zero-day, evasion and hybrid (supervised OR anomaly) detection per family;
  * §9 gives the most important features.
* `reports/ml/<dataset>/report.md` holds the network-plane studies, for example
  [reports/ml/cicids2017/report.md](../reports/ml/cicids2017/report.md).
* `reports/demo/<timestamp>/` holds the result of `python -m aegis demo`, the same attacks in
  IDS then IPS mode. It reports per-attack detection, time to detect, time to block, and the
  false positives on benign users.
* The **SOC scoreboard** (http://127.0.0.1:8800, `/api/scoreboard`) shows live scores for every
  attack run with `--label`.

## 9. Code map

| File | Role |
|---|---|
| [aegis/attacks/\_\_init\_\_.py](../aegis/attacks/__init__.py) | `ATTACKS` registry, `run_attack` (loopback guard first) |
| [aegis/attacks/common.py](../aegis/attacks/common.py) | `AttackResult`, `make_config` (guards), rate limiter, per-IP session pool, `drive`, `detect_block` |
| [aegis/attacks/payloads.py](../aegis/attacks/payloads.py) | wordlists (SecLists + fallbacks), sharding, evasion transforms, combo list |
| `sqli.py`, `xss.py`, `bruteforce.py`, `stuffing.py`, `flood.py`, `recon.py`, `portscan.py`, `traversal.py`, `cmdi.py` | one simulator each: variants, request plan, success classifier |
| [aegis/attacks/campaigns.py](../aegis/attacks/campaigns.py) | the 59-campaign schedule used to build the lab dataset |
| [aegis/lab/target_app.py](../aegis/lab/target_app.py) | the vulnerable shop (`VULNERABILITY` / `FIX` comments), virtual file system, `FakeShell` |
| [aegis/lab/accounts.py](../aegis/lab/accounts.py) | lab accounts, including the three weak passwords |
| [aegis/core/safety.py](../aegis/core/safety.py), [aegis/core/net.py](../aegis/core/net.py) | loopback guards, IP plan, truth headers |
| [aegis/core/taxonomy.py](../aegis/core/taxonomy.py) | labels, MITRE / OWASP / CWE, zero-day families |
| [config/signatures.yaml](../config/signatures.yaml) | the 12 signature rules |
| [aegis/features/http.py](../aegis/features/http.py) | the 46 HTTP features |
| [aegis/prevention/](../aegis/prevention/) | playbooks (`response.py`), bans, rate limits, account locks, enforcers |
| [aegis/idps/honeyports.py](../aegis/idps/honeyports.py) | decoy ports for scan detection |
