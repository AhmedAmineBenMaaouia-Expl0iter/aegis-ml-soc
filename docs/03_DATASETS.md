# AEGIS — Datasets

The cahier des charges (§4.3) asks, for every dataset: its **source and collection conditions**,
the **number of samples and features**, the **classes and their distribution**, the
**cleaning / preprocessing** steps and the **train/test separation**. AEGIS uses both options
of the brief at once: datasets **we generated ourselves** in a controlled lab, and **public**
datasets.

Detailed, auto-generated reports (one per dataset, with charts) are in
[reports/datasets/](../reports/datasets/). Every prepared dataset lives in
`data/prepared/<name>/` as Parquet files (one per split) plus a `card.json` describing it
(see the contract in [aegis/datasets/base.py](../aegis/datasets/base.py)).

## 1. Overview

| Dataset | Plane | Origin | Features | Train / Val / Test | Extra test sets |
|---|---|---|---|---|---|
| `aegis_lab_http` | HTTP | **ours** — 15 min of labelled lab traffic captured by the IDPS gateway | 46 | 36,954 / 6,988 / 7,406 | zero-day 2,894 · evasion 3,107 |
| `aegis_lab_flows` | network | **ours** — same capture, seen by the live flow meter (Npcap, loopback) | 73 | 5,290 / 998 / 480 | — |
| `cicids2017` | network | public — CIC-IDS2017 *improved* (KU Leuven DistriNet) | 73 | 1,279,133 / 274,103 / 274,108 | zero-day 151 · attempted 9,106 |
| `csecicids2018` | network | public — CSE-CIC-IDS2018 *improved* (KU Leuven DistriNet), 63.2 M raw flows | 73 | 2,723,972 / 583,711 / 583,722 | zero-day 572 · attempted 371 |
| `cic_combined` | network | union of the two CIC datasets (two testbeds, two years) | 73 | 4,003,105 / 857,814 / 857,830 | zero-day 723 · attempted 9,477 |
| `nsl_kdd` | benchmark | public — NSL-KDD (Tavallaee et al. 2009) | 122 | 107,076 / 18,897 / 22,544 | zero-day 3,750 |
| `pc_real_flows` | network | **this PC's real traffic** (Wi-Fi), UNLABELED | 73 | temporal 70 / 15 / 15 % | — |

## 2. Our lab datasets (option A of the brief: "dataset synthétique")

**Collection** — `python -m aegis capture --duration 900 --users 60`
([aegis/lab/scenario.py](../aegis/lab/scenario.py)) starts three real processes: the
deliberately vulnerable shop (127.0.0.1:8080), the IDPS gateway in IDS mode with capture on
(127.0.0.1:8000) and the flow sensor on the loopback adapter. Then, for 15 minutes:

* **60 simulated people** browse through the gateway with 8 realistic profiles (shoppers,
  account owners who sometimes mistype their password, commenters, an API client, an uptime
  monitor, a polite crawler, an office of 5–10 people behind one NAT address, power users),
  including **hard negatives** — legitimate requests that look suspicious ("men's shoes",
  "union jack flag", "select comfort mattress", `<b>bold</b>` in a comment...);
* **59 attack campaigns** (SQLi, XSS, brute force, credential stuffing, DoS/DDoS/slowloris,
  web reconnaissance, port scans, path traversal, command injection), each with its own
  attacker IP addresses and its own share of the payload lists.

Every HTTP request carries **ground-truth headers** (`X-Lab-Truth-*`) added by our own
generators; the gateway records them and strips them — they are **never** a model feature.
Each request is stored with the **46 features computed at arrival** by the very code that runs
in production ([aegis/features/http.py](../aegis/features/http.py)): no training/serving skew.

**Classes (aegis_lab_http)** — benign, sqli, xss, brute_force, credential_stuffing, dos, recon
(+ path_traversal and cmd_injection, deliberately kept OUT of training).

| Split | benign | dos | xss | sqli | credential_stuffing | recon | brute_force |
|---|---|---|---|---|---|---|---|
| train | 10,131 | 13,457 | 3,065 | 2,636 | 2,609 | 2,586 | 2,470 |
| val | 2,169 | 1,972 | 591 | 398 | 551 | 543 | 764 |
| test | 2,156 | 3,065 | 496 | 311 | 617 | 340 | 421 |

* **zero-day split** (never seen in training): path traversal 1,462 · command injection 1,432;
* **evasion split** (obfuscated known attacks, never seen in training): XSS 1,657 · SQLi 1,450;
* 265 distinct source IP addresses (50 benign, 215 attacking).

**Cleaning** — unlabelled rows dropped, non-finite values → 0, per-class caps (floods produce
thousands of near-identical requests), duplicates and 2 conflicting feature vectors reported.

**Split: by campaign (group split)** — all requests of one attack campaign (or one simulated
person) go to the same split. A random split would put near-identical requests of the same
attack in train *and* test and grossly overestimate the scores (data leakage).

`aegis_lab_flows` is the network view of the same 15 minutes: 6,768 flows labelled from the lab
IP address plan (attacker address ranges → class), split by client IP. Its classes are
smaller and unbalanced; it measures how the network models behave on *our* traffic.

## 3. Public network datasets (option B of the brief)

**Why the *improved* CIC versions** — the original CIC-IDS2017/2018 are known to contain
labelling errors and flow-construction bugs (Engelen et al. 2021; Lanvin et al. 2023). KU
Leuven DistriNet re-processed the raw captures with a corrected flow meter and re-labelled
them. Download script: [scripts/download_datasets.py](../scripts/download_datasets.py)
(sizes and SHA-256 in `data/public/MANIFEST.json`).

**Label harmonisation** ([aegis/datasets/cic.py](../aegis/datasets/cic.py)) — every original
label is mapped to the AEGIS flow taxonomy: `benign, dos, ddos, port_scan, brute_force,
web_attack, botnet, infiltration` (e.g. "DoS Hulk" → dos, "DDoS-HOIC" → ddos, "SSH-Patator" →
brute_force, "Infiltration - NMAP Portscan" → port_scan). An unknown label stops the pipeline.

**Cleaning (counts are in each card.json)** — column names normalised; ±inf → 0 (rates divided
by a zero duration); impossible negative values clipped (a 16-bit overflow of header lengths in
the flow tool); exact duplicates removed (e.g. 263,361 in CIC-IDS2017, mostly port-scan probes);
feature vectors appearing with two different labels removed; classes with fewer than 300 rows
moved to the **zero-day** split (web attacks, infiltration, Heartbleed) — the supervised model
never learns them, the anomaly detectors are tested on them.

**"Attempted" attacks — never benign** ([aegis/datasets/attempted.py](../aegis/datasets/attempted.py)) —
the improved datasets mark `"<attack> - Attempted"` the flows of an attack run that show no
malicious behaviour. The authors suggest relabelling them benign; AEGIS does not (*"nothing
benign without evidence"*): they are removed from training, keep their real attack class and
form the **attempted** split, on which we measure how many the models still catch.
(Attempted flows that were byte-for-byte identical to benign flows were already removed by
deduplication: they are indistinguishable from normal traffic.)

**Sampling** — CSE-CIC-IDS2018 has 63.2 M flows (36 GB of CSV, streamed from the zip without
extraction, 6 worker processes, 8 minutes, 5.8 GB of RAM): benign capped at 2.5 M and each
attack class at 800 k, sampled uniformly in time. Rare attacks are always kept entirely.

**Split: temporal** — for each (file, original label): the oldest 70 % of the flows → train,
next 15 % → validation, newest 15 % → test. The model is evaluated on *later* traffic, as in
production, and every attack tool appears in every split.

**Known shortcut** — `Dst Port` is a feature; in CIC-IDS2017 DoS/DDoS/web attacks only target
port 80 and brute force 21/22, so a model may partly learn the port rather than the behaviour.
This is why we test across datasets (2017 ↔ 2018) and on our own lab flows.

## 4. NSL-KDD (benchmark)

The historical academic benchmark (DARPA 1998 / KDD Cup 1999, redundant records removed). 41
connection features; the 3 categorical ones are one-hot encoded (fitted on train) → 122
features. Classes: benign, dos, probe, r2l, u2r. Test = the official KDDTest+, whose **3,750
records of attack types absent from training** form the zero-day split. Useful to compare with
published results — not representative of modern traffic.

## 5. This PC's real traffic (`pc_real_flows`)

Recorded passively on the Wi-Fi adapter by `python -m aegis real --minutes 150 --out ...`
([aegis/idps/realtraffic.py](../aegis/idps/realtraffic.py)) and prepared by
`python -m aegis dataset real` ([aegis/datasets/real.py](../aegis/datasets/real.py)).

* **Unlabeled on purpose** — label `unlabeled`, never `benign`: nobody inspected these flows one
  by one, and a real machine can be compromised without knowing it.
* Used only to (1) train **unsupervised** normality models of this PC
  ([aegis/ml/realbaseline.py](../aegis/ml/realbaseline.py)) and (2) measure how many alerts the
  network models would raise on real traffic (real-world false-alarm rate).
* **Privacy** — flow metadata only (who talked to whom, when, how much, which program, which
  server name); packet contents are never stored; `data/raw/` and `data/prepared/` are
  git-ignored; nothing leaves the PC.
* Split: temporal 70 / 15 / 15 % (models are tested on later traffic).
