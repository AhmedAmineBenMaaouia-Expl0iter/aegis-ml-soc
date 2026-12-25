# AEGIS — AI-assisted mini-SOC with a Machine-Learning IDPS

> Projet de cybersécurité : *Détection et prévention des cyberattaques par Machine Learning avec le framework IDPS*.
> AEGIS detects attacks (IDS), blocks them (IPS), and gives a SOC analyst a live dashboard and an AI assistant.
> Every model, including the assistant's language model, is trained **on this PC** (RTX 3050 GPU + 16 CPU threads)
> on public datasets **and** on traffic captured in our own lab. No cloud AI. The SOC also watches **this PC's real
> network traffic** (metadata only) against a normal-behaviour profile learnt without labels.

⚠️ **Educational lab.** It contains a deliberately vulnerable web application and attack simulators.
Everything is locked to `127.0.0.0/8` (loopback): the tools refuse any other target. Never expose it to a network.

**Équipe :** Ahmed Amine Ben Maaouia, Sadok Mahdi Jeridi, Hiba Hedfi — **Encadrant :** Dr Nader Karmous.

---

## What it does

| | |
|---|---|
| **Lab** | a vulnerable web shop (SQL injection, XSS; simulated path traversal & command injection), realistic benign users, an attacker toolkit (SQLi, XSS, brute force, credential stuffing, DoS/DDoS/slowloris, web recon, port scan, path traversal, command injection) |
| **IDS** | inline gateway that inspects every request with **signatures + a supervised ML model + an anomaly model**; honeyports; live network-flow sensor (Npcap) with a flow model trained on CIC-IDS2017/2018 |
| **Real traffic** | passive sensor on this PC's Wi-Fi (program + server name, never packet content); flows are scored against a per-PC normality model and shown in the dashboard; real traffic is never labelled "benign" |
| **IPS** | playbooks: drop the request, ban the IP (escalating TTL), rate-limit, lock the targeted account, generate firewall rules (Windows/Linux, dry-run) |
| **SOC** | dashboard (alerts, evidence & explanations, MITRE ATT&CK mapping, response actions, lab traffic + this PC's real flows, models, lab scoreboard), REST API, SIEM-ready JSON logs |
| **AI analyst** | 100 % local: a language-understanding model trained on this PC (English/French) + an expert system over the SOC data. Explains alerts, investigates IPs, writes incident reports, **proposes** actions that the analyst approves |
| **ML study** | 10 supervised + 6 unsupervised models, GPU/CPU, Optuna tuning, accuracy/precision/recall/F1/**FPR**/**detection time**, zero-day & evasion tests, cross-dataset reliability, cyber-aware model selection on validation (test only reports) |

## Quick start (Windows, PowerShell)

```powershell
# 1. environment (once)  - see "Troubleshooting" if Windows blocks a library
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install torch --index-url https://download.pytorch.org/whl/cu126

# 2. run the lab web shop (terminal 1)
.\.venv\Scripts\python.exe -m aegis lab

# 3. run the IDPS + SOC dashboard in prevention mode (terminal 2)
#    --flows: lab flow sensor, --real: this PC's real traffic (Wi-Fi, metadata only)
.\.venv\Scripts\python.exe -m aegis idps --mode ips --flows --real
#    open http://127.0.0.1:8800  (dashboard)   -  the shop is behind the IDPS at http://127.0.0.1:8000

# 4. traffic (terminal 3)
.\.venv\Scripts\python.exe -m aegis benign --duration 600 --users 30
.\.venv\Scripts\python.exe -m aegis attack sqli --count 50
.\.venv\Scripts\python.exe -m aegis attack bruteforce --variant fast
.\.venv\Scripts\python.exe -m aegis attacks            # list everything

# 5. one-command scored demonstration (IDS mode, then IPS mode), ~9 min
#    (stop steps 2-3 first: the demo starts its own lab + IDPS)
.\.venv\Scripts\python.exe -m aegis demo
#    + flow sensors, this PC's real traffic, French dashboard screenshots at the end:
.\.venv\Scripts\python.exe -m aegis demo --flows --real --screenshots --lang fr
#    -> reports\demo\<time>\demo_report.md, demo_results.json, screenshots\
```

Deployed models (chosen on the **validation** split, test only reports): web plane **MLP + One-Class
SVM** (`models/http`), network plane **LightGBM + One-Class SVM** (`models/network`), this PC's
normal behaviour **One-Class SVM** (`models/real`).

## Rebuilding datasets and models

```powershell
.\.venv\Scripts\python.exe scripts\download_datasets.py           # public datasets (~10 GB)
.\.venv\Scripts\python.exe -m aegis capture --duration 900        # lab dataset (15 min of labelled lab traffic)
.\.venv\Scripts\python.exe -m aegis dataset cicids2017            # prepare public datasets
.\.venv\Scripts\python.exe -m aegis dataset csecicids2018
.\.venv\Scripts\python.exe -m aegis dataset nsl_kdd
.\.venv\Scripts\python.exe -m aegis ml study --dataset aegis_lab_http --profile full --export-plane http
.\.venv\Scripts\python.exe -m aegis ml study --dataset cic_combined --profile standard --export-plane network
# or everything, detached (survives closing the terminal; logs in logs\train\):
powershell -ExecutionPolicy Bypass -File scripts\train_all.ps1 -Phase all

# re-apply the model-selection rule to finished studies (no retraining), update the deployed model cards
.\.venv\Scripts\python.exe scripts\reselect.py aegis_lab_http cic_combined --update-cards
# re-fit ONE model with the hyper-parameters an earlier study tuned, and deploy it
.\.venv\Scripts\python.exe -m aegis ml study --dataset cic_combined --models lightgbm --unsupervised ocsvm --params-from reports/ml/cic_combined --export-plane network --out reports/ml/cic_combined_export

# this PC's real-traffic baseline (record, prepare, learn the PC's normal behaviour)
.\.venv\Scripts\python.exe -m aegis real --minutes 150          # -> data\raw\real\flows_<time>.jsonl
.\.venv\Scripts\python.exe -m aegis dataset real
.\.venv\Scripts\python.exe -m aegis.ml.realbaseline
```

## Report and notebooks (French, for the school)

```powershell
.\.venv\Scripts\python.exe notebooks\build_notebooks.py --execute    # 5 notebooks, executed
.\.venv\Scripts\python.exe rapport\build_report.py --pdf             # rapport\Rapport_AEGIS.docx + .pdf (Word)
.\.venv\Scripts\python.exe rapport\make_figures.py                   # French figures of the report
.\.venv\Scripts\python.exe scripts\screenshots.py --lang fr          # dashboard screenshots (IDPS running)
```

## Project map

```
aegis/          the Python package (see docs/01_ARCHITECTURE.md)
  core/         config, data models, taxonomy (MITRE/OWASP/CWE), safety guards
  lab/          vulnerable shop, benign users, dataset capture scenario
  attacks/      attack simulators + campaign schedule
  features/     HTTP features (46) and network-flow features (73) + live flow meter
  datasets/     dataset preparation (CIC, NSL-KDD, lab)
  ml/           model zoo (GPU/CPU), evaluation, tuning, selection, export
  detection/    signatures, model loading, fusion engine, explanations
  prevention/   blocklist, rate limiting, account locks, firewall enforcers, playbooks
  events/       SQLite/JSONL store, alert aggregation, live bus
  idps/         runtime, gateway, honeyports, flow sensor, service
  soc/          dashboard + REST API + AI assistant
config/         aegis.yaml (settings), signatures.yaml (rules)
data/           public/ (downloads), raw/ (captures), prepared/ (parquet datasets)
models/         trained models per plane (http, network) + model cards
reports/        ML results, dataset reports, demo reports, figures
notebooks/      Jupyter notebooks (study, in French)
docs/           documentation (start with 00_JOURNAL.md)
rapport/        technical report (French)
tests/          pytest suite
```

## Documentation

* [docs/00_JOURNAL.md](docs/00_JOURNAL.md) — how the project was built, step by step, with every decision and problem
* [docs/01_ARCHITECTURE.md](docs/01_ARCHITECTURE.md) — architecture, request life-cycle, design choices, security of AEGIS itself
* [docs/02_ATTACKS.md](docs/02_ATTACKS.md) — every attack: principle, demo, detection, counter-measures, evasion variants
* [docs/03_DATASETS.md](docs/03_DATASETS.md) — the 7 datasets: sources, cleaning, splits, exact counts
* [docs/05_IDPS.md](docs/05_IDPS.md) — the IDPS: gateway, detectors, playbooks, sensors, logs; comparison with Snort/Suricata/Zeek
* [docs/06_SOC_AND_AI.md](docs/06_SOC_AND_AI.md) — the SOC dashboard and the local AI analyst
* [docs/GLOSSARY.md](docs/GLOSSARY.md) — every term (FPR, macro-F1, zero-day, honeyport ...) in plain words

## Troubleshooting

* **"Une stratégie de contrôle d'application a bloqué ce fichier"** — Windows Smart App Control blocked a
  freshly released library. Use the pinned versions in `requirements.txt` (they load on this PC).
* **XGBoost says "No visible GPU"** — XGBoost ≥ 3.x needs a newer NVIDIA driver; keep `xgboost==2.1.4`
  or update the driver.
* **Port already in use** — something else listens on 8000/8080/8800; stop it or change `config/aegis.yaml`.
